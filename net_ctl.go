package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime/pprof"
	"strings"
	"time"

	"github.com/kojira/nmesh/core"
)

// ctl.sock の、ネットワークに関わる口（DESIGN §21.6）：/ping、/reload、/networks、/networks/enable、/networks/reload。
// net（クエリ ?net= か JSON の "net"）は CLI の --net と同じ選び方。省いてネットワークが1つならそれ、2つ以上なら 400（一覧つき）。

// coreNode は ctl.sock から使う Node の操作。
type coreNode interface {
	Ping(ctx context.Context, net, to string) (netip.Addr, time.Duration, error)
	Reload(ctx context.Context, net string) error
	Networks() []core.NetEntry
	SetEnabled(net string, on bool) error
	ReloadNetworks() error
	SetExit(net, name string) error
}

// exitRequest は /exit の本文（name が空なら出口をやめる、§25）。
type exitRequest struct {
	Net  string `json:"net"`
	Name string `json:"name"`
}

type netEnableRequest struct {
	Net string `json:"net"`
	On  bool   `json:"on"`
}

type networksResponse struct {
	Networks []core.NetEntry `json:"networks"`
	Error    string          `json:"error,omitempty"`
}

func handleCore(mux *http.ServeMux, n coreNode) {
	// 止まったときの調べもの：ゴルーチンの一覧（ctl.sock は root と admin グループだけなので sudo なしで見られる）
	mux.HandleFunc("/debug/goroutines", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		pprof.Lookup("goroutine").WriteTo(w, 2)
	})
	mux.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) {
		out := map[string]string{}
		c, cc := context.WithTimeout(r.Context(), 3*time.Second)
		ip, d, err := n.Ping(c, r.URL.Query().Get("net"), r.URL.Query().Get("to"))
		cc()
		if ip.IsValid() {
			out["IP"] = ip.String()
		}
		if err != nil {
			delete(out, "IP")
			out["Err"] = err.Error()
		} else {
			out["RTT"] = d.Round(100 * time.Microsecond).String()
		}
		json.NewEncoder(w).Encode(out)
	})
	mux.HandleFunc("/reload", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST", http.StatusMethodNotAllowed)
			return
		}
		if err := n.Reload(r.Context(), r.URL.Query().Get("net")); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Write([]byte("ok"))
	})
	reply := func(w http.ResponseWriter, err error) {
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(networksResponse{Error: err.Error()})
			return
		}
		json.NewEncoder(w).Encode(networksResponse{Networks: n.Networks()})
	}
	mux.HandleFunc("/networks", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "GET", http.StatusMethodNotAllowed)
			return
		}
		reply(w, nil)
	})
	mux.HandleFunc("/networks/enable", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST", http.StatusMethodNotAllowed)
			return
		}
		var req netEnableRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil || req.Net == "" {
			reply(w, errors.New(core.T("本文が不正（{\"net\":…,\"on\":true|false}）")))
			return
		}
		reply(w, n.SetEnabled(req.Net, req.On))
	})
	mux.HandleFunc("/exit", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST", http.StatusMethodNotAllowed)
			return
		}
		var req exitRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
			reply(w, errors.New(core.T("本文が不正（{\"net\":…,\"name\":…}）")))
			return
		}
		reply(w, n.SetExit(req.Net, req.Name))
	})
	mux.HandleFunc("/networks/reload", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST", http.StatusMethodNotAllowed)
			return
		}
		reply(w, n.ReloadNetworks())
	})
}

// notifyNetworks は、join・leave・create のあと、起動中のデーモンにネットワークを足す・外すのを知らせる。
func notifyNetworks(dir string) {
	resp, err := ctlClient(dir, 30*time.Second).Post("http://nmesh/networks/reload", "", nil)
	if err != nil {
		fmt.Println(core.T("nmesh up で起動してください。"))
		return
	}
	defer resp.Body.Close()
	var out networksResponse
	json.NewDecoder(resp.Body).Decode(&out)
	switch {
	case resp.StatusCode == http.StatusNotFound:
		fmt.Println(core.T("起動中のデーモンは前の版です。再起動すると反映します。"))
	case out.Error != "":
		fmt.Println(core.T("起動中のデーモンに反映できませんでした:"), out.Error)
	default:
		fmt.Println(core.T("起動中のデーモンに反映しました。"))
	}
}

// networksCmd は nmesh networks [on|off <net>]。
func networksCmd(dir string, args []string) error {
	if len(args) == 3 && args[0] == "routes" && (args[1] == "on" || args[1] == "off") {
		// この端末で、名簿の経路（§22）を使うか。状態ディレクトリに書き、起動中なら読み直してもらう
		e, err := core.SelectNetwork(dir, args[2])
		if err != nil {
			return err
		}
		if err := core.SetRoutesEnabled(e.Dir, args[1] == "on"); err != nil {
			return err
		}
		if resp, err := ctlClient(dir, 20*time.Second).Post("http://nmesh/reload?net="+url.QueryEscape(e.ID), "", nil); err == nil {
			resp.Body.Close()
			fmt.Println(core.T("保存し、起動中のデーモンに反映しました。"))
		} else {
			fmt.Println(core.T("保存しました（次の起動から）。"))
		}
		return nil
	}
	if len(args) == 2 && (args[0] == "on" || args[0] == "off") {
		on := args[0] == "on"
		b, _ := json.Marshal(netEnableRequest{Net: args[1], On: on})
		resp, err := ctlClient(dir, 60*time.Second).Post("http://nmesh/networks/enable", "application/json", strings.NewReader(string(b)))
		if err == nil {
			defer resp.Body.Close()
			var out networksResponse
			json.NewDecoder(resp.Body).Decode(&out)
			if out.Error != "" {
				return errors.New(out.Error)
			}
			if resp.StatusCode == http.StatusOK {
				fmt.Println(core.T("起動中のデーモンに反映しました。"))
				printNetworks(out.Networks)
				return nil
			}
		}
		e, err := core.SelectNetwork(dir, args[1])
		if err != nil {
			return err
		}
		if err := core.SetEnabled(e.Dir, on); err != nil {
			return err
		}
		fmt.Println(core.T("保存しました（次の起動から）。"))
		return nil
	}
	if len(args) != 0 {
		return errors.New(core.T("nmesh networks [on|off <ネットワーク>] | networks routes on|off <ネットワーク>"))
	}
	if resp, err := ctlClient(dir, 10*time.Second).Get("http://nmesh/networks"); err == nil {
		defer resp.Body.Close()
		var out networksResponse
		if resp.StatusCode == http.StatusOK && json.NewDecoder(resp.Body).Decode(&out) == nil {
			printNetworks(out.Networks)
			return nil
		}
	}
	l, err := core.ListNetworks(dir)
	if err != nil {
		return err
	}
	printNetworks(l)
	return nil
}

// exitCmd は nmesh exit use <端末名> | exit off（この端末が使う出口、§25）。起動中の nmesh に ctl.sock で頼む。
func exitCmd(dir, netSel string, args []string) error {
	usage := errors.New(core.T("nmesh exit use <端末名> | exit off"))
	var req exitRequest
	switch {
	case len(args) == 2 && args[0] == "use":
		req = exitRequest{Net: netSel, Name: args[1]}
	case len(args) == 1 && args[0] == "off":
		req = exitRequest{Net: netSel}
	default:
		return usage
	}
	b, _ := json.Marshal(req)
	resp, err := ctlClient(dir, 20*time.Second).Post("http://nmesh/exit", "application/json", strings.NewReader(string(b)))
	if err != nil {
		return errors.New(core.T("起動中の nmesh がありません（nmesh up か nmesh service で起動してください）"))
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return errors.New(core.T("起動中のデーモンは前の版です。再起動すると反映します。"))
	}
	var out networksResponse
	json.NewDecoder(resp.Body).Decode(&out)
	if out.Error != "" {
		return errors.New(out.Error)
	}
	if req.Name == "" {
		fmt.Println(core.T("出口を使うのをやめました。"))
	} else {
		fmt.Printf(core.T("出口 %s を使います。\n"), req.Name)
	}
	return nil
}

func printNetworks(l []core.NetEntry) {
	if len(l) == 0 {
		fmt.Println(core.T("（ネットワークはありません。nmesh join か nmesh admin create で）"))
	}
	for _, e := range l {
		me := "-"
		if e.Me != nil {
			me = e.Me.Name + " " + e.Me.IP
		}
		on := core.T("オン")
		if !e.Enabled {
			on = core.T("オフ")
		}
		fmt.Printf(core.T("%-14s %-17s %-18s %-16s %-24s %s  UDP %d  つながっている %d\n"), e.Name, e.ID, e.Domain, e.CIDR, me, on, e.Port, e.Peers)
		if e.Conflict != "" {
			fmt.Printf(core.T("  ※ 動かしていません: %s\n"), e.Conflict)
		}
	}
}

// statusCmd は nmesh status：全部のネットワークを、ネットワークごとに見出しをつけて出す。--net で1つに絞る。
func statusCmd(dir, netSel string) error {
	var s core.NodeStatus
	if err := loadStatus(dir, &s); err != nil {
		return err
	}
	t, _ := time.Parse(time.RFC3339, s.Updated)
	if time.Since(t) > 30*time.Second {
		fmt.Printf(core.T("※ 最終更新 %s（デーモンが止まっている可能性）\n"), s.Updated)
	}
	if s.Alert != nil && s.Alert.On {
		fmt.Printf(core.T("通知: オン（%s）\n"), s.Alert.Host)
	}
	nets := s.Networks
	if netSel != "" {
		// 常駐の状態ディレクトリの networks/ は root だけが読めるので、status.json の一覧から選ぶ
		var l []core.NetEntry
		for _, x := range s.Networks {
			l = append(l, core.NetEntry{ID: x.Network, Name: x.Name, Domain: x.Domain, CIDR: x.CIDR})
		}
		e, err := core.SelectFrom(l, netSel)
		if err != nil {
			return err
		}
		nets = nil
		for _, x := range s.Networks {
			if x.Network == e.ID {
				nets = append(nets, x)
			}
		}
	}
	for i, x := range nets {
		if i > 0 {
			fmt.Println()
		}
		me := "-"
		if x.Me != nil {
			me = x.Me.Name + " " + x.Me.IP
			if x.Me.Relay {
				me += core.T("（中継役）")
			}
			if x.Me.Exit {
				me += core.T("（出口）")
			}
		}
		state := core.T("動いています")
		switch {
		case !x.Enabled:
			state = core.T("オフ")
		case x.Conflict != "":
			state = fmt.Sprintf(core.T("動かしていません: %s"), x.Conflict)
		case x.Error != "":
			state = fmt.Sprintf(core.T("止まりました: %s"), x.Error)
		case !x.Running:
			state = core.T("名簿を待っています")
		}
		fmt.Printf(core.T("== %s（%s、%s %s）%s\n"), x.Name, x.Network, x.Domain, x.CIDR, state)
		fmt.Printf(core.T("名簿 v%d  自分: %s  モード: %s  UDP %d\n外から見えた住所: %s\n"), x.Roster, me, x.Mode, x.Port, strings.Join(x.External, ", "))
		if x.Warning != "" {
			fmt.Println(core.T("※"), x.Warning)
		}
		for _, rt := range x.Routes {
			if rt.Role == "via" {
				fmt.Printf(core.T("経路（通す側）: %s  名前 %s\n"), strings.Join(rt.CIDRs, ","), strings.Join(rt.DNS, ","))
				continue
			}
			if len(rt.CIDRs) > 0 {
				fmt.Printf(core.T("経路: %s を通して %s  名前 %s\n"), rt.Via, strings.Join(rt.CIDRs, ","), strings.Join(rt.DNS, ","))
			}
			for _, k := range rt.Skipped {
				fmt.Printf(core.T("※ 経路を入れていません（%s を通す）: %s\n"), rt.Via, k)
			}
		}
		if len(x.Exits) > 0 {
			fmt.Printf(core.T("使える出口: %s\n"), strings.Join(x.Exits, ", "))
		}
		if e := x.Exit; e != nil {
			switch {
			case e.Problem != "":
				fmt.Printf(core.T("出口: %s（使えません: %s）\n"), e.Name, e.Problem)
			case !e.Connected:
				fmt.Printf(core.T("出口: %s（直接つながっていません。外へは出られません）\n"), e.Name)
			default:
				fmt.Printf(core.T("出口: %s（IPv4 を通しています）\n"), e.Name)
			}
		}
		for _, p := range x.Peers {
			state := core.PeerStateText(p.State)
			if p.StateCode == "relayed" && p.Via != "" {
				state = fmt.Sprintf(core.T("中継（%s）"), p.Via)
			}
			fmt.Printf("%-16s %-12s %-18s %-30s rx %d / tx %d\n", p.Name, p.IP, state, p.Endpoint, p.Rx, p.Tx)
		}
	}
	return nil
}

func loadStatus(dir string, s *core.NodeStatus) error {
	b, err := os.ReadFile(filepath.Join(dir, "status.json"))
	if err != nil {
		return fmt.Errorf(core.T("状態がありません（起動していない？）: %w"), err)
	}
	if err := json.Unmarshal(b, s); err != nil {
		return err
	}
	if len(s.Networks) == 0 {
		// 前の版のデーモンの status.json（1つのネットワーク）
		var one core.Status
		if json.Unmarshal(b, &one) == nil && one.Network != "" {
			one.Enabled, one.Running = true, one.Me != nil
			s.Updated, s.Mode, s.Networks = one.Updated, one.Mode, []core.Status{one}
		}
	}
	return nil
}

// withNet は ctl.sock のクエリに net を足す。
func withNet(path, netSel string) string {
	if netSel == "" {
		return path
	}
	return path + "?net=" + url.QueryEscape(netSel)
}
