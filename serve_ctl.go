package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/kojira/nmesh/core"
)

// serve の ctl.sock の口（DESIGN §18.3）。デーモンが検査し、config.json に保存して、すぐ反映する。
// 使えるのは ctl.sock を開けるユーザーだけ（常駐なら root と admin グループ）。

// serveCtlRequest は POST /serve/add と /serve/rm の本文。
type serveCtlRequest struct {
	Net    string `json:"net,omitempty"` // ネットワーク（§21.6）。省いて1つならそれ
	Listen string `json:"listen"`
	To     string `json:"to,omitempty"`
}

// serveCtlResponse は /serve/* の応答。
type serveCtlResponse struct {
	Serve []core.Serve `json:"serve,omitempty"`
	Error string       `json:"error,omitempty"`
}

// serveNode は ctl.sock から使う Node の serve の操作。
type serveNode interface {
	ServeAdd(net, listen, to string) error
	ServeRemove(net, listen string) error
	ServeList(net string) ([]core.Serve, error)
}

func handleServe(mux *http.ServeMux, n serveNode) {
	reply := func(w http.ResponseWriter, net string, err error) {
		w.Header().Set("Content-Type", "application/json")
		var l []core.Serve
		if err == nil {
			l, err = n.ServeList(net)
		}
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(serveCtlResponse{Error: err.Error()})
			return
		}
		json.NewEncoder(w).Encode(serveCtlResponse{Serve: l})
	}
	decode := func(w http.ResponseWriter, r *http.Request) (serveCtlRequest, bool) {
		var req serveCtlRequest
		if r.Method != http.MethodPost {
			http.Error(w, "POST", http.StatusMethodNotAllowed)
			return req, false
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
			reply(w, "", fmt.Errorf(core.T("本文が不正: %w"), err))
			return req, false
		}
		return req, true
	}
	mux.HandleFunc("/serve/add", func(w http.ResponseWriter, r *http.Request) {
		if req, ok := decode(w, r); ok {
			reply(w, req.Net, n.ServeAdd(req.Net, req.Listen, req.To))
		}
	})
	mux.HandleFunc("/serve/rm", func(w http.ResponseWriter, r *http.Request) {
		if req, ok := decode(w, r); ok {
			reply(w, req.Net, n.ServeRemove(req.Net, req.Listen))
		}
	})
	mux.HandleFunc("/serve/list", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "GET", http.StatusMethodNotAllowed)
			return
		}
		reply(w, r.URL.Query().Get("net"), nil)
	})
}

// errNoDaemon は ctl.sock につながらない（起動中の nmesh がない）。
var errNoDaemon error = core.Msg("デーモンにつながりません")

// serveViaDaemon は起動中の nmesh の ctl.sock で serve を操作する。つながらなければ errNoDaemon。
func serveViaDaemon(dir, netSel string, args []string) ([]core.Serve, error) {
	c := ctlClient(dir, 20*time.Second)
	var resp *http.Response
	var err error
	switch args[0] {
	case "add", "rm", "remove":
		req := serveCtlRequest{Net: netSel, Listen: args[1]}
		path := "/serve/rm"
		if args[0] == "add" {
			req.To, path = args[2], "/serve/add"
		}
		b, _ := json.Marshal(req)
		resp, err = c.Post("http://nmesh"+path, "application/json", strings.NewReader(string(b)))
	default:
		resp, err = c.Get("http://nmesh" + withNet("/serve/list", netSel))
	}
	if err != nil {
		return nil, errNoDaemon
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, errNoDaemon // serve の口がない前の版のデーモン
	}
	var out serveCtlResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf(core.T("デーモンの応答が不正（%s）: %w"), resp.Status, err)
	}
	if out.Error != "" {
		return nil, errors.New(out.Error)
	}
	return out.Serve, nil
}

// serveCmd は nmesh serve add|rm|list。起動中の nmesh があれば ctl.sock で（すぐ反映）、なければ config.json を直接書く。
func serveCmd(dir, netSel string, args []string) error {
	local := func() error {
		e, err := core.SelectNetwork(dir, netSel)
		if err != nil {
			return err
		}
		return core.ServeCommand(e.Dir, args)
	}
	if len(args) == 0 {
		args = []string{"list"}
	}
	switch {
	case args[0] == "add" && len(args) == 3, (args[0] == "rm" || args[0] == "remove") && len(args) == 2, args[0] == "list" && len(args) == 1:
	default:
		return local() // 使い方の誤りは、今までどおりのメッセージ
	}
	list, err := serveViaDaemon(dir, netSel, args)
	if errors.Is(err, errNoDaemon) {
		return local()
	}
	if err != nil {
		return err
	}
	if args[0] == "list" {
		printServes(list)
		return nil
	}
	fmt.Println(core.T("反映しました。"))
	return nil
}

func printServes(l []core.Serve) {
	if len(l) == 0 {
		fmt.Println(core.T("（serve の設定はありません）"))
	}
	for _, e := range l {
		fmt.Printf("%-8s → %s\n", e.Listen, e.To)
	}
}
