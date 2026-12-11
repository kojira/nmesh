package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"time"
)

// Forward は userspace モードの手元への転送（TCP）。Listen で待ち受け、つながるたびに To（メッシュ内の
// 名前か IP とポート）へ netstack 経由でつなぐ。名前は接続のたびに名簿で引く（IP が変わっても追える）。
type Forward struct {
	Listen           string `json:"listen"`                       // 例 127.0.0.1:18001
	To               string `json:"to"`                           // 例 linux1:80、linux1.mesh:80、10.77.0.2:80
	AllowNonLoopback bool   `json:"allow_non_loopback,omitempty"` // ループバック以外で待ち受けることを許す
}

// validate は設定の形を確かめる。Listen はループバックだけ（AllowNonLoopback のときを除く）。
func (f Forward) validate() error {
	host, port, err := net.SplitHostPort(f.Listen)
	if err != nil || !validPort(port) {
		return fmt.Errorf(T("forward: listen %q は <アドレス>:<ポート> で書いてください"), f.Listen)
	}
	if !f.AllowNonLoopback && !isLoopbackHost(host) {
		return fmt.Errorf(T("forward: listen %q はループバックではありません（許すなら allow_non_loopback: true）"), f.Listen)
	}
	th, tp, err := net.SplitHostPort(f.To)
	if err != nil || th == "" || !validPort(tp) {
		return fmt.Errorf(T("forward: to %q は <端末名|メッシュIP>:<ポート> で書いてください"), f.To)
	}
	return nil
}

func validPort(s string) bool {
	p, err := strconv.Atoi(s)
	return err == nil && p > 0 && p <= 65535
}

func isLoopbackHost(h string) bool {
	a, err := netip.ParseAddr(h)
	return err == nil && a.IsLoopback()
}

func validateForwards(fs []Forward) error {
	seen := map[string]bool{}
	for _, f := range fs {
		if err := f.validate(); err != nil {
			return err
		}
		if seen[f.Listen] {
			return fmt.Errorf(T("forward: listen %q が重複しています"), f.Listen)
		}
		seen[f.Listen] = true
	}
	return nil
}

// startForwards は Cfg.Forward の待ち受けを開く。待ち受けは Run の終わり（onStop）で閉じる。
func (m *Mesh) startForwards(dial func(context.Context, netip.AddrPort) (net.Conn, error)) error {
	for _, f := range m.st.Cfg.Forward {
		l, err := net.Listen("tcp", f.Listen)
		if err != nil {
			return fmt.Errorf("forward %s: %w", f.Listen, err)
		}
		m.logf(T("転送: %s → %s（メッシュ内）"), l.Addr(), f.To)
		m.onStop(func() { l.Close() })
		go func(l net.Listener, to string) {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go m.forwardConn(c, to, dial)
			}
		}(l, f.To)
	}
	return nil
}

// forwardConn は1つの接続を、接続のたびに名簿で引いた行き先へつなぎ、両方向に流す。
func (m *Mesh) forwardConn(c net.Conn, to string, dial func(context.Context, netip.AddrPort) (net.Conn, error)) {
	defer c.Close()
	d, err := m.dialMesh(to, dial)
	if err != nil {
		m.logf(T("転送 %s: %v"), to, err)
		return
	}
	defer d.Close()
	pipe(c, d)
}

func (m *Mesh) dialMesh(to string, dial func(context.Context, netip.AddrPort) (net.Conn, error)) (net.Conn, error) {
	host, ps, err := net.SplitHostPort(to)
	if err != nil {
		return nil, err
	}
	port, _ := strconv.Atoi(ps)
	ip, ok := m.resolve(host)
	if !ok {
		return nil, errors.New(T("名簿にない名前です"))
	}
	if !m.inMesh(ip) {
		return nil, errors.New(T("メッシュ内のアドレスではありません"))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	d, err := dial(ctx, netip.AddrPortFrom(ip, uint16(port)))
	if err != nil {
		return nil, fmt.Errorf(T("接続できません（%s）: %w"), ip, err)
	}
	return d, nil
}

// ---- CLI：nmesh forward add|rm|list（config.json を書き換えるだけ。起動中のデーモンには再起動で反映） ----
// config.json のほかの項目は、知らない項目も含めてそのまま残す（"forward" だけを書き換える）。

func editForwards(dir string, edit func([]Forward) ([]Forward, error)) ([]Forward, error) {
	dir, err := netDir(dir)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "config.json")
	var raw map[string]json.RawMessage
	if err := loadJSON(path, &raw); err != nil {
		return nil, fmt.Errorf(T("config.json を読めません（nmesh init を先に）: %w"), err)
	}
	var fs []Forward
	if b, ok := raw["forward"]; ok {
		if err := json.Unmarshal(b, &fs); err != nil {
			return nil, fmt.Errorf(T("config.json の forward が不正: %w"), err)
		}
	}
	if edit == nil {
		return fs, nil
	}
	fs, err = edit(fs)
	if err != nil {
		return nil, err
	}
	if len(fs) == 0 {
		delete(raw, "forward")
	} else {
		b, _ := json.Marshal(fs)
		raw["forward"] = b
	}
	return fs, saveJSON(path, raw, 0600)
}

// ForwardAdd は転送を足す。ループバック以外は CLI からは足せない（config.json に allow_non_loopback を書く）。
func ForwardAdd(dir, listen, to string) error {
	f := Forward{Listen: listen, To: to}
	if err := f.validate(); err != nil {
		return err
	}
	_, err := editForwards(dir, func(fs []Forward) ([]Forward, error) {
		for _, e := range fs {
			if e.Listen == listen {
				return nil, fmt.Errorf(T("forward: listen %q は既にあります（先に forward rm）"), listen)
			}
		}
		return append(fs, f), nil
	})
	return err
}

// ForwardRemove は listen の転送を消す。
func ForwardRemove(dir, listen string) error {
	_, err := editForwards(dir, func(fs []Forward) ([]Forward, error) {
		for i, e := range fs {
			if e.Listen == listen {
				return append(fs[:i], fs[i+1:]...), nil
			}
		}
		return nil, fmt.Errorf(T("forward: listen %q はありません"), listen)
	})
	return err
}

// ForwardList は設定にある転送。
func ForwardList(dir string) ([]Forward, error) { return editForwards(dir, nil) }

// ForwardCommand は nmesh forward add|rm|list。
func ForwardCommand(dir string, args []string) error {
	const use = "nmesh forward add <listen> <to> / forward rm <listen> / forward list"
	if len(args) == 0 {
		return errors.New(use)
	}
	switch args[0] {
	case "add":
		if len(args) != 3 {
			return errors.New(T("nmesh forward add <127.0.0.1:ポート> <端末名|メッシュIP>:<ポート>"))
		}
		if err := ForwardAdd(dir, args[1], args[2]); err != nil {
			return err
		}
		fmt.Printf(T("転送を追加しました: %s → %s\n起動中のデーモンには、再起動（nmesh up し直し）で反映されます。\n"), args[1], args[2])
		return nil
	case "rm":
		if len(args) != 2 {
			return errors.New("nmesh forward rm <listen>")
		}
		if err := ForwardRemove(dir, args[1]); err != nil {
			return err
		}
		fmt.Printf(T("転送を消しました: %s\n起動中のデーモンには、再起動（nmesh up し直し）で反映されます。\n"), args[1])
		return nil
	case "list":
		fs, err := ForwardList(dir)
		if err != nil {
			return err
		}
		if len(fs) == 0 {
			fmt.Println(T("転送はありません"))
		}
		for _, f := range fs {
			extra := ""
			if f.AllowNonLoopback {
				extra = "  (allow_non_loopback)"
			}
			fmt.Printf("%-22s → %s%s\n", f.Listen, f.To, extra)
		}
		return nil
	}
	return errors.New(use)
}
