package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kojira/nmesh/core"
)

// fakeServeNode は Node の serve の操作の代わり。
type fakeServeNode struct{ list []core.Serve }

func (f *fakeServeNode) ServeAdd(_, listen, to string) error {
	if listen == "bad" {
		return errors.New("listen のポートが不正")
	}
	f.list = append(f.list, core.Serve{Listen: listen, To: to})
	return nil
}

func (f *fakeServeNode) ServeRemove(_, listen string) error {
	for i, e := range f.list {
		if e.Listen == listen {
			f.list = append(f.list[:i], f.list[i+1:]...)
			return nil
		}
	}
	return errors.New("見つかりません: " + listen)
}

func (f *fakeServeNode) ServeList(net string) ([]core.Serve, error) {
	if net == "nope" {
		return nil, errors.New("ネットワーク \"nope\" はありません")
	}
	return f.list, nil
}

// startCtl は dir/ctl.sock で mux を動かす。
func startCtl(t *testing.T, mux *http.ServeMux) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "nm") // unix ソケットのパスは短くする
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	l, err := net.Listen("unix", filepath.Join(dir, "ctl.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go http.Serve(l, mux)
	return dir
}

func TestServeCtl(t *testing.T) {
	f := &fakeServeNode{}
	mux := http.NewServeMux()
	handleServe(mux, f)
	dir := startCtl(t, mux)
	if _, err := serveViaDaemon(dir, "", []string{"add", ":443", "http://127.0.0.1:8780"}); err != nil {
		t.Fatal(err)
	}
	l, err := serveViaDaemon(dir, "", []string{"list"})
	if err != nil || len(l) != 1 || l[0].Listen != ":443" || l[0].To != "http://127.0.0.1:8780" {
		t.Fatal(l, err)
	}
	if _, err := serveViaDaemon(dir, "", []string{"add", "bad", "x"}); err == nil || err.Error() != "listen のポートが不正" {
		t.Fatal("デーモンのエラーを返さない", err)
	}
	if _, err := serveViaDaemon(dir, "", []string{"rm", ":443"}); err != nil {
		t.Fatal(err)
	}
	if _, err := serveViaDaemon(dir, "", []string{"rm", ":443"}); err == nil {
		t.Fatal("ないものを消せた")
	}
	// 口の使い方の誤り
	c := ctlClient(dir, 0)
	if r, err := c.Get("http://nmesh/serve/add"); err != nil || r.StatusCode != http.StatusMethodNotAllowed {
		t.Fatal("GET で add できる", r, err)
	}
	if r, err := c.Post("http://nmesh/serve/add", "application/json", nil); err != nil || r.StatusCode != http.StatusBadRequest {
		t.Fatal("空の本文", r, err)
	}
}

// デーモンがいなければ errNoDaemon（CLI は config.json を直接書く）。
func TestServeCtlNoDaemon(t *testing.T) {
	if _, err := serveViaDaemon(t.TempDir(), "", []string{"list"}); !errors.Is(err, errNoDaemon) {
		t.Fatal(err)
	}
	// serve の口がない前の版のデーモン（404）も同じ
	dir := startCtl(t, http.NewServeMux())
	if _, err := serveViaDaemon(dir, "", []string{"add", ":443", "127.0.0.1:1"}); !errors.Is(err, errNoDaemon) {
		t.Fatal(err)
	}
}

// fakeAdminNode は Node の admin の操作の代わり。
type fakeAdminNode struct {
	got  [][]string
	nets []string
}

func (f *fakeAdminNode) Admin(_ context.Context, net string, args []string) (*core.AdminResult, error) {
	f.nets = append(f.nets, net)
	if net == "two" {
		return nil, errors.New("ネットワークが 2 つあります。--net で選んでください")
	}
	f.got = append(f.got, args)
	if len(args) > 1 && args[1] == "nobody" {
		return nil, errors.New("見つかりません: nobody")
	}
	return &core.AdminResult{Roster: core.Roster{Version: 7}, Gen: 2}, nil
}

// admin add|reach|remove|show は ctl.sock で常駐へ頼める（DESIGN §20）。create と cert は通さない。
func TestAdminCtl(t *testing.T) {
	f := &fakeAdminNode{}
	mux := http.NewServeMux()
	handleAdmin(mux, f)
	dir := startCtl(t, mux)
	res, err := adminViaDaemon(dir, "", []string{"reach", "friend", "mac"})
	if err != nil || res.Roster.Version != 7 || len(f.got) != 1 || f.got[0][2] != "mac" {
		t.Fatal(res, err, f.got)
	}
	if _, err := adminViaDaemon(dir, "", []string{"reach", "nobody", "all"}); err == nil || err.Error() != "見つかりません: nobody" {
		t.Fatal("デーモンのエラーを返さない", err)
	}
	if _, err := adminViaDaemon(dir, "", []string{"create", "x"}); err == nil || errors.Is(err, errNoDaemon) || len(f.got) != 2 {
		t.Fatal("create を通した", err, f.got)
	}
	if r, err := ctlClient(dir, 0).Get("http://nmesh/admin"); err != nil || r.StatusCode != http.StatusMethodNotAllowed {
		t.Fatal("GET で通った", r, err)
	}
	// net を渡す（§21.6）。デーモンが選べなければ、そのエラー
	if _, err := adminViaDaemon(dir, "home", []string{"show"}); err != nil || f.nets[len(f.nets)-1] != "home" {
		t.Fatal("net を渡さない", err, f.nets)
	}
	if _, err := adminViaDaemon(dir, "two", []string{"show"}); err == nil || !strings.Contains(err.Error(), "--net") {
		t.Fatal(err)
	}
	// デーモンがなければ errNoDaemon（CLI は状態ディレクトリを直接書く）
	if _, err := adminViaDaemon(t.TempDir(), "", []string{"show"}); !errors.Is(err, errNoDaemon) {
		t.Fatal(err)
	}
}
