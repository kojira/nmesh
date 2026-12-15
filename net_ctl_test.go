package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kojira/nmesh/core"
)

// fakeCoreNode は Node の、ネットワークに関わる操作の代わり（選び方は core.SelectFrom と同じ）。
type fakeCoreNode struct {
	nets    []core.NetEntry
	pinged  []string
	enabled map[string]bool
	reloads int
}

func (f *fakeCoreNode) pick(sel string) (core.NetEntry, error) { return core.SelectFrom(f.nets, sel) }

func (f *fakeCoreNode) Ping(_ context.Context, net, to string) (netip.Addr, time.Duration, error) {
	if net != "" {
		if _, err := f.pick(net); err != nil {
			return netip.Addr{}, 0, err
		}
	}
	f.pinged = append(f.pinged, net+"|"+to)
	return netip.MustParseAddr("10.77.0.2"), time.Millisecond, nil
}

func (f *fakeCoreNode) Reload(_ context.Context, net string) error {
	if net != "" {
		if _, err := f.pick(net); err != nil {
			return err
		}
	}
	return nil
}

func (f *fakeCoreNode) Networks() []core.NetEntry {
	out := append([]core.NetEntry(nil), f.nets...)
	for i := range out {
		if on, ok := f.enabled[out[i].ID]; ok {
			out[i].Enabled = on
		}
	}
	return out
}

func (f *fakeCoreNode) SetEnabled(net string, on bool) error {
	e, err := f.pick(net)
	if err != nil {
		return err
	}
	f.enabled[e.ID] = on
	return nil
}

func (f *fakeCoreNode) ReloadNetworks() error { f.reloads++; return nil }

func (f *fakeCoreNode) SetExit(net, name string) error { return nil }

// ctl.sock の net：あり・なし・1つだけ・あいまい（DESIGN §21.6）。/networks、/networks/enable、/networks/reload。
func TestNetworksCtl(t *testing.T) {
	f := &fakeCoreNode{enabled: map[string]bool{}, nets: []core.NetEntry{
		{ID: "aaaa1111", Name: "home", Domain: "home.mesh", Enabled: true},
		{ID: "aaaa2222", Name: "work", Domain: "work", Enabled: true},
	}}
	mux := http.NewServeMux()
	handleCore(mux, f)
	dir := startCtl(t, mux)
	c := ctlClient(dir, 5*time.Second)
	get := func(path string) map[string]string {
		r, err := c.Get("http://nmesh" + path)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		out := map[string]string{}
		json.NewDecoder(r.Body).Decode(&out)
		return out
	}
	if out := get("/ping?to=phone.home.mesh"); out["Err"] != "" || out["IP"] != "10.77.0.2" {
		t.Fatal("宛先から選ぶ ping", out)
	}
	if out := get("/ping?net=work&to=x"); out["Err"] != "" || f.pinged[1] != "work|x" {
		t.Fatal(out, f.pinged)
	}
	if out := get("/ping?net=aaaa&to=x"); !strings.Contains(out["Err"], "あいまい") {
		t.Fatal(out)
	}
	if r, _ := c.Post("http://nmesh/reload?net=nope", "", nil); r.StatusCode != http.StatusBadRequest {
		t.Fatal("ないネットワークの reload", r.StatusCode)
	}
	if r, _ := c.Post("http://nmesh/reload", "", nil); r.StatusCode != http.StatusOK {
		t.Fatal(r.StatusCode)
	}
	// nmesh networks off work（起動中のデーモンへ）
	if err := networksCmd(dir, []string{"off", "work"}); err != nil || f.enabled["aaaa2222"] {
		t.Fatal(err, f.enabled)
	}
	if err := networksCmd(dir, []string{"on", "aaaa"}); err == nil || !strings.Contains(err.Error(), "あいまい") {
		t.Fatal(err)
	}
	if err := networksCmd(dir, nil); err != nil {
		t.Fatal(err)
	}
	if err := networksCmd(dir, []string{"bad"}); err == nil {
		t.Fatal("使い方の誤り")
	}
	notifyNetworks(dir)
	if f.reloads != 1 {
		t.Fatal("/networks/reload を呼んでいない")
	}
	if r, _ := c.Get("http://nmesh/networks/enable"); r.StatusCode != http.StatusMethodNotAllowed {
		t.Fatal(r.StatusCode)
	}
}

// nmesh status：新しい形（ネットワークごと）と、前の版のデーモンの status.json の両方を読める。--net で絞る。
func TestStatusCmdFormats(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().Format(time.RFC3339)
	ns := core.NodeStatus{Updated: now, Mode: "tun", Networks: []core.Status{
		{Network: "aaaa1111", Name: "home", Domain: "home.mesh", Enabled: true, Running: true},
		{Network: "bbbb2222", Name: "work", Domain: "work", Enabled: false},
	}}
	b, _ := json.Marshal(ns)
	os.WriteFile(filepath.Join(dir, "status.json"), b, 0644)
	if err := statusCmd(dir, ""); err != nil {
		t.Fatal(err)
	}
	if err := statusCmd(dir, "work"); err != nil {
		t.Fatal(err)
	}
	if err := statusCmd(dir, "nope"); err == nil {
		t.Fatal("ないネットワークで絞れた")
	}
	os.WriteFile(filepath.Join(dir, "status.json"), []byte(`{"updated":"`+now+`","network":"cccc","mode":"tun","listen_port":41820,"me":{"name":"mac","ip":"10.77.0.1"},"peers":[]}`), 0644)
	var s core.NodeStatus
	if err := loadStatus(dir, &s); err != nil || len(s.Networks) != 1 || s.Networks[0].Network != "cccc" || !s.Networks[0].Running {
		t.Fatal("前の版の status.json", s, err)
	}
	if err := statusCmd(t.TempDir(), ""); err == nil {
		t.Fatal("status.json がないのに通った")
	}
}

// --net を省いて2つあれば、一覧つきでエラー。1つなら省ける（CLI の選び方）。
func TestRunNetSelection(t *testing.T) {
	dir := t.TempDir()
	if err := run(dir, "", []string{"init"}); err != nil {
		t.Fatal(err)
	}
	if err := run(dir, "", []string{"admin", "create", "mac", "--name", "home", "--domain", "home.mesh", "--cidr", "10.95.0.0/16"}); err != nil {
		t.Fatal(err)
	}
	if err := run(dir, "", []string{"serve", "add", ":443", "http://127.0.0.1:8780"}); err != nil {
		t.Fatal("1つなら --net なしで", err)
	}
	if err := run(dir, "", []string{"admin", "create", "mac", "--name", "work", "--domain", "work"}); err != nil {
		t.Fatal(err)
	}
	err := run(dir, "", []string{"serve", "list"})
	if err == nil || !strings.Contains(err.Error(), "--net で選んでください") || !strings.Contains(err.Error(), "home") || !strings.Contains(err.Error(), "work") {
		t.Fatal(err)
	}
	if err := run(dir, "work", []string{"serve", "add", ":443", "http://127.0.0.1:8781"}); err != nil {
		t.Fatal(err)
	}
	if err := run(dir, "home", []string{"forward", "list"}); err != nil {
		t.Fatal(err)
	}
	if err := run(dir, "", []string{"id"}); err != nil {
		t.Fatal(err)
	}
	if err := run(dir, "", []string{"id", "--new"}); err != nil {
		t.Fatal(err)
	}
	if err := run(dir, "", []string{"networks", "off", "work"}); err != nil {
		t.Fatal(err)
	}
	if e, _ := core.SelectNetwork(dir, "work"); e.Enabled {
		t.Fatal("オフにならない")
	}
	if err := run(dir, "nope", []string{"leave"}); err == nil {
		t.Fatal("ないネットワークを抜けた")
	}
	if err := run(dir, "work", []string{"leave"}); err != nil {
		t.Fatal(err)
	}
	if l, _ := core.ListNetworks(dir); len(l) != 1 || l[0].Name != "home" {
		t.Fatal(l)
	}
}
