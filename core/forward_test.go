package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/device"
)

func TestForwardValidate(t *testing.T) {
	ok := []Forward{
		{Listen: "127.0.0.1:18001", To: "b:80"},
		{Listen: "[::1]:18001", To: "b.mesh:80"},
		{Listen: "127.0.0.2:1", To: "10.77.0.2:65535"},
		{Listen: "0.0.0.0:18001", To: "b:80", AllowNonLoopback: true},
		{Listen: ":18001", To: "b:80", AllowNonLoopback: true},
	}
	for _, f := range ok {
		if err := f.validate(); err != nil {
			t.Error(f, err)
		}
	}
	bad := []Forward{
		{Listen: "0.0.0.0:18001", To: "b:80"},
		{Listen: ":18001", To: "b:80"},
		{Listen: "192.0.2.1:18001", To: "b:80"},
		{Listen: "[::]:18001", To: "b:80"},
		{Listen: "localhost:18001", To: "b:80"}, // 名前は解決先が分からないので受けない
		{Listen: "127.0.0.1", To: "b:80"},
		{Listen: "127.0.0.1:0", To: "b:80"},
		{Listen: "127.0.0.1:70000", To: "b:80"},
		{Listen: "127.0.0.1:18001", To: "b"},
		{Listen: "127.0.0.1:18001", To: ":80"},
		{Listen: "127.0.0.1:18001", To: "b:http"},
		{Listen: "127.0.0.1:18001", To: ""},
	}
	for _, f := range bad {
		if err := f.validate(); err == nil {
			t.Error("受け入れた", f)
		}
	}
	if err := validateForwards([]Forward{{Listen: "127.0.0.1:1", To: "b:1"}, {Listen: "127.0.0.1:1", To: "c:1"}}); err == nil {
		t.Error("重複を受け入れた")
	}
}

// 起動の前に確かめる：ループバック以外の listen は Start がエラーにする。
func TestStartRejectsNonLoopbackForward(t *testing.T) {
	dir := t.TempDir()
	Init(dir)
	if err := Admin(dir, []string{"create", "a"}); err != nil {
		t.Fatal(err)
	}
	_, err := Start(dir, []byte(`{"forward":[{"listen":"0.0.0.0:18001","to":"a:80"}]}`), func(string) {})
	if err == nil || !strings.Contains(err.Error(), "ループバック") {
		t.Fatal(err)
	}
}

func TestForwardCLIEditsConfig(t *testing.T) {
	dir := t.TempDir()
	if _, err := Init(dir); err != nil {
		t.Fatal(err)
	}
	if err := Admin(dir, []string{"create", "a"}); err != nil {
		t.Fatal(err)
	}
	// forward はネットワークごとの設定（§21.6）。知らない項目は残す
	nd, _ := SingleNetworkDir(dir)
	path := filepath.Join(nd, "config.json")
	var raw map[string]any
	loadJSON(path, &raw)
	raw["future_field"] = "keep"
	saveJSON(path, raw, 0600)

	if err := ForwardCommand(dir, []string{"add", "127.0.0.1:18001", "b:80"}); err != nil {
		t.Fatal(err)
	}
	if err := ForwardCommand(dir, []string{"add", "127.0.0.1:18002", "10.77.0.3:8080"}); err != nil {
		t.Fatal(err)
	}
	if err := ForwardAdd(dir, "127.0.0.1:18001", "c:80"); err == nil {
		t.Fatal("同じ listen を2回足した")
	}
	if err := ForwardAdd(dir, "0.0.0.0:18003", "c:80"); err == nil {
		t.Fatal("ループバック以外を足した")
	}
	fs, err := ForwardList(dir)
	if err != nil || len(fs) != 2 || fs[0] != (Forward{Listen: "127.0.0.1:18001", To: "b:80"}) || fs[1].To != "10.77.0.3:8080" {
		t.Fatal(fs, err)
	}
	if err := ForwardCommand(dir, []string{"list"}); err != nil {
		t.Fatal(err)
	}
	st, err := loadState(nd)
	if err != nil || len(st.Cfg.Forward) != 2 || st.Cfg.Socks != "127.0.0.1:1080" {
		t.Fatal(st.Cfg, err)
	}
	if err := ForwardCommand(dir, []string{"rm", "127.0.0.1:18001"}); err != nil {
		t.Fatal(err)
	}
	if err := ForwardRemove(dir, "127.0.0.1:18001"); err == nil {
		t.Fatal("ないものを消せた")
	}
	if err := ForwardRemove(dir, "127.0.0.1:18002"); err != nil {
		t.Fatal(err)
	}
	raw = nil
	loadJSON(path, &raw)
	if _, ok := raw["forward"]; ok || raw["future_field"] != "keep" || raw["socks"] != nil {
		t.Fatal(raw)
	}
	for _, bad := range [][]string{{}, {"add", "127.0.0.1:1"}, {"rm"}, {"nope"}} {
		if err := ForwardCommand(dir, bad); err == nil {
			t.Fatal("受け入れた", bad)
		}
	}
}

// usNode は、リレーを使わずに userspace モード（netstack）の1台を動かす。
type usNode struct {
	m  *Mesh
	ip string
}

func newUserspaceNode(t *testing.T, ip, name string, roster *Roster, cfg Config) *usNode {
	t.Helper()
	sk := newWgKey()
	pk, _ := wgPublic(sk)
	cfg.MTU = 1280
	st := &State{Dir: t.TempDir(), Pub: "pub-" + name, WgPub: pk, Keys: Keys{WgSK: sk}, Cfg: cfg}
	m := newMesh(st)
	var logMu sync.Mutex
	done := false
	m.logFn = func(s string) {
		logMu.Lock()
		defer logMu.Unlock()
		if !done {
			t.Logf("%s: %s", name, s)
		}
	}
	m.routes = localRoutes{known: true, v4: true}
	m.applyRoster(roster, nil) // Run と同じく、名簿を先に（つながってよい相手が決まる、§20）
	me := Member{Pubkey: st.Pub, Name: name, IP: ip}
	m.me = &me
	ctx, cancel := context.WithCancel(context.Background())
	td, err := userspaceMode(ctx)(m, &me)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	dev := device.NewDevice(&reachTun{Device: td, allowed: &m.allowedIPs}, m.bind, m.wgLogger())
	m.dev = dev
	if err := dev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=0\n", sk)); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		m.runClosers()
		dev.Close()
		m.pool.Close("test")
		logMu.Lock()
		done = true
		logMu.Unlock()
	})
	return &usNode{m: m, ip: ip}
}

func (n *usNode) connect(o *usNode, key []byte) {
	n.m.mu.Lock()
	n.m.peers[o.m.st.Pub] = &peer{pub: o.m.st.Pub, name: o.m.me.Name, ip: netip.MustParseAddr(o.ip), confirmed: map[netip.AddrPort]time.Time{}}
	n.m.mu.Unlock()
	addr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), o.m.bind.localPort())
	n.m.learnPeer(o.m.st.Pub, o.m.st.WgPub, []string{addr.String()}, key)
}

func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := l.Addr().String()
	l.Close()
	return a
}

// getUntil は転送を通して GET する。最初はハンドシェイクを待つので、通じるまで繰り返す。
func getUntil(t *testing.T, url string, d time.Duration) *http.Response {
	t.Helper()
	c := &http.Client{Timeout: 5 * time.Second}
	deadline := time.Now().Add(d)
	for {
		r, err := c.Get(url)
		if err == nil {
			return r
		}
		if time.Now().After(deadline) {
			t.Fatal("転送を通して GET できない:", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// 2台の userspace をループバックでつなぐ。B は httptest のサーバーを expose し、A は
// 127.0.0.1:<空き> → B:<ポート> を forward する。名前（端末名、端末名.ドメイン）と IP のどれでも届き、
// 大きな本文も往復で変わらない。止めると待ち受けが閉じる。
func TestForwardThroughUserspaceMesh(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			h := sha256.New()
			n, _ := io.Copy(h, r.Body)
			fmt.Fprintf(w, "%d %x", n, h.Sum(nil))
			return
		}
		if r.URL.Path == "/big" {
			size, _ := strconv.Atoi(r.URL.Query().Get("n"))
			w.Write(bytes.Repeat([]byte("0123456789abcdef"), size/16))
			return
		}
		io.WriteString(w, "hello from b")
	}))
	defer srv.Close()

	roster := &Roster{CIDR: "10.77.0.0/16", Domain: "mesh", Members: []Member{
		{Pubkey: "pub-alpha", Name: "alpha", IP: "10.77.0.2"},
		{Pubkey: "pub-bravo", Name: "bravo", IP: "10.77.0.3"},
	}}
	const meshPort = 8080
	viaName, viaFQDN, viaIP, outside, unknown := freeLoopbackAddr(t), freeLoopbackAddr(t), freeLoopbackAddr(t), freeLoopbackAddr(t), freeLoopbackAddr(t)
	b := newUserspaceNode(t, "10.77.0.3", "bravo", roster, Config{Expose: []Expose{{Port: meshPort, To: srv.Listener.Addr().String()}}})
	a := newUserspaceNode(t, "10.77.0.2", "alpha", roster, Config{Forward: []Forward{
		{Listen: viaName, To: "bravo:" + strconv.Itoa(meshPort)},
		{Listen: viaFQDN, To: "BRAVO.mesh:" + strconv.Itoa(meshPort)},
		{Listen: viaIP, To: "10.77.0.3:" + strconv.Itoa(meshPort)},
		{Listen: outside, To: "192.0.2.1:80"},
		{Listen: unknown, To: "nobody:80"},
	}})
	key := []byte("0123456789abcdef0123456789abcdef")
	a.connect(b, key)
	b.connect(a, key)

	r := getUntil(t, "http://"+viaName+"/", 20*time.Second)
	body, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if string(body) != "hello from b" {
		t.Fatal(string(body))
	}
	for _, l := range []string{viaFQDN, viaIP} {
		r := getUntil(t, "http://"+l+"/", 5*time.Second)
		body, _ := io.ReadAll(r.Body)
		r.Body.Close()
		if string(body) != "hello from b" {
			t.Fatal(l, string(body))
		}
	}

	// 大きな本文：受信（GET）と送信（POST）
	size := 8 << 20
	if raceEnabled {
		size = 256 << 10
	}
	c := &http.Client{Timeout: 60 * time.Second}
	r, err := c.Get("http://" + viaName + "/big?n=" + strconv.Itoa(size))
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	got, err := io.ReadAll(r.Body)
	r.Body.Close()
	t.Logf("GET %d bytes: %v", len(got), time.Since(t0))
	if err != nil || len(got) != size || !bytes.Equal(got, bytes.Repeat([]byte("0123456789abcdef"), size/16)) {
		t.Fatal("大きな本文が壊れた", len(got), err)
	}
	up := make([]byte, size)
	rand.Read(up)
	r, err = c.Post("http://"+viaIP+"/", "application/octet-stream", bytes.NewReader(up))
	if err != nil {
		t.Fatal(err)
	}
	echo, _ := io.ReadAll(r.Body)
	r.Body.Close()
	t.Logf("POST done: %v", time.Since(t0))
	if want := fmt.Sprintf("%d %x", size, sha256.Sum256(up)); string(echo) != want {
		t.Fatal("送った本文が壊れた", string(echo))
	}

	// メッシュの外と、名簿にない名前へは転送しない（つないでもすぐ閉じる）
	for _, l := range []string{outside, unknown} {
		if _, err := (&http.Client{Timeout: 3 * time.Second}).Get("http://" + l + "/"); err == nil {
			t.Fatal("メッシュ外へ転送した", l)
		}
	}

	// 名簿で IP が変わったら、次の接続から新しい IP を引く（名前は接続のたびに引く）
	a.m.mu.Lock()
	a.m.roster = &Roster{CIDR: roster.CIDR, Domain: roster.Domain, Members: []Member{roster.Members[0], {Pubkey: "pub-bravo", Name: "bravo", IP: "10.77.0.9"}}}
	a.m.mu.Unlock()
	if ip, ok := a.m.resolve("bravo.mesh"); !ok || ip.String() != "10.77.0.9" {
		t.Fatal(ip, ok)
	}

	// 止めると転送の待ち受けが閉じる
	a.m.runClosers()
	for _, l := range []string{viaName, viaFQDN, viaIP} {
		if c, err := net.DialTimeout("tcp", l, time.Second); err == nil {
			c.Close()
			t.Fatal("止めたあとも待ち受けている", l)
		}
	}
}

// Node.Start → Stop：名簿がある管理者の端末をリレーなしで起動し、forward が待ち受け、Stop で閉じる。
func TestForwardListenerClosesOnNodeStop(t *testing.T) {
	dir := t.TempDir()
	Init(dir)
	if err := Admin(dir, []string{"create", "a"}); err != nil {
		t.Fatal(err)
	}
	l := freeLoopbackAddr(t)
	over, _ := json.Marshal(map[string]any{
		"relays": []string{}, "stun": []string{}, "listen_port": 0, "socks": "", "dns": "",
		"forward": []Forward{{Listen: l, To: "a:80"}},
	})
	n, err := Start(dir, over, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-n.Ready():
	case <-time.After(10 * time.Second):
		n.Stop()
		t.Fatal("起動しない")
	}
	c, err := net.DialTimeout("tcp", l, time.Second)
	if err != nil {
		n.Stop()
		t.Fatal("forward が待ち受けていない", err)
	}
	c.Close()
	n.Stop()
	if c, err := net.DialTimeout("tcp", l, time.Second); err == nil {
		c.Close()
		t.Fatal("Stop のあとも待ち受けている")
	}
	if _, err := os.Stat(filepath.Join(dir, "config.json")); err != nil {
		t.Fatal(err)
	}
}
