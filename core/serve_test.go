package core

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

// echoHeaders は受けたヘッダーを JSON で返す転送先。
func echoHeaders() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") == "websocket" {
			hj, _ := w.(http.Hijacker)
			c, rw, _ := hj.Hijack()
			defer c.Close()
			fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nX-Peer: %s\r\n\r\n", r.Header.Get(HeaderPeerName))
			rw.Flush()
			// 届いたものをそのまま返す
			buf := make([]byte, 64)
			n, _ := rw.Read(buf)
			c.Write(buf[:n])
			return
		}
		h := map[string]any{"header": r.Header, "host": r.Host}
		json.NewEncoder(w).Encode(h)
	}))
}

func testMember() Member {
	pub, _ := nostr.GetPublicKey(nostr.GeneratePrivateKey())
	return Member{Pubkey: pub, Name: "iphone-air", IP: "10.77.0.3"}
}

func TestServeHeaders(t *testing.T) {
	up := echoHeaders()
	defer up.Close()
	target, _ := url.Parse(up.URL)
	mem := testMember()
	allowed := true
	lookup := func(ip netip.Addr) (Member, bool) {
		if allowed && ip == netip.MustParseAddr("127.0.0.1") {
			return mem, true
		}
		return Member{}, false
	}
	px := httptest.NewServer(newServeProxy("6755aa", target, lookup, t.Logf))
	defer px.Close()

	req, _ := http.NewRequest("GET", px.URL+"/x", nil)
	req.Host = "mac.mesh"
	// 送り主が書いた Nmesh-* と X-Forwarded-* は信じない
	req.Header.Set("Nmesh-Peer-Pubkey", "forged")
	req.Header.Set("nmesh-peer-name", "admin")
	req.Header.Set("Nmesh-Anything", "x")
	req.Header.Set("X-Forwarded-For", "1.2.3.4")
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("Forwarded", "for=1.2.3.4")
	// hop-by-hop の指定で、付けたヘッダーを消させることもできない
	req.Header.Set("Connection", "Nmesh-Peer-Pubkey, Nmesh-Peer-Name, Nmesh-Network, X-Forwarded-For")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Header http.Header
		Host   string
	}
	json.NewDecoder(resp.Body).Decode(&got)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal(resp.Status)
	}
	h := got.Header
	want := map[string]string{
		HeaderPeerPubkey:  mem.Pubkey,
		HeaderPeerNpub:    Npub(mem.Pubkey),
		HeaderPeerName:    "iphone-air",
		HeaderPeerIP:      "10.77.0.3",
		HeaderNetwork:     "6755aa",
		"X-Forwarded-For": "127.0.0.1",
		// テストの待ち受けは平文なので http（serve では TLS なので https）
		"X-Forwarded-Proto": "http",
		"X-Forwarded-Host":  "mac.mesh",
	}
	for k, v := range want {
		if vs := h.Values(k); len(vs) != 1 || vs[0] != v {
			t.Errorf("%s = %q, want %q", k, vs, v)
		}
	}
	if h.Get("Forwarded") != "" {
		t.Error("Forwarded が残った")
	}
	if h.Get("Nmesh-Anything") != "" {
		t.Error("知らない Nmesh-* が残った")
	}
	if got.Host != "mac.mesh" {
		t.Error("Host", got.Host)
	}

	// メンバーでなくなったら 403（次のリクエストから）
	allowed = false
	resp, err = http.Get(px.URL + "/x")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatal("メンバーでないのに", resp.Status)
	}
}

func TestServePeerNameEscaped(t *testing.T) {
	up := echoHeaders()
	defer up.Close()
	target, _ := url.Parse(up.URL)
	mem := testMember()
	mem.Name = "かずの mac+1@x"
	px := httptest.NewServer(newServeProxy("n", target, func(netip.Addr) (Member, bool) { return mem, true }, t.Logf))
	defer px.Close()
	resp, err := http.Get(px.URL)
	if err != nil {
		t.Fatal(err)
	}
	var got struct{ Header http.Header }
	json.NewDecoder(resp.Body).Decode(&got)
	resp.Body.Close()
	v := got.Header.Get(HeaderPeerName)
	if d, _ := url.PathUnescape(v); d != mem.Name || v != "%E3%81%8B%E3%81%9A%E3%81%AE%20mac%2B1%40x" {
		t.Fatalf("%q", v)
	}
}

func TestServeWebSocket(t *testing.T) {
	up := echoHeaders()
	defer up.Close()
	target, _ := url.Parse(up.URL)
	mem := testMember()
	px := httptest.NewServer(newServeProxy("n", target, func(netip.Addr) (Member, bool) { return mem, true }, t.Logf))
	defer px.Close()
	c, err := net.Dial("tcp", strings.TrimPrefix(px.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "GET /ws HTTP/1.1\r\nHost: mac.mesh\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nNmesh-Peer-Name: forged\r\n\r\n")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 101 || resp.Header.Get("X-Peer") != "iphone-air" {
		t.Fatalf("%s X-Peer=%q", resp.Status, resp.Header.Get("X-Peer"))
	}
	c.Write([]byte("hello"))
	b := make([]byte, 5)
	if _, err := io.ReadFull(br, b); err != nil || string(b) != "hello" {
		t.Fatalf("%q %v", b, err)
	}
}

func TestServePruneRemovedMember(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	mem := testMember()
	member := true
	lookup := func(netip.Addr) (Member, bool) {
		if member {
			return mem, true
		}
		return Member{}, false
	}
	tl := newTrackedListener(l)
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := acceptFunc{tl, lookup}.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	sc := <-accepted
	if n := tl.prune(lookup); n != 0 {
		t.Fatal("メンバーの接続を閉じた", n)
	}
	member = false
	if n := tl.prune(lookup); n != 1 {
		t.Fatal("外れたメンバーの接続を閉じない", n)
	}
	if _, err := sc.Write([]byte("x")); err == nil {
		t.Fatal("閉じた接続に書けた")
	}
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("相手から見て閉じていない")
	}
	if len(tl.conns) != 0 {
		t.Fatal("一覧に残っている")
	}
}

// TestServeTLS は、CA から出した証明書で TLS を受け、CA だけを信頼するクライアントで通ること。
func TestServeTLS(t *testing.T) {
	dir, st := adminDir(t)
	if _, err := CAInit(dir); err != nil {
		t.Fatal(err)
	}
	caPEM, r, _ := RosterCA(dir)
	me := r.member(st.Pub)
	if _, err := ensureSelfCert(dir, r, me, time.Now()); err != nil {
		t.Fatal(err)
	}
	up := echoHeaders()
	defer up.Close()
	target, _ := url.Parse(up.URL)
	cl := &certLoader{dir: dir}
	px := httptest.NewUnstartedServer(newServeProxy(r.Network, target, func(netip.Addr) (Member, bool) { return *me, true }, t.Logf))
	px.TLS = serveTLSConfig(cl)
	px.EnableHTTP2 = false
	px.StartTLS()
	defer px.Close()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(px.URL, "https://"))
	// mac.home.mesh を 127.0.0.1 の待ち受けへつなぎ、証明書の名前を CA で確かめる
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "mac.home.mesh"}, ForceAttemptHTTP2: true}
	tr.Dial = func(_, _ string) (net.Conn, error) { return net.Dial("tcp", "127.0.0.1:"+port) }
	resp, err := (&http.Client{Transport: tr}).Get("https://mac.home.mesh:" + port + "/")
	if err != nil {
		t.Fatal(err)
	}
	var got struct{ Header http.Header }
	json.NewDecoder(resp.Body).Decode(&got)
	resp.Body.Close()
	if got.Header.Get("X-Forwarded-Proto") != "https" || got.Header.Get(HeaderPeerName) != "mac" {
		t.Fatal(got.Header)
	}
	if resp.ProtoMajor != 1 {
		t.Fatal("HTTP/2 で応じた", resp.Proto)
	}
	// 証明書を置き換えると、次の接続から新しいものを使う
	old, _ := os.ReadFile(filepath.Join(dir, tlsCertFile))
	time.Sleep(10 * time.Millisecond)
	if issued, _ := ensureSelfCert(dir, r, me, time.Now().Add(70*24*time.Hour)); !issued {
		t.Fatal("出し直さない")
	}
	cur, _ := os.ReadFile(filepath.Join(dir, tlsCertFile))
	if string(old) == string(cur) {
		t.Fatal("同じ")
	}
	c, _ := cl.get(nil)
	leaf, _ := x509.ParseCertificate(c.Certificate[0])
	nc, _ := parseCertPEM(cur)
	if !leaf.Equal(nc) {
		t.Fatal("読み直していない")
	}
}

func TestServePort(t *testing.T) {
	for in, want := range map[string]int{":443": 443, "443": 443, "10.77.0.2:8443": 8443} {
		if p, err := servePort(in, "10.77.0.2"); err != nil || p != want {
			t.Errorf("%s: %d %v", in, p, err)
		}
	}
	for _, bad := range []string{"0.0.0.0:443", "127.0.0.1:443", "x", ":0", ":70000"} {
		if _, err := servePort(bad, "10.77.0.2"); err == nil {
			t.Errorf("%s が通った", bad)
		}
	}
}

func TestServeConfigCLI(t *testing.T) {
	dir := t.TempDir()
	Init(dir)
	if err := ServeAdd(dir, ":443", "http://127.0.0.1:8780"); err != nil {
		t.Fatal(err)
	}
	if err := ServeAdd(dir, ":443", "127.0.0.1:8781"); err != nil {
		t.Fatal(err)
	}
	if err := ServeAdd(dir, "0.0.0.0:443", "127.0.0.1:1"); err == nil {
		t.Fatal("メッシュ IP 以外を受け付けた")
	}
	l, _ := ServeList(dir)
	if len(l) != 1 || l[0].To != "127.0.0.1:8781" {
		t.Fatal(l)
	}
	if err := ServeRemove(dir, ":443"); err != nil {
		t.Fatal(err)
	}
	if l, _ := ServeList(dir); len(l) != 0 {
		t.Fatal(l)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "config.json"))
	if strings.Contains(string(b), `"serve"`) {
		t.Fatal("空の serve が config.json に出る")
	}
}
