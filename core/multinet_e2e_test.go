package core

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// 2つのネットワークと、両方に入る端末の userspace の e2e（DESIGN §21.10）。リレーは使わず、
// 名簿は管理者のファイルを写し、相手の WireGuard の鍵と住所はテストが教える（ループバック、1つのプロセス）。
//
//	A（10.81.0.0/16、a.mesh）：alpha（管理者）と shared
//	B（10.82.0.0/16、b.mesh）：bravo（管理者）と shared
//
// alpha は前の形（main の形）の状態ディレクトリから起動する（起動のときに移る）。

type e2eNode struct {
	name  string
	top   string
	n     *Node
	socks string
	dns   string
}

func (e *e2eNode) mesh(t *testing.T, id string) *Mesh {
	t.Helper()
	e.n.mu.Lock()
	r := e.n.nets[id]
	e.n.mu.Unlock()
	if r == nil {
		t.Fatalf("%s: ネットワーク %s が動いていない", e.name, id)
	}
	select {
	case <-r.m.ready:
	case <-time.After(15 * time.Second):
		t.Fatalf("%s: ネットワーク %s が起動しない", e.name, id)
	}
	return r.m
}

func startE2ENode(t *testing.T, name, top string, withDNS bool) *e2eNode {
	t.Helper()
	e := &e2eNode{name: name, top: top, socks: freeLoopbackAddr(t)}
	over := map[string]any{"relays": []string{}, "stun": []string{}, "listen_port": 0, "mode": "userspace", "socks": e.socks, "dns": "", "dns_install": false}
	if withDNS {
		e.dns = freeLoopbackAddr(t)
		over["dns"] = e.dns
	}
	b, _ := json.Marshal(over)
	var mu sync.Mutex
	stopped := false
	n, err := Start(top, b, func(s string) {
		mu.Lock()
		defer mu.Unlock()
		if !stopped {
			t.Logf("%s: %s", name, s)
		}
	})
	if err != nil {
		t.Fatal(name, err)
	}
	e.n = n
	t.Cleanup(func() {
		n.Stop()
		mu.Lock()
		stopped = true
		mu.Unlock()
	})
	return e
}

// connect は、ネットワーク id の中で a と b に、相手の WireGuard の鍵と住所（ループバック）を教える。
func connect(t *testing.T, id string, a, b *e2eNode) {
	t.Helper()
	ma, mb := a.mesh(t, id), b.mesh(t, id)
	key := []byte("0123456789abcdef0123456789abcdef")
	ma.learnPeer(mb.st.Pub, mb.st.WgPub, []string{fmt.Sprintf("127.0.0.1:%d", mb.bind.localPort())}, key)
	mb.learnPeer(ma.st.Pub, ma.st.WgPub, []string{fmt.Sprintf("127.0.0.1:%d", ma.bind.localPort())}, key)
}

func pingUntil(t *testing.T, from *e2eNode, to string, d time.Duration) {
	t.Helper()
	deadline := time.Now().Add(d)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, _, err := from.n.Ping(ctx, "", to)
		cancel()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s → %s: %v", from.name, to, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// socksClient は from の SOCKS を通す HTTPS のクライアント（caPEM を信じる）。
func socksClient(from *e2eNode, caPEM []byte) *http.Client {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	px, _ := url.Parse("socks5://" + from.socks)
	timeout := 5 * time.Second
	if raceEnabled {
		timeout = 30 * time.Second // -race では TLS の握手が遅い
	}
	return &http.Client{Timeout: timeout, Transport: &http.Transport{Proxy: http.ProxyURL(px), TLSClientConfig: &tls.Config{RootCAs: pool}, DisableKeepAlives: true}}
}

func getBody(c *http.Client, u string) (string, http.Header, error) {
	r, err := c.Get(u)
	if err != nil {
		return "", nil, err
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return string(b), r.Header, nil
}

func getUntilBody(t *testing.T, c *http.Client, u string, d time.Duration) (string, http.Header) {
	t.Helper()
	deadline := time.Now().Add(d)
	for {
		b, h, err := getBody(c, u)
		if err == nil {
			return b, h
		}
		if time.Now().After(deadline) {
			t.Fatalf("GET %s: %v", u, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// makeNetwork は admin（top）で範囲 cidr・ドメイン domain のネットワークを作り、member を参加させ、
// CA と member のサーバー証明書を出し、名簿を member へ写す。ネットワーク ID を返す。
func makeNetwork(t *testing.T, adminTop, adminName, memberTop, memberName, netName, cidr, domain string) string {
	t.Helper()
	res, err := AdminCreate(adminTop, adminName, netName, cidr, domain)
	if err != nil {
		t.Fatal(err)
	}
	id := res.Roster.Network
	adminNet := NetDir(adminTop, id)
	if _, err := CAInit(adminNet); err != nil {
		t.Fatal(err)
	}
	npub, err := NewPendingKey(memberTop)
	if err != nil {
		t.Fatal(err)
	}
	add, err := AdminAdd(adminNet, npub, memberName, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := Join(memberTop, add.Invite); err != nil {
		t.Fatal(err)
	}
	memberNet := NetDir(memberTop, id)
	if _, err := AdminCert(adminNet, memberName, memberNet); err != nil {
		t.Fatal(err)
	}
	ev, _ := os.ReadFile(filepath.Join(adminNet, "roster-event.json"))
	os.WriteFile(filepath.Join(memberNet, "roster-event.json"), ev, 0600)
	return id
}

func TestMultiNetworkUserspaceE2E(t *testing.T) {
	alphaTop, bravoTop, sharedTop := t.TempDir(), t.TempDir(), t.TempDir()
	Init(alphaTop)
	Init(bravoTop)
	idA := makeNetwork(t, alphaTop, "alpha", sharedTop, "shared", "neta", "10.81.0.0/16", "a.mesh")
	idB := makeNetwork(t, bravoTop, "bravo", sharedTop, "shared", "netb", "10.82.0.0/16", "b.mesh")
	// ぶつかり：A と同じ範囲の C への参加は断られる
	iv := invite{V: 1, Net: "c0c0c0c0", Admin: strings.Repeat("ab", 32), Gen: 1, T: 1, K: strings.Repeat("cd", 32), CIDR: "10.81.0.0/16"}
	if err := Join(sharedTop, iv.String()); err == nil || !strings.Contains(err.Error(), "『neta』") {
		t.Fatal("A と同じ範囲の C へ参加した", err)
	}
	// alpha は前の形（main の形）に戻しておく。起動のときに移る
	flattenToMainFormat(t, alphaTop)
	if _, err := os.Stat(filepath.Join(alphaTop, "keys.json")); err != nil {
		t.Fatal(err)
	}

	// shared の serve：A と B の両方で :443、別の後ろ
	backA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "A %s %s", r.Header.Get("Nmesh-Network"), r.Header.Get("Nmesh-Peer-Name"))
	}))
	defer backA.Close()
	backB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "B %s %s", r.Header.Get("Nmesh-Network"), r.Header.Get("Nmesh-Peer-Name"))
	}))
	defer backB.Close()
	if err := ServeAdd(NetDir(sharedTop, idA), ":443", backA.URL); err != nil {
		t.Fatal(err)
	}
	if err := ServeAdd(NetDir(sharedTop, idB), ":443", backB.URL); err != nil {
		t.Fatal(err)
	}

	alpha := startE2ENode(t, "alpha", alphaTop, false)
	bravo := startE2ENode(t, "bravo", bravoTop, false)
	shared := startE2ENode(t, "shared", sharedTop, true)
	if _, err := os.Stat(filepath.Join(alphaTop, "keys.json")); !os.IsNotExist(err) {
		t.Fatal("起動のときに移っていない")
	}
	connect(t, idA, alpha, shared)
	connect(t, idB, bravo, shared)

	// shared の A での鍵と B での鍵は違う（Nostr も WireGuard も）
	sA, sB := shared.mesh(t, idA), shared.mesh(t, idB)
	if sA.st.Pub == sB.st.Pub || sA.st.WgPub == sB.st.WgPub || sA.bind.localPort() == sB.bind.localPort() {
		t.Fatal("shared の鍵かポートがネットワークで同じ")
	}
	ipSharedA, ipSharedB := sA.me.IP, sB.me.IP

	// ping：A と B で、それぞれ
	pingUntil(t, alpha, "shared.a.mesh", 20*time.Second)
	pingUntil(t, shared, "alpha.a.mesh", 5*time.Second)
	pingUntil(t, bravo, "shared.b.mesh", 20*time.Second)
	pingUntil(t, shared, "bravo", 5*time.Second)
	if _, _, err := shared.n.Ping(context.Background(), "", "shared"); err == nil || !strings.Contains(err.Error(), "2 つのネットワーク") {
		t.Fatal("あいまいな名前を選んだ", err)
	}

	// serve：A では A の後ろ、B では B の後ろ
	caA, _, _ := RosterCA(NetDir(sharedTop, idA))
	caB, _, _ := RosterCA(NetDir(sharedTop, idB))
	body, _ := getUntilBody(t, socksClient(alpha, caA), "https://shared.a.mesh/", 60*time.Second)
	if body != "A "+idA+" alpha" {
		t.Fatal("A の serve", body)
	}
	body, _ = getUntilBody(t, socksClient(bravo, caB), "https://shared.b.mesh/", 60*time.Second)
	if body != "B "+idB+" bravo" {
		t.Fatal("B の serve", body)
	}

	// DNS：shared は両方のドメインに答える。ほかは REFUSED
	dnsAsk := func(name string) *dns.Msg {
		q := new(dns.Msg)
		q.SetQuestion(name, dns.TypeA)
		r, err := dns.Exchange(q, shared.dns)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := dnsAsk("alpha.a.mesh."); r.Rcode != dns.RcodeSuccess || r.Answer[0].(*dns.A).A.String() != alpha.mesh(t, idA).me.IP {
		t.Fatal(r)
	}
	if r := dnsAsk("bravo.b.mesh."); r.Rcode != dns.RcodeSuccess || r.Answer[0].(*dns.A).A.String() != bravo.mesh(t, idB).me.IP {
		t.Fatal(r)
	}
	if r := dnsAsk("example.com."); r.Rcode != dns.RcodeRefused {
		t.Fatal(r.Rcode)
	}

	// ---- 中継しない ----
	// alpha から B の範囲へは届かない（SOCKS が断る）
	if _, _, err := getBody(socksClient(alpha, caB), "https://"+ipSharedB+"/"); err == nil {
		t.Fatal("alpha から B の IP へ届いた")
	}
	if _, _, err := getBody(socksClient(alpha, caB), "https://shared.b.mesh/"); err == nil {
		t.Fatal("alpha から B の名前へ届いた")
	}
	// bravo から shared の A での serve へも届かない
	if _, _, err := getBody(socksClient(bravo, caA), "https://"+ipSharedA+"/"); err == nil {
		t.Fatal("bravo から A の IP へ届いた")
	}
	// alpha が自分の WireGuard で、宛先を shared の B での IP にしたパケットを送っても、shared は捨てる。
	// （alpha の WireGuard の設定を書き換えて、B の IP も shared へ向ける。悪意のあるメンバーの見立て）
	aA := alpha.mesh(t, idA)
	if err := aA.dev.IpcSet(fmt.Sprintf("public_key=%s\nallowed_ip=%s/32\n", sA.st.WgPub, ipSharedB)); err != nil {
		t.Fatal(err)
	}
	rt := sA.tunDev.(*relayTun).Device.(*routeTun).Device.(*reachTun)
	before := rt.dropped.Load()
	aA.mu.Lock()
	dial := aA.dialFn
	aA.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	if c, err := dial(ctx, netip.MustParseAddrPort(ipSharedB+":443")); err == nil {
		c.Close()
		t.Fatal("A のトンネルから shared の B での serve に届いた")
	}
	cancel()
	if rt.dropped.Load() == before {
		t.Fatal("shared の A の入口で捨てていない")
	}

	// ---- 独立 ----
	// B の ping を流し続け、A を変えても途切れないこと
	var bFail, bOK atomic.Int64
	stopB := make(chan struct{})
	bDone := make(chan struct{})
	go func() {
		defer close(bDone)
		for {
			select {
			case <-stopB:
				return
			case <-time.After(200 * time.Millisecond):
			}
			pt := 2 * time.Second
			if raceEnabled {
				pt = 10 * time.Second // -race では CPU が詰まり、応答が遅れることがある（途切れではない）
			}
			ctx, cancel := context.WithTimeout(context.Background(), pt)
			if _, _, err := shared.n.Ping(ctx, "", "bravo.b.mesh"); err != nil {
				bFail.Add(1)
				t.Log(time.Now().Format("15:04:05.000"), "B の ping:", err)
			} else {
				bOK.Add(1)
			}
			cancel()
		}
	}()

	// A をオフ → B は続く。オンに戻すと A がつながる
	t.Log(time.Now().Format("15:04:05.000"), "A をオフ")
	if err := shared.n.SetEnabled("neta", false); err != nil {
		t.Fatal(err)
	}
	if r := dnsAsk("alpha.a.mesh."); r.Rcode != dns.RcodeRefused {
		t.Fatal("オフのネットワークの名前に答えた", r.Rcode)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 2*time.Second)
	if _, _, err := alpha.n.Ping(ctx, "", "shared"); err == nil {
		t.Fatal("オフなのに A で届いた")
	}
	cancel()
	time.Sleep(time.Second)
	if err := shared.n.SetEnabled("neta", true); err != nil {
		t.Fatal(err)
	}
	connect(t, idA, alpha, shared)
	pingUntil(t, alpha, "shared.a.mesh", 20*time.Second)
	if st := string(shared.n.Status()); !strings.Contains(st, `"network":"`+idA+`"`) || !strings.Contains(st, `"network":"`+idB+`"`) {
		t.Fatal("状態に両方のネットワークがない", st)
	}

	// A から shared を外す → B は続く。A では届かない
	t.Log(time.Now().Format("15:04:05.000"), "A から shared を外す")
	if _, err := alpha.n.Admin(context.Background(), "", []string{"remove", "shared"}); err != nil {
		t.Fatal(err)
	}
	ev, _ := os.ReadFile(filepath.Join(NetDir(alphaTop, idA), "roster-event.json"))
	os.WriteFile(filepath.Join(NetDir(sharedTop, idA), "roster-event.json"), ev, 0600)
	if err := shared.n.Reload(context.Background(), "a.mesh"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 2*time.Second)
	if _, _, err := alpha.n.Ping(ctx, "", ipSharedA); err == nil {
		t.Fatal("外したのに A で届いた")
	}
	cancel()

	// shared が A を抜ける → B は続く
	t.Log(time.Now().Format("15:04:05.000"), "shared が A を抜ける")
	if err := LeaveNetwork(NetDir(sharedTop, idA)); err != nil {
		t.Fatal(err)
	}
	if err := shared.n.ReloadNetworks(); err != nil {
		t.Fatal(err)
	}
	if l := shared.n.Networks(); len(l) != 1 || l[0].ID != idB || !l[0].Running {
		t.Fatal("抜けたあとの一覧", l)
	}
	time.Sleep(time.Second)
	close(stopB)
	<-bDone
	if bFail.Load() != 0 || bOK.Load() < 5 {
		t.Fatalf("A を変えている間に B の ping が途切れた（成功 %d、失敗 %d）", bOK.Load(), bFail.Load())
	}
	body, _ = getUntilBody(t, socksClient(bravo, caB), "https://shared.b.mesh/", 5*time.Second)
	if !strings.HasPrefix(body, "B ") {
		t.Fatal(body)
	}
}

// 名簿で初めて分かったぶつかり（前の版の招待で cidr がないとき）：後から入ったネットワークは動かさず、conflict を出す。
// 先に入ったネットワークは動き続ける。
func TestConflictOnFirstRoster(t *testing.T) {
	adminA, adminB, dev := t.TempDir(), t.TempDir(), t.TempDir()
	Init(adminA)
	Init(adminB)
	idA := makeNetwork(t, adminA, "a", dev, "dev", "neta", "10.83.0.0/16", "a.mesh")
	time.Sleep(20 * time.Millisecond) // 参加した順（keys.json の時刻）
	// B は同じ範囲。前の版の招待（cidr・domain なし）で参加したものとして、名簿は後から届く
	resB, err := AdminCreate(adminB, "b", "netb", "10.83.0.0/16", "b.mesh")
	if err != nil {
		t.Fatal(err)
	}
	idB := resB.Roster.Network
	bNet := NetDir(adminB, idB)
	npub, _ := NewPendingKey(dev)
	add, _ := AdminAdd(bNet, npub, "dev", nil)
	iv, _ := parseInvite(add.Invite)
	iv.CIDR, iv.Domain = "", ""
	if err := Join(dev, iv.String()); err != nil {
		t.Fatal(err)
	}
	ev, _ := os.ReadFile(filepath.Join(bNet, "roster-event.json"))
	os.WriteFile(filepath.Join(NetDir(dev, idB), "roster-event.json"), ev, 0600)
	ev, _ = os.ReadFile(filepath.Join(NetDir(adminA, idA), "roster-event.json"))
	os.WriteFile(filepath.Join(NetDir(dev, idA), "roster-event.json"), ev, 0600)

	d := startE2ENode(t, "dev", dev, false)
	d.mesh(t, idA)
	deadline := time.Now().Add(10 * time.Second)
	for {
		var s NodeStatus
		json.Unmarshal(d.n.Status(), &s)
		var a, b Status
		for _, x := range s.Networks {
			if x.Network == idA {
				a = x
			} else if x.Network == idB {
				b = x
			}
		}
		if b.Conflict != "" {
			if !a.Running || a.Conflict != "" || b.Running || !strings.Contains(b.Conflict, "『neta』") {
				t.Fatalf("ぶつかりの状態: A %+v / B %+v", a, b)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("B のぶつかりが出ない: %+v", b)
		}
		time.Sleep(100 * time.Millisecond)
	}
	// ぶつかったネットワークの名前には答えない
	q := new(dns.Msg)
	q.SetQuestion("b.b.mesh.", dns.TypeA)
	if r := d.n.dnsAnswer(q); r.Rcode != dns.RcodeRefused {
		t.Fatal(r.Rcode)
	}
}
