package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// 出口の userspace の e2e（DESIGN §25.6）。リレーなし、ループバック、1つのプロセス。
//
//	A（10.85.0.0/16、a.mesh）：exit（管理者、出口）、client
//	B（10.86.0.0/16、b.mesh）：other（管理者）と exit（B では出口でない）
//
// 「インターネット」は、exit の OS からだけつながる HTTP と名前解決（テストでは exit のつなぎ先を差し替える。
// 出口はループバックへつながないので、外の IP 203.0.113.10 と 1.1.1.1:53 を手元のサーバーへ向ける）。
func TestExitUserspaceE2E(t *testing.T) {
	exitTop, clientTop, otherTop := t.TempDir(), t.TempDir(), t.TempDir()
	Init(exitTop)
	Init(otherTop)
	idA := makeNetwork(t, exitTop, "exit", clientTop, "client", "neta", "10.85.0.0/16", "a.mesh")
	exitNetA := NetDir(exitTop, idA)
	if _, err := AdminExit(exitNetA, "exit", true); err != nil {
		t.Fatal(err)
	}
	copyRoster(t, exitNetA, NetDir(clientTop, idA))
	idB := makeNetwork(t, otherTop, "other", exitTop, "exit", "netb", "10.86.0.0/16", "b.mesh")

	internet := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "internet ok") }))
	defer internet.Close()
	const target = "203.0.113.10"
	// 出口が使う名前解決（1.1.1.1 のつもり）
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fake := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(req)
		q := req.Question[0]
		switch {
		case q.Name == "www.example.test." && q.Qtype == dns.TypeA:
			resp.Answer = append(resp.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP(target)})
		case q.Name == "www.example.test.":
		default:
			resp.Rcode = dns.RcodeNameError
		}
		w.WriteMsg(resp)
	})}
	go fake.ActivateAndServe()
	defer fake.Shutdown()

	exit := startE2ENode(t, "exit", exitTop, false)
	client := startE2ENode(t, "client", clientTop, true)
	other := startE2ENode(t, "other", otherTop, false)
	eA, eB := exit.mesh(t, idA), exit.mesh(t, idB)
	var dialedMu sync.Mutex
	var dialedList []string
	dialed := func() []string { dialedMu.Lock(); defer dialedMu.Unlock(); return append([]string(nil), dialedList...) }
	for _, m := range []*Mesh{eA, eB} {
		m.mu.Lock()
		m.routeDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialedMu.Lock()
			dialedList = append(dialedList, network+" "+addr)
			dialedMu.Unlock()
			var d net.Dialer
			switch network + " " + addr {
			case "tcp " + target + ":80":
				return d.DialContext(ctx, "tcp", internet.Listener.Addr().String())
			case "udp " + exitResolver.String() + ":53":
				return d.DialContext(ctx, "udp", pc.LocalAddr().String())
			}
			return nil, errors.New("届かない")
		}
		m.mu.Unlock()
	}
	connect(t, idA, exit, client)
	connect(t, idB, other, exit)
	pingUntil(t, client, "exit.a.mesh", 20*time.Second)
	pingUntil(t, other, "exit.b.mesh", 20*time.Second)
	cA := client.mesh(t, idA)

	// 出口を使う前：外の IP へは SOCKS が断る
	if _, err := httpGet(socksHTTP(client), "http://"+target+"/"); err == nil {
		t.Fatal("出口なしで外へつないだ")
	}
	if cA.snapshot().Exits[0] != "exit" {
		t.Fatal("使える出口", cA.snapshot().Exits)
	}

	// 出口を使う
	if err := client.n.SetExit("", "exit"); err != nil {
		t.Fatal(err)
	}
	if !cA.exitActive() {
		t.Fatal("出口を使っていない")
	}
	deadline := time.Now().Add(60 * time.Second)
	for {
		body, err := httpGet(socksHTTP(client), "http://"+target+"/")
		if err == nil && body == "internet ok" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("client → 出口 → 外:", body, err)
		}
		time.Sleep(300 * time.Millisecond)
	}
	for i := 0; ; i++ { // -race では出口を通す名前の問い合わせが時間切れになることがある
		body, err := httpGet(socksHTTP(client), "http://www.example.test/")
		if err == nil && body == "internet ok" {
			break
		}
		if i == 5 {
			t.Fatal("client → 名前で外:", body, err)
		}
	}
	if s := cA.snapshot().Exit; s == nil || !s.Active || !s.Connected || s.Name != "exit" {
		t.Fatal("状態", s)
	}
	// DNS：メッシュの名前は今までどおり。外の名前は出口を通して。AAAA は空
	dc := &dns.Client{Timeout: 10 * time.Second}
	ask := func(name string, typ uint16) *dns.Msg {
		q := new(dns.Msg)
		q.SetQuestion(name, typ)
		r, _, err := dc.Exchange(q, client.dns)
		if err != nil {
			t.Fatal(name, err)
		}
		return r
	}
	if r := ask("exit.a.mesh.", dns.TypeA); r.Rcode != dns.RcodeSuccess || r.Answer[0].(*dns.A).A.String() != eA.me.IP {
		t.Fatal("メッシュの名前", r)
	}
	for i := 0; ; i++ { // -race では出口を通す問い合わせが時間切れ（SERVFAIL）になることがある
		r := ask("www.example.test.", dns.TypeA)
		if r.Rcode == dns.RcodeSuccess && len(r.Answer) == 1 && r.Answer[0].(*dns.A).A.String() == target {
			break
		}
		if i == 5 {
			t.Fatal("外の名前", r)
		}
	}
	if r := ask("www.example.test.", dns.TypeAAAA); r.Rcode != dns.RcodeSuccess || len(r.Answer) != 0 {
		t.Fatal("AAAA", r)
	}
	// 出口はループバックとメッシュの外の予約へつながない
	if _, err := httpGet(socksHTTP(client), "http://127.0.0.1:1/"); err == nil {
		t.Fatal("出口を通してループバックへ")
	}

	// B の other は、exit の B のトンネルでは出口を使えない（B では出口でない）。自分で AllowedIPs を足しても、出口が捨てる
	oB := other.mesh(t, idB)
	if err := oB.dev.IpcSet(fmt.Sprintf("public_key=%s\nallowed_ip=0.0.0.0/0\n", eB.st.WgPub)); err != nil {
		t.Fatal(err)
	}
	n0 := len(dialed())
	oB.mu.Lock()
	dial := oB.dialFn
	oB.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	if c, err := dial(ctx, netip.MustParseAddrPort(target+":80")); err == nil {
		c.Close()
		t.Fatal("B から出口を使えた")
	}
	cancel()
	if d := dialed(); len(d) != n0 {
		t.Fatal("出口が使えない端末のためにつないだ", d[n0:])
	}

	// 管理者が exit を外すと、止めずに使えなくなる
	if _, err := AdminExit(exitNetA, "exit", false); err != nil {
		t.Fatal(err)
	}
	copyRoster(t, exitNetA, NetDir(clientTop, idA))
	for _, e := range []*e2eNode{exit, client} {
		if err := e.n.Reload(context.Background(), idA); err != nil {
			t.Fatal(err)
		}
	}
	if cA.exitActive() {
		t.Fatal("exit を外しても使っている")
	}
	if _, err := httpGet(socksHTTP(client), "http://"+target+"/"); err == nil {
		t.Fatal("exit を外したあとで外へつないだ")
	}

	// 出口をやめる
	if err := client.n.SetExit("", ""); err != nil {
		t.Fatal(err)
	}
	if s := cA.snapshot().Exit; s != nil {
		t.Fatal("やめたあとの状態", s)
	}
	if d := strings.Join(dialed(), ","); !strings.Contains(d, "udp 1.1.1.1:53") {
		t.Fatal("名前を出口で引いていない", d)
	}
}
