package core

import (
	"context"
	"errors"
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
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// 経路の userspace の e2e（DESIGN §22.4）。リレーなし、ループバック、1つのプロセス。
//
//	A（10.83.0.0/16、a.mesh）：via（管理者、経路 192.0.2.0/24 と *.corp.test を通す）、client（reach 全員）、denied（reach [via]）
//	B（10.84.0.0/16、b.mesh）：other（管理者）と via
//
// via の「外」は、via の OS からだけつながる HTTP（テストでは via のつなぎ先を差し替える）と、偽の名前解決。

// addMember は、管理者の状態ディレクトリ adminNet のネットワークに、memberTop の新しい鍵を name で足して参加させる。
func addMember(t *testing.T, adminNet, memberTop, name string, reach []string) {
	t.Helper()
	npub, err := NewPendingKey(memberTop)
	if err != nil {
		t.Fatal(err)
	}
	add, err := AdminAdd(adminNet, npub, name, reach)
	if err != nil {
		t.Fatal(err)
	}
	if err := Join(memberTop, add.Invite); err != nil {
		t.Fatal(err)
	}
}

func copyRoster(t *testing.T, adminNet string, memberNets ...string) {
	t.Helper()
	ev, err := os.ReadFile(filepath.Join(adminNet, "roster-event.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range memberNets {
		os.WriteFile(filepath.Join(d, "roster-event.json"), ev, 0600)
	}
}

func socksHTTP(from *e2eNode) *http.Client {
	px, _ := url.Parse("socks5://" + from.socks)
	timeout := 5 * time.Second
	if raceEnabled {
		timeout = 30 * time.Second
	}
	return &http.Client{Timeout: timeout, Transport: &http.Transport{Proxy: http.ProxyURL(px), DisableKeepAlives: true}}
}

func httpGet(c *http.Client, u string) (string, error) {
	r, err := c.Get(u)
	if err != nil {
		return "", err
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return string(b), nil
}

func TestRouteUserspaceE2E(t *testing.T) {
	viaTop, clientTop, deniedTop, otherTop := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()
	Init(viaTop)
	Init(otherTop)
	idA := makeNetwork(t, viaTop, "via", clientTop, "client", "neta", "10.83.0.0/16", "a.mesh")
	viaNetA := NetDir(viaTop, idA)
	addMember(t, viaNetA, deniedTop, "denied", []string{"via"})
	if _, err := AdminRouteAdd(viaNetA, "via", []string{"192.0.2.0/24"}, []string{"corp.test"}, nil); err != nil {
		t.Fatal(err)
	}
	copyRoster(t, viaNetA, NetDir(clientTop, idA), NetDir(deniedTop, idA))
	idB := makeNetwork(t, otherTop, "other", viaTop, "via", "netb", "10.84.0.0/16", "b.mesh")

	// via の OS からだけ届く「外」の HTTP
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "outside ok")
	}))
	defer outside.Close()
	target := "192.0.2.10"

	via := startE2ENode(t, "via", viaTop, false)
	client := startE2ENode(t, "client", clientTop, true)
	denied := startE2ENode(t, "denied", deniedTop, false)
	other := startE2ENode(t, "other", otherTop, false)

	vA, vB := via.mesh(t, idA), via.mesh(t, idB)
	var dialedMu sync.Mutex
	var dialedList []string
	dialed := func() []string { dialedMu.Lock(); defer dialedMu.Unlock(); return append([]string(nil), dialedList...) }
	for _, m := range []*Mesh{vA, vB} {
		m.mu.Lock()
		m.routeDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialedMu.Lock()
			dialedList = append(dialedList, network+" "+addr)
			dialedMu.Unlock()
			if network == "tcp" && addr == target+":80" {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", outside.Listener.Addr().String())
			}
			return nil, errors.New("届かない")
		}
		m.routeResolve = func(ctx context.Context, name string) ([]netip.Addr, error) {
			if name == "web.corp.test" {
				return []netip.Addr{netip.MustParseAddr(target)}, nil
			}
			return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
		}
		m.mu.Unlock()
	}
	connect(t, idA, via, client)
	connect(t, idA, via, denied)
	connect(t, idB, other, via)
	pingUntil(t, client, "via.a.mesh", 20*time.Second)
	pingUntil(t, denied, "via.a.mesh", 20*time.Second)
	pingUntil(t, other, "via.b.mesh", 20*time.Second)

	// via は自分の経路を使う側として入れない
	if len(vA.activeRoutePrefixes()) != 0 {
		t.Fatal("via が自分の経路を入れた")
	}
	cA := client.mesh(t, idA)
	if got := cA.activeRoutePrefixes(); len(got) != 1 || got[0].String() != "192.0.2.0/24" {
		t.Fatal("client の経路", got)
	}

	// client：IP と名前で届く
	deadline := time.Now().Add(90 * time.Second)
	for {
		body, err := httpGet(socksHTTP(client), "http://"+target+"/")
		if err == nil && body == "outside ok" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("client → 経路の IP:", body, err)
		}
		time.Sleep(300 * time.Millisecond)
	}
	if body, err := httpGet(socksHTTP(client), "http://web.corp.test/"); err != nil || body != "outside ok" {
		t.Fatal("client → 経路の名前:", body, err)
	}
	// client の DNS（Mac の /etc/resolver と同じ口）：via が引いた答え
	dc := &dns.Client{Timeout: 10 * time.Second}
	exch := func(q *dns.Msg) (*dns.Msg, error) { r, _, err := dc.Exchange(q, client.dns); return r, err }
	q := new(dns.Msg)
	q.SetQuestion("web.corp.test.", dns.TypeA)
	r, err := exch(q)
	if err != nil || r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != target {
		t.Fatal("client の DNS", r, err)
	}
	q.SetQuestion("nope.corp.test.", dns.TypeA)
	if r, err := exch(q); err != nil || r.Rcode != dns.RcodeNameError {
		t.Fatal("ない名前", r, err)
	}

	// denied（reach を via に絞り、users にない）：経路を入れず、SOCKS も断る
	dA := denied.mesh(t, idA)
	if len(dA.activeRoutePrefixes()) != 0 {
		t.Fatal("denied が経路を入れた")
	}
	if _, err := httpGet(socksHTTP(denied), "http://"+target+"/"); err == nil {
		t.Fatal("denied の SOCKS が経路へつないだ")
	}
	// denied が自分で WireGuard の AllowedIPs を足しても、via が捨てる。名前の答えも返さない
	forceDial := func(m *Mesh, viaWg string) error {
		if err := m.dev.IpcSet(fmt.Sprintf("public_key=%s\nallowed_ip=192.0.2.0/24\n", viaWg)); err != nil {
			t.Fatal(err)
		}
		m.mu.Lock()
		dial := m.dialFn
		m.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		c, err := dial(ctx, netip.MustParseAddrPort(target+":80"))
		if err == nil {
			c.Close()
		}
		return err
	}
	n0 := len(dialed())
	if err := forceDial(dA, vA.st.WgPub); err == nil {
		t.Fatal("denied が経路へつないだ")
	}
	dA.mu.Lock()
	ex := dA.dnsExchange
	dA.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	q.SetQuestion("web.corp.test.", dns.TypeA)
	if resp, err := ex(ctx, netip.MustParseAddr(vA.me.IP), q); err == nil {
		t.Fatal("denied に名前の答えを返した", resp)
	}
	cancel()

	// B の other も、via の B のトンネルでは経路を使えない（ネットワークどうしをつながない）
	oB := other.mesh(t, idB)
	if err := forceDial(oB, vB.st.WgPub); err == nil {
		t.Fatal("B から A の経路へつないだ")
	}
	if d := dialed(); len(d) != n0 {
		t.Fatal("via が使えない端末のためにつないだ", d[n0:])
	}

	// 名簿で users を denied にすると、止めずに denied が使え、client は使えなくなる
	res, err := AdminRouteAdd(viaNetA, "via", []string{"192.0.2.0/24"}, []string{"corp.test"}, []string{"denied"})
	if err != nil {
		t.Fatal(err)
	}
	copyRoster(t, viaNetA, NetDir(clientTop, idA), NetDir(deniedTop, idA))
	for _, e := range []*e2eNode{via, client, denied} {
		if err := e.n.Reload(context.Background(), idA); err != nil {
			t.Fatal(err)
		}
	}
	vA.mu.Lock()
	v := vA.roster.Version
	vA.mu.Unlock()
	if v != res.Roster.Version {
		t.Fatal("via が新しい名簿を読んでいない", v)
	}
	deadline = time.Now().Add(20 * time.Second)
	for {
		body, err := httpGet(socksHTTP(denied), "http://web.corp.test/")
		if err == nil && body == "outside ok" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("users にした denied が届かない:", body, err)
		}
		time.Sleep(300 * time.Millisecond)
	}
	if _, err := httpGet(socksHTTP(client), "http://"+target+"/"); err == nil {
		t.Fatal("users から外れた client が届いた")
	}
	if d := dialed(); strings.Contains(strings.Join(d, ","), "udp") || len(d) == 0 {
		t.Fatal("つなぎ先", d)
	}
}
