package core

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func routeRoster() *Roster {
	return &Roster{CIDR: "10.77.0.0/16", Domain: "mesh", Version: 1, Members: []Member{
		{Pubkey: strings.Repeat("a", 64), Name: "mac", IP: "10.77.0.2"},
		{Pubkey: strings.Repeat("b", 64), Name: "phone", IP: "10.77.0.3"},
		{Pubkey: strings.Repeat("c", 64), Name: "friend", IP: "10.77.0.4", Reach: []string{"mac"}},
		{Pubkey: strings.Repeat("d", 64), Name: "kid", IP: "10.77.0.5", Reach: []string{"phone"}},
	}}
}

// 経路の範囲：IPv4、予約の範囲は断る。100.64/10 は経路としては使える（§22.1）。
func TestParseRouteCIDR(t *testing.T) {
	for _, ok := range []string{"100.64.0.0/10", "192.168.1.0/24", "192.168.1.5/24", "10.0.0.1/32"} {
		if _, err := parseRouteCIDR(ok); err != nil {
			t.Error(ok, err)
		}
	}
	if p, _ := parseRouteCIDR("192.168.1.5/24"); p.String() != "192.168.1.0/24" {
		t.Error("masked", p)
	}
	for _, bad := range []string{"0.0.0.0/0", "127.0.0.0/8", "198.18.0.0/16", "224.0.0.0/4", "fd00::/8", "x", "10.0.0.0"} {
		if _, err := parseRouteCIDR(bad); err == nil {
			t.Error("受け付けた", bad)
		}
	}
	if normDNSSuffix(".TS.net.") != "ts.net" || normDNSSuffix("a..b") != "" || normDNSSuffix("a b") != "" {
		t.Error("normDNSSuffix")
	}
}

// 名簿の検査：via が名簿にある、範囲が重ならない（ネットワーク、ほかの経路）、末尾がぶつからない。
func TestValidateRoutes(t *testing.T) {
	r := routeRoster()
	r.Routes = []Route{{Via: "mac", CIDRs: []string{"100.64.0.0/10"}, DNS: []string{"ts.net"}}}
	if err := r.validate(); err != nil {
		t.Fatal(err)
	}
	bad := []Route{
		{Via: "nobody", CIDRs: []string{"192.168.1.0/24"}},
		{Via: "mac", CIDRs: nil},
		{Via: "mac", CIDRs: []string{"10.77.5.0/24"}},
		{Via: "mac", CIDRs: []string{"192.168.1.0/24"}, DNS: []string{"x.mesh"}},
		{Via: "mac", CIDRs: []string{"192.168.1.0/24"}, DNS: []string{"TS.net"}},
		{Via: "mac", CIDRs: []string{"0.0.0.0/0"}},
	}
	for _, b := range bad {
		r.Routes = []Route{b}
		if err := r.validate(); err == nil {
			t.Error("受け付けた", b)
		}
	}
	r.Routes = []Route{{Via: "mac", CIDRs: []string{"100.64.0.0/10"}}, {Via: "phone", CIDRs: []string{"100.100.0.0/16"}}}
	if err := r.validate(); err == nil || !strings.Contains(err.Error(), "ほかの経路") {
		t.Error("重なる経路", err)
	}
	r.Routes = []Route{{Via: "mac", CIDRs: []string{"100.64.0.0/10"}}, {Via: "MAC", CIDRs: []string{"192.168.0.0/24"}}}
	if err := r.validate(); err == nil {
		t.Error("同じ via が2つ")
	}
	r.Routes = []Route{{Via: "mac", CIDRs: []string{"100.64.0.0/10"}, DNS: []string{"ts.net"}}, {Via: "phone", CIDRs: []string{"192.168.0.0/24"}, DNS: []string{"x.ts.net"}}}
	if err := r.validate(); err == nil {
		t.Error("ぶつかる末尾")
	}
}

// 使ってよい端末（§22.1）：users があればそこだけ、なければ reach が空の端末。via とつながれること。via 自身は使わない。
func TestRouteUser(t *testing.T) {
	r := routeRoster()
	rt := &Route{Via: "mac", CIDRs: []string{"100.64.0.0/10"}}
	want := map[string]bool{"mac": false, "phone": true, "friend": false, "kid": false}
	for name, w := range want {
		if got := r.routeUser(rt, r.byName(name)); got != w {
			t.Errorf("users なし %s: %v", name, got)
		}
	}
	rt.Users = []string{"Friend", "kid"}
	want = map[string]bool{"mac": false, "phone": false, "friend": true, "kid": false} // kid は reach で mac とつながれない
	for name, w := range want {
		if got := r.routeUser(rt, r.byName(name)); got != w {
			t.Errorf("users あり %s: %v", name, got)
		}
	}
	// phone を via にすると、friend（reach [mac]）は users にあっても使えない
	rt = &Route{Via: "phone", CIDRs: []string{"192.168.1.0/24"}, Users: []string{"friend", "mac"}}
	if r.routeUser(rt, r.byName("friend")) || !r.routeUser(rt, r.byName("mac")) {
		t.Error("via が phone のとき")
	}
}

// admin route add|rm：名前の検査、置き換え、users の reach の検査、remove で via の経路も消える、版。
func TestAdminRoute(t *testing.T) {
	top := t.TempDir()
	res, err := AdminCreate(top, "mac", "home", "10.77.0.0/16", "mesh")
	if err != nil {
		t.Fatal(err)
	}
	dir := NetDir(top, res.Roster.Network)
	phone, _ := NewPendingKey(t.TempDir())
	if _, err := AdminAdd(dir, phone, "phone", nil); err != nil {
		t.Fatal(err)
	}
	friend, _ := NewPendingKey(t.TempDir())
	if _, err := AdminAdd(dir, friend, "friend", []string{"phone"}); err != nil {
		t.Fatal(err)
	}
	v0 := mustRoster(t, dir).Version
	if _, err := AdminRun(dir, []string{"route", "add", "MAC", "100.64.0.0/10", "--dns", ".TS.net"}); err != nil {
		t.Fatal(err)
	}
	r := mustRoster(t, dir)
	if len(r.Routes) != 1 || r.Routes[0].Via != "mac" || r.Routes[0].CIDRs[0] != "100.64.0.0/10" || r.Routes[0].DNS[0] != "ts.net" || r.Version <= v0 {
		t.Fatal(r.Routes, r.Version)
	}
	// 置き換え
	if _, err := AdminRun(dir, []string{"route", "add", "mac", "100.64.0.0/10,192.168.1.0/24", "--users", "phone"}); err != nil {
		t.Fatal(err)
	}
	r = mustRoster(t, dir)
	if len(r.Routes) != 1 || len(r.Routes[0].CIDRs) != 2 || len(r.Routes[0].DNS) != 0 || r.Routes[0].Users[0] != "phone" {
		t.Fatal(r.Routes)
	}
	for _, args := range [][]string{
		{"route", "add", "nobody", "192.168.1.0/24"},
		{"route", "add", "mac", "10.77.1.0/24"},
		{"route", "add", "mac", "127.0.0.0/8"},
		{"route", "add", "mac", "192.168.1.0/24", "--users", "friend"}, // friend は mac とつながれない
		{"route", "add", "mac", "192.168.1.0/24", "--users", "mac"},
		{"route", "add", "mac", "192.168.1.0/24", "--users", "ghost"},
		{"route", "add", "mac", "192.168.1.0/24", "--dns", "x.mesh"},
		{"route", "add", "mac"},
		{"route", "rm", "phone"},
	} {
		if _, err := AdminRun(dir, args); err == nil {
			t.Error("受け付けた", args)
		}
	}
	if _, err := AdminRun(dir, []string{"route", "add", "phone", "172.16.0.0/12"}); err != nil {
		t.Fatal(err)
	}
	if _, err := AdminRun(dir, []string{"route", "rm", "mac"}); err != nil {
		t.Fatal(err)
	}
	if r = mustRoster(t, dir); len(r.Routes) != 1 || r.Routes[0].Via != "phone" {
		t.Fatal(r.Routes)
	}
	// 端末を外すと、その端末を通す経路も消える
	if _, err := AdminRemove(dir, "phone"); err != nil {
		t.Fatal(err)
	}
	if r = mustRoster(t, dir); len(r.Routes) != 0 {
		t.Fatal(r.Routes)
	}
}

func mustRoster(t *testing.T, dir string) *Roster {
	t.Helper()
	r, err := loadAdminRoster(dir)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// OS の経路表の読み方と、ぶつかりの検査（Tailscale の 100.64/10 がある Mac では入れない）。
func TestOSRoutes(t *testing.T) {
	bsd := `Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.1.1        UGScg                 en0
10.77              link#20            UCS                 utun5
100.64/10          link#18            UCS                 utun3
100.100.100.100/32 link#18            UCS                 utun3
127                127.0.0.1          UCS                   lo0
127.0.0.1          127.0.0.1          UH                    lo0
192.168.1          link#11            UCS                   en0
`
	rs := parseNetstatRoutes(bsd)
	got := map[string]string{}
	for _, r := range rs {
		got[r.Prefix.String()] = r.Iface
	}
	for p, ifn := range map[string]string{"0.0.0.0/0": "en0", "10.77.0.0/16": "utun5", "100.64.0.0/10": "utun3", "100.100.100.100/32": "utun3", "192.168.1.0/24": "en0", "127.0.0.1/32": "lo0"} {
		if got[p] != ifn {
			t.Error(p, got[p])
		}
	}
	ours := func(s string) bool { return s == "utun5" }
	if o, ok := osRouteClash(netip.MustParsePrefix("100.64.0.0/10"), rs, ours); !ok || o.Iface != "utun3" {
		t.Error("Tailscale の経路を見つけない", o)
	}
	if _, ok := osRouteClash(netip.MustParsePrefix("172.16.0.0/12"), rs, ours); ok {
		t.Error("既定の経路をぶつかりにした")
	}
	if _, ok := osRouteClash(netip.MustParsePrefix("10.77.0.0/16"), rs, ours); ok {
		t.Error("自分の utun をぶつかりにした")
	}
	if _, ok := osRouteClash(netip.MustParsePrefix("192.168.0.0/16"), rs, ours); !ok {
		t.Error("中の細かい LAN の経路")
	}
	lin := parseIPRoutes("default via 192.168.1.1 dev eth0\n100.64.0.0/10 dev tailscale0 table 52\nlocal 10.0.0.5 dev eth0 table local\n192.168.1.0/24 dev eth0 proto kernel\n")
	if len(lin) != 3 || lin[1].Prefix.String() != "100.64.0.0/10" || lin[1].Iface != "tailscale0" {
		t.Error(lin)
	}
}

// 使う側の経路の決め方（computeRoutes）：users・reach、opt-out、ぶつかり、OS の経路、範囲を入れないと名前も使わない、AllowedIPs。
func TestComputeRoutesClient(t *testing.T) {
	r := routeRoster()
	r.Routes = []Route{{Via: "mac", CIDRs: []string{"100.64.0.0/10", "192.168.50.0/24"}, DNS: []string{"ts.net"}}}
	mk := func(name string) *Mesh {
		m := newMesh(&State{Dir: t.TempDir(), Pub: r.byName(name).Pubkey, Cfg: Config{Mode: "userspace"}})
		m.logFn = func(string) {}
		m.applyRoster(r, nil)
		return m
	}
	phone := mk("phone")
	if got := phone.activeRoutePrefixes(); len(got) != 2 {
		t.Fatal(got)
	}
	if via, ok := phone.routeDNSFor("Host.Tail-x.TS.NET."); !ok || via.String() != "10.77.0.2" {
		t.Fatal("名前の via", via, ok)
	}
	phone.mu.Lock()
	ps := phone.routePrefixesLocked(strings.Repeat("a", 64))
	phone.mu.Unlock()
	if len(ps) != 2 {
		t.Fatal("AllowedIPs", ps)
	}
	if friend := mk("friend"); len(friend.activeRoutePrefixes()) != 0 {
		t.Fatal("reach の絞られた friend が入れた")
	}
	mac := mk("mac")
	if len(mac.activeRoutePrefixes()) != 0 {
		t.Fatal("via が入れた")
	}
	vt := mac.viaRoutes.Load()
	if !vt.allowsFlow(netip.MustParseAddr("10.77.0.3"), netip.MustParseAddr("100.100.1.2")) ||
		vt.allowsFlow(netip.MustParseAddr("10.77.0.4"), netip.MustParseAddr("100.100.1.2")) ||
		vt.allowsFlow(netip.MustParseAddr("10.77.0.3"), netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("allowsFlow")
	}

	// ぶつかり（Node の routeFilter）：100.64/10 だけ入れず、名前は残る
	phone.routeFilter = func(p netip.Prefix) string {
		if p.String() == "192.168.50.0/24" {
			return "LAN と重なります"
		}
		return ""
	}
	phone.mu.Lock()
	phone.clientRoutes = nil
	phone.mu.Unlock()
	phone.computeRoutes()
	if got := phone.activeRoutePrefixes(); len(got) != 1 || got[0].String() != "100.64.0.0/10" {
		t.Fatal(got)
	}
	// tun で、OS に Tailscale の経路がある：100.64/10 も入れない → 範囲がないので名前も使わない
	old := osRoutesV4
	osRoutesV4 = func() []osRoute {
		return []osRoute{{Prefix: netip.MustParsePrefix("100.64.0.0/10"), Iface: "utun3"}}
	}
	defer func() { osRoutesV4 = old }()
	phone.st.Cfg.Mode = "tun"
	phone.tunName = "utun9"
	phone.computeRoutes()
	if len(phone.activeRoutePrefixes()) != 0 {
		t.Fatal("Tailscale の経路があるのに入れた")
	}
	if _, ok := phone.routeDNSFor("x.ts.net"); ok {
		t.Fatal("範囲を入れていないのに名前を使った")
	}
	s := phone.snapshot()
	if len(s.Routes) != 1 || len(s.Routes[0].Skipped) != 2 || !strings.Contains(strings.Join(s.Routes[0].Skipped, ";"), "utun3") {
		t.Fatal("状態", s.Routes)
	}
	// opt-out
	phone.st.Cfg.Mode = "userspace"
	phone.routeFilter = nil
	phone.st.Cfg.NoRoutes = true
	phone.computeRoutes()
	if len(phone.activeRoutePrefixes()) != 0 {
		t.Fatal("opt-out")
	}
	// via 側の名前：使えない端末には答えない、末尾の外は REFUSED、AAAA は空
	mac.routeResolve = func(ctx context.Context, name string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("100.101.102.103")}, nil
	}
	q := new(dns.Msg)
	q.SetQuestion("host.tail-x.ts.net.", dns.TypeA)
	if resp := mac.viaDNSAnswer(netip.MustParseAddr("10.77.0.4"), q); resp != nil {
		t.Fatal("friend に答えた")
	}
	resp := mac.viaDNSAnswer(netip.MustParseAddr("10.77.0.3"), q)
	if resp == nil || len(resp.Answer) != 1 || !resp.Answer[0].(*dns.A).A.Equal(net.ParseIP("100.101.102.103")) {
		t.Fatal(resp)
	}
	q.SetQuestion("example.com.", dns.TypeA)
	if resp := mac.viaDNSAnswer(netip.MustParseAddr("10.77.0.3"), q); resp.Rcode != dns.RcodeRefused {
		t.Fatal("末尾の外", resp.Rcode)
	}
	q.SetQuestion("host.ts.net.", dns.TypeAAAA)
	if resp := mac.viaDNSAnswer(netip.MustParseAddr("10.77.0.3"), q); resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 0 {
		t.Fatal("AAAA", resp)
	}
}

// Node の経路のぶつかり：ネットワークの範囲、198.18/15、LAN。携帯の回線の CGNAT のアドレスは LAN ではない（iOS は /32、Android は /30 など）。
func TestNodeRouteConflict(t *testing.T) {
	top := t.TempDir()
	Init(top)
	res, err := AdminCreate(top, "mac", "home", "10.77.0.0/16", "mesh")
	if err != nil {
		t.Fatal(err)
	}
	n := &Node{top: top, nets: map[string]*netRun{}}
	old := lanCheck
	lanCheck = func([]netip.Prefix) []lanIface {
		return []lanIface{{Name: "en0", Prefix: netip.MustParsePrefix("192.168.1.20/24")}, {Name: "pdp_ip0", Prefix: netip.MustParsePrefix("100.80.1.2/32")},
			{Name: "rmnet_data0", Prefix: netip.MustParsePrefix("100.81.7.9/30")}} // Android の携帯の回線（§27）
	}
	defer func() { lanCheck = old }()
	for p, want := range map[string]string{"10.77.3.0/24": "home", "198.18.0.0/16": "予約", "192.168.0.0/16": "en0", "100.64.0.0/10": ""} {
		got := n.routeConflict(res.Roster.Network, netip.MustParsePrefix(p))
		if want == "" && got != "" || want != "" && !strings.Contains(got, want) {
			t.Error(p, got)
		}
	}
}

// packetflow（iOS）：振り分け役が経路の範囲をそのネットワークへ渡す。経路の名前は別に答える。PacketTun.Exchange。
func TestRouterRoutesAndExchange(t *testing.T) {
	ta := NewPacketTun(1280)
	defer ta.Close()
	slowAsked := make(chan string, 1)
	rt := NewRouter(TunnelDNSIP, func(req *dns.Msg) *dns.Msg {
		r := new(dns.Msg)
		r.SetReply(req)
		return r
	})
	rt.slowDNS = func(pkt []byte) bool {
		n := dnsQuestionName(pkt)
		if strings.HasSuffix(n, ".ts.net") {
			slowAsked <- n
			return true
		}
		return false
	}
	out := make(chan []byte, 4)
	rt.SetWriter(func(b []byte) { out <- append([]byte(nil), b...) })
	rt.Add("A", netip.MustParsePrefix("10.77.0.0/16"), netip.MustParseAddr("10.77.0.2"), ta)
	me := [4]byte{10, 77, 0, 2}
	if err := rt.Inject(udp4Packet(me, [4]byte{100, 100, 1, 2}, 1, 2, []byte("x"))); err == nil {
		t.Fatal("経路の前に渡した")
	}
	rt.SetRoutes("A", []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")})
	if err := rt.Inject(udp4Packet(me, [4]byte{100, 100, 1, 2}, 1, 2, []byte("x"))); err != nil || len(ta.in) != 1 {
		t.Fatal("経路の範囲を渡さない", err)
	}
	<-ta.in
	q := new(dns.Msg)
	q.SetQuestion("host.tail-x.ts.net.", dns.TypeA)
	body, _ := q.Pack()
	if err := rt.Inject(udp4Packet(me, TunnelDNSIP.As4(), 5000, 53, body)); err != nil {
		t.Fatal(err)
	}
	if n := <-slowAsked; n != "host.tail-x.ts.net" {
		t.Fatal(n)
	}
	if b := <-out; binary.BigEndian.Uint16(b[22:24]) != 5000 {
		t.Fatal("答えの宛先のポート")
	}

	// Exchange：WireGuard へ入れた問い合わせの答えを、OS へ渡さずに受け取る
	via := netip.MustParseAddr("10.77.0.9")
	done := make(chan []byte, 1)
	go func() {
		b, err := ta.Exchange(context.Background(), netip.MustParseAddr("10.77.0.2"), via, []byte("question"))
		if err != nil {
			t.Error(err)
		}
		done <- b
	}()
	sent := <-ta.in
	sport := binary.BigEndian.Uint16(sent[20:22])
	if [4]byte(sent[16:20]) != via.As4() || binary.BigEndian.Uint16(sent[22:24]) != 53 {
		t.Fatal("問い合わせのパケット")
	}
	reply := udp4Packet(via.As4(), me, 53, sport, []byte("answer"))
	ta.Write([][]byte{reply}, 0)
	if b := <-done; string(b) != "answer" {
		t.Fatal(string(b))
	}
	if len(out) != 0 {
		t.Fatal("答えを OS へ渡した")
	}
}
