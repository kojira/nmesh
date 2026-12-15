package core

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// exitRoster：mac が出口。phone（reach 全員）は使える。friend（reach [phone]）は mac とつながれないので使えない。
func exitRoster() *Roster {
	return &Roster{CIDR: "10.77.0.0/16", Domain: "mesh", Version: 1, Members: []Member{
		{Pubkey: strings.Repeat("a", 64), Name: "mac", IP: "10.77.0.2", Exit: true},
		{Pubkey: strings.Repeat("b", 64), Name: "phone", IP: "10.77.0.3"},
		{Pubkey: strings.Repeat("c", 64), Name: "friend", IP: "10.77.0.4", Reach: []string{"phone"}},
		{Pubkey: strings.Repeat("d", 64), Name: "srv", IP: "10.77.0.5"},
	}}
}

// TestExitUser：出口を使えるのは、出口の端末自身でなく、reach（§20）で出口とつながれるメンバー。exit が付いていなければ誰も使えない。
func TestExitUser(t *testing.T) {
	r := exitRoster()
	mac, phone, friend := r.byName("mac"), r.byName("phone"), r.byName("friend")
	if !exitUser(mac, phone) || exitUser(mac, mac) || exitUser(mac, friend) || exitUser(phone, mac) {
		t.Fatal("exitUser")
	}
	mac.Exit = false
	if exitUser(mac, phone) {
		t.Fatal("exit のない端末を出口にした")
	}
}

// TestExitDstAllowed：出口はインターネットと LAN へつなぐ。ループバック、リンクローカル、198.18/15、マルチキャスト、IPv6 は断る。
func TestExitDstAllowed(t *testing.T) {
	for _, ok := range []string{"1.1.1.1", "93.184.216.34", "192.168.1.10", "10.0.0.1", "100.100.1.1"} {
		if !exitDstAllowed(netip.MustParseAddr(ok)) {
			t.Error("断った", ok)
		}
	}
	for _, bad := range []string{"127.0.0.1", "0.0.0.0", "169.254.169.254", "198.18.0.53", "224.0.0.251", "255.255.255.255", "2001:db8::1"} {
		if exitDstAllowed(netip.MustParseAddr(bad)) {
			t.Error("通した", bad)
		}
	}
}

// TestExitViaTable：出口の端末の viaTable。使える端末からの外の宛先だけ通す。メッシュの範囲、ループバック、
// 使えない端末、ほかの経路の範囲（経路の users の決まりが勝つ）は通さない。iOS（packetflow）は出口にならない。
func TestExitViaTable(t *testing.T) {
	r := exitRoster()
	r.Routes = []Route{{Via: "mac", CIDRs: []string{"100.64.0.0/10"}, Users: []string{"srv"}}}
	m := &Mesh{st: &State{Cfg: Config{Mode: "userspace"}}, roster: r, me: r.byName("mac")}
	m.computeRoutes()
	vt := m.viaRoutes.Load()
	phone, friend, srv := netip.MustParseAddr("10.77.0.3"), netip.MustParseAddr("10.77.0.4"), netip.MustParseAddr("10.77.0.5")
	out := netip.MustParseAddr("93.184.216.34")
	if !vt.active() || !vt.claims(out, false) || vt.claims(netip.MustParseAddr("10.77.0.3"), false) {
		t.Fatal("claims")
	}
	cases := []struct {
		src, dst netip.Addr
		want     bool
	}{
		{phone, out, true},
		{phone, netip.MustParseAddr("192.168.1.1"), true},
		{friend, out, false},                               // reach で出口とつながれない
		{phone, netip.MustParseAddr("10.77.0.5"), false},   // メッシュの範囲
		{phone, netip.MustParseAddr("127.0.0.1"), false},   // ループバック
		{phone, netip.MustParseAddr("169.254.1.1"), false}, // リンクローカル
		{phone, netip.MustParseAddr("100.64.0.1"), false},  // 経路の範囲：users にない
		{srv, netip.MustParseAddr("100.64.0.1"), true},     // 経路の users
		{netip.MustParseAddr("10.77.0.99"), out, false},    // 名簿にない
	}
	for _, c := range cases {
		if got := vt.allowsFlow(c.src, c.dst); got != c.want {
			t.Errorf("allowsFlow(%s→%s) = %v", c.src, c.dst, got)
		}
	}
	m.roster.byName("mac").Exit = false
	m.computeRoutes()
	if vt := m.viaRoutes.Load(); vt.allowsFlow(phone, out) {
		t.Fatal("exit を外しても通した")
	}
	m.roster.byName("mac").Exit = true
	m.st.Cfg.Mode = "packetflow"
	m.computeRoutes()
	if vt := m.viaRoutes.Load(); vt.allowsFlow(phone, out) {
		t.Fatal("iOS が出口になった")
	}
}

// TestComputeExit：使う側の出口は、この端末の設定（config.json の exit）で決まる。使える出口の一覧、
// 使えない理由（exit がない、reach、tun モード）、WireGuard の AllowedIPs と reachTun の受け入れ。
func TestComputeExit(t *testing.T) {
	r := exitRoster()
	phone := &Mesh{st: &State{Cfg: Config{Mode: "packetflow"}}, roster: r, me: r.byName("phone"), peers: map[string]*peer{}}
	var hooked []bool
	phone.onExit = func(on bool) { hooked = append(hooked, on) }
	phone.computeRoutes()
	if len(phone.exitOffers) != 1 || phone.exitOffers[0] != "mac" || phone.exitActive() || phone.exitStatus != nil {
		t.Fatal("出口を選ぶ前", phone.exitOffers, phone.exitStatus)
	}
	phone.st.Cfg.Exit = "MAC"
	phone.computeRoutes()
	if !phone.exitActive() || phone.clientExit.name != "mac" || phone.exitStatus.Problem != "" || len(hooked) != 1 || !hooked[0] {
		t.Fatal("出口を使う", phone.exitStatus, hooked)
	}
	rt := &reachTun{exit: &phone.exitOn}
	if !rt.fromExit(netip.MustParseAddr("93.184.216.34")) || rt.fromExit(netip.MustParseAddr("10.77.0.9")) || rt.fromExit(netip.MustParseAddr("2001:db8::1")) {
		t.Fatal("reachTun の出口からの送り元")
	}
	s := phone.exitSnapshotLocked(time.Now())
	if s == nil || !s.Active || s.Connected {
		t.Fatal("状態", s)
	}
	// 管理者が exit を外すと、止めずにやめる
	r.byName("mac").Exit = false
	phone.computeRoutes()
	if phone.exitActive() || phone.exitStatus.Problem == "" || len(hooked) != 2 || hooked[1] || rt.fromExit(netip.MustParseAddr("93.184.216.34")) {
		t.Fatal("exit を外した", phone.exitStatus, hooked)
	}
	// reach で出口とつながれない端末は使えない
	r.byName("mac").Exit = true
	friend := &Mesh{st: &State{Cfg: Config{Mode: "userspace", Exit: "mac"}}, roster: r, me: r.byName("friend"), peers: map[string]*peer{}}
	friend.computeRoutes()
	if friend.exitActive() || len(friend.exitOffers) != 0 || !strings.Contains(friend.exitStatus.Problem, "reach") {
		t.Fatal("friend", friend.exitStatus)
	}
	// tun モードでは使わない
	tunM := &Mesh{st: &State{Cfg: Config{Mode: "tun", Exit: "mac"}}, roster: r, me: r.byName("srv"), peers: map[string]*peer{}}
	tunM.computeRoutes()
	if tunM.exitActive() || tunM.exitStatus.Problem != errExitTun.Error() {
		t.Fatal("tun", tunM.exitStatus)
	}
}

// TestRouterExit：iOS の振り分け役は、出口を使うネットワークへ、どの範囲にも入らない IPv4 を渡す。IPv6 は捨てる。
func TestRouterExit(t *testing.T) {
	r := NewRouter(TunnelDNSIP, func(q *dns.Msg) *dns.Msg { m := new(dns.Msg); m.SetReply(q); return m })
	a := NewPacketTun(1280)
	r.Add("a", netip.MustParsePrefix("10.77.0.0/16"), netip.MustParseAddr("10.77.0.3"), a)
	out := ipv4Packet([4]byte{10, 77, 0, 3}, [4]byte{93, 184, 216, 34}, 17, make([]byte, 8))
	if err := r.Inject(out); err != errNoRoute {
		t.Fatal("出口なしで外へ渡した", err)
	}
	r.SetExit("a", true)
	if err := r.Inject(out); err != nil {
		t.Fatal("出口へ渡さない", err)
	}
	v6 := make([]byte, 48)
	v6[0] = 0x60
	copy(v6[24:40], netip.MustParseAddr("2001:db8::1").AsSlice())
	d := r.Dropped()
	if err := r.Inject(v6); err != errNoRoute || r.Dropped() != d+1 {
		t.Fatal("IPv6 を渡した", err)
	}
	r.SetExit("b", false) // ほかのネットワークのオフは、今の出口を変えない
	if err := r.Inject(out); err != nil {
		t.Fatal("出口が外れた", err)
	}
	r.Remove("a")
	r.mu.Lock()
	ex := r.exit
	r.mu.Unlock()
	if ex != "" {
		t.Fatal("外したネットワークを出口に残した")
	}
}

// TestExitDNSNoAAAA：出口を通す名前の答えは IPv4 だけ（AAAA は空、ほかの答えの AAAA も除く）。
func TestExitDNSNoAAAA(t *testing.T) {
	m := &Mesh{}
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeAAAA)
	if resp := m.exitDNS(q); resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 0 {
		t.Fatal("AAAA", resp)
	}
}

// TestSetExit：exit use は、名簿で使える出口だけを、この端末の config.json に書く（ほかのネットワークは消す）。tun は断る。off は全部消す。
func TestSetExit(t *testing.T) {
	top := t.TempDir()
	Init(top)
	res, err := AdminCreate(top, "mac", "home", "10.77.0.0/16", "mesh")
	if err != nil {
		t.Fatal(err)
	}
	dir := NetDir(top, res.Roster.Network)
	if err := SetExit(top, "", "mac", "userspace"); err == nil {
		t.Fatal("自分を出口にした")
	}
	if _, err := AdminRun(dir, []string{"exit", "mac", "on"}); err != nil {
		t.Fatal(err)
	}
	if err := SetExit(top, "", "nobody", "userspace"); err == nil {
		t.Fatal("名簿にない出口")
	}
	if err := SetExit(top, "", "mac", "tun"); err != errExitTun {
		t.Fatal("tun", err)
	}
	if err := SetExit(top, "", "", "userspace"); err != nil || exitChoice(dir) != "" {
		t.Fatal("off", err)
	}
}

// TestAdminExit：admin exit on|off は名簿の exit を変え、版を上げ、鍵の世代は変えない。名簿にない名前は断る。
func TestAdminExit(t *testing.T) {
	top := t.TempDir()
	Init(top)
	res, err := AdminCreate(top, "mac", "home", "10.77.0.0/16", "mesh")
	if err != nil {
		t.Fatal(err)
	}
	dir := NetDir(top, res.Roster.Network)
	v0, g0 := res.Roster.Version, res.Gen
	time.Sleep(2 * time.Millisecond)
	r, err := AdminRun(dir, []string{"exit", "mac", "on"})
	if err != nil || !r.Roster.byName("mac").Exit || r.Roster.Version <= v0 || r.Gen != g0 {
		t.Fatal("exit on", err, r)
	}
	if r, err = AdminRun(dir, []string{"exit", "MAC", "off"}); err != nil || r.Roster.byName("mac").Exit {
		t.Fatal("exit off", err)
	}
	if _, err := AdminRun(dir, []string{"exit", "nobody", "on"}); err == nil {
		t.Fatal("名簿にない名前を受けた")
	}
	if _, err := AdminRun(dir, []string{"exit", "mac", "maybe"}); err == nil {
		t.Fatal("on|off 以外を受けた")
	}
}
