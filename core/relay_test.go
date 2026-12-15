package core

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func relayRoster() map[netip.Addr]Member {
	ms := []Member{
		{Pubkey: "pub-a", Name: "a", IP: "10.77.0.2"},
		{Pubkey: "pub-b", Name: "b", IP: "10.77.0.3"},
		{Pubkey: "pub-server", Name: "server", IP: "10.77.0.4", Relay: true},
		{Pubkey: "pub-mac", Name: "Mac", IP: "10.77.0.5", Relay: true},
		{Pubkey: "pub-friend", Name: "friend", IP: "10.77.0.6", Reach: []string{"server"}},
		{Pubkey: "pub-off", Name: "off", IP: "10.77.0.7"},
	}
	out := map[netip.Addr]Member{}
	for _, m := range ms {
		out[netip.MustParseAddr(m.IP)] = m
	}
	return out
}

func memberNamed(r map[netip.Addr]Member, name string) *Member {
	for _, m := range r {
		if m.Name == name {
			return &m
		}
	}
	return nil
}

// TestPickRelay：中継役は、名簿で relay、自分と直接つながる、宛先と直接つながると知らせてきた、reach が両方を許す、のうち名前の順で最初。
func TestPickRelay(t *testing.T) {
	r := relayRoster()
	a, b := memberNamed(r, "a"), memberNamed(r, "b")
	server, mac, off := netip.MustParseAddr("10.77.0.4"), netip.MustParseAddr("10.77.0.5"), netip.MustParseAddr("10.77.0.7")
	both := []relayCand{{name: "server", ip: server, live: true, reaches: true}, {name: "Mac", ip: mac, live: true, reaches: true}}
	if c, ok := pickRelay(a, b, both, r); !ok || c.name != "Mac" {
		t.Fatal("名前の順（大文字小文字を区別しない）で Mac を選ぶはず", c, ok)
	}
	// 順番を変えても同じ
	if c, _ := pickRelay(a, b, []relayCand{both[1], both[0]}, r); c.name != "Mac" {
		t.Fatal("順番で揺れた", c)
	}
	// Mac が自分とつながっていない、または宛先へ届かない：server
	if c, _ := pickRelay(a, b, []relayCand{{name: "server", ip: server, live: true, reaches: true}, {name: "Mac", ip: mac, live: false, reaches: true}}, r); c.name != "server" {
		t.Fatal("つながっていない Mac を選んだ", c)
	}
	if c, _ := pickRelay(a, b, []relayCand{{name: "server", ip: server, live: true, reaches: true}, {name: "Mac", ip: mac, live: true, reaches: false}}, r); c.name != "server" {
		t.Fatal("宛先へ届かない Mac を選んだ", c)
	}
	// 名簿で relay でない端末は選ばない
	if _, ok := pickRelay(a, b, []relayCand{{name: "off", ip: off, live: true, reaches: true}}, r); ok {
		t.Fatal("relay でない端末を選んだ")
	}
	// 宛先そのもの・自分は中継役にしない
	if _, ok := pickRelay(memberNamed(r, "Mac"), memberNamed(r, "server"), both, r); ok {
		t.Fatal("宛先か自分を中継役にした")
	}
	// reach：friend（[server]）と a はつながってよくない。friend→server は良いが Mac は friend を通さない
	friend := memberNamed(r, "friend")
	if _, ok := pickRelay(friend, a, both, r); ok {
		t.Fatal("reach が許さない2台を中継した")
	}
	// なければ false
	if _, ok := pickRelay(a, b, nil, r); ok {
		t.Fatal("中継役がないのに選んだ")
	}
}

func relayPlanFor(self string, forward bool, live ...string) *relayPlan {
	r := relayRoster()
	p := &relayPlan{self: netip.MustParseAddr(self), members: r, forward: forward, live: map[netip.Addr]bool{},
		via: map[netip.Addr]netip.Addr{}, viaName: map[netip.Addr]string{}}
	p.me = r[p.self]
	for _, l := range live {
		p.live[netip.MustParseAddr(l)] = true
	}
	return p
}

// TestRelayForwardOK：中継役は、メンバーどうしで reach が許し、自分が宛先と直接つながるときだけ送り直す。
func TestRelayForwardOK(t *testing.T) {
	ip := netip.MustParseAddr
	server := relayPlanFor("10.77.0.4", true, "10.77.0.2", "10.77.0.3", "10.77.0.6")
	if !server.forwardOK(ip("10.77.0.2"), ip("10.77.0.2"), ip("10.77.0.3")) {
		t.Fatal("a→b を送り直さない")
	}
	cases := []struct {
		name            string
		outer, src, dst string
	}{
		{"外側と内側の送り元が違う（なりすまし）", "10.77.0.2", "10.77.0.3", "10.77.0.6"},
		{"名簿にない送り元", "10.77.0.99", "10.77.0.99", "10.77.0.3"},
		{"名簿にない宛先", "10.77.0.2", "10.77.0.2", "10.77.0.99"},
		{"reach が許さない（friend→a）", "10.77.0.6", "10.77.0.6", "10.77.0.2"},
		{"自分宛て（ループ）", "10.77.0.2", "10.77.0.2", "10.77.0.4"},
		{"つながっていない宛先", "10.77.0.2", "10.77.0.2", "10.77.0.7"},
	}
	for _, c := range cases {
		if server.forwardOK(ip(c.outer), ip(c.src), ip(c.dst)) {
			t.Fatal("送り直した:", c.name)
		}
	}
	// 名簿で relay でない、または iOS（forward false）なら送り直さない
	if relayPlanFor("10.77.0.4", false, "10.77.0.2", "10.77.0.3").forwardOK(ip("10.77.0.2"), ip("10.77.0.2"), ip("10.77.0.3")) {
		t.Fatal("forward でないのに送り直した")
	}
	// 受け取る側：中継役からの、自分宛ての、reach が許す相手のものだけ
	b := relayPlanFor("10.77.0.3", false)
	if !b.acceptOK(ip("10.77.0.4"), ip("10.77.0.2"), ip("10.77.0.3")) {
		t.Fatal("中継役からの a のパケットを受けない")
	}
	if b.acceptOK(ip("10.77.0.7"), ip("10.77.0.2"), ip("10.77.0.3")) {
		t.Fatal("relay でない端末から受けた")
	}
	if b.acceptOK(ip("10.77.0.4"), ip("10.77.0.6"), ip("10.77.0.3")) {
		t.Fatal("reach が許さない friend から受けた")
	}
}

// TestRelayTunWrapAndUnwrap：中継する宛先は包み、中継役は書き換えて送り直し、受け手は外して渡す。中継の中継はしない。
func TestRelayTunWrapAndUnwrap(t *testing.T) {
	const off = 16
	pkt := func(src, dst string, proto byte, body []byte) []byte {
		p := ipv4Packet(netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4(), proto, body)
		b := make([]byte, 2048)
		copy(b[off:], p)
		return b[:off+len(p)]
	}
	// a：b へは server を通す
	am := &Mesh{}
	ap := relayPlanFor("10.77.0.2", false, "10.77.0.4")
	ap.via[netip.MustParseAddr("10.77.0.3")] = netip.MustParseAddr("10.77.0.4")
	am.relayPlan.Store(ap)
	src := &relayQueueTun{}
	src.q = append(src.q, pkt("10.77.0.2", "10.77.0.3", 17, []byte("hello")), pkt("10.77.0.2", "10.77.0.4", 17, []byte("direct")))
	at := newRelayTun(am, src, false)
	bufs := [][]byte{make([]byte, 2048), make([]byte, 2048)}
	sizes := make([]int, 2)
	n, _ := at.Read(bufs, sizes, off)
	if n != 2 {
		t.Fatal("読めた数", n)
	}
	wrapped := bufs[0][off : off+sizes[0]]
	if wrapped[9] != ipProtoIPIP || netip.AddrFrom4([4]byte(wrapped[16:20])).String() != "10.77.0.4" || int(binary.BigEndian.Uint16(wrapped[2:4])) != len(wrapped) {
		t.Fatal("b 宛てを server へ包んでいない")
	}
	if bufs[1][off+9] != 17 {
		t.Fatal("直接の宛先まで包んだ")
	}

	// server（中継役）：書き換えて送り直す
	zm := &Mesh{}
	zm.relayPlan.Store(relayPlanFor("10.77.0.4", true, "10.77.0.2", "10.77.0.3"))
	var sent [][]byte
	zm.relayOut = func(p []byte) { sent = append(sent, p) }
	rec := &recordTun{}
	zt := newRelayTun(zm, rec, false)
	in := append(make([]byte, off), wrapped...)
	zt.Write([][]byte{in}, off)
	if len(rec.got) != 0 || len(sent) != 1 {
		t.Fatal("中継役が OS へ渡したか、送り直していない", len(rec.got), len(sent))
	}
	fwd := sent[0]
	if netip.AddrFrom4([4]byte(fwd[12:16])).String() != "10.77.0.4" || netip.AddrFrom4([4]byte(fwd[16:20])).String() != "10.77.0.3" {
		t.Fatal("外側の書き換え", fwd[12:20])
	}
	// 中継の中継（内側がまた IP-in-IP）は送り直さない
	nested := ipv4Packet(netip.MustParseAddr("10.77.0.2").As4(), netip.MustParseAddr("10.77.0.4").As4(), ipProtoIPIP, ipv4Packet(netip.MustParseAddr("10.77.0.2").As4(), netip.MustParseAddr("10.77.0.3").As4(), ipProtoIPIP, []byte("x")))
	zt.Write([][]byte{append(make([]byte, off), nested...)}, off)
	if len(sent) != 1 {
		t.Fatal("中継の中継をした")
	}

	// b：外して渡す
	bm := &Mesh{}
	bm.relayPlan.Store(relayPlanFor("10.77.0.3", false, "10.77.0.4"))
	brec := &recordTun{}
	bt := newRelayTun(bm, brec, false)
	bt.Write([][]byte{append(make([]byte, off), fwd...), pkt("10.77.0.4", "10.77.0.3", 17, []byte("plain"))}, off)
	if len(brec.got) != 2 {
		t.Fatal("受け取った数", len(brec.got))
	}
	got := brec.got[0][off:]
	if got[9] != 17 || netip.AddrFrom4([4]byte(got[12:16])).String() != "10.77.0.2" || !strings.HasSuffix(string(got), "hello") {
		t.Fatal("外した中身が違う")
	}
	// 名簿に中継役がいない（plan なし）：プロトコル 4 は捨てる
	bm.relayPlan.Store(nil)
	brec.got = nil
	bt.Write([][]byte{append(make([]byte, off), fwd...)}, off)
	if len(brec.got) != 0 {
		t.Fatal("中継のない名簿で IP-in-IP を渡した")
	}
	// packetflow：アプリから来たプロトコル 4 は WireGuard へ渡さない
	pf := newRelayTun(am, &relayQueueTun{q: [][]byte{pkt("10.77.0.2", "10.77.0.4", ipProtoIPIP, []byte("x")), pkt("10.77.0.2", "10.77.0.4", 17, []byte("y"))}}, true)
	if n, _ := pf.Read(bufs, sizes, off); n != 1 || bufs[0][off+9] != 17 {
		t.Fatal("アプリからの IP-in-IP を通した", n)
	}
}

// relayQueueTun は Read で q を順に返す。
type relayQueueTun struct {
	recordTun
	q [][]byte
}

func (t *relayQueueTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n := 0
	for n < len(bufs) && len(t.q) > 0 {
		p := t.q[0][offset:]
		t.q = t.q[1:]
		sizes[n] = copy(bufs[n][offset:], p)
		n++
	}
	return n, nil
}

// TestRelayPlanFallbackAndSwitchBack：直接つながらない相手は、パンチの期限と猶予が過ぎてから中継へ。
// 直接つながると直接へ戻る。名簿に中継役がいなければ何もしない。
func TestRelayPlanFallbackAndSwitchBack(t *testing.T) {
	old := relayGrace.Load()
	relayGrace.Store(int64(time.Second))
	defer relayGrace.Store(old)
	r := relayRoster()
	roster := &Roster{CIDR: "10.77.0.0/16", Domain: "mesh", Version: 1}
	for _, m := range r {
		if m.Name == "a" || m.Name == "b" || m.Name == "server" {
			roster.Members = append(roster.Members, m)
		}
	}
	m := newMesh(&State{Dir: t.TempDir(), Pub: "pub-a", Cfg: Config{Mode: "userspace"}})
	m.logFn = func(string) {}
	m.applyRoster(roster, nil)
	now := time.Now()
	start := now.Add(-time.Minute)
	m.mu.Lock()
	z, b := m.peers["pub-server"], m.peers["pub-b"]
	z.handshake, z.rxAt = now, now // server とは直接つながっている
	b.punchUntil = now.Add(10 * time.Second)
	m.relayHellos = map[netip.Addr]*relayHello{z.ip: {reach: map[netip.Addr]bool{b.ip: true}, at: now}}
	m.mu.Unlock()

	m.updateRelayPlan(now, start)
	if _, ok := m.relayPlan.Load().viaOf(b.ip); ok {
		t.Fatal("パンチの最中に中継へ切り替えた")
	}
	m.updateRelayPlan(now.Add(11*time.Second), start)
	if n, ok := m.relayPlan.Load().viaOf(b.ip); !ok || n != "server" {
		t.Fatal("パンチの期限のあとも中継しない")
	}
	s := m.snapshot()
	for _, p := range s.Peers {
		if p.Name == "b" && (p.StateCode != "relayed" || p.Via != "server") {
			t.Fatal("状態", p.StateCode, p.Via)
		}
	}
	// パンチが続いても（期限が延びても）、中継は続ける
	m.mu.Lock()
	b.punchUntil = now.Add(time.Minute)
	m.mu.Unlock()
	m.updateRelayPlan(now.Add(12*time.Second), start)
	if _, ok := m.relayPlan.Load().viaOf(b.ip); !ok {
		t.Fatal("パンチの間に中継をやめた")
	}
	// 直接つながった：直接へ戻る
	t2 := now.Add(13 * time.Second)
	m.mu.Lock()
	b.handshake, b.rxAt = t2, t2
	m.relayHellos[z.ip].at = t2
	z.handshake, z.rxAt = t2, t2
	m.mu.Unlock()
	m.updateRelayPlan(t2, start)
	if _, ok := m.relayPlan.Load().viaOf(b.ip); ok {
		t.Fatal("直接つながったのに中継している")
	}
	// server の知らせが古くなったら使わない
	m.mu.Lock()
	b.handshake, b.rxAt = time.Time{}, time.Time{}
	m.relayHellos[z.ip].at = now.Add(-time.Minute)
	m.mu.Unlock()
	m.updateRelayPlan(t2, start)
	if _, ok := m.relayPlan.Load().viaOf(b.ip); ok {
		t.Fatal("古い知らせの中継役を使った")
	}
	// 名簿から relay を外す：中継の決まりはなくなる
	for i := range roster.Members {
		roster.Members[i].Relay = false
	}
	roster.Version = 2
	m.applyRoster(roster, nil)
	m.updateRelayPlan(t2, start)
	if m.relayPlan.Load() != nil {
		t.Fatal("中継役がいないのに決まりがある")
	}
}

// TestAdminRelay：admin relay on|off は名簿の relay を変え、版を上げ、鍵の世代は変えない。名簿にない名前は断る。
func TestAdminRelay(t *testing.T) {
	top := t.TempDir()
	Init(top)
	res, err := AdminCreate(top, "mac", "home", "10.77.0.0/16", "mesh")
	if err != nil {
		t.Fatal(err)
	}
	dir := NetDir(top, res.Roster.Network)
	v0, g0 := res.Roster.Version, res.Gen
	time.Sleep(2 * time.Millisecond)
	r, err := AdminRun(dir, []string{"relay", "mac", "on"})
	if err != nil || !r.Roster.byName("mac").Relay || r.Roster.Version <= v0 || r.Gen != g0 {
		t.Fatal("relay on", err, r)
	}
	if r, err = AdminRun(dir, []string{"relay", "MAC", "off"}); err != nil || r.Roster.byName("mac").Relay {
		t.Fatal("relay off", err)
	}
	if _, err := AdminRun(dir, []string{"relay", "nobody", "on"}); err == nil {
		t.Fatal("名簿にない名前を受けた")
	}
	if _, err := AdminRun(dir, []string{"relay", "mac", "maybe"}); err == nil {
		t.Fatal("on|off 以外を受けた")
	}
}
