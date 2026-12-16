package core

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.zx2c4.com/wireguard/tun"
)

// canTalk：両方の reach が相手を許すときだけ（DESIGN §20）。
func TestCanTalk(t *testing.T) {
	mac := &Member{Name: "mac"}
	phone := &Member{Name: "phone"}
	friend := &Member{Name: "friend", Reach: []string{"MAC"}}
	shy := &Member{Name: "shy", Reach: []string{"phone"}}
	for _, c := range []struct {
		a, b *Member
		want bool
	}{
		{mac, phone, true},     // どちらも空（全員）
		{friend, mac, true},    // friend は mac を許し、mac は全員（大文字小文字は問わない）
		{mac, friend, true},    // 向きによらない
		{friend, phone, false}, // friend は phone を許さない
		{phone, friend, false},
		{shy, mac, false}, // mac は全員だが、shy が mac を許さない
		{shy, phone, true},
		{friend, shy, false},
		{nil, mac, false},
	} {
		if got := canTalk(c.a, c.b); got != c.want {
			t.Errorf("canTalk(%v, %v) = %v", c.a, c.b, got)
		}
	}
}

// admin add --reach と admin reach：名前の検査、all、版が上がり、鍵の世代は reach では変わらない。
func TestAdminReach(t *testing.T) {
	dir := t.TempDir()
	Init(dir)
	if err := Admin(dir, []string{"create", "mac"}); err != nil {
		t.Fatal(err)
	}
	phone, friend := Npub(strings.Repeat("ab", 32)), Npub(strings.Repeat("cd", 32))
	if _, err := AdminRun(dir, []string{"add", phone, "phone"}); err != nil {
		t.Fatal(err)
	}
	if _, err := AdminRun(dir, []string{"add", friend, "friend", "--reach", "nobody"}); err == nil {
		t.Fatal("名簿にない reach を受け入れた")
	}
	res, err := AdminRun(dir, []string{"add", friend, "friend", "--reach", " MAC ,mac"})
	if err != nil || res.Invite == "" {
		t.Fatal(res, err)
	}
	if m := res.Roster.byName("friend"); len(m.Reach) != 1 || m.Reach[0] != "mac" {
		t.Fatal("reach が整っていない", m.Reach)
	}
	if m := res.Roster.byName("phone"); m.Reach != nil {
		t.Fatal("reach を省いたのに全員でない", m.Reach)
	}
	v, gen := res.Roster.Version, res.Gen
	time.Sleep(2 * time.Millisecond)
	res, err = AdminRun(dir, []string{"reach", "friend", "all"})
	if err != nil || res.Roster.byName("friend").Reach != nil || res.Roster.Version <= v || res.Gen != gen {
		t.Fatal("reach all", res, err)
	}
	res, err = AdminRun(dir, []string{"reach", "friend", "mac,phone"})
	if err != nil || len(res.Roster.byName("friend").Reach) != 2 {
		t.Fatal(res, err)
	}
	if _, err := AdminRun(dir, []string{"reach", "nobody", "mac"}); err == nil {
		t.Fatal("ない端末の reach を変えた")
	}
	// 署名した名簿（メンバーへ配るもの）にも reach が入り、検査を通る
	st, _ := loadState(dir)
	var ev struct{ Content string }
	loadJSON(st.Dir+"/roster-event.json", &ev)
	if !strings.Contains(ev.Content, `"reach":["mac","phone"]`) || strings.Count(ev.Content, `"reach"`) != 1 {
		t.Fatal("署名した名簿の reach", ev.Content)
	}
	if err := Admin(dir, []string{"show"}); err != nil {
		t.Fatal(err)
	}
	if err := Admin(dir, []string{"add", phone}); err == nil {
		t.Fatal("引数が足りないのに通った")
	}
}

// reachTun は、つながってよい相手でない送り元のパケットを、OS（netstack）へ渡さない。
func TestReachTunDropsDisallowed(t *testing.T) {
	inner := &recordTun{}
	var allowed atomic.Pointer[map[netip.Addr]bool]
	rt := &reachTun{Device: inner, allowed: &allowed}
	pkt := func(src string) []byte {
		b := make([]byte, 4+20)
		b[4] = 0x45
		a := netip.MustParseAddr(src).As4()
		copy(b[4+12:], a[:])
		return b
	}
	bufs := [][]byte{pkt("10.77.0.2"), pkt("10.77.0.9")}
	if n, err := rt.Write(bufs, 4); n != 2 || err != nil || len(inner.got) != 0 {
		t.Fatal("名簿の前に渡した", n, err, len(inner.got))
	}
	allowed.Store(&map[netip.Addr]bool{netip.MustParseAddr("10.77.0.2"): true})
	if n, err := rt.Write(bufs, 4); n != 2 || err != nil || len(inner.got) != 1 || inner.got[0][4+15] != 2 {
		t.Fatal("許した相手だけ渡していない", n, err, len(inner.got))
	}
}

type recordTun struct {
	tun.Device
	got [][]byte
}

func (r *recordTun) Write(bufs [][]byte, offset int) (int, error) {
	r.got = append(r.got, bufs...)
	return len(bufs), nil
}

// DNS と serve の送り主の判定は、reach が許す相手だけ（§20）。
func TestReachDNSAndServe(t *testing.T) {
	r := &Roster{Domain: "mesh", Members: []Member{
		{Pubkey: "pub-phone", Name: "phone", IP: "10.77.0.3"},
		{Pubkey: "pub-mac", Name: "mac", IP: "10.77.0.2"},
		{Pubkey: "pub-friend", Name: "friend", IP: "10.77.0.4", Reach: []string{"mac"}},
	}}
	phone := &Mesh{st: &State{Pub: "pub-phone"}, roster: r, me: &r.Members[0]}
	friend := &Mesh{st: &State{Pub: "pub-friend"}, roster: r, me: &r.Members[2]}
	ask := func(m *Mesh, name string) *dns.Msg {
		q := new(dns.Msg)
		q.SetQuestion(name, dns.TypeA)
		return m.dnsAnswer(q)
	}
	if a := ask(friend, "mac.mesh."); len(a.Answer) != 1 {
		t.Fatal("friend が mac を引けない", a)
	}
	if a := ask(friend, "friend.mesh."); len(a.Answer) != 1 {
		t.Fatal("自分の名前を引けない", a)
	}
	if a := ask(friend, "phone.mesh."); a.Rcode != dns.RcodeNameError {
		t.Fatal("friend が phone を引けた", a)
	}
	if a := ask(phone, "friend.mesh."); a.Rcode != dns.RcodeNameError {
		t.Fatal("phone が friend を引けた", a)
	}

	// serve：phone は friend を、メンバーでないのと同じく 403 で断る
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	defer up.Close()
	target, _ := url.Parse(up.URL)
	for _, c := range []struct {
		m    *Mesh
		from string
		want int
	}{{phone, "10.77.0.4", 403}, {phone, "10.77.0.2", 200}, {friend, "10.77.0.2", 200}} {
		from := netip.MustParseAddr(c.from)
		px := newServeProxy("n", target, func(netip.Addr) (Member, bool) { return c.m.memberByIP(from) }, t.Logf)
		w := httptest.NewRecorder()
		px.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
		if w.Code != c.want {
			t.Fatalf("%s → %s: %d", c.m.me.Name, c.from, w.Code)
		}
	}
}

// 3台（userspace、リレーなし）：mac（全員）、phone（全員）、friend（reach [mac]）。
// friend↔mac と phone↔mac はつながり、friend→phone はつながらない（phone には friend の WireGuard の相手がない。
// friend が改造して phone を相手に入れても届かない）。管理者が friend を全員にすると、止めずに friend↔phone がつながり、
// 戻すと切れる。
func TestReachThreeNodes(t *testing.T) {
	mk := func(friendReach []string, v int64) *Roster {
		return &Roster{CIDR: "10.77.0.0/16", Domain: "mesh", Version: v, Members: []Member{
			{Pubkey: "pub-mac", Name: "mac", IP: "10.77.0.2"},
			{Pubkey: "pub-phone", Name: "phone", IP: "10.77.0.3"},
			{Pubkey: "pub-friend", Name: "friend", IP: "10.77.0.4", Reach: friendReach},
		}}
	}
	r1 := mk([]string{"mac"}, 1)
	mac := newUserspaceNode(t, "10.77.0.2", "mac", r1, Config{})
	phone := newUserspaceNode(t, "10.77.0.3", "phone", r1, Config{})
	friend := newUserspaceNode(t, "10.77.0.4", "friend", r1, Config{})
	nodes := []*usNode{mac, phone, friend}
	key := []byte("0123456789abcdef0123456789abcdef")

	// 見つけ合う：handleResp と同じく、つながってよい相手だけ learnPeer する
	discover := func() {
		for _, a := range nodes {
			for _, b := range nodes {
				if a != b && a.m.canReach(b.m.st.Pub) {
					addr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), b.m.bind.localPort())
					a.m.learnPeer(b.m.st.Pub, b.m.st.WgPub, []string{addr.String()}, key)
				}
			}
		}
	}
	ping := func(a, b *usNode, want bool) {
		t.Helper()
		ok := false
		deadline := time.Now().Add(15 * time.Second)
		if !want {
			deadline = time.Now().Add(3 * time.Second)
		}
		for time.Now().Before(deadline) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			_, err := a.m.pingFn(ctx, netip.MustParseAddr(b.ip))
			cancel()
			if err == nil {
				ok = true
				break
			}
		}
		if ok != want {
			t.Fatalf("ping %s → %s: %v（期待 %v）", a.m.me.Name, b.m.me.Name, ok, want)
		}
	}
	hasWG := func(a, b *usNode) bool {
		s, _ := a.m.dev.IpcGet()
		return strings.Contains(s, b.m.st.WgPub)
	}

	discover()
	ping(friend, mac, true)
	ping(mac, friend, true)
	ping(phone, mac, true)
	ping(friend, phone, false)
	ping(phone, friend, false)
	if hasWG(phone, friend) || hasWG(friend, phone) {
		t.Fatal("phone と friend が WireGuard の相手を持っている")
	}

	// friend が改造して phone を相手に入れても、phone は friend を相手にしないので届かない
	friend.connect(phone, key)
	ping(friend, phone, false)
	if hasWG(phone, friend) {
		t.Fatal("phone が friend を相手にした")
	}

	// 管理者が friend を全員にする：止めずに反映
	r2 := mk(nil, 2)
	for _, n := range nodes {
		n.m.applyRoster(r2, nil)
	}
	discover()
	ping(friend, phone, true)
	ping(phone, friend, true)

	// 戻す：phone から friend の相手が消え、届かなくなる
	r3 := mk([]string{"mac"}, 3)
	for _, n := range nodes {
		n.m.applyRoster(r3, nil)
	}
	if hasWG(phone, friend) || hasWG(friend, phone) {
		t.Fatal("reach を戻しても相手が残っている")
	}
	ping(phone, friend, false)
	ping(friend, mac, true)
}

// macOS の utun は自分の IP 宛てを tun へ出す。reachTun は WireGuard へ送らず、そのまま OS へ返す。
func TestReachTunHairpinSelf(t *testing.T) {
	self := netip.MustParseAddr("10.77.0.1")
	var selfP atomic.Pointer[netip.Addr]
	selfP.Store(&self)
	src := &hairpinTun{pkts: [][]byte{hairpinPkt("10.77.0.1", "10.77.0.1"), hairpinPkt("10.77.0.1", "10.77.0.2")}}
	rt := &reachTun{Device: src, self: &selfP}
	bufs := [][]byte{make([]byte, 64), make([]byte, 64)}
	sizes := make([]int, 2)
	n, err := rt.Read(bufs, sizes, 4)
	if err != nil || n != 1 || bufs[0][4+19] != 2 {
		t.Fatal("WireGuard へは他の端末宛てだけ", n, err)
	}
	if len(src.wrote) != 1 || src.wrote[0][4+19] != 1 {
		t.Fatal("自分宛てを OS へ返していない", len(src.wrote))
	}
}

func hairpinPkt(src, dst string) []byte {
	b := make([]byte, 4+20)
	b[4] = 0x45
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(b[4+12:], s[:])
	copy(b[4+16:], d[:])
	return b
}

type hairpinTun struct {
	tun.Device
	pkts  [][]byte
	wrote [][]byte
}

func (q *hairpinTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n := 0
	for n < len(bufs) && len(q.pkts) > 0 {
		sizes[n] = copy(bufs[n][offset:], q.pkts[0][offset:])
		q.pkts = q.pkts[1:]
		n++
	}
	return n, nil
}

func (q *hairpinTun) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		q.wrote = append(q.wrote, append([]byte(nil), b...))
	}
	return len(bufs), nil
}
