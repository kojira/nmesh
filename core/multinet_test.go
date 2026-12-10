package core

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.zx2c4.com/wireguard/tun"
)

// ---- ぶつかりの検査（§21.2） ----

func TestCheckConflicts(t *testing.T) {
	others := []NetEntry{{ID: "aaaa", Name: "home", CIDR: "10.77.0.0/16", Domain: "home.mesh"}}
	lan := []lanIface{{Name: "en0", Prefix: netip.MustParsePrefix("192.168.2.10/24")}}
	for _, c := range []struct {
		cidr, domain, want string
	}{
		{"10.77.0.0/16", "", "別のネットワーク『home』（10.77.0.0/16）と重なります"}, // 同じ
		{"10.0.0.0/8", "", "と重なります"},                               // 含む
		{"10.77.5.0/24", "", "と重なります"},                             // 含まれる
		{"10.78.0.0/16", "", ""},
		{"192.168.0.0/16", "", "この端末の LAN（en0、192.168.2.0/24）と重なります"},
		{"100.100.0.0/16", "", "Tailscale"},
		{"100.0.0.0/8", "", "Tailscale"},
		{"198.18.0.0/24", "", "予約の範囲"},
		{"198.19.0.0/16", "", "予約の範囲"},
		{"", "home.mesh", "名前 home.mesh は、別のネットワーク『home』"}, // 同じ
		{"", "HOME.Mesh", "ぶつかります"},                        // 大文字小文字
		{"", "mesh", "ぶつかります"},                             // 片方がもう片方の末尾
		{"", "a.home.mesh", "ぶつかります"},
		{"", "ohome.mesh", ""}, // ラベルの区切りでなければ別
		{"", "work", ""},
		{"x/y", "", "不正"},
	} {
		err := checkConflicts(c.cidr, c.domain, "", others, lan)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s %s: %v（期待 %q）", c.cidr, c.domain, err, c.want)
		}
	}
	// 自分は飛ばす
	if err := checkConflicts("10.77.0.0/16", "home.mesh", "aaaa", others, nil); err != nil {
		t.Fatal(err)
	}
	// 例に出す範囲は、ぶつからないもの
	err := checkConflicts("10.77.0.0/16", "", "", others, lan)
	if err == nil || !strings.Contains(err.Error(), "例 10.91.0.0/16") {
		t.Fatal(err)
	}
}

func TestPickCIDR(t *testing.T) {
	var others []NetEntry
	lan := []lanIface{{Name: "en0", Prefix: netip.MustParsePrefix("10.100.3.4/24")}}
	seen := map[string]bool{}
	for i := 0; i < 40; i++ {
		c, err := pickCIDR(others, lan)
		if err != nil {
			t.Fatal(err)
		}
		p := netip.MustParsePrefix(c)
		b := p.Addr().As4()
		if p.Bits() != 16 || b[0] != 10 || b[1] < 64 || b[1] > 191 || c == "10.100.0.0/16" || seen[c] {
			t.Fatal("範囲", c)
		}
		seen[c] = true
		others = append(others, NetEntry{ID: c, CIDR: c})
	}
	// 全部埋まれば、エラー
	others = nil
	for i := 64; i <= 191; i++ {
		c := fmt.Sprintf("10.%d.0.0/16", i)
		others = append(others, NetEntry{ID: c, CIDR: c})
	}
	if _, err := pickCIDR(others, nil); err == nil {
		t.Fatal("空きがないのに選んだ")
	}
}

// 作るとき・参加するときのぶつかり、選び方、オン・オフ、ポートと tun の名前の割り当て。
func TestNetworksCreateJoinSelect(t *testing.T) {
	top := t.TempDir()
	if _, err := Init(top); err != nil {
		t.Fatal(err)
	}
	a, err := AdminCreate(top, "mac", "home", "10.77.0.0/16", "home.mesh")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AdminCreate(top, "mac", "work", "10.77.128.0/17", "work.mesh"); err == nil || !strings.Contains(err.Error(), "重なります") {
		t.Fatal("範囲が重なるネットワークを作った", err)
	}
	if _, err := AdminCreate(top, "mac", "work", "", "mesh"); err == nil || !strings.Contains(err.Error(), "--domain") {
		t.Fatal("ドメインがぶつかるネットワークを作った", err)
	}
	b, err := AdminCreate(top, "mac", "work", "", "work.mesh")
	if err != nil {
		t.Fatal(err)
	}
	if a.Roster.Admins[0] == b.Roster.Admins[0] {
		t.Fatal("端末の鍵がネットワークで同じ")
	}
	l, _ := ListNetworks(top)
	if len(l) != 2 || l[0].Port == l[1].Port || l[0].TunName == l[1].TunName || l[0].Port < firstPort {
		t.Fatal("ポートと tun の名前の割り当て", l)
	}
	if len(listPending(top)) != 1 {
		t.Fatal("init の鍵は pending/ に残る")
	}
	// 選び方：名前、ドメイン、ID の先頭、あいまい、1つだけなら省ける
	for sel, want := range map[string]string{"home": a.Roster.Network, "WORK.mesh": b.Roster.Network, a.Roster.Network[:6]: a.Roster.Network} {
		if e, err := SelectNetwork(top, sel); err != nil || e.ID != want {
			t.Fatal(sel, e.ID, err)
		}
	}
	if _, err := SelectNetwork(top, ""); err == nil || !strings.Contains(err.Error(), "--net で選んでください") || !strings.Contains(err.Error(), "home") {
		t.Fatal(err)
	}
	if _, err := SelectNetwork(top, "nope"); err == nil || !strings.Contains(err.Error(), "ありません") {
		t.Fatal(err)
	}
	if _, err := selectFrom([]NetEntry{{ID: "ab1"}, {ID: "ab2"}}, "ab"); err == nil || !strings.Contains(err.Error(), "あいまい") {
		t.Fatal(err)
	}
	if _, err := Info(top); err == nil {
		t.Fatal("2つのときに --net なしで Info できた")
	}
	// 招待の cidr でぶつかれば参加を断る
	iv := invite{V: 1, Net: "cccc", Admin: strings.Repeat("ab", 32), Gen: 1, T: 1, K: strings.Repeat("cd", 32), CIDR: "10.77.3.0/24"}
	if err := Join(top, iv.String()); err == nil || !strings.Contains(err.Error(), "重なります") {
		t.Fatal("ぶつかる招待で参加した", err)
	}
	iv.CIDR, iv.Domain = "", "home.mesh"
	if err := Join(top, iv.String()); err == nil || !strings.Contains(err.Error(), "ぶつかります") {
		t.Fatal(err)
	}
	// オン・オフ
	if err := SetEnabled(l[0].Dir, false); err != nil {
		t.Fatal(err)
	}
	if e, _ := SelectNetwork(top, l[0].ID); e.Enabled {
		t.Fatal("オフにならない")
	}
	// 抜けるのは、そのネットワークだけ
	if err := LeaveNetwork(l[0].Dir); err != nil {
		t.Fatal(err)
	}
	if l2, _ := ListNetworks(top); len(l2) != 1 || l2[0].ID != l[1].ID {
		t.Fatal(l2)
	}
	if e, err := SelectNetwork(top, ""); err != nil || e.ID != l[1].ID {
		t.Fatal("1つだけなら省ける", err)
	}
}

// ---- 振り分け役（§21.2）と DNS（§21.3） ----

func TestRouter(t *testing.T) {
	ta, tb := NewPacketTun(1280), NewPacketTun(1280)
	answer := func(req *dns.Msg) *dns.Msg {
		r := new(dns.Msg)
		r.SetReply(req)
		r.Rcode = dns.RcodeRefused
		if strings.HasSuffix(req.Question[0].Name, ".a.") {
			r.Rcode = dns.RcodeSuccess
		}
		return r
	}
	rt := NewRouter(TunnelDNSIP, answer)
	var out [][]byte
	rt.SetWriter(func(b []byte) { out = append(out, append([]byte(nil), b...)) })
	rt.Add("A", netip.MustParsePrefix("10.77.0.0/16"), netip.MustParseAddr("10.77.0.2"), ta)
	rt.Add("B", netip.MustParsePrefix("10.91.0.0/16"), netip.MustParseAddr("10.91.0.2"), tb)
	var logged []string
	rt.SetLogger(func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) })
	me := [4]byte{10, 77, 0, 2}
	ip := func(dst [4]byte) []byte {
		return udp4Packet(me, dst, 1000, 2000, []byte("x"))
	}
	if err := rt.Inject(ip([4]byte{10, 77, 0, 9})); err != nil {
		t.Fatal(err)
	}
	if err := rt.Inject(ip([4]byte{10, 91, 0, 9})); err != nil {
		t.Fatal(err)
	}
	if err := rt.Inject(ip([4]byte{10, 92, 0, 9})); err == nil || rt.Dropped() != 1 {
		t.Fatal("どこでもない宛先を捨てない", err)
	}
	read := func(pt *PacketTun) int {
		bufs := [][]byte{make([]byte, 2000), make([]byte, 2000)}
		sizes := make([]int, 2)
		n := 0
		for len(pt.in) > 0 {
			k, _ := pt.Read(bufs, sizes, 0)
			n += k
		}
		return n
	}
	if read(ta) != 1 || read(tb) != 1 {
		t.Fatal("宛先の範囲で振り分けていない")
	}
	// 送り元が A の自分の IP のまま B へ向かったパケットは数えてログに出す（§21.10 の確かめ。捨てるのは B の reachTun）
	if rt.WrongSource() != 1 || len(logged) != 1 || !strings.Contains(logged[0], "10.77.0.2 → 10.91.0.9") {
		t.Fatal("送り元の違うパケット", rt.WrongSource(), logged)
	}
	// DNS は 198.18.0.53 でその場で答える（WireGuard へは渡さない）
	q := new(dns.Msg)
	q.SetQuestion("x.a.", dns.TypeA)
	body, _ := q.Pack()
	if err := rt.Inject(udp4Packet(me, TunnelDNSIP.As4(), 40000, 53, body)); err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || [4]byte(out[0][12:16]) != TunnelDNSIP.As4() || binary.BigEndian.Uint16(out[0][22:24]) != 40000 {
		t.Fatal("DNS の答え", len(out))
	}
	var r dns.Msg
	if r.Unpack(out[0][28:]) != nil || r.Rcode != dns.RcodeSuccess {
		t.Fatal(r.String())
	}
	if read(ta) != 0 || read(tb) != 0 {
		t.Fatal("DNS を WireGuard へ渡した")
	}
	// 外すと届かない。メッシュ → OS は同じ書き出し先
	rt.Remove("B")
	if err := rt.Inject(ip([4]byte{10, 91, 0, 9})); err == nil {
		t.Fatal("外したネットワークへ渡した")
	}
	tb.Write([][]byte{ip([4]byte{10, 91, 0, 2})}, 0) // 外したあとの PacketTun も、書き出し先は前のまま（止まるまで）
	ta.Write([][]byte{ip([4]byte{10, 77, 0, 2})}, 0)
	if len(out) != 3 {
		t.Fatal("メッシュ → OS をまとめていない", len(out))
	}
}

// Node の DNS：ドメインで、そのネットワークの名簿を引く。どれでもなければ REFUSED（§21.3）。
func TestNodeDNSDemux(t *testing.T) {
	ma := &Mesh{roster: &Roster{Domain: "home.mesh", Members: []Member{{Pubkey: "me", Name: "mac", IP: "10.77.0.1"}, {Pubkey: "p", Name: "phone", IP: "10.77.0.2"}}}}
	ma.me = &ma.roster.Members[0]
	mb := &Mesh{roster: &Roster{Domain: "work", Members: []Member{{Pubkey: "me2", Name: "mac", IP: "10.91.0.1"}, {Pubkey: "s", Name: "srv", IP: "10.91.0.5"}}}}
	mb.me = &mb.roster.Members[0]
	n := &Node{nets: map[string]*netRun{"a": {id: "a", m: ma, done: make(chan struct{})}, "b": {id: "b", m: mb, done: make(chan struct{})}}}
	ask := func(name string) *dns.Msg {
		q := new(dns.Msg)
		q.SetQuestion(name, dns.TypeA)
		return n.dnsAnswer(q)
	}
	if r := ask("phone.home.mesh."); r.Rcode != dns.RcodeSuccess || r.Answer[0].(*dns.A).A.String() != "10.77.0.2" {
		t.Fatal(r)
	}
	if r := ask("SRV.work."); r.Rcode != dns.RcodeSuccess || r.Answer[0].(*dns.A).A.String() != "10.91.0.5" {
		t.Fatal(r)
	}
	if r := ask("srv.home.mesh."); r.Rcode != dns.RcodeNameError {
		t.Fatal("別のネットワークの名前を引いた", r.Rcode)
	}
	if r := ask("example.com."); r.Rcode != dns.RcodeRefused {
		t.Fatal(r.Rcode)
	}
	// 行き先から選ぶ（ping・SOCKS）：端末名.ドメイン、IP、ドメインなしの端末名（2つにあればあいまい）
	ma.roster.CIDR, mb.roster.CIDR = "10.77.0.0/16", "10.91.0.0/16"
	if m, ip, err := n.route("srv.work"); err != nil || m != mb || ip.String() != "10.91.0.5" {
		t.Fatal(err)
	}
	if m, _, err := n.route("10.77.0.2"); err != nil || m != ma {
		t.Fatal(err)
	}
	if m, _, err := n.route("phone"); err != nil || m != ma {
		t.Fatal(err)
	}
	if _, _, err := n.route("mac"); err == nil || !strings.Contains(err.Error(), "2 つのネットワークにあります") {
		t.Fatal("あいまいな名前を選んだ", err)
	}
	if _, _, err := n.route("10.92.0.1"); err == nil {
		t.Fatal("どこでもない IP")
	}
}

// ---- 出入口の検査（§21.2 の「つながない」） ----

type queueTun struct {
	tun.Device
	in  [][]byte
	got [][]byte
}

func (q *queueTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n := 0
	for n < len(bufs) && len(q.in) > 0 {
		sizes[n] = copy(bufs[n][offset:], q.in[0])
		q.in = q.in[1:]
		n++
	}
	return n, nil
}

func (q *queueTun) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		q.got = append(q.got, append([]byte(nil), b[offset:]...))
	}
	return len(bufs), nil
}

func TestReachTunNoBridging(t *testing.T) {
	inner := &queueTun{}
	var allowed atomic.Pointer[map[netip.Addr]bool]
	var self atomic.Pointer[netip.Addr]
	allowed.Store(&map[netip.Addr]bool{netip.MustParseAddr("10.77.0.9"): true})
	me := netip.MustParseAddr("10.77.0.1")
	self.Store(&me)
	rt := &reachTun{Device: inner, allowed: &allowed, self: &self}
	pkt := func(src, dst string) []byte {
		return udp4Packet(netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4(), 1, 2, []byte("x"))
	}
	// 入るとき：宛先が A での自分の IP のものだけ（B での自分の IP 宛ては捨てる）
	in := [][]byte{pkt("10.77.0.9", "10.91.0.1"), pkt("10.77.0.9", "10.77.0.1"), pkt("10.77.0.9", "192.168.2.10")}
	if n, err := rt.Write(in, 0); n != 3 || err != nil || len(inner.got) != 1 || [4]byte(inner.got[0][16:20]) != me.As4() {
		t.Fatal("宛先の検査", n, err, len(inner.got))
	}
	// 出るとき：送り元が A での自分の IP のものだけ（B から来て転送されたものは A へ出さない）
	inner.in = [][]byte{pkt("10.91.0.1", "10.77.0.9"), pkt("10.77.0.1", "10.77.0.9"), pkt("10.91.0.7", "10.77.0.9"), pkt("10.77.0.1", "10.77.0.8")}
	bufs := [][]byte{make([]byte, 100), make([]byte, 100), make([]byte, 100), make([]byte, 100)}
	sizes := make([]int, 4)
	n, err := rt.Read(bufs, sizes, 0)
	if err != nil || n != 2 {
		t.Fatal("送り元の検査", n, err)
	}
	for i := 0; i < n; i++ {
		if src, _ := packetSrc(bufs[i][:sizes[i]]); src != me {
			t.Fatal("A での自分の IP でない送り元を出した", src)
		}
	}
	if dst, _ := packetDst(bufs[1][:sizes[1]]); dst.String() != "10.77.0.8" {
		t.Fatal("詰め直しが壊れた", dst)
	}
}

// /etc/resolver/<ドメイン> はネットワークごとに1つ。片付けは、そのファイルだけ。nmesh 以外のファイルには触らない（§21.3）。
func TestResolverPerNetwork(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS の /etc/resolver")
	}
	old := resolverDir
	resolverDir = t.TempDir()
	defer func() { resolverDir = old }()
	undoA, err := installResolver("a.mesh", "127.0.0.1", 53053, "")
	if err != nil {
		t.Fatal(err)
	}
	undoB, err := installResolver("b.mesh", "127.0.0.1", 53053, "")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(resolverDir, "a.mesh"))
	if string(b) != "# nmesh\nnameserver 127.0.0.1\nport 53053\n" {
		t.Fatal(string(b))
	}
	undoA()
	if _, err := os.Stat(filepath.Join(resolverDir, "a.mesh")); !os.IsNotExist(err) {
		t.Fatal("A を片付けていない")
	}
	if _, err := os.Stat(filepath.Join(resolverDir, "b.mesh")); err != nil {
		t.Fatal("A の片付けで B を消した")
	}
	undoB()
	os.WriteFile(filepath.Join(resolverDir, "c.mesh"), []byte("nameserver 1.1.1.1\n"), 0644)
	if _, err := installResolver("c.mesh", "127.0.0.1", 53053, ""); err == nil {
		t.Fatal("nmesh 以外のファイルを書き換えた")
	}
	if _, err := installResolver("../x", "127.0.0.1", 53053, ""); err == nil {
		t.Fatal("不正なドメイン")
	}
}

// 参加の画面の ID（§21.7）：開くたびに新しい鍵、30日より古い参加の前の鍵は消す。
// 参加の確認の画面のぶつかり（ParseInvite の conflict、§21.2）。
func TestNewJoinIDAndInviteConflict(t *testing.T) {
	top := t.TempDir()
	adm := t.TempDir()
	if _, err := Init(adm); err != nil {
		t.Fatal(err)
	}
	if _, err := AdminCreate(adm, "mac", "home", "10.77.0.0/16", "mesh"); err != nil {
		t.Fatal(err)
	}
	old, err := NewPendingKey(top)
	if err != nil {
		t.Fatal(err)
	}
	p := listPending(top)
	past := time.Now().Add(-31 * 24 * time.Hour)
	os.Chtimes(filepath.Join(p[0].dir, "keys.json"), past, past)
	id1, err := NewJoinID(top, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	id2, _ := NewJoinID(top, time.Now())
	if id1 == id2 || id1 == old {
		t.Fatal("開くたびに新しい ID にしていない")
	}
	if p := listPending(top); len(p) != 2 {
		t.Fatal("30日より古い鍵を消していない", len(p))
	}
	add, err := AdminAdd(adm, id2, "phone", nil)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ParseInvite(top, add.Invite)
	if err != nil || !s.ForThisDev || s.Conflict != "" || s.CIDR != "10.77.0.0/16" {
		t.Fatal("招待の要約", s, err)
	}
	// 同じ範囲のネットワークがこの端末にあれば、確認の画面でぶつかりを出す
	if _, err := AdminCreate(top, "phone", "other", "10.77.0.0/16", "other.mesh"); err != nil {
		t.Fatal(err)
	}
	if s, _ := ParseInvite(top, add.Invite); !strings.Contains(s.Conflict, "重なります") {
		t.Fatal("ぶつかりを出していない", s.Conflict)
	}
	if _, err := JoinNetwork(top, add.Invite); err == nil {
		t.Fatal("ぶつかる招待で参加した")
	}
}
