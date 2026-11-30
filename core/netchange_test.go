package core

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
)

// udpBind は Close のあと、同じポートで開き直せる。STUN の応答とパンチは、開き直したあとも onControl に届く。
func TestUDPBindReopenSamePort(t *testing.T) {
	b := &udpBind{}
	got := make(chan string, 4)
	stun := newStunClient(b)
	b.onControl = func(p []byte, from netip.AddrPort) bool {
		if stun.handle(p) {
			got <- "stun"
			return true
		}
		if bytes.HasPrefix(p, []byte(punchMagic)) {
			got <- "punch"
			return true
		}
		return false
	}
	fns, port, err := b.Open(0)
	if err != nil || port == 0 || len(fns) != 1 {
		t.Fatal(port, err)
	}
	if _, _, err := b.Open(0); err == nil {
		t.Fatal("開いたままもう一度開けた")
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if b.localPort() != 0 {
		t.Fatal("閉じたのにポートがある")
	}
	if err := b.SendRaw([]byte("x"), netip.MustParseAddrPort("127.0.0.1:9")); err == nil {
		t.Fatal("閉じたあとに送れた")
	}
	// 閉じる前の受信関数は、閉じたらエラーで戻る（WireGuard の受信の goroutine が終わる）
	if _, err := fns[0](make([][]byte, 1), make([]int, 1), make([]conn.Endpoint, 1)); err == nil {
		t.Fatal("閉じたソケットから読めた")
	}
	fns, port2, err := b.Open(port)
	if err != nil || port2 != port {
		t.Fatal("同じポートで開き直せない", port, port2, err)
	}
	defer b.Close()

	// 外から STUN の応答（形だけ）とパンチを送る。WireGuard の受信関数は、それらを飛ばして次のパケットを返す
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	to := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}
	stunResp := make([]byte, 20)
	stunResp[0], stunResp[1] = 0x01, 0x01
	stunResp[4], stunResp[5], stunResp[6], stunResp[7] = 0x21, 0x12, 0xA4, 0x42
	c.WriteToUDP(stunResp, to)
	c.WriteToUDP(append([]byte(punchMagic), make([]byte, punchLen-len(punchMagic))...), to)
	c.WriteToUDP([]byte("wireguard"), to)
	bufs := [][]byte{make([]byte, 1500)}
	sizes := []int{0}
	eps := make([]conn.Endpoint, 1)
	n, err := fns[0](bufs, sizes, eps)
	if err != nil || n != 1 || string(bufs[0][:sizes[0]]) != "wireguard" {
		t.Fatal(n, err)
	}
	for _, want := range []string{"stun", "punch"} {
		select {
		case g := <-got:
			if g != want {
				t.Fatal(g, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatal(want, "が届かない")
		}
	}
}

func TestDebouncer(t *testing.T) {
	d := debouncer{wait: 1500 * time.Millisecond}
	t0 := time.Unix(1000, 0)
	if d.due(t0) {
		t.Fatal("知らせがないのに実行")
	}
	// 0.5秒おきに5回来る（NWPathMonitor の続けての知らせ）
	for i := 0; i < 5; i++ {
		d.poke(t0.Add(time.Duration(i) * 500 * time.Millisecond))
		if d.due(t0.Add(time.Duration(i) * 500 * time.Millisecond)) {
			t.Fatal("続いている間に実行", i)
		}
	}
	last := t0.Add(2 * time.Second)
	if d.due(last.Add(1400 * time.Millisecond)) {
		t.Fatal("落ち着く前に実行")
	}
	if !d.due(last.Add(1500 * time.Millisecond)) {
		t.Fatal("落ち着いても実行しない")
	}
	if d.due(last.Add(10 * time.Second)) {
		t.Fatal("2回実行した")
	}
}

// testNode は、リレーを使わずに1つのメッシュを動かす（WireGuard、udpBind、PacketTun）。
type testNode struct {
	m   *Mesh
	tun *PacketTun
	ip  string
	got chan []byte
}

func newTestNode(t *testing.T, ip string) *testNode {
	t.Helper()
	sk := newWgKey()
	pk, _ := wgPublic(sk)
	st := &State{Dir: t.TempDir(), Pub: "pub-" + ip, WgPub: pk, Keys: Keys{WgSK: sk}}
	m := newMesh(st)
	// WireGuard は閉じたあとも少しログを出すので、テストが終わったら t.Logf を呼ばない
	var logMu sync.Mutex
	done := false
	logt := func(s string) {
		logMu.Lock()
		defer logMu.Unlock()
		if !done {
			t.Logf("%s: %s", ip, s)
		}
	}
	m.logFn = logt
	m.routes = localRoutes{known: true, v4: true}
	n := &testNode{m: m, tun: NewPacketTun(1280), ip: ip, got: make(chan []byte, 16)}
	n.tun.SetWriter(func(b []byte) {
		select {
		case n.got <- append([]byte(nil), b...):
		default:
		}
	})
	lg := m.wgLogger()
	if testing.Verbose() {
		lg.Verbosef = func(f string, a ...any) { logt("wg: " + fmt.Sprintf(f, a...)) }
	}
	dev := device.NewDevice(n.tun, m.bind, lg)
	m.dev = dev
	if err := dev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=0\n", sk)); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	m.port = m.bind.localPort()
	t.Cleanup(func() {
		dev.Close()
		m.pool.Close("test")
		logMu.Lock()
		done = true
		logMu.Unlock()
	})
	return n
}

func (n *testNode) addr() netip.AddrPort {
	return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), n.m.bind.localPort())
}

// know は n に相手 o を名簿のメンバーとして入れる（learnPeer の前の状態）。
func (n *testNode) know(o *testNode) {
	n.m.mu.Lock()
	n.m.peers[o.m.st.Pub] = &peer{pub: o.m.st.Pub, name: o.ip, ip: netip.MustParseAddr(o.ip), confirmed: map[netip.AddrPort]time.Time{}}
	n.m.mu.Unlock()
}

func (n *testNode) wgEndpoint(t *testing.T, o *testNode) string {
	t.Helper()
	s, err := n.m.dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	pkHex := o.m.st.WgPub
	cur := ""
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), "=")
		if k == "public_key" {
			cur = v
		}
		if k == "endpoint" && cur == pkHex {
			return v
		}
	}
	return ""
}

// sendUntil は from から to へ UDP パケットを入れ、届くまで送り直す。
func sendUntil(t *testing.T, from, to *testNode, d time.Duration) bool {
	t.Helper()
	pkt := udp4Packet(netip.MustParseAddr(from.ip).As4(), netip.MustParseAddr(to.ip).As4(), 5000, 6000, []byte("hello "+to.ip))
	deadline := time.After(d)
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		from.tun.Inject(pkt)
		select {
		case b := <-to.got:
			if bytes.Equal(b, pkt) {
				return true
			}
		case <-tick.C:
		case <-deadline:
			return false
		}
	}
}

func drain(c chan []byte) {
	for {
		select {
		case <-c:
		default:
			return
		}
	}
}

// 相手が新しい住所を知らせてきたら、「接続中」でも WireGuard の送り先をそちらへ切り替える。
// 前の住所で WireGuard が自分で移った送り先は、名簿の更新などで上書きしない。
func TestLearnPeerSwitchesEndpointOnNewCands(t *testing.T) {
	a := newTestNode(t, "10.77.0.2")
	b := newTestNode(t, "10.77.0.3")
	a.know(b)
	b.know(a)
	key := []byte("0123456789abcdef0123456789abcdef")
	old := netip.MustParseAddrPort("127.0.0.1:9") // 今は誰もいない住所
	b.m.learnPeer(a.m.st.Pub, a.m.st.WgPub, []string{old.String()}, key)
	if got := b.wgEndpoint(t, a); got != old.String() {
		t.Fatal(got)
	}
	// 「接続中」に見せる（受信がつい最近あった）
	b.m.mu.Lock()
	p := b.m.peers[a.m.st.Pub]
	p.handshake, p.rxAt = time.Now(), time.Now()
	p.confirmed[old] = time.Now().Add(-30 * time.Second)
	b.m.mu.Unlock()
	b.m.learnPeer(a.m.st.Pub, a.m.st.WgPub, []string{a.addr().String()}, nil)
	if got := b.wgEndpoint(t, a); got != a.addr().String() {
		t.Fatal("新しい候補へ切り替わらない", got)
	}
	// 名簿の適用などで入れ直しても、送り先は変えない
	b.m.mu.Lock()
	b.m.ipcPeerLocked(p, false)
	b.m.mu.Unlock()
	if got := b.wgEndpoint(t, a); got != a.addr().String() {
		t.Fatal("送り先が上書きされた", got)
	}
	// 同じ候補をもう一度知らせても、送り先はそのまま
	b.m.learnPeer(a.m.st.Pub, a.m.st.WgPub, []string{a.addr().String()}, nil)
	if got := b.wgEndpoint(t, a); got != a.addr().String() {
		t.Fatal(got)
	}
}

// パンチが新しい住所から届いたら（前の住所の返事は古い）、「接続中」でもそちらへ切り替える。
func TestPunchFromNewAddressSwitchesEndpoint(t *testing.T) {
	a := newTestNode(t, "10.77.0.2")
	b := newTestNode(t, "10.77.0.3")
	b.know(a)
	key := []byte("0123456789abcdef0123456789abcdef")
	old := netip.MustParseAddrPort("127.0.0.1:9")
	b.m.learnPeer(a.m.st.Pub, a.m.st.WgPub, []string{old.String()}, key)
	b.m.mu.Lock()
	p := b.m.peers[a.m.st.Pub]
	p.handshake, p.rxAt = time.Now(), time.Now()
	p.confirmed[old] = time.Now().Add(-20 * time.Second)
	b.m.mu.Unlock()
	nu := netip.MustParseAddrPort("127.0.0.1:10")
	nonce := make([]byte, 8)
	b.m.handlePunch(b.m.punchPacket(1, key, nonce), nu)
	if got := b.wgEndpoint(t, a); got != nu.String() {
		t.Fatal("パンチの来た住所へ切り替わらない", got)
	}
}

// 「経路なし」の住所は避けて次の候補を使い、送れない種類（IPv6 がない）の候補は選ばない。
func TestNoRouteAndFamilySkipping(t *testing.T) {
	a := newTestNode(t, "10.77.0.2")
	b := newTestNode(t, "10.77.0.3")
	b.know(a)
	v6 := netip.MustParseAddrPort("[2001:db8::1]:41000")
	v4 := netip.MustParseAddrPort("203.0.113.5:41000")
	b.m.mu.Lock()
	b.m.routes = localRoutes{known: true, v4: true, v6: true}
	b.m.mu.Unlock()
	b.m.learnPeer(a.m.st.Pub, a.m.st.WgPub, []string{v4.String(), v6.String()}, []byte("k"))
	if got := b.wgEndpoint(t, a); got != v6.String() {
		t.Fatal("IPv6 が先のはず", got)
	}
	b.m.markNoRoute(v6)
	if got := b.wgEndpoint(t, a); got != v4.String() {
		t.Fatal("経路なしのあと次の候補へ移らない", got)
	}
	// IPv6 の経路がないネットワークへ移った：IPv6 の候補は選ばない、パンチもしない
	b.m.mu.Lock()
	b.m.routes = localRoutes{known: true, v4: true, v6: false}
	p := b.m.peers[a.m.st.Pub]
	p.noRoute = nil
	if ep := b.m.pickEndpointLocked(p); ep != v4 {
		b.m.mu.Unlock()
		t.Fatal(ep)
	}
	if b.m.usableLocked(v6) || !b.m.usableLocked(v4) {
		b.m.mu.Unlock()
		t.Fatal("種類の判定")
	}
	// どちらにも送れない：送り先を外す（WireGuard が送り続けない）
	b.m.routes = localRoutes{known: true}
	p.endpoint = v6
	b.m.resetPeersLocked(time.Now())
	b.m.mu.Unlock()
	if got := b.wgEndpoint(t, a); got != "" {
		t.Fatal("送れない住所が残った", got)
	}
}

// 1つのプロセスで2台をループバックでつなぎ、片方のネットワークが変わった（ソケットを開き直し、
// ポート＝住所の候補も変わった）ことにする。相手が新しい候補を知ると、ハンドシェイクがやり直されて通じる。
func TestNetworkChangeRecoversHandshake(t *testing.T) {
	a := newTestNode(t, "10.77.0.2")
	b := newTestNode(t, "10.77.0.3")
	a.know(b)
	b.know(a)
	key := []byte("0123456789abcdef0123456789abcdef")
	a.m.learnPeer(b.m.st.Pub, b.m.st.WgPub, []string{b.addr().String()}, key)
	b.m.learnPeer(a.m.st.Pub, a.m.st.WgPub, []string{a.addr().String()}, key)
	// 2台が同時に始めたハンドシェイクがぶつかると、WireGuard は5秒後に送り直す
	if !sendUntil(t, a, b, 15*time.Second) || !sendUntil(t, b, a, 15*time.Second) {
		t.Fatal("最初につながらない")
	}
	oldA := a.addr()

	// a のネットワークが変わった：別のポートで開き直す（新しい住所）。そのあと reconnect（同じポートで開き直し）
	if err := a.m.dev.IpcSet("listen_port=0\n"); err != nil {
		t.Fatal(err)
	}
	a.m.reconnect("テスト")
	if a.addr() == oldA || a.m.bind.localPort() == 0 {
		t.Fatal("開き直せていない", a.addr())
	}
	a.m.mu.Lock()
	if a.m.port != a.m.bind.localPort() {
		t.Fatal("ポートの記録が古い")
	}
	a.m.mu.Unlock()
	drain(a.got)
	drain(b.got)

	// b がまだ a の古い住所へ送っているなら届かない
	// （開き直す前に a が送ったパケットが遅れて新しいソケットから出ると、b の WireGuard はそちらへ移るので、そのときは調べない）
	time.Sleep(200 * time.Millisecond)
	drain(a.got)
	if b.wgEndpoint(t, a) == oldA.String() && sendUntil(t, b, a, 700*time.Millisecond) {
		t.Fatal("古い住所へ届いた（ソケットが開き直されていない）")
	}
	// a の新しい候補が届く（RESP / FIN）。b は送り先を切り替え、通じるようになる
	b.m.learnPeer(a.m.st.Pub, a.m.st.WgPub, []string{a.addr().String()}, nil)
	if got := b.wgEndpoint(t, a); got != a.addr().String() {
		t.Fatal(got)
	}
	if !sendUntil(t, b, a, 10*time.Second) {
		t.Fatal("住所が変わったあと b → a が通じない")
	}
	if !sendUntil(t, a, b, 5*time.Second) {
		t.Fatal("住所が変わったあと a → b が通じない")
	}
	// STUN とパンチは、開き直したソケットでも onControl に届く
	b.m.mu.Lock()
	b.m.peers[a.m.st.Pub].punchUntil = time.Now().Add(5 * time.Second)
	b.m.mu.Unlock()
	a.m.mu.Lock()
	before := a.m.peers[b.m.st.Pub].punchRx
	a.m.mu.Unlock()
	deadline := time.Now().Add(5 * time.Second)
	go b.m.punchLoop(t.Context())
	for {
		a.m.mu.Lock()
		n := a.m.peers[b.m.st.Pub].punchRx
		a.m.mu.Unlock()
		if n > before {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("開き直したソケットにパンチが届かない")
		}
		time.Sleep(50 * time.Millisecond)
	}
}
