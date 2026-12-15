package core

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"
)

// 中継の userspace の e2e（DESIGN §23.6）。リレーなし、ループバック、1つのプロセス。
//
//	r（管理者、relay）、a、b。a↔r と b↔r は直接つながる。a↔b の直接は、相手の住所を届かないポートにして塞ぐ。
//
// a から b へ、r を通して ping と HTTP が通る。塞ぎを外すと（正しい住所を教えると）直接へ戻り、r は送り直すのをやめる。
func TestRelayUserspaceE2E(t *testing.T) {
	old := relayGrace.Load()
	relayGrace.Store(int64(time.Second))
	defer relayGrace.Store(old)

	rTop, aTop, bTop := t.TempDir(), t.TempDir(), t.TempDir()
	Init(rTop)
	id := makeNetwork(t, rTop, "r", aTop, "a", "home", "10.85.0.0/16", "h.mesh")
	rNet := NetDir(rTop, id)
	addMember(t, rNet, bTop, "b", nil)
	if _, err := AdminRelay(rNet, "r", true); err != nil {
		t.Fatal(err)
	}
	copyRoster(t, rNet, NetDir(aTop, id), NetDir(bTop, id))

	r := startE2ENode(t, "r", rTop, false)
	a := startE2ENode(t, "a", aTop, false)
	b := startE2ENode(t, "b", bTop, false)
	mr, ma, mb := r.mesh(t, id), a.mesh(t, id), b.mesh(t, id)

	connect(t, id, r, a)
	connect(t, id, r, b)
	// a↔b：届かない住所だけを教える（ホールパンチは返事がなく、直接はつながらない）。パンチの期限は過ぎたことにする
	dead := fmt.Sprintf("127.0.0.1:%d", freeUDPPort(t))
	key := []byte("0123456789abcdef0123456789abcdef")
	ma.learnPeer(mb.st.Pub, mb.st.WgPub, []string{dead}, key)
	mb.learnPeer(ma.st.Pub, ma.st.WgPub, []string{dead}, key)
	for _, m := range []*Mesh{ma, mb} {
		m.mu.Lock()
		for _, p := range m.peers {
			if p.name == "a" || p.name == "b" {
				p.punchUntil = time.Now()
			}
		}
		m.mu.Unlock()
	}
	pingUntil(t, a, "r.h.mesh", 20*time.Second)
	pingUntil(t, b, "r.h.mesh", 20*time.Second)

	// b の HTTP（メッシュ IP で待ち受け）
	l, err := mb.listenMesh(8080)
	if err != nil {
		t.Fatal(err)
	}
	go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "b ok") }))
	t.Cleanup(func() { l.Close() })

	// 中継で届く
	pingUntil(t, a, "b.h.mesh", 60*time.Second)
	pingUntil(t, b, "a.h.mesh", 20*time.Second)
	deadline := time.Now().Add(60 * time.Second)
	for {
		body, err := httpGet(socksHTTP(a), "http://b.h.mesh:8080/")
		if err == nil && body == "b ok" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("a → b の HTTP（中継）:", body, err)
		}
		time.Sleep(300 * time.Millisecond)
	}
	if mr.relayTun.forwarded.Load() == 0 || ma.relayTun.relayed.Load() == 0 || mb.relayTun.accepted.Load() == 0 {
		t.Fatal("中継を通っていない", mr.relayTun.forwarded.Load(), ma.relayTun.relayed.Load(), mb.relayTun.accepted.Load())
	}
	peerState := func(m *Mesh, name string) PeerStatus {
		for _, p := range m.snapshot().Peers {
			if p.Name == name {
				return p
			}
		}
		return PeerStatus{}
	}
	if p := peerState(ma, "b"); p.StateCode != "relayed" || p.Via != "r" {
		t.Fatal("a から見た b の状態", p.StateCode, p.Via)
	}
	if p := peerState(ma, "r"); p.StateCode != "direct" {
		t.Fatal("a から見た r の状態", p.StateCode)
	}

	// 塞ぎを外す：正しい住所を教えると直接へ戻る
	ma.learnPeer(mb.st.Pub, mb.st.WgPub, []string{fmt.Sprintf("127.0.0.1:%d", mb.bind.localPort())}, key)
	mb.learnPeer(ma.st.Pub, ma.st.WgPub, []string{fmt.Sprintf("127.0.0.1:%d", ma.bind.localPort())}, key)
	deadline = time.Now().Add(60 * time.Second)
	for peerState(ma, "b").StateCode != "direct" || peerState(mb, "a").StateCode != "direct" {
		if time.Now().After(deadline) {
			t.Fatal("直接へ戻らない", peerState(ma, "b").StateCode, peerState(mb, "a").StateCode)
		}
		pingUntil(t, a, "b.h.mesh", 5*time.Second)
		time.Sleep(500 * time.Millisecond)
	}
	// 中継の決まりが直接へ戻るまで待ち、その後は r を通らない
	deadline = time.Now().Add(20 * time.Second)
	for {
		_, va := ma.relayPlan.Load().viaOf(netip.MustParseAddr(mb.me.IP))
		_, vb := mb.relayPlan.Load().viaOf(netip.MustParseAddr(ma.me.IP))
		if !va && !vb {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("中継の決まりが残っている")
		}
		time.Sleep(200 * time.Millisecond)
	}
	n0 := mr.relayTun.forwarded.Load()
	for i := 0; i < 3; i++ {
		pingUntil(t, a, "b.h.mesh", 5*time.Second)
		pingUntil(t, b, "a.h.mesh", 5*time.Second)
	}
	if body, err := httpGet(socksHTTP(a), "http://b.h.mesh:8080/"); err != nil || body != "b ok" {
		t.Fatal("a → b の HTTP（直接）:", body, err)
	}
	if n := mr.relayTun.forwarded.Load(); n != n0 {
		t.Fatal("直接へ戻ったのに r が送り直した", n0, n)
	}
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	p := c.LocalAddr().(*net.UDPAddr).Port
	c.Close()
	return p
}
