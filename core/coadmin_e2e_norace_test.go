//go:build !race

package core

import (
	"context"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// 管理者を増やす（DESIGN §24）の userspace の e2e。手元のテスト用リレー（fakeRelay）を通す。1つのプロセス。
// go-nostr の Relay は閉じるときに -race に引っかかるので、-race では動かさない（DESIGN.md §16）。
//
//	A（作った端末、CA）、B、C。A が B を管理者にし、B が C の reach を変える → A と C が受け取る。
//	A が D を管理者として招待し、D が名簿を変える → A が受け取る。
//	A が B を戻す → B は管理の操作ができず、B が署名した名簿は A も C も受け付けない。
//	D が C を外す（D が鍵の世代を新しくする）→ A と B が新しい世代を受け取る。
func TestCoAdminUserspaceE2E(t *testing.T) {
	relay := newFakeRelay(t, false)
	aTop, bTop, cTop, dTop := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()
	Init(aTop)
	res, err := AdminCreate(aTop, "a", "home", "10.86.0.0/16", "co.mesh")
	if err != nil {
		t.Fatal(err)
	}
	id := res.Roster.Network
	aNet := NetDir(aTop, id)
	if _, err := CAInit(aNet); err != nil {
		t.Fatal(err)
	}
	addMember(t, aNet, bTop, "b", nil)
	addMember(t, aNet, cTop, "c", nil)
	bNet, cNet := NetDir(bTop, id), NetDir(cTop, id)
	copyRoster(t, aNet, bNet, cNet)

	start := func(name, top string) *e2eNode {
		e := &e2eNode{name: name, top: top, socks: freeLoopbackAddr(t)}
		over := `{"relays":["` + relay.url() + `"],"stun":[],"listen_port":0,"mode":"userspace","socks":"` + e.socks + `","dns":"","dns_install":false}`
		n, err := Start(top, []byte(over), func(s string) { t.Logf("%s: %s", name, s) })
		if err != nil {
			t.Fatal(name, err)
		}
		e.n = n
		t.Cleanup(n.Stop)
		return e
	}
	a, b, c := start("a", aTop), start("b", bTop), start("c", cTop)
	ma, mb, mc := a.mesh(t, id), b.mesh(t, id), c.mesh(t, id)
	ctx := context.Background()

	rosterOf := func(m *Mesh) *Roster {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.roster
	}
	waitFor := func(what string, d time.Duration, ok func() bool) {
		t.Helper()
		deadline := time.Now().Add(d)
		for !ok() {
			if time.Now().After(deadline) {
				t.Fatal("待ちきれない:", what)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}

	// A が B を管理者にする（ctl.sock と同じ口）
	refill(ma, mb, mc)
	if _, err := a.n.Admin(ctx, "", []string{"promote", "b"}); err != nil {
		t.Fatal(err)
	}
	waitFor("B が管理者になる", 60*time.Second, func() bool { return IsAdmin(bNet) })

	// B が C の reach を変える。A と C が受け取る
	refill(ma, mb, mc)
	if _, err := b.n.Admin(ctx, "", []string{"reach", "c", "a,b"}); err != nil {
		t.Fatal("B の管理の操作:", err)
	}
	reachSet := func(m *Mesh) bool {
		r := rosterOf(m)
		return r != nil && slices.Equal(r.byName("c").Reach, []string{"a", "b"})
	}
	waitFor("A が B の変更を受け取る", 60*time.Second, func() bool { return reachSet(ma) })
	waitFor("C が B の変更を受け取る", 60*time.Second, func() bool { return reachSet(mc) })
	if r, err := loadAdminRoster(aNet); err != nil || !slices.Equal(r.byName("c").Reach, []string{"a", "b"}) {
		t.Fatal("A の管理の元の名簿に B の変更がない:", err)
	}

	// A が D を管理者として招待する。D が参加し、名簿を変える（世代も新しくなる）→ A が受け取る
	refill(ma, mb, mc)
	npub, err := NewPendingKey(dTop)
	if err != nil {
		t.Fatal(err)
	}
	add, err := a.n.Admin(ctx, "", []string{"add", npub, "d", "--admin"})
	if err != nil {
		t.Fatal(err)
	}
	if err := Join(dTop, add.Invite); err != nil {
		t.Fatal(err)
	}
	dNet := NetDir(dTop, id)
	d := start("d", dTop)
	md := d.mesh(t, id)
	waitFor("D が名簿と管理者の名簿を受け取る", 60*time.Second, func() bool { return rosterOf(md) != nil && IsAdmin(dNet) })
	refill(ma, mb, mc, md)
	if _, err := d.n.Admin(ctx, "", []string{"relay", "b", "on"}); err != nil {
		t.Fatal("D の管理の操作:", err)
	}
	relayOn := func(m *Mesh) bool {
		r := rosterOf(m)
		return r != nil && r.byName("b").Relay
	}
	waitFor("A が D の変更を受け取る", 60*time.Second, func() bool { return relayOn(ma) })
	waitFor("B が D の変更を受け取る", 60*time.Second, func() bool { return relayOn(mb) })

	// A が B を戻す
	refill(ma, mb, mc, md)
	if _, err := a.n.Admin(ctx, "", []string{"demote", "b"}); err != nil {
		t.Fatal(err)
	}
	waitFor("B が管理者から外れる", 60*time.Second, func() bool {
		if IsAdmin(bNet) {
			return false
		}
		for _, m := range []*Mesh{ma, mc, md} {
			if slices.Contains(m.trustedAdmins(), mb.st.Pub) {
				return false
			}
		}
		return true
	})
	if _, err := b.n.Admin(ctx, "", []string{"reach", "c", "all"}); err == nil {
		t.Fatal("外された B が名簿を変えられた")
	}
	// B が自分で署名した名簿（古い管理者の名簿から）：A・C・D は受け付けない
	r := *rosterOf(mb)
	r.Version++
	r.Admins = append(slices.Clone(r.Admins), mb.st.Pub)
	ev, err := r.sign(mb.st.Keys.NostrSK)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []*Mesh{ma, mc, md} {
		if m.offerRoster(&ev) {
			t.Fatal("外された B の名簿を受け付けた")
		}
	}
	// B の名簿を送らせても（答えに付く）、だれも受け付けない：A の版のまま
	saveJSON(filepath.Join(bNet, "roster-event.json"), &ev, 0600)
	mb.reload(ctx)
	time.Sleep(2 * time.Second)
	if rosterOf(ma).Version >= r.Version || rosterOf(mc).Version >= r.Version {
		t.Fatal("外された B の名簿が広まった")
	}
	if rosterOf(mb).Version >= r.Version {
		t.Fatal("B 自身が、外されたあとの自分の名簿を適用した")
	}

	// D（招待された管理者）が C を外す：ネットワーク鍵の世代を D が新しくする → A と B が受け取る。C は受け取らない
	refill(ma, mb, mc, md)
	if _, err := d.n.Admin(ctx, "", []string{"remove", "c"}); err != nil {
		t.Fatal(err)
	}
	gen := md.curGen()
	waitFor("A と B が D の新しい世代を受け取る", 60*time.Second, func() bool {
		return ma.curGen() == gen && mb.curGen() == gen && rosterOf(ma).byName("c") == nil
	})
	if mc.curGen() == gen {
		t.Fatal("外された C が新しい世代の鍵を持っている")
	}
}

// refill は、送信の上限（relayGuard）を満たす。操作が短い間に続くので、1分待つ代わり。
func refill(ms ...*Mesh) {
	for _, m := range ms {
		m.guard.mu.Lock()
		m.guard.tokens = relayPublishBurst
		m.guard.mu.Unlock()
	}
}
