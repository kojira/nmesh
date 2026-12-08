//go:build !race

package core

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

// go-nostr の Relay は閉じるときに -race に引っかかるので、リレーを使うこのテストは -race では動かさない（DESIGN.md §16）。

// 1 つのプロセスで 3 台（a：管理者、b：前の形の招待で参加、c：招待 v2 で参加）をテスト用のリレーでつなぐ（§19.5 の 2）。
//  1. a が前の形のネットワークを作り、b を足す（招待 v1）→ adopt（持ち主を足す）→ c を足す（招待 v2）
//  2. 起動。b は a の名簿で持ち主を覚え、c ははじめから持ち主で確かめる
//  3. 本人が一覧（epoch 2）で b を管理者に足す → b が配った名簿を c が受け入れる
//  4. 本人が b を抜いた一覧（epoch 3）を出す → b が古い一覧（epoch 2）で大きな版の名簿を出しても、c は断る
func TestOwnerAdminSetEndToEnd(t *testing.T) {
	relay := newFakeRelay(t, false)
	a, b, c := t.TempDir(), t.TempDir(), t.TempDir()
	for _, d := range []string{a, b, c} {
		if _, err := Init(d); err != nil {
			t.Fatal(err)
		}
	}
	if err := Admin(a, []string{"create", "a"}); err != nil {
		t.Fatal(err)
	}
	pubOf := func(d string) string { st, _ := loadState(d); return st.Pub }
	pa, pb, pc := pubOf(a), pubOf(b), pubOf(c)
	addB, err := AdminAdd(a, pb, "b")
	if err != nil {
		t.Fatal(err)
	}
	ownerSK := nostr.GeneratePrivateKey()
	owner, _ := nostr.GetPublicKey(ownerSK)
	signer, _ := newTestOwnerSigner(ownerSK)
	if _, err := OwnerAdopt(context.Background(), a, signer); err != nil {
		t.Fatal(err)
	}
	addC, err := AdminAdd(a, pc, "c")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(mustB64JSON(t, addB.Invite), `"v":1`) || !strings.Contains(mustB64JSON(t, addC.Invite), `"v":2`) {
		t.Fatal("招待の版が違う")
	}
	if err := Join(b, addB.Invite); err != nil {
		t.Fatal(err)
	}
	if err := Join(c, addC.Invite); err != nil {
		t.Fatal(err)
	}

	over, _ := json.Marshal(map[string]any{"relays": []string{relay.url()}, "stun": []string{}, "listen_port": 0, "socks": "", "dns": "", "mode": "userspace"})
	var logMu sync.Mutex
	var logs []string
	start := func(name, dir string) *Node {
		n, err := Start(dir, over, func(s string) {
			logMu.Lock()
			logs = append(logs, time.Now().Format("15:04:05.000 ")+name+": "+s)
			logMu.Unlock()
		})
		if err != nil {
			t.Fatal(name, err)
		}
		t.Cleanup(n.Stop)
		return n
	}
	t.Cleanup(func() {
		if t.Failed() {
			logMu.Lock()
			t.Log("\n" + strings.Join(logs, "\n"))
			logMu.Unlock()
		}
	})
	na, nb, nc := start("a", a), start("b", b), start("c", c)

	rosterOf := func(n *Node) *Roster {
		n.m.mu.Lock()
		defer n.m.mu.Unlock()
		return n.m.roster
	}
	waitFor := func(what string, d time.Duration, ok func() bool) {
		t.Helper()
		deadline := time.Now().Add(d)
		for !ok() {
			if time.Now().After(deadline) {
				t.Fatalf("待っても %s にならない", what)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	epochIs := func(n *Node, e int64) func() bool {
		return func() bool { r := rosterOf(n); return r != nil && r.adminEpoch() == e }
	}

	// 2. 全員が epoch 1 の名簿を持つ。b は持ち主を覚え、config.json にも書く
	for _, n := range []*Node{na, nb, nc} {
		waitFor("epoch 1 の名簿", 30*time.Second, epochIs(n, 1))
	}
	if !nb.m.isAdmin(pa) || nb.m.isAdmin(pb) {
		t.Fatal("b：一覧で管理者を判定していない")
	}
	waitFor("b が持ち主を覚える", 5*time.Second, func() bool {
		var cfg Config
		loadJSON(filepath.Join(b, "config.json"), &cfg)
		return cfg.Owner == owner
	})
	if nb.m.trust().Owner != owner || nc.m.trust().Owner != owner {
		t.Fatal("持ち主を覚えていない")
	}

	// 3. 本人が b を管理者に足す（epoch 2）。a が配る
	if _, err := OwnerSetAdmins(context.Background(), a, signer, []string{pa, pb}); err != nil {
		t.Fatal(err)
	}
	na.Reload(context.Background())
	for _, n := range []*Node{na, nb, nc} {
		waitFor("epoch 2 の名簿", 30*time.Second, epochIs(n, 2))
	}
	if !nc.m.isAdmin(pb) {
		t.Fatal("c：b を管理者と見ない")
	}
	// b が管理者として名簿を配る（a の名簿を写し、b の鍵で署名して、合図を送る）
	r, _ := loadAdminRoster(a)
	if err := saveJSON(adminRosterPath(b), r, 0600); err != nil {
		t.Fatal(err)
	}
	byB, err := adminPublish(mustState(t, b), r)
	if err != nil {
		t.Fatal(err)
	}
	nb.Reload(context.Background())
	waitFor("c が b の名簿を受け入れる", 30*time.Second, func() bool {
		r := rosterOf(nc)
		return r != nil && r.Version == byB.Roster.Version
	})
	if ev := rosterEvOf(nc); ev == nil || ev.PubKey != pb {
		t.Fatal("c の名簿が b の署名ではない")
	}

	// 4. b を盗まれた：本人が b を抜いた一覧（epoch 3）を出し、a が配る
	time.Sleep(5 * time.Millisecond) // 版（ミリ秒）を b のものより大きく
	if _, err := OwnerSetAdmins(context.Background(), a, signer, []string{pa}); err != nil {
		t.Fatal(err)
	}
	na.Reload(context.Background())
	waitFor("c が epoch 3 の名簿を受け入れる", 30*time.Second, epochIs(nc, 3))
	cur := rosterOf(nc)
	// 盗んだ人：b の鍵と古い一覧（epoch 2）で、とても大きな版の名簿を出す（メンバーから a を外す）
	stolen := *r
	stolen.Version = cur.Version * 1000
	stolen.Members = []Member{*stolen.member(pb), *stolen.member(pc)}
	sb := mustState(t, b)
	ev, err := stolen.sign(sb.Keys.NostrSK)
	if err != nil {
		t.Fatal(err)
	}
	if nc.m.offerRoster(&ev) {
		t.Fatal("c が抜かれた管理者の名簿を受け入れた")
	}
	if _, err := acceptRoster(&ev, nc.m.trust(), cur, time.Now(), false); err == nil || !strings.Contains(err.Error(), "古い epoch") {
		t.Fatal(err)
	}
	// 新しい一覧（epoch 3）を貼り付けても、b は一覧にないので通らない
	stolen.AdminSet = cur.AdminSet
	ev2, _ := stolen.sign(sb.Keys.NostrSK)
	if nc.m.offerRoster(&ev2) {
		t.Fatal("c が一覧にない端末の名簿を受け入れた")
	}
	if got := rosterOf(nc); got.Version != cur.Version || got.adminEpoch() != 3 || got.member(pa) == nil {
		t.Fatal("c の名簿が変わった", got.Version)
	}
	// 新しい世代の鍵と更新の合図も、b からは受けない
	if nc.m.isAdmin(pb) || !nc.m.isAdmin(pa) {
		t.Fatal("c：抜かれた b を管理者と見ている")
	}
	// 起動し直しても（手元の名簿を読む）、epoch 3 のまま
	nc.Stop()
	nc2 := start("c2", c)
	waitFor("c が手元の名簿を読む", 10*time.Second, epochIs(nc2, 3))
	if nc2.m.isAdmin(pb) {
		t.Fatal("起動し直した c が b を管理者と見ている")
	}
	if _, err := os.Stat(filepath.Join(c, "roster-event.json")); err != nil {
		t.Fatal(err)
	}
}

func mustState(t *testing.T, dir string) *State {
	t.Helper()
	st, err := loadState(dir)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func rosterEvOf(n *Node) *nostr.Event {
	n.m.mu.Lock()
	defer n.m.mu.Unlock()
	return n.m.rosterEv
}
