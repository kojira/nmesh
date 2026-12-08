//go:build !race

package core

import (
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

// go-nostr の Relay は閉じるときに -race に引っかかるので、リレーを使うこのテストは -race では動かさない（DESIGN.md §16）。

// NIP-46 の署名役を、メッシュの中だけで端から端まで（§19.5 の 3）。1 つのプロセスで 3 台の userspace：
//   - b：管理者（前の形のネットワーク、CA）。nmesh owner connect / adopt / set-admins を NIP-46 で。
//   - a：署名役（テスト用の本人の鍵と自動の承認）。リレーは a のメッシュ IP の 443、TLS は名簿の CA。
//   - c：メンバー。名簿から外すと、署名役に届かない。
//
// 外のリレーの bunker と nostrconnect は断る。
func TestSignerEndToEndOverMesh(t *testing.T) {
	relay := newFakeRelay(t, false)
	a, b, c := t.TempDir(), t.TempDir(), t.TempDir()
	for _, d := range []string{a, b, c} {
		if _, err := Init(d); err != nil {
			t.Fatal(err)
		}
	}
	if err := Admin(b, []string{"create", "b"}); err != nil {
		t.Fatal(err)
	}
	pa, pb, pc := mustState(t, a).Pub, mustState(t, b).Pub, mustState(t, c).Pub
	addA, err := AdminAdd(b, pa, "a")
	if err != nil {
		t.Fatal(err)
	}
	addC, err := AdminAdd(b, pc, "c")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CAInit(b); err != nil {
		t.Fatal(err)
	}
	if _, err := AdminCert(b, "a", a); err != nil { // a のサーバー証明書（手で写す代わり）
		t.Fatal(err)
	}
	if err := Join(a, addA.Invite); err != nil {
		t.Fatal(err)
	}
	if err := Join(c, addC.Invite); err != nil {
		t.Fatal(err)
	}

	var logMu sync.Mutex
	var logs []string
	start := func(name, dir string) *Node {
		over, _ := json.Marshal(map[string]any{"relays": []string{relay.url()}, "stun": []string{}, "listen_port": 0,
			"socks": freeLoopbackAddr(t), "dns": "", "mode": "userspace"})
		// コマンド（loadState）も同じ SOCKS を使うように、config.json にも書く
		st := mustState(t, dir)
		json.Unmarshal(over, &st.Cfg)
		if err := st.saveConfig(); err != nil {
			t.Fatal(err)
		}
		n, err := Start(dir, nil, func(s string) {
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
	nb, na, nc := start("b", b), start("a", a), start("c", c)
	for _, n := range []*Node{na, nb, nc} {
		select {
		case <-n.Ready():
		case <-time.After(30 * time.Second):
			t.Fatal("起動しない")
		}
	}

	ownerSK := nostr.GeneratePrivateKey()
	owner, _ := nostr.GetPublicKey(ownerSK)
	signer, err := na.StartTestOnlySigner(ownerSK)
	if err != nil {
		t.Fatal(err)
	}

	// b：a の署名役の bunker で owner connect（メッシュの中、TLS は名簿の CA）
	uri, err := SignerBunker(a, SignerClientNmesh, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(uri, "bunker://"+signer.Pubkey()+"?") || !strings.Contains(uri, "relay=wss%3A%2F%2Fa.mesh%2Fnip46") {
		t.Fatal(uri)
	}
	ctx := context.Background()
	var got string
	deadline := time.Now().Add(40 * time.Second)
	for {
		// WireGuard のハンドシェイクを待つ（最初は届かないことがある）。secret は 1 回限りなので、そのたびに出し直す
		c2, cancel := context.WithTimeout(ctx, 8*time.Second)
		got, err = OwnerConnect(c2, b, uri, nil)
		cancel()
		if err == nil || time.Now().After(deadline) {
			break
		}
		uri, _ = SignerBunker(a, SignerClientNmesh, time.Now())
		time.Sleep(time.Second)
	}
	if err != nil || got != owner {
		t.Fatal("owner connect", got, err)
	}
	// 使った secret はもう使えない（同じ文字列でもう一度）
	if _, err := OwnerConnect(ctx, b, uri, nil); err == nil || !strings.Contains(err.Error(), "secret") {
		t.Fatal("同じ secret でもう一度つなげた", err)
	}

	// b：NIP-46 で adopt（nmesh owner adopt と同じ道：owner-signer.json の署名役）
	if err := OwnerCommand(b, []string{"adopt", "--yes"}, strings.NewReader("")); err != nil {
		t.Fatal("adopt", err)
	}
	nb.Reload(ctx)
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
	for _, n := range []*Node{na, nc} {
		waitFor("epoch 1", 30*time.Second, func() bool { r := rosterOf(n); return r != nil && r.adminEpoch() == 1 && r.Owner == owner })
	}

	// b：NIP-46 で管理者の端末の一覧を差し替える（a を足す、epoch 2）
	if err := OwnerCommand(b, []string{"set-admins", "b", "a"}, nil); err != nil {
		t.Fatal("set-admins", err)
	}
	nb.Reload(ctx)
	waitFor("c が epoch 2", 30*time.Second, func() bool { r := rosterOf(nc); return r != nil && r.adminEpoch() == 2 })
	if set := rosterOf(nc).adminSetBody(); !slices.Equal(set.pubkeys(), []string{pb, pa}) {
		t.Fatal(set)
	}
	if !nc.m.isAdmin(pa) {
		t.Fatal("c が a を管理者と見ない")
	}

	// 外のリレー：bunker の relay がメッシュの外なら、つなぐ前に断る
	if _, err := OwnerConnect(ctx, b, "bunker://"+signer.Pubkey()+"?relay=wss%3A%2F%2Frelay.example.com&secret=x", nil); err == nil || !strings.Contains(err.Error(), "メッシュの外") {
		t.Fatal("外のリレーの bunker を受け入れた", err)
	}
	// nostrconnect：外のリレーが書いてあれば断る。自分のリレーだけなら受ける
	cl := nostr.GeneratePrivateKey()
	clPub, _ := nostr.GetPublicKey(cl)
	if err := SignerAcceptNostrConnect(a, "nostrconnect://"+clPub+"?relay=wss%3A%2F%2Frelay.example.com&secret=s", SignerClientApp, time.Now()); err == nil {
		t.Fatal("外のリレーの nostrconnect を受け入れた")
	}
	if err := SignerAcceptNostrConnect(a, "nostrconnect://"+clPub+"?relay=wss%3A%2F%2Fa.mesh%2Fnip46&secret=s", SignerClientApp, time.Now()); err != nil {
		t.Fatal(err)
	}

	// メンバーでない端末：c を名簿から外すと、c からは署名役に届かない（WireGuard で外れ、IP でも 403）
	cIP := netip.MustParseAddr(rosterOf(na).member(pc).IP)
	if _, ok := na.m.memberByIP(cIP); !ok {
		t.Fatal("外す前の c がメンバーでない")
	}
	cUri, _ := SignerBunker(a, SignerClientApp, time.Now())
	if _, err := AdminRemove(b, "c"); err != nil {
		t.Fatal(err)
	}
	nb.Reload(ctx)
	waitFor("a が c を外す", 30*time.Second, func() bool { r := rosterOf(na); return r != nil && r.member(pc) == nil })
	if _, ok := na.m.memberByIP(cIP); ok {
		t.Fatal("a が c の IP をメンバーと見ている")
	}
	cs, err := newBunkerSigner(c, nostr.GeneratePrivateKey(), signer.Pubkey(), "wss://a.mesh/nip46")
	if err != nil {
		t.Fatal(err)
	}
	cs.Wait = 6 * time.Second
	_, _, sec, _ := parseBunkerURI(cUri)
	if _, err := cs.rpc(ctx, "connect", []string{signer.Pubkey(), sec}); err == nil {
		t.Fatal("名簿から外した端末がつながった")
	}
}
