package core

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip44"
)

// 複数の本人の鍵（DESIGN.md §19「複数の鍵」）のテスト。

// addOwner は、本人の鍵をもう 1 つ足す（Keychain に足すのと同じ。テストの keyring に入れる）。秘密鍵・公開鍵・NIP-46 署名の公開鍵。
func (f *signerFixture) addOwner() (sk, owner, pub string) {
	f.t.Helper()
	sk = nostr.GeneratePrivateKey()
	owner, _ = nostr.GetPublicKey(sk)
	f.ap.ring.(testKeyring)[owner] = sk
	pub, err := SignerOwnerPubkey(f.dir, owner)
	if err != nil {
		f.t.Fatal(err)
	}
	return sk, owner, pub
}

// connectTo は、頼む側 c を本人の鍵 owner の bunker（c.signer）に結ぶ。origin はつなぎの Origin。
func (f *signerFixture) connectTo(c *testClient, owner, origin string) *nip46Response {
	f.t.Helper()
	return f.callFrom(c, origin, f.request(c, "connect", c.signer, f.secretFor(owner, SignerClientApp)))
}

// callFrom は call と同じ。origin はつなぎの HTTP の Origin。
func (f *signerFixture) callFrom(c *testClient, origin string, ev *nostr.Event) *nip46Response {
	f.t.Helper()
	out := f.s.handleFrom(context.Background(), f.device, origin, ev)
	if out == nil {
		f.t.Fatal("答えがない")
	}
	if out.PubKey != c.signer {
		f.t.Fatal("答えたNIP-46 署名の鍵がちがう")
	}
	var r nip46Response
	plain, err := nip44.Decrypt(out.Content, c.ck)
	if err != nil {
		f.t.Fatal(err)
	}
	json.Unmarshal([]byte(plain), &r)
	return &r
}

func signedBy(t *testing.T, r *nip46Response) string {
	t.Helper()
	var ev nostr.Event
	if err := json.Unmarshal([]byte(wantOK(t, r)), &ev); err != nil {
		t.Fatal(err)
	}
	if ok, _ := ev.CheckSignature(); !ok {
		t.Fatal("署名が不正")
	}
	return ev.PubKey
}

// 2 つの本人の鍵：NIP-46 署名の鍵は鍵ごとにちがい、頼む側はつないだ bunker の鍵に結ばれる。get_public_key・sign_event・
// 暗号化は、その頼む側の鍵で（自動で署名でも、毎回確認の承認でも）。ほかの鍵の secret では結べない。
func TestSignerTwoOwners(t *testing.T) {
	f := newSignerFixture(t)
	f.s.keyring = f.ap.ring
	_, owner2, pub2 := f.addOwner()
	if pub2 == f.pub {
		t.Fatal("NIP-46 署名の鍵が本人の鍵ごとにちがわない")
	}
	ev := func(content string) string {
		b, _ := json.Marshal(nostr.Event{Kind: 1, CreatedAt: nostr.Timestamp(f.clock.Unix()), Tags: nostr.Tags{}, Content: content})
		return string(b)
	}

	a := f.client()                                    // 1 つ目の鍵の bunker
	b := f.clientFor(pub2, nostr.GeneratePrivateKey()) // 2 つ目の鍵の bunker
	wantOK(t, f.connectTo(a, f.owner, ""))
	r := f.connectTo(b, owner2, "")
	wantOK(t, r)
	if last := f.ap.reqs[len(f.ap.reqs)-1]; last.Method != "connect" || last.Owner != owner2 {
		t.Fatalf("connect の承認に本人の鍵がない: %+v", last)
	}
	if wantOK(t, f.do(a, "get_public_key")) != f.owner || wantOK(t, f.do(b, "get_public_key")) != owner2 {
		t.Fatal("get_public_key")
	}
	// 毎回確認（connect の既定は ask）：承認の依頼にその鍵、承認で渡した keyring のその鍵で署名する
	if signedBy(t, f.do(a, "sign_event", ev("a"))) != f.owner {
		t.Fatal("a の署名の鍵")
	}
	if last := f.ap.reqs[len(f.ap.reqs)-1]; last.Owner != f.owner {
		t.Fatalf("%+v", last)
	}
	if signedBy(t, f.do(b, "sign_event", ev("b"))) != owner2 {
		t.Fatal("b の署名の鍵")
	}
	if last := f.ap.reqs[len(f.ap.reqs)-1]; last.Owner != owner2 {
		t.Fatalf("%+v", last)
	}
	// 自動で署名：承認なしで、その頼む側の鍵
	if err := SignerSetPolicy(f.dir, owner2, b.pub, SignerPolicyAuto); err != nil {
		t.Fatal(err)
	}
	n := f.ap.count()
	if signedBy(t, f.do(b, "sign_event", ev("b2"))) != owner2 || f.ap.count() != n {
		t.Fatal("自動で署名の鍵")
	}
	peerSK := nostr.GeneratePrivateKey()
	peer, _ := nostr.GetPublicKey(peerSK)
	ct := wantOK(t, f.do(b, "nip44_encrypt", peer, "to peer"))
	if got, err := (localOwnerKey{sk: peerSK}).Decrypt("nip44", owner2, ct); err != nil || got != "to peer" {
		t.Fatal("nip44_encrypt の鍵", err)
	}

	// 同じ頼む側の公開鍵で両方の鍵に：記録は 2 つ、答えはそれぞれの鍵
	both := nostr.GeneratePrivateKey()
	c1, c2 := f.clientFor(f.pub, both), f.clientFor(pub2, both)
	wantOK(t, f.connectTo(c1, f.owner, ""))
	wantOK(t, f.connectTo(c2, owner2, ""))
	if wantOK(t, f.do(c1, "get_public_key")) != f.owner || wantOK(t, f.do(c2, "get_public_key")) != owner2 {
		t.Fatal("同じ頼む側で 2 つの鍵")
	}
	if list, _ := SignerClients(f.dir); len(list) != 4 {
		t.Fatal(list)
	}
	// 外すのは、その鍵の記録だけ
	if err := SignerRevoke(f.dir, owner2, c2.pub); err != nil {
		t.Fatal(err)
	}
	wantErr(t, f.do(c2, "ping"), "not connected")
	wantOK(t, f.do(c1, "ping"))

	// ほかの鍵の secret は、この鍵の bunker では使えない
	d := f.clientFor(pub2, nostr.GeneratePrivateKey())
	wantErr(t, f.call(d, f.device, f.request(d, "connect", pub2, f.secretFor(f.owner, SignerClientApp))), "invalid or expired secret")
}

// 同じ Origin の許可を使い回すのは、同じ本人の鍵の中だけ。ほかの鍵では新しく許す。
func TestSignerOriginPerOwner(t *testing.T) {
	f := newSignerFixture(t)
	_, owner2, pub2 := f.addOwner()
	const origin = "https://chat.example.com"
	wantOK(t, f.connectTo(f.client(), f.owner, origin))
	if f.ap.count() != 1 {
		t.Fatal(f.ap.count())
	}
	wantOK(t, f.connectTo(f.client(), f.owner, origin)) // ログインし直し：同じ鍵なら聞かない
	if f.ap.count() != 1 {
		t.Fatal("同じ鍵・同じ Origin で承認を頼んだ")
	}
	wantOK(t, f.connectTo(f.clientFor(pub2, nostr.GeneratePrivateKey()), owner2, origin))
	if f.ap.count() != 2 {
		t.Fatal("ちがう鍵なのに、ほかの鍵の Origin の許可を使った")
	}
	// 決まりの変更も、その鍵の同じ Origin の頼む側だけ
	list, _ := SignerClients(f.dir)
	var first SignerClient
	for _, c := range list {
		if c.Owner == f.owner {
			first = c
		}
	}
	if err := SignerSetPolicy(f.dir, f.owner, first.Client, SignerPolicyAuto); err != nil {
		t.Fatal(err)
	}
	list, _ = SignerClients(f.dir)
	for _, c := range list {
		if (c.Owner == f.owner) != (c.Policy == SignerPolicyAuto) {
			t.Fatalf("決まりがほかの鍵にも変わった: %+v", list)
		}
	}
}

// 前の版の signer.json（本人の鍵は 1 つ、sk だけ）：SignerAdoptLegacy で今の本人の鍵のものにすると、bunker の公開鍵は
// 変わらず、つないだ頼む側は許可と決まりのまま使える。
func TestSignerLegacyMigration(t *testing.T) {
	dir := t.TempDir()
	legacySK := nostr.GeneratePrivateKey()
	legacyPub, _ := nostr.GetPublicKey(legacySK)
	ownerSK := nostr.GeneratePrivateKey()
	owner, _ := nostr.GetPublicKey(ownerSK)
	clientSK := nostr.GeneratePrivateKey()
	clientPub, _ := nostr.GetPublicKey(clientSK)
	old := `{"sk":"` + legacySK + `","clients":[{"client":"` + clientPub + `","device":"local","kind":"app","perms":["sign_event"],"added":1,"origin":"https://chat.example.com","policy":"auto","count":3}],"secrets":[]}`
	if err := os.WriteFile(signerPath(dir), []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	ap := &scriptedApprover{mode: "deny", ring: testKeyring{owner: ownerSK}}
	s, err := newSigner(dir, ap)
	if err != nil {
		t.Fatal(err)
	}
	s.keyring = ap.ring
	ap.s = s
	if list, _ := SignerClients(dir); len(list) != 0 {
		t.Fatal("移す前に、どの鍵のものでもない頼む側を見せた", list)
	}
	if err := SignerAdoptLegacy(dir, owner); err != nil {
		t.Fatal(err)
	}
	if err := SignerAdoptLegacy(dir, owner); err != nil { // 2 回目は何もしない
		t.Fatal(err)
	}
	if pub, _ := SignerOwnerPubkey(dir, owner); pub != legacyPub {
		t.Fatal("bunker の公開鍵が変わった")
	}
	list, _ := SignerClients(dir)
	if len(list) != 1 || list[0].Owner != owner || list[0].Policy != SignerPolicyAuto || list[0].Count != 3 || list[0].Origin != "https://chat.example.com" {
		t.Fatalf("%+v", list)
	}
	f := &signerFixture{t: t, dir: dir, s: s, ap: ap, ownerSK: ownerSK, owner: owner, pub: legacyPub, clock: time.Now(), device: signerLocalDevice}
	s.now = func() time.Time { return f.clock }
	c := f.clientFor(legacyPub, clientSK)
	ev, _ := json.Marshal(nostr.Event{Kind: 1, CreatedAt: nostr.Timestamp(f.clock.Unix()), Tags: nostr.Tags{}, Content: "x"})
	r := f.callFrom(c, "https://chat.example.com", f.request(c, "sign_event", string(ev)))
	if signedBy(t, r) != owner || ap.count() != 0 {
		t.Fatal("前の版の頼む側が、承認なしで本人の鍵で署名できない")
	}
	// 2 つ目の鍵は、新しいNIP-46 署名の鍵
	other, _ := nostr.GetPublicKey(nostr.GeneratePrivateKey())
	if pub2, _ := SignerOwnerPubkey(dir, other); pub2 == legacyPub || pub2 == "" {
		t.Fatal("2 つ目の鍵のNIP-46 署名の鍵")
	}
}

// 本人の鍵を消すと、その鍵に結ばれた頼む側と secret、NIP-46 署名の鍵も消える。ほかの鍵のものは残る。
func TestSignerRemoveOwner(t *testing.T) {
	f := newSignerFixture(t)
	_, owner2, pub2 := f.addOwner()
	a := f.client()
	b := f.clientFor(pub2, nostr.GeneratePrivateKey())
	wantOK(t, f.connectTo(a, f.owner, ""))
	wantOK(t, f.connectTo(b, owner2, ""))
	f.secretFor(owner2, SignerClientApp) // まだ使っていない bunker
	if err := SignerRemoveOwner(f.dir, owner2); err != nil {
		t.Fatal(err)
	}
	list, _ := SignerClients(f.dir)
	if len(list) != 1 || list[0].Owner != f.owner {
		t.Fatalf("%+v", list)
	}
	var sf signerFile
	loadJSON(signerPath(f.dir), &sf)
	if sf.ownerRec(owner2) != nil || len(sf.Secrets) != 0 {
		t.Fatalf("消した鍵のものが残った: %+v", sf)
	}
	if out := f.s.handle(context.Background(), f.device, f.request(b, "ping")); out != nil {
		t.Fatal("消した鍵の bunker に答えた")
	}
	wantOK(t, f.do(a, "ping"))
}
