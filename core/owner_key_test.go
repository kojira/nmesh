package core

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip19"
	"github.com/nbd-wtf/go-nostr/nip44"
	"github.com/nbd-wtf/go-nostr/nip49"
)

// 本人の鍵の取り込み（nsec・ncryptsec・hex）と、アプリの中での 1 回の操作（§19.4、§19.5 の 6）。
func TestParseOwnerSecret(t *testing.T) {
	sk := nostr.GeneratePrivateKey() // 使い捨て
	nsec, _ := nip19.EncodePrivateKey(sk)
	ncs, err := nip49.Encrypt(sk, "correct horse", 4, nip49.ClientDoesNotTrackThisData)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ in, pass string }{{nsec, ""}, {"  " + nsec + "\n", ""}, {sk, ""}, {ncs, "correct horse"}} {
		got, err := ParseOwnerSecret(c.in, c.pass)
		if err != nil || got != sk {
			t.Fatalf("%q: %v", c.in[:10], err)
		}
	}
	for _, c := range []struct{ in, pass, want string }{
		{ncs, "", "パスフレーズ"},
		{ncs, "wrong", "ncryptsec を解けません"},
		{"nsec1qqqq", "", "nsec の形式"},
		{"npub1xyz", "", "nsec の形式"},
		{"", "", "nsec の形式"},
	} {
		_, err := ParseOwnerSecret(c.in, c.pass)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%q: %v", c.in, err)
		}
		if strings.Contains(err.Error(), sk) || strings.Contains(err.Error(), "correct horse") {
			t.Fatal("エラーに秘密が入った")
		}
	}
}

func TestOwnerKeyOperations(t *testing.T) {
	sk := nostr.GeneratePrivateKey()
	pub, err := OwnerPubkey(sk)
	if err != nil {
		t.Fatal(err)
	}
	out, err := OwnerSignEvent(sk, `{"kind":1,"content":"hi","tags":[],"created_at":1800000000}`)
	if err != nil {
		t.Fatal(err)
	}
	var ev nostr.Event
	json.Unmarshal([]byte(out), &ev)
	if ok, _ := ev.CheckSignature(); !ok || ev.PubKey != pub || !ev.CheckID() {
		t.Fatal("署名が正しくない", out)
	}
	peerSK := nostr.GeneratePrivateKey()
	peer, _ := nostr.GetPublicKey(peerSK)
	for _, scheme := range []string{"nip04", "nip44"} {
		ct, err := OwnerEncrypt(sk, scheme, peer, "secret text")
		if err != nil {
			t.Fatal(scheme, err)
		}
		pt, err := OwnerDecrypt(sk, scheme, peer, ct)
		if err != nil || pt != "secret text" {
			t.Fatal(scheme, pt, err)
		}
	}
	ck, _ := nip44.GenerateConversationKey(pub, peerSK)
	ct, _ := nip44.Encrypt("from peer", ck)
	if pt, err := OwnerDecrypt(sk, "nip44", peer, ct); err != nil || pt != "from peer" {
		t.Fatal(pt, err)
	}
	if _, err := OwnerSignEvent("zz", "{}"); err == nil {
		t.Fatal("不正な鍵で署名できた")
	}
}

// つないだ頼む側の一覧と、外すこと。外した頼む側の依頼は断る。
func TestSignerClientsAndRevoke(t *testing.T) {
	f := newSignerFixture(t)
	c := f.client()
	f.connect(c, SignerClientApp, "sign_event:1")
	list, err := SignerClients(f.dir)
	if err != nil || len(list) != 1 || list[0].Client != c.pub || list[0].Kind != SignerClientApp || strings.Join(list[0].Perms, ",") != "sign_event:1" {
		t.Fatal(list, err)
	}
	if err := SignerRevoke(f.dir, c.pub); err != nil {
		t.Fatal(err)
	}
	if err := SignerRevoke(f.dir, c.pub); err == nil {
		t.Fatal("2 回外せた")
	}
	if list, _ := SignerClients(f.dir); len(list) != 0 {
		t.Fatal(list)
	}
	wantErr(t, f.do(c, "ping"), "not connected")
	if list, err := SignerClients(t.TempDir()); err != nil || list == nil || len(list) != 0 {
		t.Fatal("署名役を使っていないとき", list, err)
	}
}

// 承認の画面に出す、21780 の今の一覧からの差と、暗号化・復号の本文（アプリが本人の鍵で操作する）。
func TestApprovalRequestCarriesAdminDiffAndInput(t *testing.T) {
	a := AdminSetEntry{Pubkey: strings.Repeat("a", 64), Name: "mac-a"}
	b := AdminSetEntry{Pubkey: strings.Repeat("b", 64), Name: "mac-b"}
	c := AdminSetEntry{Pubkey: strings.Repeat("c", 64), Name: "mac-c"}
	body := func(epoch int64, exp int64, admins ...AdminSetEntry) string {
		x, _ := json.Marshal(AdminSet{V: 1, Type: "admins", Net: "n", Epoch: epoch, Admins: admins, Exp: exp})
		return string(x)
	}
	cur := &AdminSet{Net: "n", Epoch: 2, Admins: []AdminSetEntry{a, b}, Exp: 100}
	d := adminSetDiff(body(3, 200, a, c), cur)
	if len(d.Added) != 1 || d.Added[0] != c || len(d.Removed) != 1 || d.Removed[0] != b || d.Renew {
		t.Fatalf("%+v", d)
	}
	d = adminSetDiff(body(2, 300, b, a), cur)
	if !d.Renew || d.PrevExp != 100 || d.Exp != 300 || len(d.Added)+len(d.Removed) != 0 {
		t.Fatalf("更新 %+v", d)
	}
	d = adminSetDiff(body(1, 300, a), nil)
	if !d.NoPrev || len(d.Added) != 1 {
		t.Fatalf("手元に一覧なし %+v", d)
	}

	f := newSignerFixture(t)
	cl := f.client()
	f.connect(cl, SignerClientApp, "nip44_decrypt")
	peerSK := nostr.GeneratePrivateKey()
	peer, _ := nostr.GetPublicKey(peerSK)
	ck, _ := nip44.GenerateConversationKey(f.owner, peerSK)
	ct, _ := nip44.Encrypt("dm", ck)
	if wantOK(t, f.do(cl, "nip44_decrypt", peer, ct)) != "dm" {
		t.Fatal("nip44_decrypt")
	}
	last := f.ap.reqs[len(f.ap.reqs)-1]
	if last.Input != ct || last.Peer != peer || last.Preview != "" {
		t.Fatalf("%+v", last)
	}
}
