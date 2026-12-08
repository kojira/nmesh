package core

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip04"
	"github.com/nbd-wtf/go-nostr/nip44"
)

// scriptedApprover は承認の依頼を覚え、決めた答え（approve / deny / なし＝時間切れ）を返す。
type scriptedApprover struct {
	mu     sync.Mutex
	s      *Signer
	key    OwnerKey
	mode   string // "approve" | "deny" | "hold"
	reqs   []SignerApprovalRequest
	holdCh chan string
}

func (a *scriptedApprover) RequestApproval(id, body string) {
	var r SignerApprovalRequest
	json.Unmarshal([]byte(body), &r)
	a.mu.Lock()
	a.reqs = append(a.reqs, r)
	mode, s, key := a.mode, a.s, a.key
	a.mu.Unlock()
	switch mode {
	case "approve":
		go s.Approve(id, key)
	case "deny":
		go s.Deny(id)
	default:
		if a.holdCh != nil {
			a.holdCh <- id
		}
	}
}

func (a *scriptedApprover) set(mode string) {
	a.mu.Lock()
	a.mode = mode
	a.mu.Unlock()
}

func (a *scriptedApprover) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.reqs)
}

type signerFixture struct {
	t       *testing.T
	dir     string
	s       *Signer
	ap      *scriptedApprover
	ownerSK string
	owner   string
	clock   time.Time
	device  string
}

func newSignerFixture(t *testing.T) *signerFixture {
	f := &signerFixture{t: t, dir: t.TempDir(), ownerSK: nostr.GeneratePrivateKey(), clock: time.Now(), device: strings.Repeat("d", 64)}
	f.owner, _ = nostr.GetPublicKey(f.ownerSK)
	f.ap = &scriptedApprover{mode: "approve", key: localOwnerKey{sk: f.ownerSK}}
	s, err := newSigner(f.dir, "0123456789abcdef", f.owner, f.ap)
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return f.clock }
	f.ap.s = s
	f.s = s
	return f
}

// secret は bunker の secret を足す（SignerBunker の中身と同じ）。
func (f *signerFixture) secret(kind string) string {
	sec := randHex(16)
	if _, err := updateSignerFile(f.dir, f.clock, func(sf *signerFile) error {
		sf.Secrets = append(sf.Secrets, signerSecretRec{Hash: secretHash(sec), Kind: kind, Exp: f.clock.Add(signerSecretTTL).Unix()})
		return nil
	}); err != nil {
		f.t.Fatal(err)
	}
	return sec
}

type testClient struct {
	sk, pub string
	ck      [32]byte
	n       int
}

func (f *signerFixture) client() *testClient {
	sk := nostr.GeneratePrivateKey()
	pub, _ := nostr.GetPublicKey(sk)
	ck, _ := nip44.GenerateConversationKey(f.s.pub, sk)
	return &testClient{sk: sk, pub: pub, ck: ck}
}

// request は頼む側 c の依頼のイベント（id は毎回変える）。
func (f *signerFixture) request(c *testClient, method string, params ...string) *nostr.Event {
	c.n++
	return f.requestID(c, "r"+string(rune('a'+c.n%26))+randHex(4), method, params...)
}

func (f *signerFixture) requestID(c *testClient, id, method string, params ...string) *nostr.Event {
	if params == nil {
		params = []string{}
	}
	b, _ := json.Marshal(nip46Request{ID: id, Method: method, Params: params})
	ct, _ := nip44.Encrypt(string(b), c.ck)
	ev := &nostr.Event{Kind: KindNIP46, CreatedAt: nostr.Timestamp(f.clock.Unix()), Tags: nostr.Tags{{"p", f.s.pub}}, Content: ct}
	ev.Sign(c.sk)
	return ev
}

// call は依頼を渡し、答え（nil なら答えなし）を開く。
func (f *signerFixture) call(c *testClient, device string, ev *nostr.Event) *nip46Response {
	f.t.Helper()
	out := f.s.handle(context.Background(), device, ev)
	if out == nil {
		return nil
	}
	if out.PubKey != f.s.pub || out.Kind != KindNIP46 {
		f.t.Fatal("答えの形が違う")
	}
	if ok, _ := out.CheckSignature(); !ok {
		f.t.Fatal("答えの署名")
	}
	plain, err := nip44.Decrypt(out.Content, c.ck)
	if err != nil {
		f.t.Fatal(err)
	}
	var r nip46Response
	json.Unmarshal([]byte(plain), &r)
	return &r
}

func (f *signerFixture) do(c *testClient, method string, params ...string) *nip46Response {
	f.t.Helper()
	r := f.call(c, f.device, f.request(c, method, params...))
	if r == nil {
		f.t.Fatal("答えがない", method)
	}
	return r
}

func (f *signerFixture) connect(c *testClient, kind, perms string) {
	f.t.Helper()
	if r := f.do(c, "connect", f.s.pub, f.secret(kind), perms); r.Error != "" || r.Result != "ack" {
		f.t.Fatal("connect", r.Error)
	}
}

func wantErr(t *testing.T, r *nip46Response, sub string) {
	t.Helper()
	if r == nil || r.Error == "" || !strings.Contains(r.Error, sub) {
		t.Fatalf("エラー %q を期待: %+v", sub, r)
	}
}

func wantOK(t *testing.T, r *nip46Response) string {
	t.Helper()
	if r == nil || r.Error != "" {
		t.Fatalf("成功を期待: %+v", r)
	}
	return r.Result
}

// すべての method（§19.1 の表）：本人の鍵の要るものは承認のあとで、答えを本人の鍵の相手側で確かめる。
func TestSignerMethods(t *testing.T) {
	f := newSignerFixture(t)
	c := f.client()
	f.connect(c, SignerClientApp, "sign_event:1,nip04_encrypt,nip04_decrypt,nip44_encrypt,nip44_decrypt")
	if wantOK(t, f.do(c, "ping")) != "pong" {
		t.Fatal("ping")
	}
	if wantOK(t, f.do(c, "get_public_key")) != f.owner {
		t.Fatal("get_public_key")
	}
	// sign_event：本人の鍵で署名され、中身はそのまま
	tmpl, _ := json.Marshal(nostr.Event{Kind: 1, CreatedAt: nostr.Timestamp(f.clock.Unix()), Tags: nostr.Tags{{"t", "x"}}, Content: "hi"})
	var got nostr.Event
	json.Unmarshal([]byte(wantOK(t, f.do(c, "sign_event", string(tmpl)))), &got)
	if ok, _ := got.CheckSignature(); !ok || got.PubKey != f.owner || got.Content != "hi" || got.Kind != 1 {
		t.Fatal("sign_event", got)
	}
	// nip44 / nip04：相手の鍵で開ける・相手が作ったものを開ける
	peerSK := nostr.GeneratePrivateKey()
	peer, _ := nostr.GetPublicKey(peerSK)
	ck, _ := nip44.GenerateConversationKey(f.owner, peerSK)
	ct := wantOK(t, f.do(c, "nip44_encrypt", peer, "secret text"))
	if pt, err := nip44.Decrypt(ct, ck); err != nil || pt != "secret text" {
		t.Fatal("nip44_encrypt", pt, err)
	}
	ct2, _ := nip44.Encrypt("to owner", ck)
	if wantOK(t, f.do(c, "nip44_decrypt", peer, ct2)) != "to owner" {
		t.Fatal("nip44_decrypt")
	}
	ss, _ := nip04.ComputeSharedSecret(f.owner, peerSK)
	ct3 := wantOK(t, f.do(c, "nip04_encrypt", peer, "old dm"))
	if pt, err := nip04.Decrypt(ct3, ss); err != nil || pt != "old dm" {
		t.Fatal("nip04_encrypt", pt, err)
	}
	ct4, _ := nip04.Encrypt("old to owner", ss)
	if wantOK(t, f.do(c, "nip04_decrypt", peer, ct4)) != "old to owner" {
		t.Fatal("nip04_decrypt")
	}
	if wantOK(t, f.do(c, "switch_relays")) != "null" {
		t.Fatal("switch_relays")
	}
	f.clock = f.clock.Add(time.Minute) // 頼む側ごとの 1 分 10 件
	// 今の仕様にないもの・知らないもの
	wantErr(t, f.do(c, "get_relays"), "unknown method")
	wantErr(t, f.do(c, "create_account"), "unknown method")
	wantErr(t, f.do(c, "nope"), "unknown method")
	// 承認の画面に出したもの：connect と、本人の鍵を使った 5 つ（ping などは出さない）
	if n := f.ap.count(); n != 6 {
		t.Fatal("承認の数", n)
	}
	// logout のあとは使えない
	if wantOK(t, f.do(c, "logout")) != "ack" {
		t.Fatal("logout")
	}
	wantErr(t, f.do(c, "ping"), "not connected")
}

// 許可：perms の一部だけ、method と kind、nmesh の kind は nmesh の頼む側だけ、既定の perms。
func TestSignerPermissions(t *testing.T) {
	f := newSignerFixture(t)
	tmpl := func(kind int, content string) string {
		b, _ := json.Marshal(nostr.Event{Kind: kind, CreatedAt: nostr.Timestamp(f.clock.Unix()), Tags: nostr.Tags{}, Content: content})
		return string(b)
	}
	setBody := func(epoch int64) string {
		b, _ := json.Marshal(AdminSet{V: 1, Type: "admins", Net: "0123456789abcdef", Epoch: epoch, Admins: []AdminSetEntry{{Pubkey: strings.Repeat("a", 64)}}, Exp: f.clock.Add(time.Hour).Unix()})
		return string(b)
	}
	peer, _ := nostr.GetPublicKey(nostr.GeneratePrivateKey())

	// ほかのアプリ：sign_event:1 と nip44_encrypt だけ。21780 は perms にあっても外す
	app := f.client()
	f.connect(app, SignerClientApp, "sign_event:1,nip44_encrypt,sign_event:21780,bogus,get_public_key")
	rec := f.s.client(app.pub)
	if strings.Join(rec.Perms, ",") != "sign_event:1,nip44_encrypt" {
		t.Fatal("perms", rec.Perms)
	}
	wantOK(t, f.do(app, "sign_event", tmpl(1, "ok")))
	wantErr(t, f.do(app, "sign_event", tmpl(7, "x")), "not permitted")
	wantErr(t, f.do(app, "sign_event", tmpl(KindAdminSet, setBody(1))), "only for the nmesh client")
	wantErr(t, f.do(app, "sign_event", tmpl(KindRoster, "{}")), "only for the nmesh client")
	wantErr(t, f.do(app, "nip44_decrypt", peer, "x"), "not permitted")
	wantErr(t, f.do(app, "nip04_encrypt", peer, "x"), "not permitted")
	wantOK(t, f.do(app, "nip44_encrypt", peer, "ok"))
	// 許していない依頼は、画面を出さずに断る
	if n := f.ap.count(); n != 3 {
		t.Fatal("許していない依頼で承認を頼んだ", n)
	}

	// perms のないほかのアプリ：既定（22242、27235）
	app2 := f.client()
	f.connect(app2, SignerClientApp, "")
	if strings.Join(f.s.client(app2.pub).Perms, ",") != "sign_event:22242,sign_event:27235" {
		t.Fatal(f.s.client(app2.pub).Perms)
	}
	wantOK(t, f.do(app2, "sign_event", tmpl(22242, "")))

	// nmesh の頼む側：21780 を許せる。同じ epoch で端末の違う一覧は断る
	nm := f.client()
	f.connect(nm, SignerClientNmesh, "sign_event:21780")
	wantOK(t, f.do(nm, "sign_event", tmpl(KindAdminSet, setBody(2))))
	f.s.adminSet = func() *AdminSet {
		return &AdminSet{Epoch: 2, Admins: []AdminSetEntry{{Pubkey: strings.Repeat("b", 64)}}}
	}
	wantErr(t, f.do(nm, "sign_event", tmpl(KindAdminSet, setBody(2))), "same epoch with different admins")
	wantOK(t, f.do(nm, "sign_event", tmpl(KindAdminSet, setBody(3))))
	other, _ := json.Marshal(AdminSet{V: 1, Type: "admins", Net: "ffffffffffffffff", Epoch: 9, Admins: []AdminSetEntry{{Pubkey: strings.Repeat("a", 64)}}, Exp: f.clock.Add(time.Hour).Unix()})
	wantErr(t, f.do(nm, "sign_event", tmpl(KindAdminSet, string(other))), "another network")
	wantErr(t, f.do(nm, "sign_event", tmpl(1, "x")), "not permitted")
	// 署名する中身の時刻が ±10 分の外
	old, _ := json.Marshal(nostr.Event{Kind: KindAdminSet, CreatedAt: nostr.Timestamp(f.clock.Add(-11 * time.Minute).Unix()), Tags: nostr.Tags{}, Content: setBody(4)})
	wantErr(t, f.do(nm, "sign_event", string(old)), "created_at out of range")

	// 承認されないとき：拒否、本人の鍵がない承認
	f.ap.set("deny")
	wantErr(t, f.do(nm, "sign_event", tmpl(KindAdminSet, setBody(5))), "denied")
	f.ap.set("approve")
	f.ap.key = nil
	wantErr(t, f.do(nm, "sign_event", tmpl(KindAdminSet, setBody(5))), "denied")
}

// 本人の鍵が答えを変えたら使わない（id・署名・中身）。
type badOwnerKey struct{ localOwnerKey }

func (k badOwnerKey) SignEvent(eventJSON string) (string, error) {
	var ev nostr.Event
	json.Unmarshal([]byte(eventJSON), &ev)
	ev.Content = "changed"
	ev.Sign(k.sk)
	b, _ := json.Marshal(ev)
	return string(b), nil
}

func TestSignerChecksOwnerKeyAnswer(t *testing.T) {
	f := newSignerFixture(t)
	f.ap.key = badOwnerKey{localOwnerKey{sk: f.ownerSK}}
	c := f.client()
	f.connect(c, SignerClientApp, "sign_event:1")
	b, _ := json.Marshal(nostr.Event{Kind: 1, CreatedAt: nostr.Timestamp(f.clock.Unix()), Tags: nostr.Tags{}, Content: "x"})
	wantErr(t, f.do(c, "sign_event", string(b)), "changed the event")
	// 別の鍵で署名した答え
	f.ap.key = localOwnerKey{sk: nostr.GeneratePrivateKey()}
	wantErr(t, f.do(c, "sign_event", string(b)), "changed the event")
}

// connect：secret は 1 回限り・10 分で切れる・まちがい 5 回で 1 時間断る。別の端末から同じ頼む側は断る。
func TestSignerConnectSecret(t *testing.T) {
	f := newSignerFixture(t)
	c := f.client()
	sec := f.secret(SignerClientNmesh)
	// 署名役の鍵が違う
	wantErr(t, f.do(c, "connect", strings.Repeat("0", 64), sec), "wrong remote-signer-pubkey")
	// 切れた secret
	f.clock = f.clock.Add(signerSecretTTL + time.Second)
	wantErr(t, f.do(c, "connect", f.s.pub, sec), "invalid or expired secret")
	// 新しい secret は 1 回だけ
	sec2 := f.secret(SignerClientNmesh)
	wantOK(t, f.do(c, "connect", f.s.pub, sec2))
	c2 := f.client()
	wantErr(t, f.do(c2, "connect", f.s.pub, sec2), "invalid or expired secret")
	// 同じ頼む側の鍵が、別の端末から
	other := strings.Repeat("e", 64)
	r := f.call(c, other, f.request(c, "ping"))
	wantErr(t, r, "another device")
	r = f.call(c, other, f.request(c, "connect", f.s.pub, f.secret(SignerClientNmesh)))
	wantErr(t, r, "another device")
	// まちがい（切れた secret と、使った secret で 2 回）：あと 3 回で 1 時間断る（正しい secret でも）
	for i := 0; i < 3; i++ {
		wantErr(t, f.do(f.client(), "connect", f.s.pub, "wrong"), "invalid or expired secret")
	}
	good := f.secret(SignerClientNmesh)
	wantErr(t, f.do(f.client(), "connect", f.s.pub, good), "too many wrong secrets")
	// ほかの端末は断られない
	c3 := f.client()
	wantOK(t, f.call(c3, other, f.request(c3, "connect", f.s.pub, good)))
	f.clock = f.clock.Add(signerSecretBlock + time.Second)
	wantOK(t, f.do(f.client(), "connect", f.s.pub, f.secret(SignerClientNmesh)))
	// connect を画面で断った
	f.ap.set("deny")
	wantErr(t, f.do(f.client(), "connect", f.s.pub, f.secret(SignerClientNmesh)), "denied")
}

// 同じ依頼をもう一度（同じイベント・同じ依頼の id）、時刻の外、宛先の違う依頼には答えない。
func TestSignerReplayAndTime(t *testing.T) {
	f := newSignerFixture(t)
	c := f.client()
	f.connect(c, SignerClientApp, "")
	ev := f.requestID(c, "same", "ping")
	if r := f.call(c, f.device, ev); wantOK(t, r) != "pong" {
		t.Fatal(r)
	}
	if f.call(c, f.device, ev) != nil {
		t.Fatal("同じイベントにもう一度答えた")
	}
	if f.call(c, f.device, f.requestID(c, "same", "ping")) != nil {
		t.Fatal("同じ依頼の id にもう一度答えた")
	}
	// 10 分たてば id は忘れる（イベントは時刻の外になる）
	f.clock = f.clock.Add(signerSeenTTL + time.Second)
	wantOK(t, f.call(c, f.device, f.requestID(c, "same", "ping")))
	// 時刻：120 秒より前、60 秒より先は捨てる
	for _, d := range []time.Duration{-121 * time.Second, 61 * time.Second} {
		ev := f.request(c, "ping")
		ev.CreatedAt = nostr.Timestamp(f.clock.Add(d).Unix())
		ev.Sign(c.sk)
		if f.call(c, f.device, ev) != nil {
			t.Fatal("時刻の外の依頼に答えた", d)
		}
	}
	// ほかの署名役宛て、ほかの kind
	ev = f.request(c, "ping")
	ev.Tags = nostr.Tags{{"p", strings.Repeat("0", 64)}}
	ev.Sign(c.sk)
	if f.call(c, f.device, ev) != nil {
		t.Fatal("ほかの署名役宛てに答えた")
	}
	ev = f.request(c, "ping")
	ev.Kind = 1
	ev.Sign(c.sk)
	if f.call(c, f.device, ev) != nil {
		t.Fatal("kind 1 に答えた")
	}
}

// 回数の制限：頼む側ごとに 1 分 10 件、待ちは 1 つ（2 つ目は busy）、承認の依頼は全体で 1 時間 30 件。
// 承認が返らなければ時間切れ。
func TestSignerRateLimits(t *testing.T) {
	f := newSignerFixture(t)
	c := f.client()
	f.connect(c, SignerClientApp, "sign_event:1") // 1 件目
	for i := 0; i < signerRatePerMin-1; i++ {
		wantOK(t, f.do(c, "ping"))
	}
	wantErr(t, f.do(c, "ping"), "rate limited")
	f.clock = f.clock.Add(time.Minute)
	wantOK(t, f.do(c, "ping"))

	// 待ちは 1 つ
	f.ap.set("hold")
	f.ap.holdCh = make(chan string, 1)
	b, _ := json.Marshal(nostr.Event{Kind: 1, CreatedAt: nostr.Timestamp(f.clock.Unix()), Tags: nostr.Tags{}, Content: "x"})
	done := make(chan *nip46Response, 1)
	go func() { done <- f.call(c, f.device, f.request(c, "sign_event", string(b))) }()
	id := <-f.ap.holdCh
	wantErr(t, f.do(c, "sign_event", string(b)), "busy")
	f.s.Approve(id, localOwnerKey{sk: f.ownerSK})
	wantOK(t, <-done)
	if err := f.s.Approve(id, nil); err == nil {
		t.Fatal("答えたあとの承認を受け付けた")
	}

	// 時間切れ（ctx で短く）
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	go func() { <-f.ap.holdCh }()
	if _, err := f.s.approve(ctx, c.pub, SignerApprovalRequest{Method: "sign_event"}); err == nil || err.Error() != "timeout" {
		t.Fatal(err)
	}

	// 承認の依頼は全体で 1 時間 30 件
	f2 := newSignerFixture(t)
	for i := 0; i < signerApprovalsPerHour; i++ {
		f2.clock = f2.clock.Add(time.Second)
		if _, err := f2.s.approve(context.Background(), randHex(32), SignerApprovalRequest{Method: "connect"}); err != nil {
			t.Fatal(i, err)
		}
	}
	if _, err := f2.s.approve(context.Background(), randHex(32), SignerApprovalRequest{Method: "connect"}); err == nil || err.Error() != "rate limited" {
		t.Fatal(err)
	}
	f2.clock = f2.clock.Add(time.Hour)
	if _, err := f2.s.approve(context.Background(), randHex(32), SignerApprovalRequest{Method: "connect"}); err != nil {
		t.Fatal(err)
	}
}

func TestParsePermsAndGrant(t *testing.T) {
	got := parsePerms(" sign_event:1, sign_event:01 ,sign_event,nip44_encrypt:x,ping,sign_event:-1,sign_event:abc,nip04_decrypt")
	if strings.Join(got, ",") != "sign_event:1,sign_event,nip44_encrypt,nip04_decrypt" {
		t.Fatal(got)
	}
	if g := grantPerms(SignerClientApp, []string{"sign_event:21777", "sign_event:21779", "sign_event:21780", "sign_event:21776"}); strings.Join(g, ",") != "sign_event:21776" {
		t.Fatal(g)
	}
	if g := grantPerms(SignerClientNmesh, nil); strings.Join(g, ",") != "sign_event:21780" {
		t.Fatal(g)
	}
	if !permAllows([]string{"sign_event"}, "sign_event", 5) || permAllows([]string{"sign_event:1"}, "sign_event", 5) {
		t.Fatal("permAllows")
	}
}

// nostrconnect://：自分のリレーだけ。ほかのリレーが 1 つでも書いてあれば断る。
func TestSignerNostrConnectRelay(t *testing.T) {
	f := newSignerFixture(t)
	own := "wss://a.home.mesh/nip46"
	cl := f.client()
	bad := []string{
		"nostrconnect://" + cl.pub + "?relay=wss%3A%2F%2Frelay.example.com&secret=s",
		"nostrconnect://" + cl.pub + "?relay=" + own + "&relay=wss%3A%2F%2Frelay.example.com&secret=s",
		"nostrconnect://" + cl.pub + "?relay=ws%3A%2F%2Fa.home.mesh%2Fnip46&secret=s",
		"nostrconnect://" + cl.pub + "?relay=wss%3A%2F%2Fa.home.mesh%2Fother&secret=s",
		"nostrconnect://" + cl.pub + "?relay=" + own,         // secret なし
		"nostrconnect://nothex?relay=" + own + "&secret=s",   // 鍵が不正
		"bunker://" + cl.pub + "?relay=" + own + "&secret=s", // 形が違う
	}
	for _, u := range bad {
		if err := SignerNostrConnect(f.dir, own, u, SignerClientApp, f.clock); err == nil {
			t.Error("受け入れた", u)
		}
	}
	ok := "nostrconnect://" + cl.pub + "?relay=wss%3A%2F%2FA.home.mesh%2Fnip46%2F&secret=s3&perms=sign_event%3A1%2Csign_event%3A21780"
	if err := SignerNostrConnect(f.dir, own, ok, SignerClientApp, f.clock); err != nil {
		t.Fatal(err)
	}
	// 頼む側が購読すると結ばれ、connect の答え（secret）が届く。21780 はほかのアプリには許さない
	ev := f.s.takeNostrConnect(context.Background(), f.device, cl.pub)
	if ev == nil {
		t.Fatal("答えがない")
	}
	plain, _ := nip44.Decrypt(ev.Content, cl.ck)
	var r nip46Response
	json.Unmarshal([]byte(plain), &r)
	if r.Result != "s3" {
		t.Fatal(r)
	}
	if rec := f.s.client(cl.pub); rec == nil || rec.Device != f.device || strings.Join(rec.Perms, ",") != "sign_event:1" {
		t.Fatal(rec)
	}
	if f.s.takeNostrConnect(context.Background(), f.device, cl.pub) != nil {
		t.Fatal("2 回結んだ")
	}
}

// 署名役用のアドレス（範囲の最後から 2 つ目）とトンネル内の DNS のアドレスは、端末に割り当てない。
func TestNextIPSkipsReservedAddresses(t *testing.T) {
	r := &Roster{CIDR: "10.77.0.0/22"}
	p := netip.MustParsePrefix(r.CIDR)
	if signerHost(p).String() != "10.77.3.253" || lastHost(p).String() != "10.77.3.254" {
		t.Fatal(signerHost(p), lastHost(p))
	}
	seen := map[string]bool{}
	for {
		ip, err := r.nextIP()
		if err != nil {
			break
		}
		seen[ip.String()] = true
		r.Members = append(r.Members, Member{IP: ip.String()})
	}
	if seen["10.77.3.253"] || seen["10.77.3.254"] || !seen["10.77.3.252"] || !seen["10.77.1.1"] {
		t.Fatal(len(seen))
	}
}

// bunker の文字列と、クライアントが使えるリレー（メッシュの中の端末だけ）。
func TestBunkerURIAndMeshRelayTarget(t *testing.T) {
	pub := strings.Repeat("a", 64)
	if s, rl, sec, err := parseBunkerURI("bunker://" + pub + "?relay=wss%3A%2F%2Fa.home.mesh%2Fnip46&secret=xyz"); err != nil || s != pub || rl != "wss://a.home.mesh/nip46" || sec != "xyz" {
		t.Fatal(s, rl, sec, err)
	}
	for _, u := range []string{"nostrconnect://" + pub, "bunker://nothex?relay=wss://a", "bunker://" + pub, "bunker://" + pub + "?relay=wss://a&relay=wss://b"} {
		if _, _, _, err := parseBunkerURI(u); err == nil {
			t.Error("受け入れた", u)
		}
	}
	r := &Roster{Domain: "home.mesh", Members: []Member{{Name: "a", IP: "10.77.0.2"}, {Name: "b", IP: "10.77.0.3"}}}
	ok := map[string]string{
		"wss://a.home.mesh/nip46":      "10.77.0.2:443",
		"wss://B.HOME.MESH:8443/nip46": "10.77.0.3:8443",
		"wss://10.77.0.3/nip46":        "10.77.0.3:443",
	}
	for u, want := range ok {
		addr, _, err := meshRelayTarget(r, u)
		if err != nil || addr.String() != want {
			t.Error(u, addr, err)
		}
	}
	for _, u := range []string{"wss://relay.example.com/nip46", "ws://a.home.mesh/nip46", "wss://a/nip46", "wss://10.77.0.9/nip46", "wss://192.0.2.1/", "wss://a.home.mesh.example.com/", "https://a.home.mesh/"} {
		if _, _, err := meshRelayTarget(r, u); err == nil {
			t.Error("メッシュの外を受け入れた", u)
		}
	}
}
