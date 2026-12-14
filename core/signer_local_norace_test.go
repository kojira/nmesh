//go:build !race

package core

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip46"
)

// localFixture は、この iPhone の中の署名役（StartLocalSigner）を 127.0.0.1 のあいたポートで動かす。
// 本人の鍵は auto の頼む側に使い、connect の承認は ap（決まりは policy）で返す。
type localFixture struct {
	t              *testing.T
	dir            string
	ownerSK, owner string
	keys           testKeyring // 本人の鍵（いくつでも。Keychain の代わり）
	ap             *connectApprover
	ls             *LocalSigner
}

// connectApprover は connect を決まり policy で許し、ほかの依頼（毎回確認）は本人の鍵で許す。来た依頼を覚える。
type connectApprover struct {
	scriptedApprover
	policy string
	ls     *LocalSigner
}

func (a *connectApprover) RequestApproval(id, body string) {
	var r SignerApprovalRequest
	json.Unmarshal([]byte(body), &r)
	a.mu.Lock()
	a.reqs = append(a.reqs, r)
	ls, ring, policy := a.ls, a.ring, a.policy
	a.mu.Unlock()
	if r.Method == "connect" {
		go ls.ApproveConnect(id, policy)
	} else {
		go ls.Approve(id, ring)
	}
}

func (a *connectApprover) methods() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []string
	for _, r := range a.reqs {
		out = append(out, r.Method)
	}
	return out
}

func newLocalFixture(t *testing.T, policy string) *localFixture {
	f := &localFixture{t: t, dir: t.TempDir(), ownerSK: nostr.GeneratePrivateKey()}
	f.owner, _ = nostr.GetPublicKey(f.ownerSK)
	f.keys = testKeyring{f.owner: f.ownerSK}
	f.ap = &connectApprover{policy: policy}
	f.ap.ring = f.keys
	ls, err := StartLocalSigner(f.dir, 0, 0, f.ap, f.keys, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	f.ap.ls = ls
	f.ls = ls
	t.Cleanup(func() { ls.Close() })
	return f
}

// bunker は、本人の鍵 f.owner の、ws://（useTLS なら wss://）の口の bunker://。
func (f *localFixture) bunker(useTLS bool) string {
	return f.bunkerFor(f.owner, useTLS)
}

// signerPub は、本人の鍵 owner のNIP-46 署名の公開鍵。
func (f *localFixture) signerPub(owner string) string {
	pub, err := SignerOwnerPubkey(f.dir, owner)
	if err != nil {
		f.t.Fatal(err)
	}
	return pub
}

// bunkerFor は、本人の鍵 owner の bunker://。
func (f *localFixture) bunkerFor(owner string, useTLS bool) string {
	uri, err := LocalSignerBunker(f.dir, owner, 0, useTLS, time.Now())
	if err != nil {
		f.t.Fatal(err)
	}
	// ポート 0 で始めたので、bunker の relay を実際のアドレスに替える
	if useTLS {
		return strings.Replace(uri, "wss://127.0.0.1:0", "wss://"+f.ls.TLSAddr(), 1)
	}
	return strings.Replace(uri, "ws://127.0.0.1:0", "ws://"+f.ls.Addr(), 1)
}

// trust は、この iPhone だけの CA を信頼する TLS の設定（iOS ではプロファイルを入れて「証明書信頼設定」でオンにしたあと）。
func (f *localFixture) trust() *tls.Config {
	caPEM, err := LocalCAPEM(f.dir)
	if err != nil {
		f.t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)
	return &tls.Config{RootCAs: roots}
}

// connect は、Origin origin（空ならなし）のつなぎで go-nostr の nip46 クライアントを、ws://（useTLS なら wss://）の
// bunker で結ぶ。
func (f *localFixture) connect(ctx context.Context, origin string, useTLS bool) *nip46.BunkerClient {
	f.t.Helper()
	bc, done, err := f.connectURI(ctx, origin, f.bunker(useTLS))
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(done)
	return bc
}

// connectURI は、bunker uri で go-nostr の nip46 クライアントを結ぶ。wss:// なら CA を信頼したつなぎを使う。
// done でつなぎを閉じる（失敗したときは閉じてから返す。頼む側のつなぎの数には上限がある）。
func (f *localFixture) connectURI(ctx context.Context, origin, uri string) (*nip46.BunkerClient, func(), error) {
	f.t.Helper()
	h := http.Header{}
	if origin != "" {
		h.Set("Origin", origin)
	}
	pool := nostr.NewSimplePool(ctx, nostr.WithRelayOptions(nostr.WithRequestHeader(h)))
	done := func() { pool.Close("done") }
	if strings.Contains(uri, "relay=wss://") {
		// go-nostr の pool はシステムの信頼の設定でつなぐ。テストでは CA を信頼したつなぎを先に入れておく
		url := "wss://" + f.ls.TLSAddr()
		rl := nostr.NewRelay(context.Background(), url, nostr.WithRequestHeader(h))
		if err := rl.ConnectWithTLS(ctx, f.trust()); err != nil {
			f.t.Fatal(err)
		}
		pool.Relays.Store(nostr.NormalizeURL(url), rl)
	}
	bc, err := nip46.ConnectBunker(ctx, nostr.GeneratePrivateKey(), uri, pool, nil)
	if err != nil {
		done()
	}
	return bc, done, err
}

// この iPhone の中のリレー：bunker（ws://127.0.0.1 と wss://127.0.0.1）で結び、get_public_key と sign_event（getupchat が使う
// kind 27333 と 9734、ふつうの 1）。決まりが auto なら connect のあとは承認なしで署名する。
func TestLocalSignerAutoPolicy(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		t.Run(map[bool]string{false: "ws", true: "wss"}[useTLS], func(t *testing.T) { testLocalSignerAutoPolicy(t, useTLS) })
	}
}

func testLocalSignerAutoPolicy(t *testing.T, useTLS bool) {
	f := newLocalFixture(t, SignerPolicyAuto)
	want := map[bool]string{false: "?relay=ws://127.0.0.1:", true: "?relay=wss://127.0.0.1:"}[useTLS]
	if b, _ := LocalSignerBunker(f.dir, f.owner, 4869, useTLS, time.Now()); !strings.HasPrefix(b, "bunker://"+f.signerPub(f.owner)+want+"4869&secret=") {
		t.Fatal(b)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	bc := f.connect(ctx, "https://chat.example.com", useTLS)
	if pk, err := bc.GetPublicKey(ctx); err != nil || pk != f.owner {
		t.Fatal(pk, err)
	}
	for _, k := range []int{27333, 9734, 1} {
		ev := &nostr.Event{Kind: k, CreatedAt: nostr.Now(), Tags: nostr.Tags{}, Content: "x"}
		if err := bc.SignEvent(ctx, ev); err != nil || ev.PubKey != f.owner {
			t.Fatal(k, ev, err)
		}
		if ok, _ := ev.CheckSignature(); !ok {
			t.Fatal("署名が不正", k)
		}
	}
	peer, _ := nostr.GetPublicKey(nostr.GeneratePrivateKey())
	if ct, err := bc.RPC(ctx, "nip44_encrypt", []string{peer, "hello"}); err != nil || ct == "" {
		t.Fatal(ct, err)
	}
	// nmesh の kind は、ほかのアプリには署名しない
	ev := &nostr.Event{Kind: KindRoster, CreatedAt: nostr.Now(), Tags: nostr.Tags{}, Content: "{}"}
	if err := bc.SignEvent(ctx, ev); err == nil {
		t.Fatal("nmesh の kind に署名した")
	}
	if m := f.ap.methods(); strings.Join(m, ",") != "connect" {
		t.Fatal("auto なのに承認を頼んだ", m)
	}
	cl, _ := SignerClients(f.dir)
	if len(cl) != 1 || cl[0].Origin != "https://chat.example.com" || cl[0].Policy != SignerPolicyAuto || cl[0].Device != signerLocalDevice || cl[0].Count < 5 || cl[0].LastUsed == 0 {
		t.Fatalf("%+v", cl)
	}
}

// 決まりが ask なら、sign_event のたびに承認を頼む。決まりを auto に変えると、もう頼まない。
func TestLocalSignerAskPolicy(t *testing.T) {
	f := newLocalFixture(t, SignerPolicyAsk)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	bc := f.connect(ctx, "", false)
	ev := &nostr.Event{Kind: 1, CreatedAt: nostr.Now(), Tags: nostr.Tags{}, Content: "x"}
	if err := bc.SignEvent(ctx, ev); err != nil || ev.PubKey != f.owner {
		t.Fatal(ev, err)
	}
	if m := f.ap.methods(); strings.Join(m, ",") != "connect,sign_event" {
		t.Fatal(m)
	}
	cl, _ := SignerClients(f.dir)
	if len(cl) != 1 || cl[0].Origin != "" || cl[0].Policy != SignerPolicyAsk {
		t.Fatalf("%+v", cl)
	}
	if err := SignerSetPolicy(f.dir, f.owner, cl[0].Client, SignerPolicyAuto); err != nil {
		t.Fatal(err)
	}
	ev2 := &nostr.Event{Kind: 1, CreatedAt: nostr.Now(), Tags: nostr.Tags{}, Content: "y"}
	if err := bc.SignEvent(ctx, ev2); err != nil {
		t.Fatal(err)
	}
	if n := len(f.ap.methods()); n != 2 {
		t.Fatal("auto に変えたのに承認を頼んだ", f.ap.methods())
	}
	// 種類ごとの制限：kind 7 だけにすると、kind 1 は断る
	if err := SignerSetPerms(f.dir, f.owner, cl[0].Client, "sign_event:7"); err != nil {
		t.Fatal(err)
	}
	ev3 := &nostr.Event{Kind: 1, CreatedAt: nostr.Now(), Tags: nostr.Tags{}, Content: "z"}
	if err := bc.SignEvent(ctx, ev3); err == nil || !strings.Contains(err.Error(), "not permitted") {
		t.Fatal(err)
	}
}

// 同じ Origin をもう許していれば、新しい頼む側の公開鍵（ログインし直し）でも承認を頼まずに同じ決まりを使う。
// ちがう Origin は新しく許す。
func TestLocalSignerOriginReuse(t *testing.T) {
	f := newLocalFixture(t, SignerPolicyAuto)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	f.connect(ctx, "https://chat.example.com", true)
	f.connect(ctx, "https://chat.example.com", false) // ちがう口でも同じ Origin の許可を使う
	if m := f.ap.methods(); len(m) != 1 {
		t.Fatal("同じ Origin でもう一度承認を頼んだ", m)
	}
	f.connect(ctx, "https://other.example.org", true)
	if m := f.ap.methods(); len(m) != 2 || f.ap.reqs[1].Origin != "https://other.example.org" {
		t.Fatal("ちがう Origin で承認を頼まなかった", m)
	}
	cl, _ := SignerClients(f.dir)
	if len(cl) != 3 || cl[1].Policy != SignerPolicyAuto || cl[1].Origin != "https://chat.example.com" {
		t.Fatalf("%+v", cl)
	}
}

// Origin が http(s) でない・null なら、WebSocket にする前に 403。Origin を整えて覚える。
func TestLocalSignerOrigin(t *testing.T) {
	f := newLocalFixture(t, SignerPolicyAuto)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, o := range []string{"null", "file://", "chrome-extension://abc", "https://a.example.com/path"} {
		_, resp, err := websocket.Dial(ctx, "wss://"+f.ls.TLSAddr()+"/", f.dialOpts(http.Header{"Origin": {o}}))
		if err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
			t.Fatal("Origin を受けた", o, err)
		}
		_, resp, err = websocket.Dial(ctx, "ws://"+f.ls.Addr()+"/", &websocket.DialOptions{HTTPHeader: http.Header{"Origin": {o}}})
		if err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
			t.Fatal("ws:// で Origin を受けた", o, err)
		}
	}
	for in, want := range map[string]string{"https://Chat.Example.com": "https://chat.example.com", "http://localhost:5173": "http://localhost:5173", "": ""} {
		r, _ := http.NewRequest("GET", "http://127.0.0.1/", nil)
		if in != "" {
			r.Header.Set("Origin", in)
		}
		if got, err := signerLocalOrigin(r); err != nil || got != want {
			t.Fatal(in, got, err)
		}
	}
	// "/" 以外のパスは 404
	if _, resp, err := websocket.Dial(ctx, "wss://"+f.ls.TLSAddr()+"/nip46", f.dialOpts(nil)); err == nil || resp.StatusCode != http.StatusNotFound {
		t.Fatal(err)
	}
}

// どちらの口も 127.0.0.1 だけで待つ（0.0.0.0 ではない）。
func TestLocalSignerListensOnLoopbackOnly(t *testing.T) {
	f := newLocalFixture(t, SignerPolicyAuto)
	for _, a := range []string{f.ls.Addr(), f.ls.TLSAddr()} {
		if !strings.HasPrefix(a, "127.0.0.1:") {
			t.Fatal(a)
		}
	}
}

// dialOpts は、CA を信頼した WebSocket のつなぎの設定。
func (f *localFixture) dialOpts(h http.Header) *websocket.DialOptions {
	return &websocket.DialOptions{HTTPHeader: h, HTTPClient: &http.Client{Transport: &http.Transport{TLSClientConfig: f.trust()}}}
}

// 2 つの口：ws:// の口は証明書なしでつながり、TLS は話さない。wss:// の口は平文を通さず、CA を信頼していない
// クライアントは TLS で落ちる。信頼すれば 127.0.0.1 でも localhost でもつながる。
func TestLocalSignerTwoListeners(t *testing.T) {
	f := newLocalFixture(t, SignerPolicyAuto)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, "ws://"+f.ls.Addr()+"/", nil)
	if err != nil {
		t.Fatal("ws:// の口:", err)
	}
	c.CloseNow()
	if c, _, err := websocket.Dial(ctx, "wss://"+f.ls.Addr()+"/", f.dialOpts(nil)); err == nil {
		c.CloseNow()
		t.Fatal("ws:// の口に TLS でつながった")
	}
	if c, _, err := websocket.Dial(ctx, "ws://"+f.ls.TLSAddr()+"/", nil); err == nil {
		c.CloseNow()
		t.Fatal("wss:// の口に平文の ws:// でつながった")
	}
	// macOS ではシステムの検証（Security.framework）を使うので、エラーの型ではなく文で見る
	_, _, err = websocket.Dial(ctx, "wss://"+f.ls.TLSAddr()+"/", nil)
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatal("信頼していない CA でつながった・ちがう失敗", err)
	}
	_, port, _ := strings.Cut(f.ls.TLSAddr(), ":")
	for _, host := range []string{"127.0.0.1", "localhost"} {
		c, _, err := websocket.Dial(ctx, "wss://"+host+":"+port+"/", f.dialOpts(nil))
		if err != nil {
			t.Fatal(host, err)
		}
		c.CloseNow()
	}
}

// secret は 1 回限りで、どちらの口でも使える：wss:// の bunker の secret で ws:// の口から結べ、そのあと同じ secret は
// どちらの口でも断る。逆向きも同じ。
func TestLocalSignerSecretOnceAcrossListeners(t *testing.T) {
	for _, firstTLS := range []bool{true, false} {
		// 向きごとに新しい署名役（閉じたつなぎが残っていても、頼む側のつなぎの数の上限に当たらないように）
		f := newLocalFixture(t, SignerPolicyAuto)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		uri := f.bunker(firstTLS)
		_, secret, _ := strings.Cut(uri, "&secret=")
		pub := f.signerPub(f.owner)
		other := map[bool]string{
			false: "bunker://" + pub + "?relay=ws://" + f.ls.Addr() + "&secret=" + secret,
			true:  "bunker://" + pub + "?relay=wss://" + f.ls.TLSAddr() + "&secret=" + secret,
		}
		_, done, err := f.connectURI(ctx, "", other[!firstTLS])
		if err != nil {
			t.Fatal("ちがう口で secret が使えない", firstTLS, err)
		}
		done()
		for _, useTLS := range []bool{false, true} {
			c, cancel := context.WithTimeout(ctx, 10*time.Second)
			_, _, err := f.connectURI(c, "", other[useTLS])
			cancel()
			if err == nil {
				t.Fatal("同じ secret でもう一度結べた", useTLS)
			} else if !strings.Contains(err.Error(), "secret") {
				t.Fatal("ちがう失敗", firstTLS, useTLS, err)
			}
		}
	}
}

// 送り元が loopback でなければ 403（127.0.0.1 だけで待つので、ふつうは届かない。届いても断る）。
func TestLocalSignerRejectsNonLoopback(t *testing.T) {
	f := newLocalFixture(t, SignerPolicyAuto)
	// 2 つの口は同じハンドラ（ls.hs.Handler）を使う。どちらの口に届いても送り元で断る
	for _, scheme := range []string{"http", "https"} {
		req := httptest.NewRequest("GET", scheme+"://127.0.0.1/", nil)
		req.RemoteAddr = "10.77.0.2:50000"
		w := httptest.NewRecorder()
		f.ls.hs.Handler.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatal(scheme, w.Code)
		}
	}
}

// ios/sim-local-signer-test.sh から：シミュレータのアプリの署名役に bunker でつなぎ（wss:// なら、アプリの状態ディレクトリの
// local-ca.pem を信頼して。ws:// なら証明書なし）、get_public_key と、kind 1 と 27333 に署名させる（本人の鍵 NMESH_LOCAL_OWNER の
// ものか確かめる）。
// 環境変数がなければ飛ばす。
func TestLocalSignerExternal(t *testing.T) {
	bunker, caFile, owner := os.Getenv("NMESH_LOCAL_BUNKER"), os.Getenv("NMESH_LOCAL_CA"), os.Getenv("NMESH_LOCAL_OWNER")
	if bunker == "" || owner == "" {
		t.Skip("NMESH_LOCAL_BUNKER / NMESH_LOCAL_OWNER がない")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	pool := nostr.NewSimplePool(ctx)
	defer pool.Close("done")
	if strings.Contains(bunker, "relay=wss://") {
		roots := x509.NewCertPool()
		if caFile == "" || !roots.AppendCertsFromPEM(mustRead(t, caFile)) {
			t.Fatal("CA が読めない（NMESH_LOCAL_CA）")
		}
		url := "wss://127.0.0.1:" + strconv.Itoa(SignerLocalTLSPort)
		rl := nostr.NewRelay(context.Background(), url)
		if err := rl.ConnectWithTLS(ctx, &tls.Config{RootCAs: roots}); err != nil {
			t.Fatal(err)
		}
		pool.Relays.Store(nostr.NormalizeURL(url), rl)
	}
	// NMESH_LOCAL_CLIENT_SK：もうつないである頼む側の鍵（前の版の signer.json の頼む側。connect は承認なしで ack）
	clientSK := os.Getenv("NMESH_LOCAL_CLIENT_SK")
	if clientSK == "" {
		clientSK = nostr.GeneratePrivateKey()
	}
	bc, err := nip46.ConnectBunker(ctx, clientSK, bunker, pool, nil)
	if err != nil {
		t.Fatal(err)
	}
	if pk, err := bc.GetPublicKey(ctx); err != nil || pk != owner {
		t.Fatal("get_public_key", err)
	}
	for _, k := range []int{1, 27333} {
		ev := &nostr.Event{Kind: k, CreatedAt: nostr.Now(), Tags: nostr.Tags{}, Content: "hello from the simulator"}
		if err := bc.SignEvent(ctx, ev); err != nil || ev.PubKey != owner {
			t.Fatal(k, err)
		}
		if ok, _ := ev.CheckSignature(); !ok {
			t.Fatal("署名が不正", k)
		}
		t.Logf("kind %d: 本人の鍵で署名されました", k)
	}
}

// 2 つの本人の鍵：go-nostr の nip46 のクライアントが、それぞれの鍵の bunker で（同じ口・同じ Origin で）つなぎ、
// get_public_key と sign_event はその鍵で答える。同じ Origin でも、ほかの鍵では新しく許す。
func TestLocalSignerTwoOwners(t *testing.T) {
	f := newLocalFixture(t, SignerPolicyAuto)
	sk2 := nostr.GeneratePrivateKey()
	owner2, _ := nostr.GetPublicKey(sk2)
	f.keys[owner2] = sk2
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	const origin = "https://chat.example.com"
	for _, owner := range []string{f.owner, owner2} {
		bc, done, err := f.connectURI(ctx, origin, f.bunkerFor(owner, true))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(done)
		if pk, err := bc.GetPublicKey(ctx); err != nil || pk != owner {
			t.Fatal("get_public_key", pk, err)
		}
		ev := &nostr.Event{Kind: 1, CreatedAt: nostr.Now(), Tags: nostr.Tags{}, Content: "x"}
		if err := bc.SignEvent(ctx, ev); err != nil || ev.PubKey != owner {
			t.Fatal("sign_event", err)
		}
		if ok, _ := ev.CheckSignature(); !ok {
			t.Fatal("署名が不正")
		}
	}
	if m := f.ap.methods(); strings.Join(m, ",") != "connect,connect" {
		t.Fatal("鍵ごとに 1 回だけ connect を許すはず", m)
	}
	if f.signerPub(f.owner) == f.signerPub(owner2) {
		t.Fatal("bunker の公開鍵が鍵ごとにちがわない")
	}
}
