//go:build !race

package core

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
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
	ls, key, policy := a.ls, a.key, a.policy
	a.mu.Unlock()
	if r.Method == "connect" {
		go ls.ApproveConnect(id, policy)
	} else {
		go ls.Approve(id, key)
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
	key := localOwnerKey{sk: f.ownerSK}
	f.ap = &connectApprover{policy: policy}
	f.ap.key = key
	ls, err := StartLocalSigner(f.dir, f.owner, 0, f.ap, key, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	f.ap.ls = ls
	f.ls = ls
	t.Cleanup(func() { ls.Close() })
	return f
}

func (f *localFixture) bunker() string {
	uri, err := LocalSignerBunker(f.dir, 0, time.Now())
	if err != nil {
		f.t.Fatal(err)
	}
	// ポート 0 で始めたので、bunker の relay を実際のアドレスに替える
	return strings.Replace(uri, "wss://127.0.0.1:0", "wss://"+f.ls.Addr(), 1)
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

// connect は、Origin origin（空ならなし）のつなぎで go-nostr の nip46 クライアントを結ぶ。
func (f *localFixture) connect(ctx context.Context, origin string) *nip46.BunkerClient {
	f.t.Helper()
	h := http.Header{}
	if origin != "" {
		h.Set("Origin", origin)
	}
	pool := nostr.NewSimplePool(ctx, nostr.WithRelayOptions(nostr.WithRequestHeader(h)))
	f.t.Cleanup(func() { pool.Close("done") })
	// go-nostr の pool はシステムの信頼の設定でつなぐ。テストでは CA を信頼したつなぎを先に入れておく
	url := "wss://" + f.ls.Addr()
	rl := nostr.NewRelay(context.Background(), url, nostr.WithRequestHeader(h))
	if err := rl.ConnectWithTLS(ctx, f.trust()); err != nil {
		f.t.Fatal(err)
	}
	pool.Relays.Store(nostr.NormalizeURL(url), rl)
	bc, err := nip46.ConnectBunker(ctx, nostr.GeneratePrivateKey(), f.bunker(), pool, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	return bc
}

// この iPhone の中のリレー：bunker（ws://127.0.0.1）で結び、get_public_key と sign_event（getupchat が使う
// kind 27333 と 9734、ふつうの 1）。決まりが auto なら connect のあとは承認なしで署名する。
func TestLocalSignerAutoPolicy(t *testing.T) {
	f := newLocalFixture(t, SignerPolicyAuto)
	if !strings.HasPrefix(f.bunker(), "bunker://"+f.ls.Pubkey()+"?relay=wss://127.0.0.1:") {
		t.Fatal(f.bunker())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	bc := f.connect(ctx, "https://chat.example.com")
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
	ev := &nostr.Event{Kind: KindAdminSet, CreatedAt: nostr.Now(), Tags: nostr.Tags{}, Content: "{}"}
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
	bc := f.connect(ctx, "")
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
	if err := SignerSetPolicy(f.dir, cl[0].Client, SignerPolicyAuto); err != nil {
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
	if err := SignerSetPerms(f.dir, cl[0].Client, "sign_event:7"); err != nil {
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
	f.connect(ctx, "https://chat.example.com")
	f.connect(ctx, "https://chat.example.com")
	if m := f.ap.methods(); len(m) != 1 {
		t.Fatal("同じ Origin でもう一度承認を頼んだ", m)
	}
	f.connect(ctx, "https://other.example.org")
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
		_, resp, err := websocket.Dial(ctx, "wss://"+f.ls.Addr()+"/", f.dialOpts(http.Header{"Origin": {o}}))
		if err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
			t.Fatal("Origin を受けた", o, err)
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
	if _, resp, err := websocket.Dial(ctx, "wss://"+f.ls.Addr()+"/nip46", f.dialOpts(nil)); err == nil || resp.StatusCode != http.StatusNotFound {
		t.Fatal(err)
	}
}

// 127.0.0.1 だけで待つ（0.0.0.0 ではない）。
func TestLocalSignerListensOnLoopbackOnly(t *testing.T) {
	f := newLocalFixture(t, SignerPolicyAuto)
	if !strings.HasPrefix(f.ls.Addr(), "127.0.0.1:") {
		t.Fatal(f.ls.Addr())
	}
}

// dialOpts は、CA を信頼した WebSocket のつなぎの設定。
func (f *localFixture) dialOpts(h http.Header) *websocket.DialOptions {
	return &websocket.DialOptions{HTTPHeader: h, HTTPClient: &http.Client{Transport: &http.Transport{TLSClientConfig: f.trust()}}}
}

// TLS だけ：平文の ws:// は通らない。CA を信頼していないクライアントは TLS で落ちる。信頼すれば 127.0.0.1 でも
// localhost でもつながる。
func TestLocalSignerTLSOnly(t *testing.T) {
	f := newLocalFixture(t, SignerPolicyAuto)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if c, _, err := websocket.Dial(ctx, "ws://"+f.ls.Addr()+"/", nil); err == nil {
		c.CloseNow()
		t.Fatal("平文の ws:// でつながった")
	}
	// macOS ではシステムの検証（Security.framework）を使うので、エラーの型ではなく文で見る
	_, _, err := websocket.Dial(ctx, "wss://"+f.ls.Addr()+"/", nil)
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatal("信頼していない CA でつながった・ちがう失敗", err)
	}
	_, port, _ := strings.Cut(f.ls.Addr(), ":")
	for _, host := range []string{"127.0.0.1", "localhost"} {
		c, _, err := websocket.Dial(ctx, "wss://"+host+":"+port+"/", f.dialOpts(nil))
		if err != nil {
			t.Fatal(host, err)
		}
		c.CloseNow()
	}
}

// 送り元が loopback でなければ 403（127.0.0.1 だけで待つので、ふつうは届かない。届いても断る）。
func TestLocalSignerRejectsNonLoopback(t *testing.T) {
	f := newLocalFixture(t, SignerPolicyAuto)
	for _, ip := range []string{"10.77.0.2", "192.168.1.10", "fd00::1"} {
		if _, ok := signerLocalLookup(netip.MustParseAddr(ip)); ok {
			t.Fatal("loopback でない送り元を受けた", ip)
		}
	}
	for _, ip := range []string{"127.0.0.1", "::1"} {
		if _, ok := signerLocalLookup(netip.MustParseAddr(ip)); !ok {
			t.Fatal(ip)
		}
	}
	r := newSignerRelay(f.ls.Signer, signerLocalLookup, t.Logf)
	r.path = "/"
	r.origin = signerLocalOrigin
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "10.77.0.2:50000"
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatal(w.Code)
	}
}

// ios/sim-local-signer-test.sh から：シミュレータのアプリの署名役（wss://127.0.0.1:4869）に、アプリの状態ディレクトリの
// local-ca.pem を信頼して bunker でつなぎ、kind 1 と 27333 に署名させる（本人の鍵 NMESH_LOCAL_OWNER のものか確かめる）。
// 環境変数がなければ飛ばす。
func TestLocalSignerExternal(t *testing.T) {
	bunker, caFile, owner := os.Getenv("NMESH_LOCAL_BUNKER"), os.Getenv("NMESH_LOCAL_CA"), os.Getenv("NMESH_LOCAL_OWNER")
	if bunker == "" || caFile == "" || owner == "" {
		t.Skip("NMESH_LOCAL_BUNKER / NMESH_LOCAL_CA / NMESH_LOCAL_OWNER がない")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(mustRead(t, caFile)) {
		t.Fatal("CA が読めない")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	pool := nostr.NewSimplePool(ctx)
	defer pool.Close("done")
	url := "wss://127.0.0.1:" + strconv.Itoa(SignerLocalPort)
	rl := nostr.NewRelay(context.Background(), url)
	if err := rl.ConnectWithTLS(ctx, &tls.Config{RootCAs: roots}); err != nil {
		t.Fatal(err)
	}
	pool.Relays.Store(nostr.NormalizeURL(url), rl)
	bc, err := nip46.ConnectBunker(ctx, nostr.GeneratePrivateKey(), bunker, pool, nil)
	if err != nil {
		t.Fatal(err)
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
