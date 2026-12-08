//go:build !race

package core

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip44"
	"github.com/nbd-wtf/go-nostr/nip46"
)

// go-nostr の Relay は閉じるときに -race に引っかかるので、-race では動かさない（DESIGN.md §16）。

// relayFixture は署名役のリレーを httptest（ws://、TLS なし）で動かす。送り元 127.0.0.1 を、member が true なら
// 名簿のメンバー（端末 f.device）として扱う。
type relayFixture struct {
	*signerFixture
	srv    *httptest.Server
	member atomic.Bool
}

func newRelayFixture(t *testing.T) *relayFixture {
	f := &relayFixture{signerFixture: newSignerFixture(t)}
	f.s.now = time.Now
	f.clock = time.Now()
	f.member.Store(true)
	lookup := func(ip netip.Addr) (Member, bool) {
		if f.member.Load() && ip.IsLoopback() {
			return Member{Pubkey: f.device, Name: "phone", IP: "10.77.0.3"}, true
		}
		return Member{}, false
	}
	f.srv = httptest.NewServer(newSignerRelay(f.s, lookup, t.Logf))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *relayFixture) url() string {
	return "ws" + strings.TrimPrefix(f.srv.URL, "http") + signerRelayPath
}

// 標準の NIP-46 のクライアント（go-nostr の nip46）から bunker でつなぎ、method を使える。
func TestSignerRelayWithGoNostrClient(t *testing.T) {
	f := newRelayFixture(t)
	sec := f.secret(SignerClientApp)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pool := nostr.NewSimplePool(ctx)
	defer pool.Close("done")
	uri := "bunker://" + f.s.pub + "?relay=" + f.url() + "&secret=" + sec
	bc, err := nip46.ConnectBunker(ctx, nostr.GeneratePrivateKey(), uri, pool, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := bc.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	if pk, err := bc.GetPublicKey(ctx); err != nil || pk != f.owner {
		t.Fatal(pk, err)
	}
	ev := &nostr.Event{Kind: 22242, CreatedAt: nostr.Now(), Tags: nostr.Tags{{"relay", "wss://relay.example.com"}}, Content: ""}
	if err := bc.SignEvent(ctx, ev); err != nil || ev.PubKey != f.owner {
		t.Fatal(ev, err)
	}
	ev2 := &nostr.Event{Kind: 1, CreatedAt: nostr.Now(), Tags: nostr.Tags{}, Content: "x"}
	if err := bc.SignEvent(ctx, ev2); err == nil || !strings.Contains(err.Error(), "not permitted") {
		t.Fatal(err)
	}
}

// リレーの決まり：メンバーでなければ 403、kind 24133 だけ、1 つの接続に頼む側は 1 つ、
// 答えの前に切れたら取っておき、購読し直した接続に 1 回だけ渡す。
func TestSignerRelayRules(t *testing.T) {
	f := newRelayFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// メンバーでない送り元は、WebSocket にする前に 403
	f.member.Store(false)
	if _, resp, err := websocket.Dial(ctx, f.url(), nil); err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatal("メンバーでない送り元がつながった", err)
	}
	f.member.Store(true)
	if _, resp, err := websocket.Dial(ctx, strings.TrimSuffix(f.url(), signerRelayPath)+"/other", nil); err == nil || resp.StatusCode != http.StatusNotFound {
		t.Fatal("/nip46 以外を受けた", err)
	}

	dial := func() *websocket.Conn {
		ws, _, err := websocket.Dial(ctx, f.url(), nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ws.CloseNow() })
		return ws
	}
	send := func(ws *websocket.Conn, env nostr.Envelope) {
		b, _ := env.MarshalJSON()
		if err := ws.Write(ctx, websocket.MessageText, b); err != nil {
			t.Fatal(err)
		}
	}
	read := func(ws *websocket.Conn) nostr.Envelope {
		_, b, err := ws.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return nostr.ParseMessage(string(b))
	}
	ws := dial()
	// ほかの kind の REQ は CLOSED、EVENT は OK false
	send(ws, &nostr.ReqEnvelope{SubscriptionID: "x", Filters: nostr.Filters{{Kinds: []int{1}}}})
	if env, ok := read(ws).(*nostr.ClosedEnvelope); !ok || !strings.Contains(env.Reason, "24133") {
		t.Fatal(env)
	}
	note := nostr.Event{Kind: 1, CreatedAt: nostr.Now(), Tags: nostr.Tags{}, Content: "x"}
	note.Sign(nostr.GeneratePrivateKey())
	send(ws, &nostr.EventEnvelope{Event: note})
	if env, ok := read(ws).(*nostr.OKEnvelope); !ok || env.OK {
		t.Fatal(env)
	}

	// 頼む側 c：connect（承認は保留）→ 答えの前に切る → 購読し直すと取っておいた答えが届く
	c := f.client()
	sec := f.secret(SignerClientApp)
	f.ap.set("hold")
	f.ap.holdCh = make(chan string, 1)
	sub := func(ws *websocket.Conn, id string) {
		send(ws, &nostr.ReqEnvelope{SubscriptionID: id, Filters: nostr.Filters{{Kinds: []int{KindNIP46}, Tags: nostr.TagMap{"p": {c.pub}}}}})
		if _, ok := read(ws).(*nostr.EOSEEnvelope); !ok {
			t.Fatal("EOSE がない")
		}
	}
	sub(ws, "s1")
	req := f.request(c, "connect", f.s.pub, sec)
	send(ws, &nostr.EventEnvelope{Event: *req})
	if env, ok := read(ws).(*nostr.OKEnvelope); !ok || !env.OK {
		t.Fatal(env)
	}
	// 同じ接続で別の頼む側の鍵は使えない
	other := f.client()
	req2 := f.request(other, "ping")
	send(ws, &nostr.EventEnvelope{Event: *req2})
	if env, ok := read(ws).(*nostr.OKEnvelope); !ok || env.OK || !strings.Contains(env.Reason, "one client") {
		t.Fatal(env)
	}
	id := <-f.ap.holdCh
	ws.CloseNow()
	time.Sleep(100 * time.Millisecond)
	f.s.Approve(id, nil)
	time.Sleep(200 * time.Millisecond) // 答えは取っておかれる
	ws2 := dial()
	sub(ws2, "s2")
	env, ok := read(ws2).(*nostr.EventEnvelope)
	if !ok {
		t.Fatal("取っておいた答えが届かない")
	}
	plain, _ := nip44.Decrypt(env.Event.Content, c.ck)
	var r nip46Response
	json.Unmarshal([]byte(plain), &r)
	if r.Result != "ack" {
		t.Fatal(r)
	}
	// 1 回だけ：もう一度購読し直しても届かない
	ws3 := dial()
	sub(ws3, "s3")
	rctx, rcancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer rcancel()
	if _, _, err := ws3.Read(rctx); err == nil {
		t.Fatal("取っておいた答えが 2 回届いた")
	}
}
