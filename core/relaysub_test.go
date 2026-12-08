package core

import (
	"context"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/nbd-wtf/go-nostr"
)

// fakeRelay は、テスト用の小さなリレー（NIP-01 の REQ / EVENT / EOSE / CLOSE / OK と、NIP-42 の AUTH）。
type fakeRelay struct {
	srv         *httptest.Server
	requireAuth bool

	mu     sync.Mutex
	down   bool
	events []nostr.Event
	conns  map[*fakeConn]bool
	reqs   int
}

type fakeConn struct {
	ws     *websocket.Conn
	wmu    sync.Mutex
	mu     sync.Mutex
	subs   map[string]nostr.Filters
	authed bool
}

func newFakeRelay(t *testing.T, requireAuth bool) *fakeRelay {
	f := &fakeRelay{requireAuth: requireAuth, conns: map[*fakeConn]bool{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(func() {
		f.kick(true)
		f.srv.CloseClientConnections()
		f.srv.Close()
	})
	return f
}

func (f *fakeRelay) url() string { return "ws" + strings.TrimPrefix(f.srv.URL, "http") }

// kick はサーバーの側から接続をすべて切る。down なら、up までつながせない（リレーが落ちた）。
func (f *fakeRelay) kick(down bool) {
	f.mu.Lock()
	f.down = down
	var cs []*fakeConn
	for c := range f.conns {
		cs = append(cs, c)
	}
	f.mu.Unlock()
	for _, c := range cs {
		c.ws.CloseNow()
	}
}

func (f *fakeRelay) up() {
	f.mu.Lock()
	f.down = false
	f.mu.Unlock()
}

func (f *fakeRelay) reqCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reqs
}

func (c *fakeConn) send(ctx context.Context, env nostr.Envelope) {
	b, _ := env.MarshalJSON()
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.ws.Write(ctx, websocket.MessageText, b)
}

func (f *fakeRelay) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	down := f.down
	f.mu.Unlock()
	if down {
		http.Error(w, "down", http.StatusServiceUnavailable)
		return
	}
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	c := &fakeConn{ws: ws, subs: map[string]nostr.Filters{}}
	f.mu.Lock()
	f.conns[c] = true
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		delete(f.conns, c)
		f.mu.Unlock()
		ws.CloseNow()
	}()
	ctx := r.Context()
	challenge := "challenge-" + hex.EncodeToString([]byte(time.Now().String()))[:8]
	if f.requireAuth {
		c.send(ctx, &nostr.AuthEnvelope{Challenge: &challenge})
	}
	for {
		_, b, err := ws.Read(ctx)
		if err != nil {
			return
		}
		switch env := nostr.ParseMessage(string(b)).(type) {
		case *nostr.ReqEnvelope:
			if f.requireAuth && !c.authedNow() {
				c.send(ctx, &nostr.ClosedEnvelope{SubscriptionID: env.SubscriptionID, Reason: "auth-required: test"})
				continue
			}
			f.mu.Lock()
			f.reqs++
			stored := append([]nostr.Event(nil), f.events...)
			f.mu.Unlock()
			c.mu.Lock()
			c.subs[env.SubscriptionID] = env.Filters
			c.mu.Unlock()
			for _, ev := range stored {
				if env.Filters.Match(&ev) {
					c.send(ctx, &nostr.EventEnvelope{SubscriptionID: &env.SubscriptionID, Event: ev})
				}
			}
			eose := nostr.EOSEEnvelope(env.SubscriptionID)
			c.send(ctx, &eose)
		case *nostr.CloseEnvelope:
			c.mu.Lock()
			delete(c.subs, string(*env))
			c.mu.Unlock()
		case *nostr.AuthEnvelope:
			ok := env.Event.Kind == nostr.KindClientAuthentication && env.Event.Tags.GetFirst([]string{"challenge", challenge}) != nil
			if v, _ := env.Event.CheckSignature(); !v {
				ok = false
			}
			if ok {
				c.mu.Lock()
				c.authed = true
				c.mu.Unlock()
			}
			c.send(ctx, &nostr.OKEnvelope{EventID: env.Event.ID, OK: ok})
		case *nostr.EventEnvelope:
			ev := env.Event
			f.mu.Lock()
			f.events = append(f.events, ev)
			if len(f.events) > 200 {
				f.events = f.events[len(f.events)-200:]
			}
			var cs []*fakeConn
			for o := range f.conns {
				cs = append(cs, o)
			}
			f.mu.Unlock()
			c.send(ctx, &nostr.OKEnvelope{EventID: ev.ID, OK: true})
			for _, o := range cs {
				o.mu.Lock()
				var ids []string
				for id, fs := range o.subs {
					if fs.Match(&ev) {
						ids = append(ids, id)
					}
				}
				o.mu.Unlock()
				for _, id := range ids {
					o.send(ctx, &nostr.EventEnvelope{SubscriptionID: &id, Event: ev})
				}
			}
		}
	}
}

func (c *fakeConn) authedNow() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.authed
}

// relayTestMesh は、リレーだけを使うメッシュ（WireGuard なし）。同じネットワーク鍵を dir に置く。
func relayTestMesh(t *testing.T, relays []string, key string) *Mesh {
	t.Helper()
	st := &State{Dir: t.TempDir(), Cfg: Config{Network: "test", Relays: relays}}
	m := newMesh(st)
	m.logFn = func(s string) { t.Log(s) }
	now := time.Now()
	if err := m.kr.update(now, func(kf *keyFile) error {
		kf.Chains = []chainState{{Gen: 1, T: minuteOf(now) - 1, K: key}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return m
}

func (m *Mesh) outerCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.stats.outer
}

// 購読の管理（relaySubs）だけを -race で確かめる。リレーはつなげない（落ちている）ので、
// go-nostr の接続は作られない（go-nostr の Relay は閉じるときに -race で引っかかる。DESIGN.md §16）。
// stop / resume を何度も繰り返しても、goroutine が終わって増えない。
func TestRelaySubStopResume(t *testing.T) {
	ra, rb := newFakeRelay(t, false), newFakeRelay(t, true)
	ra.kick(true)
	rb.kick(true)
	k := randKey()
	// 同じリレーを2回書いても、購読は1つ
	m := relayTestMesh(t, []string{ra.url(), rb.url(), ra.url() + "/"}, hex.EncodeToString(k[:]))
	m.logFn = func(string) {}
	base := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.subscribe(ctx)
	}()
	cycles := 200
	for i := 0; i < cycles; i++ {
		if i%7 == 0 {
			m.kickResub()
		}
		m.reconnect("テスト")
		if i%3 == 0 {
			time.Sleep(5 * time.Millisecond)
		}
	}
	if g := runtime.NumGoroutine(); g > base+20 {
		t.Fatalf("goroutine が増えすぎ: 始め %d、今 %d", base, g)
	}
	// 同じ ID は1回だけ通す（リレーをまたいだ重複）
	if m.subs.dup("a", "r1") || !m.subs.dup("a", "r2") {
		t.Fatal("重複を見分けない")
	}
	cancel()
	<-done
	m.subs.stop()
	m.subs.stop() // 何度呼んでもよい
	// 断られた（503）ダイヤルの keep-alive の HTTP 接続は、購読の goroutine ではないので先に閉じる
	ra.srv.CloseClientConnections()
	rb.srv.CloseClientConnections()
	http.DefaultClient.CloseIdleConnections()
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > base+2 {
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<20)
			buf = buf[:runtime.Stack(buf, true)]
			t.Fatalf("goroutine が残っている: 始め %d、今 %d\n%s", base, runtime.NumGoroutine(), buf)
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Logf("stop / resume %d 回", cycles)
}
