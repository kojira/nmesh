package core

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/nbd-wtf/go-nostr"
)

// ---- NIP-46 専用の小さなリレー（この iPhone の中、DESIGN.md §19）----
//
//   - 127.0.0.1 の / だけ（口は signer_local.go）。送り元が loopback でなければ、WebSocket にする前に 403。
//   - kind 24133 の EVENT と REQ だけ。ほかの kind は OK false。ディスクには何も保存しない。
//   - 答えは、その依頼を出した接続にだけ返す。その接続が切れていたら 120 秒取っておき、同じ頼む側の公開鍵で
//     購読し直した接続に 1 回だけ渡す。
//   - 1 つの接続が使える頼む側の公開鍵は 1 つ（最初の EVENT で決まる）。
//   - 接続は全体で 16。1 つのメッセージは 1.5MiB まで（NIP-44 の長い前置きで平文 1MiB、core/nip44x）。
//     64KB を超えるメッセージは、全体で signerBigMessages 個まで同時に読み・扱う（ほかは順番を待つ）。
//     取っておく答えは全体で signerHeldMaxBytes まで（超えたら古いものから捨てる）。

const (
	signerConnsTotal       = 16
	signerMaxMessage       = 1536 << 10 // 平文 1MiB の NIP-44 の base64（約 1.37MB）と EVENT の JSON
	signerSmallMessage     = 64 << 10   // これを超えると大きなメッセージ（signerBigMessages の枠を使う）
	signerBigMessages      = 2
	signerHeldMaxBytes     = 4 << 20
	signerHeldTTL          = 120 * time.Second
	signerRelayWriteTimout = 10 * time.Second
)

type signerRelay struct {
	signer *Signer
	logf   func(string, ...any)

	big chan struct{} // 大きなメッセージの枠（signerBigMessages）

	mu    sync.Mutex
	conns map[*signerConn]struct{}
	held  []signerHeld
}

type signerHeld struct {
	client string
	ev     *nostr.Event
	exp    time.Time
}

type signerConn struct {
	r      *signerRelay
	ws     *websocket.Conn
	origin string // つないだときの HTTP の Origin（ブラウザの web アプリ。アプリなら空）
	ctx    context.Context

	mu     sync.Mutex
	client string                   // 最初の EVENT で決まる頼む側の公開鍵
	subs   map[string]nostr.Filters // 購読
	wmu    sync.Mutex
}

func newSignerRelay(s *Signer, logf func(string, ...any)) *signerRelay {
	return &signerRelay{signer: s, logf: logf, big: make(chan struct{}, signerBigMessages), conns: map[*signerConn]struct{}{}}
}

func (r *signerRelay) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if !remoteAddr(req).IsLoopback() {
		http.Error(w, "nmesh: only from this device", http.StatusForbidden)
		return
	}
	if req.URL.Path != "/" {
		http.NotFound(w, req)
		return
	}
	origin, err := signerLocalOrigin(req)
	if err != nil {
		http.Error(w, "nmesh: "+err.Error(), http.StatusForbidden)
		return
	}
	r.mu.Lock()
	if len(r.conns) >= signerConnsTotal {
		r.mu.Unlock()
		http.Error(w, "nmesh: too many connections", http.StatusTooManyRequests)
		return
	}
	r.mu.Unlock()
	// web アプリ（ほかのオリジン）からもつなぐので、オリジンでは断らない（Origin は頼む側の目印にする。門は secret）
	ws, err := websocket.Accept(w, req, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	ws.SetReadLimit(signerMaxMessage)
	c := &signerConn{r: r, ws: ws, origin: origin, ctx: req.Context(), subs: map[string]nostr.Filters{}}
	r.mu.Lock()
	r.conns[c] = struct{}{}
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.conns, c)
		r.mu.Unlock()
		ws.CloseNow()
	}()
	c.loop()
}

func (c *signerConn) send(env nostr.Envelope) error {
	b, err := env.MarshalJSON()
	if err != nil {
		return err
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	ctx, cancel := context.WithTimeout(c.ctx, signerRelayWriteTimout)
	defer cancel()
	return c.ws.Write(ctx, websocket.MessageText, b)
}

// read は 1 つのメッセージを読む。signerSmallMessage を超えたら大きなメッセージの枠を取ってから続きを読む。
// release で枠を返す（小さなメッセージなら何もしない）。
func (c *signerConn) read() (websocket.MessageType, []byte, func(), error) {
	typ, r, err := c.ws.Reader(c.ctx)
	if err != nil {
		return 0, nil, nil, err
	}
	var buf bytes.Buffer
	if _, err := io.CopyN(&buf, r, signerSmallMessage+1); err == io.EOF {
		return typ, buf.Bytes(), func() {}, nil
	} else if err != nil {
		return 0, nil, nil, err
	}
	select {
	case c.r.big <- struct{}{}:
	case <-c.ctx.Done():
		return 0, nil, nil, c.ctx.Err()
	}
	release := sync.OnceFunc(func() { <-c.r.big })
	if _, err := io.Copy(&buf, r); err != nil { // signerMaxMessage を超えたら失敗（接続も閉じる）
		release()
		return 0, nil, nil, err
	}
	return typ, buf.Bytes(), release, nil
}

func (c *signerConn) loop() {
	for {
		typ, b, release, err := c.read()
		if err != nil {
			return
		}
		if typ != websocket.MessageText {
			release()
			continue
		}
		env := nostr.ParseMessage(string(b))
		b = nil
		switch env := env.(type) {
		case *nostr.EventEnvelope:
			c.onEvent(&env.Event, release)
		case *nostr.ReqEnvelope:
			release()
			c.onReq(env)
		case *nostr.CloseEnvelope:
			release()
			c.mu.Lock()
			delete(c.subs, string(*env))
			c.mu.Unlock()
		default:
			release()
			n := nostr.NoticeEnvelope("only EVENT, REQ and CLOSE for kind 24133")
			c.send(&n)
		}
	}
}

func (c *signerConn) onReq(env *nostr.ReqEnvelope) {
	for _, f := range env.Filters {
		if len(f.Kinds) != 1 || f.Kinds[0] != KindNIP46 {
			c.send(&nostr.ClosedEnvelope{SubscriptionID: env.SubscriptionID, Reason: "blocked: only kind 24133"})
			return
		}
	}
	c.mu.Lock()
	c.subs[env.SubscriptionID] = env.Filters
	c.mu.Unlock()
	e := nostr.EOSEEnvelope(env.SubscriptionID)
	c.send(&e)
	// 取っておいた答え（頼む側の公開鍵の #p で購読したとき）
	for _, f := range env.Filters {
		for _, client := range f.Tags["p"] {
			if nostr.IsValidPublicKey(client) {
				c.r.deliverHeld(c, client)
			}
		}
	}
}

// onEvent は依頼のイベントを受ける。release（大きなメッセージの枠）は、答えを作り終えたら返す。
func (c *signerConn) onEvent(ev *nostr.Event, release func()) {
	handed := false
	defer func() {
		if !handed {
			release()
		}
	}()
	ok := func(accepted bool, reason string) {
		c.send(&nostr.OKEnvelope{EventID: ev.ID, OK: accepted, Reason: reason})
	}
	if ev.Kind != KindNIP46 {
		ok(false, "blocked: only kind 24133")
		return
	}
	if !ev.CheckID() {
		ok(false, "invalid: bad id")
		return
	}
	if v, err := ev.CheckSignature(); !v || err != nil {
		ok(false, "invalid: bad signature")
		return
	}
	c.mu.Lock()
	if c.client == "" {
		c.client = ev.PubKey
	}
	same := c.client == ev.PubKey
	c.mu.Unlock()
	if !same {
		ok(false, "blocked: one client pubkey per connection")
		return
	}
	if err := c.r.signer.checkRequestEvent(ev); err != nil {
		ok(false, err.Error())
		return
	}
	ok(true, "")
	handed = true
	go func() {
		// 承認の待ち（最大 120 秒）は、接続が切れても続ける（答えは取っておく）
		out := c.r.signer.handleFrom(context.Background(), signerLocalDevice, c.origin, ev)
		release()
		if out != nil {
			c.r.reply(c, ev.PubKey, out)
		}
	}()
}

// reply は答えを、依頼を出した接続（の合う購読）に渡す。渡せなければ取っておく。
func (r *signerRelay) reply(c *signerConn, client string, ev *nostr.Event) {
	if c.ctx.Err() == nil && c.deliver(ev) {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	keep := r.held[:0]
	for _, h := range r.held {
		if h.exp.After(now) {
			keep = append(keep, h)
		}
	}
	r.held = append(keep, signerHeld{client: client, ev: ev, exp: now.Add(signerHeldTTL)})
	// 全体の大きさを signerHeldMaxBytes までに（古いものから捨てる）
	total := 0
	for i := len(r.held) - 1; i >= 0; i-- {
		total += len(r.held[i].ev.Content)
		if total > signerHeldMaxBytes {
			r.held = append(r.held[:0], r.held[i+1:]...)
			break
		}
	}
}

// deliver は、この接続の購読のうち ev に合うものへ送る。
func (c *signerConn) deliver(ev *nostr.Event) bool {
	c.mu.Lock()
	var sub string
	for id, f := range c.subs {
		if f.Match(ev) {
			sub = id
			break
		}
	}
	c.mu.Unlock()
	if sub == "" {
		return false
	}
	return c.send(&nostr.EventEnvelope{SubscriptionID: &sub, Event: *ev}) == nil
}

// deliverHeld は、同じ頼む側の取っておいた答えを、この接続に 1 回だけ渡す。
func (r *signerRelay) deliverHeld(c *signerConn, client string) {
	r.mu.Lock()
	var out []*nostr.Event
	keep := r.held[:0]
	now := time.Now()
	for _, h := range r.held {
		switch {
		case !h.exp.After(now):
		case h.client == client:
			out = append(out, h.ev)
		default:
			keep = append(keep, h)
		}
	}
	r.held = keep
	r.mu.Unlock()
	for _, ev := range out {
		if !c.deliver(ev) {
			r.reply(c, client, ev)
		}
	}
}
