package core

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/nbd-wtf/go-nostr"
)

// ---- NIP-46 専用の小さなリレー（DESIGN.md §19.1 のリレーの決まり）----
//
//   - メッシュ IP の TCP 443 の /nip46 だけ。TLS はメッシュの CA のサーバー証明書（§18.2）。
//   - 送り元の IP が名簿のメンバーでなければ、WebSocket にする前に 403（serve と同じ判定）。
//   - kind 24133 の EVENT と REQ だけ。ほかの kind は OK false。ディスクには何も保存しない。
//   - 答えは、その依頼を出した接続にだけ返す。その接続が切れていたら 120 秒取っておき、同じ端末から
//     同じ頼む側の公開鍵で購読し直した接続に 1 回だけ渡す。
//   - 1 つの接続が使える頼む側の公開鍵は 1 つ（最初の EVENT で決まる）。
//   - 接続は端末ごとに 4、全体で 16。1 つのメッセージは 64KB まで。

const (
	signerRelayPath        = "/nip46"
	signerConnsPerDevice   = 4
	signerConnsTotal       = 16
	signerMaxMessage       = 64 << 10
	signerHeldTTL          = 120 * time.Second
	signerRelayWriteTimout = 10 * time.Second
)

type signerRelay struct {
	signer *Signer
	lookup func(netip.Addr) (Member, bool)
	logf   func(string, ...any)
	path   string
	// origin は、この iPhone の中のリレーだけ：HTTP の Origin を確かめて整える（断るならエラー）。nil なら Origin は見ない。
	origin func(*http.Request) (string, error)

	mu    sync.Mutex
	conns map[*signerConn]struct{}
	held  []signerHeld
}

type signerHeld struct {
	device, client string
	ev             *nostr.Event
	exp            time.Time
}

type signerConn struct {
	r      *signerRelay
	ws     *websocket.Conn
	device string
	origin string // つないだときの HTTP の Origin（この iPhone の中のリレーだけ）
	ctx    context.Context

	mu     sync.Mutex
	client string                   // 最初の EVENT で決まる頼む側の公開鍵
	subs   map[string]nostr.Filters // 購読
	wmu    sync.Mutex
}

func newSignerRelay(s *Signer, lookup func(netip.Addr) (Member, bool), logf func(string, ...any)) *signerRelay {
	return &signerRelay{signer: s, lookup: lookup, logf: logf, path: signerRelayPath, conns: map[*signerConn]struct{}{}}
}

func (r *signerRelay) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	mem, ok := r.lookup(remoteAddr(req))
	if !ok {
		http.Error(w, "nmesh: not a member of this network", http.StatusForbidden)
		return
	}
	if req.URL.Path != r.path {
		http.NotFound(w, req)
		return
	}
	origin := ""
	if r.origin != nil {
		var err error
		if origin, err = r.origin(req); err != nil {
			http.Error(w, "nmesh: "+err.Error(), http.StatusForbidden)
			return
		}
	}
	r.mu.Lock()
	n := 0
	for c := range r.conns {
		if c.device == mem.Pubkey {
			n++
		}
	}
	if n >= signerConnsPerDevice || len(r.conns) >= signerConnsTotal {
		r.mu.Unlock()
		http.Error(w, "nmesh: too many connections", http.StatusTooManyRequests)
		return
	}
	r.mu.Unlock()
	// web アプリ（ほかのオリジン）からもつなぐので、オリジンは問わない（だれかは WireGuard と secret で分かる）
	ws, err := websocket.Accept(w, req, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	ws.SetReadLimit(signerMaxMessage)
	c := &signerConn{r: r, ws: ws, device: mem.Pubkey, origin: origin, ctx: req.Context(), subs: map[string]nostr.Filters{}}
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

func (c *signerConn) loop() {
	for {
		typ, b, err := c.ws.Read(c.ctx)
		if err != nil {
			return
		}
		if typ != websocket.MessageText {
			continue
		}
		switch env := nostr.ParseMessage(string(b)).(type) {
		case *nostr.EventEnvelope:
			c.onEvent(&env.Event)
		case *nostr.ReqEnvelope:
			c.onReq(env)
		case *nostr.CloseEnvelope:
			c.mu.Lock()
			delete(c.subs, string(*env))
			c.mu.Unlock()
		default:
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
	// 取っておいた答えと、待っている nostrconnect（頼む側の公開鍵の #p で購読したとき）
	for _, f := range env.Filters {
		for _, client := range f.Tags["p"] {
			if !nostr.IsValidPublicKey(client) {
				continue
			}
			c.r.deliverHeld(c, client)
			go func(client string) {
				if ev := c.r.signer.takeNostrConnect(c.ctx, c.device, client); ev != nil {
					c.r.reply(c, client, ev)
				}
			}(client)
		}
	}
}

func (c *signerConn) onEvent(ev *nostr.Event) {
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
	go func() {
		// 承認の待ち（最大 120 秒）は、接続が切れても続ける（答えは取っておく）
		if out := c.r.signer.handleFrom(context.Background(), c.device, c.origin, ev); out != nil {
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
	r.held = append(keep, signerHeld{device: c.device, client: client, ev: ev, exp: now.Add(signerHeldTTL)})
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

// deliverHeld は、同じ端末・同じ頼む側の取っておいた答えを、この接続に 1 回だけ渡す。
func (r *signerRelay) deliverHeld(c *signerConn, client string) {
	r.mu.Lock()
	var out []*nostr.Event
	keep := r.held[:0]
	now := time.Now()
	for _, h := range r.held {
		switch {
		case !h.exp.After(now):
		case h.device == c.device && h.client == client:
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

// ---- Mesh から使う ----

// signerTLSConfig は署名役のリレーの TLS（serve と同じ、HTTP/1.1 だけ）。
func signerTLSConfig(dir string) *tls.Config { return serveTLSConfig(&certLoader{dir: dir}) }

// startSigner は、メッシュ IP の TCP 443 で署名役のリレーを始める（userspace・tun は listenMesh、packetflow は
// core の中の netstack と署名役用のアドレス、signertun.go）。
func (m *Mesh) startSigner(s *Signer) error {
	m.mu.Lock()
	listen, me, r := m.listenMesh, m.me, m.roster
	m.mu.Unlock()
	if (listen == nil && m.listenSigner == nil) || me == nil {
		return errors.New("署名役はまだ使えません（起動していないか、このモードでは使えません）")
	}
	s.network = m.st.Cfg.Network
	s.logf = m.logf
	s.adminSet = func() *AdminSet {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.roster.adminSetBody()
	}
	s.devName = func(dev string) string {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.roster != nil {
			if mem := m.roster.member(dev); mem != nil {
				return mem.Name
			}
		}
		return ""
	}
	var l net.Listener
	var err error
	lookup := m.memberByIP
	if m.listenSigner != nil {
		l, lookup, err = m.listenSigner()
	} else {
		l, err = listen(443)
	}
	if err != nil {
		return err
	}
	tl := newTrackedListener(l)
	tl.lookup = lookup
	m.mu.Lock()
	if m.serve == nil {
		m.serve = &serveServer{}
	}
	srv := m.serve
	m.mu.Unlock()
	srv.mu.Lock()
	srv.listeners = append(srv.listeners, tl)
	srv.mu.Unlock()
	tlsCfg := signerTLSConfig(m.st.Dir)
	hs := &http.Server{
		Handler:           newSignerRelay(s, lookup, m.logf),
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 30 * time.Second,
		TLSNextProto:      map[string]func(*http.Server, *tls.Conn, http.Handler){},
	}
	go hs.Serve(tls.NewListener(acceptFunc{tl, lookup}, tlsCfg))
	m.onStop(func() { hs.Close(); l.Close() })
	m.logf("署名役: wss://%s%s（メッシュのメンバーだけ、署名役の鍵 %s）", memberFQDN(r, me), signerRelayPath, shortKey(s.pub))
	return nil
}

// signerReq は bunker の relay の URL（自分の名前で書く。§19.1）。
func signerRelayURL(r *Roster, me *Member) string {
	return "wss://" + memberFQDN(r, me) + signerRelayPath
}

// ---- Node から使う（CLI の nmesh up と、iOS の拡張）----

// StartSigner は、起動を待ってから、このネットワークの持ち主 owner の署名役を始める。本人の鍵は持たない。
// 本人の鍵が要る依頼は approver に頼み、Signer.Approve で渡された OwnerKey だけで行う。
func (n *Node) StartSigner(owner string, approver Approver) (*Signer, error) {
	select {
	case <-n.m.ready:
	case <-n.done:
		return nil, errors.New("nmesh が止まっています")
	}
	s, err := newSigner(n.m.st.Dir, n.m.st.Cfg.Network, owner, approver)
	if err != nil {
		return nil, err
	}
	if err := n.m.startSigner(s); err != nil {
		return nil, err
	}
	return s, nil
}

// StartTestOnlySigner は、テスト用だけの署名役：手元の nsec を本人の鍵にし、すべての依頼を自動で承認する。
// nmesh up で NMESH_TEST_ONLY_SIGNER_AUTO_APPROVE=1 のときだけ使う（配る nmesh のふつうの道では使わない）。
func (n *Node) StartTestOnlySigner(ownerNsec string) (*Signer, error) {
	ts, err := newTestOwnerSigner(ownerNsec)
	if err != nil {
		return nil, err
	}
	owner, _ := nostr.GetPublicKey(ts.sk)
	a := &testOnlyAutoApprover{key: localOwnerKey{sk: ts.sk}}
	s, err := n.StartSigner(owner, a)
	if err != nil {
		return nil, err
	}
	a.bind(s)
	return s, nil
}
