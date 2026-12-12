package core

import (
	"context"
	"errors"
	"fmt"
	mrand "math/rand"
	"strings"
	"sync"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

// リレーの購読は、リレーごとに自分で持つ（go-nostr の SimplePool.SubscribeMany は使わない）。
// SubscribeMany は、購読中にリレーを閉じてプールから外すと（reconnect）、受信のチャネルを
// 2回 close して落ちることがあった（Issue #15）。
//
//   - リレーごとに1つの goroutine が、つなぐ・AUTH（NIP-42）・購読・受信・つなぎ直しをする。
//     つなぎ直しは relayBackoffMin から relayBackoffMax まで倍に延ばす（ゆらぎあり）。
//   - 受け取ったイベントは out に集める。out はこちらのもので、閉じない。
//   - 全体を1つの ctx で止める。reconnect は stop で止めて goroutine が終わるのを待ち（最大 relaySubStopWait）、
//     接続を閉じてから resume で新しく始める。
//   - 接続は SimplePool.Relays に置き、送信（PublishMany）と同じ接続を使う。
//   - go-nostr の中で panic しても、そのリレーの goroutine で受け止め、ログに出してやり直す。

const (
	relayDialTimeout = 15 * time.Second
	relaySubStopWait = 3 * time.Second
	relayBackoffMin  = time.Second
	relayBackoffMax  = 30 * time.Second
	relaySeenKeep    = 5 * time.Minute
)

type relaySubs struct {
	pool *nostr.SimplePool
	sign func(*nostr.Event) error // AUTH のイベントに署名する
	logf func(string, ...any)
	out  chan *nostr.Event // 全リレーからの受信。閉じない
	// onReconnect は、失敗していたリレーに購読し直せたときに呼ぶ（nil なら呼ばない）
	onReconnect func(url string)

	failMu  sync.Mutex
	failing map[string]bool // 購読が切れたままのリレー。stop / resume をまたいで覚える（起動直後の失敗のあとの成功もログに出す）

	mu      sync.Mutex
	parent  context.Context // start に渡された ctx。restart もこの下で始める
	urls    []string
	filter  nostr.Filter
	changed chan struct{} // filter が変わったら閉じて、新しくする
	gen     *relaySubGen  // 今動いている組（nil なら止まっている）

	seenMu sync.Mutex
	seen   map[string]time.Time // 受け取ったイベント ID（リレーをまたいで重ねて渡さない）
}

// relaySubGen は、1回の start で始めた goroutine の組。
type relaySubGen struct {
	cancel context.CancelFunc
	done   chan struct{} // 全部の goroutine が終わったら閉じる
}

func newRelaySubs(pool *nostr.SimplePool, sign func(*nostr.Event) error, logf func(string, ...any)) *relaySubs {
	return &relaySubs{pool: pool, sign: sign, logf: logf, out: make(chan *nostr.Event, 64), changed: make(chan struct{}), seen: map[string]time.Time{}, failing: map[string]bool{}}
}

// setFilter は購読の条件を変える。動いている購読は、同じ接続のまま張り直す。
func (s *relaySubs) setFilter(f nostr.Filter) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.filter = f
	close(s.changed)
	s.changed = make(chan struct{})
	old := time.Now().Add(-relaySeenKeep)
	s.seenMu.Lock()
	for id, t := range s.seen {
		if t.Before(old) {
			delete(s.seen, id)
		}
	}
	s.seenMu.Unlock()
}

func (s *relaySubs) current() (nostr.Filter, <-chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.filter, s.changed
}

// start は ctx の下で、urls のリレーごとに購読を始める。
func (s *relaySubs) start(ctx context.Context, urls []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.parent = ctx
	s.urls = urls
	s.startLocked()
}

func (s *relaySubs) startLocked() {
	if s.gen != nil || s.parent == nil || s.parent.Err() != nil {
		return
	}
	ctx, cancel := context.WithCancel(s.parent)
	g := &relaySubGen{cancel: cancel, done: make(chan struct{})}
	var wg sync.WaitGroup
	seen := map[string]bool{}
	for _, u := range s.urls {
		nm := nostr.NormalizeURL(u)
		if nm == "" || seen[nm] {
			continue
		}
		seen[nm] = true
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.relayLoop(ctx, nm)
		}()
	}
	go func() {
		wg.Wait()
		close(g.done)
	}()
	s.gen = g
}

// stop は購読をすべて止め、goroutine が終わるのを待つ（最大 relaySubStopWait）。
// 時間内に終わらなかった goroutine は、終わるときに自分の接続を閉じる。
func (s *relaySubs) stop() {
	s.mu.Lock()
	g := s.gen
	s.gen = nil
	s.mu.Unlock()
	if g == nil {
		return
	}
	g.cancel()
	select {
	case <-g.done:
	case <-time.After(relaySubStopWait):
		s.logf(T("リレーの購読が %v で止まりません。待たずに進めます"), relaySubStopWait)
	}
}

// resume は stop のあと、同じ ctx とリレーで新しく始める（start の前なら何もしない）。
func (s *relaySubs) resume() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.startLocked()
}

func (s *relaySubs) dup(id, _ string) bool {
	s.seenMu.Lock()
	defer s.seenMu.Unlock()
	if _, ok := s.seen[id]; ok {
		return true
	}
	s.seen[id] = time.Now()
	return false
}

// relayLoop は1つのリレーについて、ctx が終わるまで購読を続ける。
func (s *relaySubs) relayLoop(ctx context.Context, url string) {
	backoff := relayBackoffMin
	for ctx.Err() == nil {
		subscribed, err := s.relayOnce(ctx, url)
		if ctx.Err() != nil {
			return
		}
		if subscribed {
			backoff = relayBackoffMin
		}
		if err != nil {
			if s.setFailing(url, true) {
				s.logf(T("リレー %s の購読が切れました（%v）。つなぎ直します"), url, err)
			}
		}
		d := backoff/2 + time.Duration(mrand.Int63n(int64(backoff/2)+1))
		select {
		case <-ctx.Done():
			return
		case <-time.After(d):
		}
		backoff = min(backoff*2, relayBackoffMax)
	}
}

// setFailing は url の購読が切れている（failing）かどうかを覚え、変わったら true。
func (s *relaySubs) setFailing(url string, failing bool) bool {
	s.failMu.Lock()
	defer s.failMu.Unlock()
	if s.failing[url] == failing {
		return false
	}
	if failing {
		s.failing[url] = true
	} else {
		delete(s.failing, url)
	}
	return true
}

// subscribedOK は購読を張れたときに呼ぶ。切れていたリレーなら、1回だけログに出して onReconnect を呼ぶ。
func (s *relaySubs) subscribedOK(url string) {
	if !s.setFailing(url, false) {
		return
	}
	s.logf(T("リレー %s につなぎ直しました"), url)
	if s.onReconnect != nil {
		s.onReconnect(url)
	}
}

// relayOnce はつないで購読し、接続が切れるか ctx が終わるまで受け取る。
// subscribed は、購読を1回でも張れたか。
func (s *relaySubs) relayOnce(ctx context.Context, url string) (subscribed bool, err error) {
	var r *nostr.Relay
	defer func() {
		p := recover()
		if p != nil {
			s.logf(T("リレー %s の購読で想定外のエラー（%v）。やり直します"), url, p)
			err = fmt.Errorf("panic: %v", p)
		}
		// 終わったら（止める・切れた・断られた・panic）、この接続を閉じてプールからも外す
		if r != nil {
			s.release(r)
		}
	}()
	r, err = s.dial(ctx, url)
	if err != nil {
		return false, err
	}
	authed := false
	for {
		f, changed := s.current()
		sctx, cancel := context.WithCancel(ctx)
		sub, err := r.Subscribe(sctx, nostr.Filters{f}, nostr.WithCheckDuplicate(s.dup))
		if err != nil {
			cancel()
			return subscribed, err
		}
		if !subscribed {
			subscribed = true
			s.subscribedOK(url)
		}
		again, err := s.pump(ctx, r, sub, changed, &authed)
		cancel()
		if !again {
			return subscribed, err
		}
	}
}

// pump は1つの購読から受け取る。again なら、同じ接続で購読を張り直す（条件が変わった、AUTH した）。
func (s *relaySubs) pump(ctx context.Context, r *nostr.Relay, sub *nostr.Subscription, changed <-chan struct{}, authed *bool) (again bool, err error) {
	closed := func(reason string) (bool, error) {
		if strings.HasPrefix(reason, "auth-required:") && !*authed {
			if err := r.Auth(ctx, s.sign); err != nil {
				return false, fmt.Errorf(T("AUTH に失敗: %w"), err)
			}
			*authed = true // 何度も AUTH しない
			return true, nil
		}
		return false, fmt.Errorf(T("リレーが購読を断りました: %s"), reason)
	}
	for {
		select {
		case ev, more := <-sub.Events:
			if !more {
				if ctx.Err() != nil {
					return false, ctx.Err()
				}
				select {
				case reason := <-sub.ClosedReason:
					return closed(reason)
				default:
				}
				return false, errors.New(T("接続が切れました"))
			}
			select {
			case s.out <- ev:
			case <-ctx.Done():
				return false, ctx.Err()
			}
		case reason := <-sub.ClosedReason:
			return closed(reason)
		case <-changed:
			return true, nil
		case <-r.Context().Done():
			return false, errors.New(T("接続が切れました"))
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
}

// dial はプールにつながっている接続があればそれを使い、なければ ctx の下でつなぐ（止めたら待たない）。
// つないだ接続はプールに置き、送信でも使う。
func (s *relaySubs) dial(ctx context.Context, url string) (*nostr.Relay, error) {
	if r, ok := s.pool.Relays.Load(url); ok && r != nil && r.IsConnected() {
		return r, nil
	}
	dctx, cancel := context.WithTimeout(ctx, relayDialTimeout)
	defer cancel()
	r := nostr.NewRelay(context.Background(), url)
	if err := r.Connect(dctx); err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		r.Close()
		return nil, ctx.Err()
	}
	actual, _ := s.pool.Relays.Compute(url, func(old *nostr.Relay, loaded bool) (*nostr.Relay, bool) {
		if loaded && old != nil && old.IsConnected() {
			return old, false // 送信が先につないでいた
		}
		return r, false
	})
	if actual != r {
		r.Close()
	}
	return actual, nil
}

// release は接続を閉じ、プールにまだあれば外す（ほかの接続に替わっていれば、そちらは残す）。
func (s *relaySubs) release(r *nostr.Relay) {
	s.pool.Relays.Compute(r.URL, func(old *nostr.Relay, loaded bool) (*nostr.Relay, bool) {
		return old, !loaded || old == r // ないときは何も足さない
	})
	go r.Close() // 死んだ接続では待たされる
}
