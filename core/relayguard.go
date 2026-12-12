package core

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"time"
)

// relayGuard は、リレーに送りすぎないための安全装置（ネットワークごとに1つ）。
//   - 外側のイベントの送信は、1分に relayPublishPerMin 件まで（はじめに relayPublishBurst 件まで続けてよい）。
//   - リレーが OK false で "rate-limited:" か "blocked:"（NIP-01）と答えたか、送信が時間切れになったら、
//     そのリレーへは relayPausePeriod のあいだ送らない。
type relayGuard struct {
	mu         sync.Mutex
	now        func() time.Time // テストで差し替え
	tokens     float64
	last       time.Time
	lastCapLog time.Time
	paused     map[string]time.Time // リレーの URL -> 送らない期限
	epoch      int                  // つなぎ直すたびに増やす（前の接続での失敗で止めないため）
}

const (
	relayPublishPerMin = 30
	relayPublishBurst  = 30
	relayPausePeriod   = 5 * time.Minute
)

func newRelayGuard(now func() time.Time) *relayGuard {
	if now == nil {
		now = time.Now
	}
	return &relayGuard{now: now, tokens: relayPublishBurst, last: now(), paused: map[string]time.Time{}}
}

// take は、外側のイベントを1つ送ってよいか。logIt は、上限で控えたことを今ログに出すか（1分に1回まで）。
func (g *relayGuard) take() (ok, logIt bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	if d := now.Sub(g.last); d > 0 {
		g.tokens += d.Minutes() * relayPublishPerMin
		if g.tokens > relayPublishBurst {
			g.tokens = relayPublishBurst
		}
	}
	g.last = now
	if g.tokens >= 1 {
		g.tokens--
		return true, false
	}
	if g.lastCapLog.IsZero() || now.Sub(g.lastCapLog) >= time.Minute {
		g.lastCapLog = now
		return false, true
	}
	return false, false
}

// usable は、urls のうち今送ってよいリレーと、今の epoch。
func (g *relayGuard) usable(urls []string) ([]string, int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	var out []string
	for _, u := range urls {
		if until, ok := g.paused[u]; ok {
			if now.Before(until) {
				continue
			}
			delete(g.paused, u)
		}
		out = append(out, u)
	}
	return out, g.epoch
}

// failed は、epoch のときに始めた送信の url への失敗 err を見て、控えるべきならそのリレーを止める。
// 新しく止めたときだけ true（ログは1回）。
func (g *relayGuard) failed(url string, err error, epoch int) bool {
	if !relayBackpressure(err) {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if epoch != g.epoch {
		return false
	}
	now := g.now()
	if until, ok := g.paused[url]; ok && now.Before(until) {
		return false
	}
	g.paused[url] = now.Add(relayPausePeriod)
	return true
}

// reset は、つなぎ直したとき（ネットワークの変化）に止めていたリレーを戻す。
func (g *relayGuard) reset() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.epoch++
	g.paused = map[string]time.Time{}
}

// relayBackpressure は、リレーが「控えて」と言った（OK false の rate-limited: / blocked:）か、送信が時間切れか。
// つなげなかった（名前が引けない・つながらない・つなぐところで時間切れ）のは、リレーの答えではないので含めない
// （起動直後でネットワークが整う前の失敗で、整ったあとも5分止めないため）。
func relayBackpressure(err error) bool {
	if err == nil || relayConnectFailed(err) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	s := err.Error()
	if strings.Contains(s, "given up waiting for an OK") {
		return true
	}
	s = strings.TrimPrefix(s, "msg: ")
	return strings.HasPrefix(s, "rate-limited:") || strings.HasPrefix(s, "blocked:")
}

// errRelayNotConnected は、送信の時間切れのときに、そのリレーにまだつながっていなかったこと。
var errRelayNotConnected = errors.New("relay not connected yet")

// relayConnectFailed は、送信の失敗が、リレーにつなげなかったため（リレーの答えではない）か。
func relayConnectFailed(err error) bool {
	if errors.Is(err, errRelayNotConnected) {
		return true
	}
	var dnsErr *net.DNSError
	var opErr *net.OpError
	if errors.As(err, &dnsErr) || errors.As(err, &opErr) {
		return true
	}
	// go-nostr の SimplePool.EnsureRelay と Relay.Connect の失敗
	s := err.Error()
	return strings.HasPrefix(s, "failed to connect") || strings.HasPrefix(s, "error opening websocket")
}
