package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time      { return c.t }
func (c *fakeClock) add(d time.Duration) { c.t = c.t.Add(d) }
func newFakeClock() *fakeClock           { return &fakeClock{t: time.Unix(1_700_000_000, 0)} }
func takeN(g *relayGuard, n int) (ok, logs int) {
	for i := 0; i < n; i++ {
		o, l := g.take()
		if o {
			ok++
		}
		if l {
			logs++
		}
	}
	return
}

// TestRelayGuardTake：はじめに30件まで続けて送れ、そのあとは1分に30件（2秒に1件）。控えたログは1分に1回。
func TestRelayGuardTake(t *testing.T) {
	c := newFakeClock()
	g := newRelayGuard(c.now)
	if ok, logs := takeN(g, 100); ok != relayPublishBurst || logs != 1 {
		t.Fatalf("burst: ok=%d logs=%d", ok, logs)
	}
	c.add(30 * time.Second)
	if ok, logs := takeN(g, 100); ok != 15 || logs != 0 {
		t.Fatalf("after 30s: ok=%d logs=%d (log once per minute)", ok, logs)
	}
	c.add(30 * time.Second)
	if ok, logs := takeN(g, 100); ok != 15 || logs != 1 {
		t.Fatalf("after 60s: ok=%d logs=%d", ok, logs)
	}
	// 10分送り続けても、1分に30件を超えない
	total := 0
	for i := 0; i < 600; i++ {
		c.add(time.Second)
		o, _ := takeN(g, 5)
		total += o
	}
	if total > 300 {
		t.Fatalf("10 min: sent %d, want <= 300", total)
	}
	// 長く休んでも、たまるのは burst まで
	c.add(time.Hour)
	if ok, _ := takeN(g, 100); ok != relayPublishBurst {
		t.Fatalf("after idle: ok=%d", ok)
	}
}

// TestRelayGuardBackpressure：OK false の rate-limited: / blocked: と時間切れで、そのリレーを5分止める。ログは1回。
func TestRelayGuardBackpressure(t *testing.T) {
	c := newFakeClock()
	g := newRelayGuard(c.now)
	relays := []string{"wss://a.example", "wss://b.example", "wss://c.example", "wss://d.example"}
	_, ep := g.usable(relays)
	if !g.failed(relays[0], errors.New("msg: rate-limited: slow down"), ep) {
		t.Fatal("rate-limited should pause")
	}
	if g.failed(relays[0], errors.New("msg: rate-limited: again"), ep) {
		t.Fatal("already paused: should not log again")
	}
	if !g.failed(relays[1], errors.New("msg: blocked: kind not allowed"), ep) {
		t.Fatal("blocked should pause")
	}
	if !g.failed(relays[2], fmt.Errorf("x: %w", context.DeadlineExceeded), ep) {
		t.Fatal("timeout should pause")
	}
	for _, e := range []error{errors.New("msg: invalid: bad sig"), errors.New("msg: error: x rate-limited: y"), errors.New("connection closed"), nil} {
		if g.failed(relays[3], e, ep) {
			t.Fatalf("%v should not pause", e)
		}
	}
	got, _ := g.usable(relays)
	if len(got) != 1 || got[0] != relays[3] {
		t.Fatalf("usable = %v", got)
	}
	c.add(relayPausePeriod - time.Second)
	if got, _ := g.usable(relays); len(got) != 1 {
		t.Fatalf("before 5 min: %v", got)
	}
	c.add(time.Second)
	if got, _ := g.usable(relays); len(got) != 4 {
		t.Fatalf("after 5 min: %v", got)
	}
}

// TestRelayGuardReset：つなぎ直したら止めていたリレーを戻し、前の接続で始めた送信の失敗では止めない。
func TestRelayGuardReset(t *testing.T) {
	c := newFakeClock()
	g := newRelayGuard(c.now)
	relays := []string{"wss://a.example"}
	_, ep := g.usable(relays)
	g.failed(relays[0], context.DeadlineExceeded, ep)
	g.reset()
	got, ep2 := g.usable(relays)
	if len(got) != 1 || ep2 == ep {
		t.Fatalf("after reset: %v %d %d", got, ep, ep2)
	}
	if g.failed(relays[0], context.DeadlineExceeded, ep) {
		t.Fatal("stale epoch should not pause")
	}
}

// TestRelayGuardConnectFailureNoPause：つなげなかった（名前が引けない・つながらない・つなぐところで時間切れ）のは
// リレーの答えではないので止めない（起動直後、ネットワークと DNS が整う前の失敗）。
func TestRelayGuardConnectFailureNoPause(t *testing.T) {
	g := newRelayGuard(newFakeClock().now)
	relays := []string{"wss://a.example"}
	_, ep := g.usable(relays)
	dnsErr := &net.DNSError{Err: "no such host", Name: "a.example", IsNotFound: true}
	for _, e := range []error{
		fmt.Errorf("failed to connect: error opening websocket to 'wss://a.example': failed to WebSocket dial: %w", dnsErr),
		dnsErr,
		&net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")},
		errors.New("failed to connect: error opening websocket to 'wss://a.example': connection took too long"),
		fmt.Errorf("%w: %w", errRelayNotConnected, context.DeadlineExceeded),
	} {
		if g.failed(relays[0], e, ep) {
			t.Fatalf("%v should not pause", e)
		}
	}
	if got, _ := g.usable(relays); len(got) != 1 {
		t.Fatalf("usable = %v", got)
	}
}
