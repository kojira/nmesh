//go:build !race

package core

import (
	"context"
	"encoding/hex"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

// ここのテストは、リレーとの接続を閉じたり切られたりする。go-nostr v0.52.3 の Relay は、
// 閉じるときに内側で -race に引っかかる（Relay.close と書き込みの goroutine、ConnectionError）。
// こちらのコードではないので、-race では動かさない（DESIGN.md §16）。

// 購読中に reconnect を何度も繰り返し、サーバーの側からも接続を切っても落ちない（Issue #15）。
// 最後の reconnect のあとも受信が続き、goroutine が増え続けない。
func TestRelaySubReconnectLoop(t *testing.T) {
	cycles := 50
	ra, rb := newFakeRelay(t, false), newFakeRelay(t, true)
	k := randKey()
	key := hex.EncodeToString(k[:])
	relays := []string{ra.url(), rb.url()}
	recv := relayTestMesh(t, relays, key)
	send := relayTestMesh(t, relays, key)
	// 50回分のログは、失敗したときだけ出す
	var logMu sync.Mutex
	var logs []string
	logTo := func(who string) func(string) {
		return func(s string) {
			logMu.Lock()
			logs = append(logs, time.Now().Format("15:04:05.000 ")+who+": "+s)
			logMu.Unlock()
		}
	}
	recv.logFn = logTo("recv")
	send.logFn = logTo("send")
	t.Cleanup(func() {
		if t.Failed() {
			logMu.Lock()
			t.Log(strings.Join(logs, "\n"))
			logMu.Unlock()
		}
	})

	base := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		recv.subscribe(ctx)
	}()

	// 送る側：止めるまで 20ms ごとに送る（fin は受けた側で数えるだけ）
	var sent atomic.Int64
	sctx, scancel := context.WithCancel(context.Background())
	var swg sync.WaitGroup
	swg.Add(1)
	go func() {
		defer swg.Done()
		for sctx.Err() == nil {
			send.publish(sctx, envelope{Type: "fin", Re: "x"}, 1)
			sent.Add(1)
			time.Sleep(20 * time.Millisecond)
		}
	}()

	waitOuter := func(after int, why string) {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		for recv.outerCount() <= after {
			if time.Now().After(deadline) {
				t.Fatalf("%s: 受信が増えない（%d、送信 %d）", why, recv.outerCount(), sent.Load())
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	waitOuter(0, "始め")

	maxG := 0
	for i := 0; i < cycles; i++ {
		switch i % 10 {
		case 3:
			ra.kick(false) // サーバーの側から切る
		case 6:
			rb.kick(true) // リレーが落ちる
		case 8:
			rb.up()
		}
		recv.reconnect("テスト")
		if i%5 == 0 {
			// 受ける側の送信も、つなぎ直したあとの接続で動く
			go recv.publish(ctx, envelope{Type: "fin", Re: "y"}, 1)
			send.reconnect("テスト")
		}
		if g := runtime.NumGoroutine(); g > maxG {
			maxG = g
		}
		time.Sleep(time.Duration(i%4) * 10 * time.Millisecond)
	}
	rb.up()

	// 最後の reconnect のあとも届く
	n := recv.outerCount()
	waitOuter(n, "最後の reconnect のあと")
	// 認証が要るリレーにも購読できている
	before := rb.reqCount()
	recv.reconnect("テスト")
	deadline := time.Now().Add(10 * time.Second)
	for rb.reqCount() <= before {
		if time.Now().After(deadline) {
			t.Fatal("AUTH が要るリレーに購読できない")
		}
		time.Sleep(20 * time.Millisecond)
	}
	n = recv.outerCount()
	waitOuter(n, "AUTH のあと")

	scancel()
	swg.Wait()
	cancel()
	<-done
	// 送信が reconnect の後でつないだ接続も、Run の終わりと同じく閉じる
	recv.closeRelays()
	send.closeRelays()
	send.pool.Close("test")
	recv.pool.Close("test")

	t.Logf("reconnect %d 回、受信 %d、送信 %d、goroutine 始め %d / 最大 %d", cycles, recv.outerCount(), sent.Load(), base, maxG)
	if maxG > base+300 {
		t.Fatalf("goroutine が増えすぎ: 始め %d、最大 %d", base, maxG)
	}
	// 止めたあとは、ほぼ始めの数に戻る（websocket の後片付けを少し待つ）
	deadline = time.Now().Add(10 * time.Second)
	for {
		g := runtime.NumGoroutine()
		if g <= base+10 {
			break
		}
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<20)
			buf = buf[:runtime.Stack(buf, true)]
			t.Fatalf("goroutine が残っている: 始め %d、今 %d\n%s", base, g, buf)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// 購読の goroutine の中の panic（ここでは AUTH の署名）は、プロセスを落とさず、そのリレーだけやり直す。
func TestRelaySubRecoversPanic(t *testing.T) {
	r := newFakeRelay(t, true)
	pool := nostr.NewSimplePool(context.Background())
	defer pool.Close("test")
	sk := nostr.GeneratePrivateKey()
	var calls atomic.Int32
	var logs []string
	var logMu sync.Mutex
	s := newRelaySubs(pool, func(ev *nostr.Event) error {
		if calls.Add(1) == 1 {
			panic("test panic")
		}
		return ev.Sign(sk)
	}, func(f string, a ...any) {
		logMu.Lock()
		logs = append(logs, f)
		logMu.Unlock()
	})
	since := nostr.Now() - 60
	s.setFilter(nostr.Filter{Kinds: []int{KindAnnounce}, Tags: nostr.TagMap{"t": {"x"}}, Since: &since})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.start(ctx, []string{r.url()})
	defer s.stop()

	ev := nostr.Event{Kind: KindAnnounce, CreatedAt: nostr.Now(), Tags: nostr.Tags{{"t", "x"}}}
	ev.Sign(nostr.GeneratePrivateKey())
	deadline := time.Now().Add(10 * time.Second)
	for r.reqCount() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("panic のあと購読し直さない")
		}
		time.Sleep(20 * time.Millisecond)
	}
	pr, err := nostr.RelayConnect(ctx, r.url())
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	pr.Publish(ctx, ev) // AUTH していないので OK は来ないが、購読には届く
	select {
	case got := <-s.out:
		if got.ID != ev.ID {
			t.Fatal(got.ID)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("受信しない")
	}
	logMu.Lock()
	defer logMu.Unlock()
	if !strings.Contains(strings.Join(logs, "\n"), "想定外のエラー") {
		t.Fatal("panic をログに出していない", logs)
	}
}
