//go:build !race

package core

import (
	"context"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// 起動直後（2026-12 の再起動）：リレーにまだつなげない（つながらない・断られる）。そのあとつながるようになったら、
//   - 送信の失敗でリレーを5分止めていない（すぐ送れる）
//   - 購読がつなぎ直し、「つなぎ直しました」を1回だけログに出す
//   - つながっていない相手がいるので、問い合わせを送る
func TestRelayBootFailureRecovers(t *testing.T) {
	// ra：はじめはだれも待ち受けていない（connection refused）。あとで同じポートで待ち受ける
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	ra := &fakeRelay{conns: map[*fakeConn]bool{}}
	ra.srv = httptest.NewUnstartedServer(http.HandlerFunc(ra.serve))
	raURL := "ws://" + addr
	// rb：はじめは断る（503）
	rb := newFakeRelay(t, true)
	rb.kick(true)

	k := randKey()
	key := hex.EncodeToString(k[:])
	relays := []string{raURL, rb.url()}
	recv := relayTestMesh(t, relays, key)
	send := relayTestMesh(t, relays, key)
	var logMu sync.Mutex
	var logs []string
	recv.logFn = func(s string) {
		logMu.Lock()
		logs = append(logs, s)
		logMu.Unlock()
		t.Log(s)
	}
	countLogs := func(sub string) int {
		logMu.Lock()
		defer logMu.Unlock()
		n := 0
		for _, s := range logs {
			if strings.Contains(s, sub) {
				n++
			}
		}
		return n
	}
	// つながっていない相手がいる（問い合わせを送る理由）
	recv.peers["peer"] = &peer{pub: "peer", name: "peer"}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		recv.subscribe(ctx)
	}()
	defer func() {
		cancel()
		<-done
		recv.closeRelays()
		send.closeRelays()
		recv.pool.Close("test")
		send.pool.Close("test")
		ra.kick(true)
		ra.srv.CloseClientConnections()
		ra.srv.Close()
	}()

	// 起動直後の送信はつなげずに失敗する。リレーは止めない
	recv.publish(ctx, envelope{Type: "fin", Re: "boot"}, 1)
	send.publish(ctx, envelope{Type: "fin", Re: "boot"}, 1)
	for _, m := range []*Mesh{recv, send} {
		if got, _ := m.guard.usable(relays); len(got) != len(relays) {
			t.Fatalf("つなげなかっただけでリレーを止めた: usable = %v", got)
		}
	}
	if countLogs("5分控えます") != 0 {
		t.Fatal("つなげなかっただけで「5分控えます」を出した")
	}
	deadline := time.Now().Add(5 * time.Second)
	for countLogs("の購読が切れました") < 2 {
		if time.Now().After(deadline) {
			t.Fatal("購読の失敗をログに出さない")
		}
		time.Sleep(20 * time.Millisecond)
	}

	// ネットワークが整った：リレーにつながるようになる（ネットワークの変化の知らせはない）
	nl, err := net.Listen("tcp", addr)
	if err != nil {
		t.Skipf("同じポートで待ち受けられない: %v", err)
	}
	ra.srv.Listener = nl
	ra.srv.Start()
	rb.up()

	deadline = time.Now().Add(15 * time.Second)
	for countLogs("につなぎ直しました") < 2 {
		if time.Now().After(deadline) {
			t.Fatal("購読がつなぎ直さない")
		}
		time.Sleep(20 * time.Millisecond)
	}
	// 問い合わせを送る（続けてつなぎ直しても1回）
	select {
	case why := <-recv.reqCh:
		if why != T("リレーにつなぎ直した") {
			t.Fatalf("問い合わせの理由: %q", why)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("つなぎ直したあと問い合わせを送らない")
	}
	select {
	case why := <-recv.reqCh:
		t.Fatalf("問い合わせが重なった: %q", why)
	case <-time.After(300 * time.Millisecond):
	}
	// 届く（止めていない）
	deadline = time.Now().Add(15 * time.Second)
	for recv.outerCount() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("つながったあとも届かない")
		}
		send.publish(ctx, envelope{Type: "fin", Re: "after"}, 1)
		time.Sleep(200 * time.Millisecond)
	}
	if n := countLogs("につなぎ直しました"); n != 2 {
		t.Fatalf("「つなぎ直しました」はリレーごとに1回: %d", n)
	}
}

// つながっている相手しかいないときは、リレーにつなぎ直しても問い合わせを送らない。
func TestRelayReconnectedNoQueryWhenLive(t *testing.T) {
	m := relayTestMesh(t, nil, hex.EncodeToString(make([]byte, 32)))
	m.relayReconnected("ws://x")
	select {
	case why := <-m.reqCh:
		t.Fatalf("相手がいないのに問い合わせた: %q", why)
	default:
	}
}
