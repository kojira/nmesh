package core

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// alertClock は alertWatch のテストの時計（起動からの経過で進める）。
type alertClock struct{ t time.Time }

func (c *alertClock) after(d time.Duration) time.Time { c.t = c.t.Add(d); return c.t }

func obsOf(up bool, peers map[string]bool) alertObs {
	o := alertObs{Up: up, Nets: []string{"home"}, Me: "mac"}
	for name, c := range peers {
		o.Peers = append(o.Peers, alertPeerObs{Key: "net/" + name, Name: name, Net: "home", Me: "mac", Connected: c})
	}
	return o
}

func kinds(evs []alertEvent) []alertKind {
	var out []alertKind
	for _, e := range evs {
		out = append(out, e.Kind)
	}
	return out
}

// 起動のあと（猶予を過ぎて）つながっていた相手が2分つながらなければ1回だけ知らせ、戻ったら「またつながった」を切れていた時間つきで1回。
func TestAlertWatchDownAndRecovered(t *testing.T) {
	c := &alertClock{t: time.Unix(1000, 0)}
	w := newAlertWatch(c.t)
	if ev := w.observe(c.after(3*time.Minute), obsOf(true, map[string]bool{"phone": true})); len(ev) != 0 {
		t.Fatal(ev)
	}
	if ev := w.observe(c.after(5*time.Second), obsOf(true, map[string]bool{"phone": false})); len(ev) != 0 {
		t.Fatal("すぐに知らせた", ev)
	}
	if ev := w.observe(c.after(alertDownAfter-10*time.Second), obsOf(true, map[string]bool{"phone": false})); len(ev) != 0 {
		t.Fatal("2分より前に知らせた", ev)
	}
	ev := w.observe(c.after(10*time.Second), obsOf(true, map[string]bool{"phone": false}))
	if len(ev) != 1 || ev[0].Kind != alertDown || ev[0].Peer != "phone" || ev[0].For != alertDownAfter {
		t.Fatal("2分で知らせない", ev)
	}
	// 同じ状態のあいだは知らせない（1回だけ）
	for i := 0; i < 10; i++ {
		if ev := w.observe(c.after(time.Minute), obsOf(true, map[string]bool{"phone": false})); len(ev) != 0 {
			t.Fatal("2回知らせた", ev)
		}
	}
	ev = w.observe(c.after(time.Minute), obsOf(true, map[string]bool{"phone": true}))
	if len(ev) != 1 || ev[0].Kind != alertRecovered || ev[0].For != 13*time.Minute {
		t.Fatal("戻ったことを知らせない", ev)
	}
	if ev := w.observe(c.after(5*time.Second), obsOf(true, map[string]bool{"phone": true})); len(ev) != 0 {
		t.Fatal(ev)
	}
	if !strings.Contains(alertText(ev0(alertRecovered, 13*time.Minute)), "13") {
		t.Fatal(alertText(ev0(alertRecovered, 13*time.Minute)))
	}
}

func ev0(k alertKind, d time.Duration) alertEvent {
	return alertEvent{Kind: k, Peer: "phone", Net: "home", Me: "mac", For: d}
}

// 2分より短く切れてまたつながる（つなぎ直し）ときは知らせない。
func TestAlertWatchShortDropNoAlert(t *testing.T) {
	c := &alertClock{t: time.Unix(1000, 0)}
	w := newAlertWatch(c.t)
	w.observe(c.after(3*time.Minute), obsOf(true, map[string]bool{"phone": true}))
	for i := 0; i < 5; i++ {
		w.observe(c.after(5*time.Second), obsOf(true, map[string]bool{"phone": false}))
		if ev := w.observe(c.after(90*time.Second), obsOf(true, map[string]bool{"phone": false})); len(ev) != 0 {
			t.Fatal(ev)
		}
		if ev := w.observe(c.after(5*time.Second), obsOf(true, map[string]bool{"phone": true})); len(ev) != 0 {
			t.Fatal("知らせていないのに戻ったと送った", ev)
		}
	}
}

// 起動してから一度もつながっていない相手は知らせない。
func TestAlertWatchNeverConnected(t *testing.T) {
	c := &alertClock{t: time.Unix(1000, 0)}
	w := newAlertWatch(c.t)
	for i := 0; i < 20; i++ {
		if ev := w.observe(c.after(time.Minute), obsOf(true, map[string]bool{"phone": false, "mac2": true})); len(ev) != 0 {
			t.Fatal(ev)
		}
	}
}

// 起動から2分の猶予のあいだは知らせない（猶予が過ぎてから、続けて2分切れていれば知らせる）。
func TestAlertWatchStartupGrace(t *testing.T) {
	c := &alertClock{t: time.Unix(1000, 0)}
	w := newAlertWatch(c.t)
	w.observe(c.after(5*time.Second), obsOf(true, map[string]bool{"phone": true}))
	w.observe(c.after(5*time.Second), obsOf(true, map[string]bool{"phone": false}))
	if ev := w.observe(c.after(alertGrace-20*time.Second), obsOf(true, map[string]bool{"phone": false})); len(ev) != 0 {
		t.Fatal("猶予のあいだに知らせた", ev)
	}
	if ev := w.observe(c.after(20*time.Second), obsOf(true, map[string]bool{"phone": false})); len(kinds(ev)) != 1 || ev[0].Kind != alertDown {
		t.Fatal("猶予のあとに知らせない", ev)
	}
}

// 名簿から外れた相手は知らせない（切れたと知らせたあとに外れても、戻ったとは送らない）。
func TestAlertWatchRemovedPeer(t *testing.T) {
	c := &alertClock{t: time.Unix(1000, 0)}
	w := newAlertWatch(c.t)
	w.observe(c.after(3*time.Minute), obsOf(true, map[string]bool{"phone": true, "pad": true}))
	w.observe(c.after(5*time.Second), obsOf(true, map[string]bool{"phone": false, "pad": false}))
	// phone は名簿から外れた
	if ev := w.observe(c.after(alertDownAfter), obsOf(true, map[string]bool{"pad": false})); len(ev) != 1 || ev[0].Peer != "pad" {
		t.Fatal("外れた相手を知らせた", ev)
	}
	w.observe(c.after(time.Minute), obsOf(true, map[string]bool{}))
	// 同じ名前で入り直しても、つながるまでは知らせない
	for i := 0; i < 5; i++ {
		if ev := w.observe(c.after(time.Minute), obsOf(true, map[string]bool{"pad": false})); len(ev) != 0 {
			t.Fatal(ev)
		}
	}
}

// この端末が2分以上切れていたら、戻ったときに1回だけ知らせる。切れているあいだ、相手の分は知らせない。
func TestAlertWatchSelfDown(t *testing.T) {
	c := &alertClock{t: time.Unix(1000, 0)}
	w := newAlertWatch(c.t)
	w.observe(c.after(3*time.Minute), obsOf(true, map[string]bool{"phone": true}))
	for i := 0; i < 10; i++ {
		if ev := w.observe(c.after(time.Minute), obsOf(false, map[string]bool{"phone": false})); len(ev) != 0 {
			t.Fatal("切れているあいだに知らせた", ev)
		}
	}
	ev := w.observe(c.after(time.Minute), obsOf(true, map[string]bool{"phone": false}))
	if len(ev) != 1 || ev[0].Kind != alertSelfBack || ev[0].For != 10*time.Minute {
		t.Fatal("戻ったときに知らせない", ev)
	}
	// 相手は、戻ったときから数え直す
	if ev := w.observe(c.after(time.Minute), obsOf(true, map[string]bool{"phone": false})); len(ev) != 0 {
		t.Fatal(ev)
	}
	if ev := w.observe(c.after(time.Minute), obsOf(true, map[string]bool{"phone": false})); len(ev) != 1 || ev[0].Kind != alertDown {
		t.Fatal(ev)
	}
	// 短い切れ目は知らせない
	w.observe(c.after(time.Minute), obsOf(false, nil))
	if ev := w.observe(c.after(time.Minute), obsOf(true, map[string]bool{"phone": false})); len(ev) != 0 {
		t.Fatal(ev)
	}
}

func TestValidateAlertURL(t *testing.T) {
	for _, u := range []string{"https://discord.example/api/webhooks/1/x", "http://127.0.0.1:8080/hook"} {
		if err := ValidateAlertURL(u); err != nil {
			t.Error(u, err)
		}
	}
	for _, u := range []string{"http://example.com/hook", "ftp://x/y", "https://", "not a url", "http://localhost/x"} {
		if err := ValidateAlertURL(u); err == nil {
			t.Error("受け付けた", u)
		}
	}
	if h := AlertHost("https://hooks.example/services/SECRET"); h != "hooks.example" {
		t.Fatal(h)
	}
}

// 本文は Discord（content）と Slack（text）の両方の形。5xx は間をあけて送り直し、4xx は送り直さない。
func TestPostAlertPayloadAndRetry(t *testing.T) {
	old := alertBackoff
	alertBackoff = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}
	defer func() { alertBackoff = old }()

	var calls atomic.Int32
	var got map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			t.Error(r.Method, r.Header.Get("Content-Type"))
		}
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &got)
		if n < 3 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	text := alertText(ev0(alertDown, 2*time.Minute))
	if err := postAlert(context.Background(), srv.Client(), srv.URL+"/hook", text); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 3 {
		t.Fatal("送り直しの回数", calls.Load())
	}
	if got["content"] != text || got["text"] != text || !strings.Contains(text, "phone") || !strings.Contains(text, "home") || !strings.Contains(text, "mac") {
		t.Fatal(got)
	}

	// ずっと失敗：最初の1回と送り直し3回で終わる。エラーに URL の秘密の部分を出さない
	calls.Store(-100)
	err := postAlert(context.Background(), srv.Client(), srv.URL+"/SECRET", text)
	if err == nil || strings.Contains(err.Error(), "SECRET") || calls.Load() != -100+1+alertRetries {
		t.Fatal(err, calls.Load())
	}

	// 4xx は送り直さない
	var c4 atomic.Int32
	srv4 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c4.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv4.Close()
	if err := postAlert(context.Background(), srv4.Client(), srv4.URL, text); err == nil || c4.Load() != 1 {
		t.Fatal(err, c4.Load())
	}

	// 時間切れ：待たずに止められる
	hang, stop := hangServer()
	defer hang.Close()
	defer close(stop)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := postAlert(ctx, &http.Client{Timeout: 50 * time.Millisecond}, hang.URL, text); err == nil || time.Since(start) > 2*time.Second {
		t.Fatal(err, time.Since(start))
	}
}

// 送る側は待ち行列に入れるだけで、待たない（メッシュを止めない）。
func TestAlertSenderDoesNotBlock(t *testing.T) {
	hang, stop := hangServer()
	defer hang.Close()
	defer close(stop)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := newAlertSender(ctx, func(string, ...any) {})
	start := time.Now()
	for i := 0; i < alertQueueLen*3; i++ {
		s.send(hang.URL, "x")
	}
	if time.Since(start) > time.Second {
		t.Fatal("待った", time.Since(start))
	}
}

// alert_webhook は一番上の config.json にあり（0600、ほかの項目はそのまま）、手で書き換えても再起動なしで読み直す。
func TestAlertWebhookConfig(t *testing.T) {
	top := t.TempDir()
	cp := filepath.Join(top, "config.json")
	os.WriteFile(cp, []byte(`{"mode":"tun","lang":"ja"}`), 0600)
	if err := SetAlertWebhook(top, "http://example.com/x"); err == nil {
		t.Fatal("http を受け付けた")
	}
	if err := SetAlertWebhook(top, "https://hooks.example/a"); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(cp)
	if fi.Mode().Perm() != 0600 {
		t.Fatal(fi.Mode())
	}
	var raw map[string]any
	loadJSON(cp, &raw)
	if raw["mode"] != "tun" || raw["lang"] != "ja" || raw["alert_webhook"] != "https://hooks.example/a" {
		t.Fatal(raw)
	}

	n := &Node{top: top, logFn: func(string) {}}
	n.refreshAlertConfig(true)
	if s := n.alertStatus(); s == nil || !s.On || s.Host != "hooks.example" {
		t.Fatal(s)
	}
	// 手で書き換える
	os.WriteFile(cp, []byte(`{"mode":"tun","alert_webhook":"https://other.example/b"}`), 0600)
	os.Chtimes(cp, time.Now().Add(time.Minute), time.Now().Add(time.Minute))
	n.refreshAlertConfig(false)
	if s := n.alertStatus(); s == nil || s.Host != "other.example" {
		t.Fatal(s)
	}
	// 不正な URL は使わない
	os.WriteFile(cp, []byte(`{"alert_webhook":"http://other.example/b"}`), 0600)
	os.Chtimes(cp, time.Now().Add(2*time.Minute), time.Now().Add(2*time.Minute))
	n.refreshAlertConfig(false)
	if s := n.alertStatus(); s != nil {
		t.Fatal(s)
	}
	if err := SetAlertWebhook(top, ""); err != nil {
		t.Fatal(err)
	}
	raw = nil
	loadJSON(cp, &raw)
	if _, ok := raw["alert_webhook"]; ok {
		t.Fatal(raw)
	}
	// status.json に出す形に URL の残りは入らない
	SetAlertWebhook(top, "https://hooks.example/SECRET")
	n.refreshAlertConfig(true)
	b, _ := json.Marshal(n.alertStatus())
	if strings.Contains(string(b), "SECRET") {
		t.Fatal(string(b))
	}
}

// hangServer は答えない webhook。stop を閉じると手を離す（Close が待たないように）。
func hangServer() (*httptest.Server, chan struct{}) {
	stop := make(chan struct{})
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-stop:
		}
	})), stop
}
