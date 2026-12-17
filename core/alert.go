package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// 接続が切れたときの通知（webhook、DESIGN §26）。Mac・Linux の常駐（tun と userspace）だけ。iOS では送らない。
// webhook の URL は端末の秘密なので、一番上の config.json の alert_webhook にだけ書く（名簿にも Nostr にも出さない）。

const (
	alertDownAfter  = 2 * time.Minute  // つながっていた相手が、これだけ続けてつながらなければ知らせる
	alertGrace      = 2 * time.Minute  // 起動からこのあいだは知らせない
	alertSelfAfter  = 2 * time.Minute  // この端末がこれだけネットワークから切れていたら、戻ったときに知らせる
	alertTimeout    = 10 * time.Second // 1回の POST の時間切れ
	alertRetries    = 3                // 失敗したときの送り直しの回数
	alertQueueLen   = 32               // 送る前の待ち行列（あふれたら捨てる。メッシュを止めない）
	alertConfigFile = "config.json"
)

// alertBackoff は送り直しの前の待ち（テストで短くする）。
var alertBackoff = []time.Duration{2 * time.Second, 5 * time.Second, 15 * time.Second}

// ValidateAlertURL は webhook の URL を確かめる。https:// か、テスト用の http://127.0.0.1 だけ。
func ValidateAlertURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return errors.New(T("webhook の URL が不正です（https:// で始まる URL）"))
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && u.Hostname() == "127.0.0.1":
	default:
		return errors.New(T("webhook は https:// の URL だけです（テスト用の http://127.0.0.1 を除く）"))
	}
	return nil
}

// AlertHost は URL のホストだけ（表示用。URL の残りは秘密なので出さない）。
func AlertHost(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// alertWebhookOf は一番上の config.json の alert_webhook（なければ空）。
func alertWebhookOf(top string) (string, time.Time, error) {
	p := filepath.Join(top, alertConfigFile)
	fi, err := os.Stat(p)
	if err != nil {
		if os.IsNotExist(err) {
			return "", time.Time{}, nil
		}
		return "", time.Time{}, err
	}
	var c struct {
		AlertWebhook string `json:"alert_webhook"`
	}
	if err := loadJSON(p, &c); err != nil {
		return "", fi.ModTime(), err
	}
	return strings.TrimSpace(c.AlertWebhook), fi.ModTime(), nil
}

// SetAlertWebhook は一番上の config.json の alert_webhook を書く（空ならやめる）。ほかの項目はそのまま。権限は 0600。
func SetAlertWebhook(top, raw string) error {
	raw = strings.TrimSpace(raw)
	if raw != "" {
		if err := ValidateAlertURL(raw); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(top, 0700); err != nil {
		return err
	}
	p := filepath.Join(top, alertConfigFile)
	m := map[string]json.RawMessage{}
	if err := loadJSON(p, &m); err != nil && !os.IsNotExist(err) {
		return err
	}
	if raw == "" {
		delete(m, "alert_webhook")
	} else {
		b, _ := json.Marshal(raw)
		m["alert_webhook"] = b
	}
	return saveJSON(p, m, 0600)
}

// ---- 知らせる時を決める（時計は呼ぶ側が渡す） ----

// alertPeerObs は、ある時点の1つの相手。
type alertPeerObs struct {
	Key       string // ネットワーク ID と公開鍵
	Name      string
	Net       string // ネットワーク名
	Me        string // このネットワークでの自分の端末名
	Connected bool   // 直接か中継でつながっている
}

// alertObs は、ある時点の全部のネットワークの相手と、この端末がネットワークにつながっているか。
type alertObs struct {
	Peers []alertPeerObs
	Up    bool // どれかのリレーか相手につながっている
	Nets  []string
	Me    string
}

type alertKind int

const (
	alertDown alertKind = iota
	alertRecovered
	alertSelfBack
	alertTest
)

// alertEvent は送る1つの知らせ。
type alertEvent struct {
	Kind alertKind
	Peer string
	Net  string
	Me   string
	For  time.Duration // 切れていた（切れている）時間
}

type alertPeerState struct {
	ever      bool      // 起動してから一度はつながった
	downSince time.Time // つながらなくなった時刻（つながっていれば空）
	alerted   bool      // 切れたことを知らせた（戻ったら「またつながった」を送る）
}

// alertWatch は相手ごとの状態を持ち、知らせることを決める。
type alertWatch struct {
	start    time.Time
	peers    map[string]*alertPeerState
	selfEver bool
	selfDown time.Time
}

func newAlertWatch(start time.Time) *alertWatch {
	return &alertWatch{start: start, peers: map[string]*alertPeerState{}}
}

// observe は now の様子 o を見て、送る知らせを返す。
func (w *alertWatch) observe(now time.Time, o alertObs) []alertEvent {
	var out []alertEvent
	// この端末のネットワーク：切れているあいだは送れないので、戻ったときに1回だけ
	if !o.Up {
		if w.selfEver && w.selfDown.IsZero() {
			w.selfDown = now
		}
		return nil // 相手の様子は見ない（全員つながらないのは、こちらのせい）
	}
	if !w.selfDown.IsZero() {
		d := now.Sub(w.selfDown)
		if d >= alertSelfAfter && now.Sub(w.start) >= alertGrace {
			out = append(out, alertEvent{Kind: alertSelfBack, Me: o.Me, Net: strings.Join(o.Nets, ", "), For: d})
		}
		// まだ知らせていない相手は、ここから数え直す
		for _, p := range w.peers {
			if !p.alerted && !p.downSince.IsZero() {
				p.downSince = now
			}
		}
		w.selfDown = time.Time{}
	}
	w.selfEver = true
	seen := map[string]bool{}
	for _, x := range o.Peers {
		seen[x.Key] = true
		p := w.peers[x.Key]
		if p == nil {
			p = &alertPeerState{}
			w.peers[x.Key] = p
		}
		if x.Connected {
			if p.alerted {
				out = append(out, alertEvent{Kind: alertRecovered, Peer: x.Name, Net: x.Net, Me: x.Me, For: now.Sub(p.downSince)})
			}
			p.ever, p.downSince, p.alerted = true, time.Time{}, false
			continue
		}
		if !p.ever || p.alerted {
			continue
		}
		if p.downSince.IsZero() {
			p.downSince = now
		}
		if d := now.Sub(p.downSince); d >= alertDownAfter && now.Sub(w.start) >= alertGrace {
			p.alerted = true
			out = append(out, alertEvent{Kind: alertDown, Peer: x.Name, Net: x.Net, Me: x.Me, For: d})
		}
	}
	// 名簿から外れた（ネットワークをオフにした）相手は忘れる。知らせない
	for k := range w.peers {
		if !seen[k] {
			delete(w.peers, k)
		}
	}
	return out
}

// ---- 文面と送信 ----

// alertMinutes は「5分」「1時間5分」（英語は "5 min"、"1 h 5 min"）。
func alertMinutes(d time.Duration) string {
	m := int((d + 30*time.Second) / time.Minute)
	if m < 1 {
		m = 1
	}
	if m < 60 {
		return fmt.Sprintf(T("%d分"), m)
	}
	if m%60 == 0 {
		return fmt.Sprintf(T("%d時間"), m/60)
	}
	return fmt.Sprintf(T("%d時間%d分"), m/60, m%60)
}

// alertText は知らせの文面（デーモンの言語で）。
func alertText(e alertEvent) string {
	var s string
	switch e.Kind {
	case alertDown:
		s = fmt.Sprintf(T("nmesh: %s とつながらなくなりました（%s）"), e.Peer, alertMinutes(e.For))
	case alertRecovered:
		s = fmt.Sprintf(T("nmesh: %s とまたつながりました（%sぶり）"), e.Peer, alertMinutes(e.For))
	case alertSelfBack:
		s = fmt.Sprintf(T("nmesh: この端末がネットワークから切れていました（%s）"), alertMinutes(e.For))
	case alertTest:
		s = T("nmesh: テストの通知です")
	}
	return s + fmt.Sprintf(T(" [ネットワーク %s、端末 %s]"), e.Net, e.Me)
}

// alertPayload は Discord（content）と Slack（text）の incoming webhook にそのまま送れる本文。
func alertPayload(text string) []byte {
	b, _ := json.Marshal(map[string]string{"content": text, "text": text})
	return b
}

// postAlert は1つの知らせを送る（時間切れ 10 秒、失敗したら間をあけて3回まで送り直す）。
func postAlert(ctx context.Context, c *http.Client, raw, text string) error {
	body := alertPayload(text)
	var last error
	for i := 0; i <= alertRetries; i++ {
		if i > 0 {
			d := alertBackoff[min(i-1, len(alertBackoff)-1)]
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(d):
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, raw, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.Do(req)
		if err != nil {
			// エラーに URL が入るので、ホストだけにする
			last = fmt.Errorf(T("%s へ送れません"), AlertHost(raw))
			continue
		}
		resp.Body.Close()
		if resp.StatusCode/100 == 2 {
			return nil
		}
		last = fmt.Errorf(T("%s が %d を返しました"), AlertHost(raw), resp.StatusCode)
		if resp.StatusCode/100 == 4 && resp.StatusCode != http.StatusTooManyRequests {
			return last // 送り直しても変わらない
		}
	}
	return last
}

// alertSender は知らせを順に送る。待ち行列があふれたら捨てる（メッシュを止めない）。
type alertSender struct {
	q      chan alertJob
	client *http.Client
	logf   func(string, ...any)
}

type alertJob struct {
	url  string
	text string
}

func newAlertSender(ctx context.Context, logf func(string, ...any)) *alertSender {
	s := &alertSender{q: make(chan alertJob, alertQueueLen), client: &http.Client{Timeout: alertTimeout}, logf: logf}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case j := <-s.q:
				if err := postAlert(ctx, s.client, j.url, j.text); err != nil && ctx.Err() == nil {
					s.logf(T("通知を送れませんでした: %v"), err)
				}
			}
		}
	}()
	return s
}

func (s *alertSender) send(raw, text string) {
	select {
	case s.q <- alertJob{url: raw, text: text}:
	default:
		s.logf(T("通知が多すぎるので捨てました: %s"), text)
	}
}

// ---- Node から ----

// alertState は Node が持つ通知の状態。
type alertState struct {
	url    string
	mod    time.Time
	bad    string // 読めなかった・不正だったときの理由（同じものは1回だけログに出す）
	watch  *alertWatch
	sender *alertSender
}

// AlertStatus は status.json の alert（URL は出さない。ホストだけ）。
type AlertStatus struct {
	On   bool   `json:"on"`
	Host string `json:"host,omitempty"`
}

// alertsEnabled は、このモードで通知を使うか（iOS の packetflow では使わない）。
func (n *Node) alertsEnabled() bool { return n.cfg.Mode != "packetflow" }

// refreshAlertConfig は config.json の alert_webhook を、変わっていれば読み直す（再起動は要らない）。
func (n *Node) refreshAlertConfig(force bool) {
	raw, mod, err := alertWebhookOf(n.top)
	n.alertMu.Lock()
	defer n.alertMu.Unlock()
	a := &n.alert
	if !force && err == nil && mod.Equal(a.mod) {
		return
	}
	a.mod = mod
	bad := ""
	switch {
	case err != nil:
		bad = fmt.Sprintf(T("config.json を読めません: %v"), err)
		raw = ""
	case raw != "":
		if err := ValidateAlertURL(raw); err != nil {
			bad = err.Error()
			raw = ""
		}
	}
	if bad != "" && bad != a.bad {
		n.logf(T("通知を使いません: %s"), bad)
	}
	a.bad = bad
	if raw != a.url {
		if raw == "" {
			n.logf("%s", T("通知: オフ"))
		} else {
			n.logf(T("通知: オン（%s）"), AlertHost(raw))
		}
	}
	a.url = raw
}

// alertStatus は status.json に出す通知の状態。
func (n *Node) alertStatus() *AlertStatus {
	n.alertMu.Lock()
	defer n.alertMu.Unlock()
	if n.alert.url == "" {
		return nil
	}
	return &AlertStatus{On: true, Host: AlertHost(n.alert.url)}
}

// alertObsOf は Node の状態から、通知の様子を作る。
func (n *Node) alertObsOf(s NodeStatus) (alertObs, bool) {
	var o alertObs
	running := false
	relayUp := false
	for _, r := range n.runs() {
		if r.m.anyRelayConnected() {
			relayUp = true
		}
	}
	for _, x := range s.Networks {
		if !x.Enabled || !x.Running || x.Me == nil {
			continue
		}
		running = true
		name := x.Name
		if name == "" {
			name = x.Network
		}
		o.Nets = append(o.Nets, name)
		if o.Me == "" {
			o.Me = x.Me.Name
		}
		for _, p := range x.Peers {
			c := p.StateCode == "direct" || p.StateCode == "relayed"
			if c {
				relayUp = true
			}
			o.Peers = append(o.Peers, alertPeerObs{Key: x.Network + "/" + p.Pubkey, Name: p.Name, Net: name, Me: x.Me.Name, Connected: c})
		}
	}
	sort.Strings(o.Nets)
	o.Up = relayUp
	return o, running
}

// checkAlerts は statusLoop から5秒ごとに呼ぶ。
func (n *Node) checkAlerts(now time.Time, s NodeStatus) {
	n.refreshAlertConfig(false)
	o, running := n.alertObsOf(s)
	if !running {
		return
	}
	n.alertMu.Lock()
	if n.alert.watch == nil {
		n.alert.watch = newAlertWatch(now)
	}
	evs := n.alert.watch.observe(now, o)
	u, sender := n.alert.url, n.alert.sender
	n.alertMu.Unlock()
	for _, e := range evs {
		t := alertText(e)
		n.logf("%s", t)
		if u != "" && sender != nil {
			sender.send(u, t)
		}
	}
}

// SetAlert は alert_webhook を書いて、すぐ使う（ctl.sock の /alert）。raw が空ならやめる。
func (n *Node) SetAlert(raw string) error {
	if !n.alertsEnabled() {
		return errors.New(T("この端末では通知を使えません"))
	}
	if err := SetAlertWebhook(n.top, raw); err != nil {
		return err
	}
	n.refreshAlertConfig(true)
	return nil
}

// AlertInfo は通知の状態（URL は出さない）。
func (n *Node) AlertInfo() AlertStatus {
	if s := n.alertStatus(); s != nil {
		return *s
	}
	return AlertStatus{}
}

// TestAlert はテストの通知を今すぐ送り、結果を返す（ctl.sock の /alert/test）。
func (n *Node) TestAlert(ctx context.Context) error {
	n.refreshAlertConfig(false)
	n.alertMu.Lock()
	u := n.alert.url
	n.alertMu.Unlock()
	if u == "" {
		return errors.New(T("通知の webhook が設定されていません（nmesh alert set <URL>）"))
	}
	o, _ := n.alertObsOf(n.snapshot())
	t := alertText(alertEvent{Kind: alertTest, Net: strings.Join(o.Nets, ", "), Me: o.Me})
	return postAlert(ctx, &http.Client{Timeout: alertTimeout}, u, t)
}

// anyRelayConnected は、どれかのリレーにつながっているか。
func (m *Mesh) anyRelayConnected() bool {
	for _, u := range m.st.Cfg.Relays {
		if m.relayConnected(u) {
			return true
		}
	}
	return false
}
