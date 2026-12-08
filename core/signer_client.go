package core

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip44"
	"golang.org/x/net/proxy"
)

// ---- NIP-46 のクライアント（nmesh のコマンドが、メッシュの中の署名役に頼む。§19.1、§19.5 の 3–4）----
//
// OwnerSigner の形（GetPublicKey、SignEvent）。リレーはメッシュの中の名前か IP だけ（名簿のメンバー）。
// それ以外のホストは、つなぐ前に断る。TLS は名簿の ca で確かめる（OS の信頼の設定は使わない）。
// 依頼ごとに 1 本つなぎ、答えが来る前に切れたら、つなぎ直して購読し直す（答えはリレーが取っておく）。

const ownerSignerWait = 3 * time.Minute // 署名役が答えるまで待つ時間（§19.2）

// BunkerSigner は bunker:// の署名役に頼む OwnerSigner。
type BunkerSigner struct {
	clientSK  string
	clientPub string
	signerPub string
	relay     string
	ck        [32]byte
	dial      func(ctx context.Context, network, addr string) (net.Conn, error)
	tlsCfg    *tls.Config
	Wait      time.Duration
	OnWait    func() // 承認を待ち始めたとき（「iPhone で承認してください」を出す）
	owner     string // get_public_key の答え（覚えておく）
}

// ownerSignerFile は owner-signer.json（0600）：nmesh owner connect でつないだ署名役。
type ownerSignerFile struct {
	ClientSK string `json:"client_sk"`
	Signer   string `json:"signer"`
	Relay    string `json:"relay"`
	Owner    string `json:"owner"`
}

func ownerSignerPath(dir string) string { return filepath.Join(dir, "owner-signer.json") }

// parseBunkerURI は bunker://<署名役の公開鍵>?relay=…&secret=… を読む。relay は 1 つだけ。
func parseBunkerURI(uri string) (signer, relay, secret string, err error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(uri), "bunker://")
	if !ok {
		return "", "", "", errors.New("bunker:// の文字列ではありません")
	}
	pub, q, _ := strings.Cut(rest, "?")
	if !nostr.IsValidPublicKey(pub) {
		return "", "", "", errors.New("bunker: 署名役の公開鍵が不正です")
	}
	vals, err := url.ParseQuery(q)
	if err != nil {
		return "", "", "", errors.New("bunker: クエリが不正です")
	}
	if len(vals["relay"]) != 1 {
		return "", "", "", errors.New("bunker: relay は 1 つだけ書いてください（メッシュの中の署名役）")
	}
	return pub, vals["relay"][0], vals.Get("secret"), nil
}

// loadAcceptedRoster は手元の名簿（roster-event.json）を確かめて読む。
func loadAcceptedRoster(st *State) (*Roster, error) {
	var ev nostr.Event
	if err := loadJSON(filepath.Join(st.Dir, "roster-event.json"), &ev); err != nil {
		return nil, fmt.Errorf("名簿がありません（nmesh up で名簿を受け取ってから）: %w", err)
	}
	return acceptRoster(&ev, st.trust(), nil, time.Now(), true)
}

// meshRelayTarget は relay の URL を確かめ、メッシュの中の宛先（IP:ポート）と TLS の名前を返す。
// wss だけ。ホストは名簿のメンバーの名前（名前、名前.ドメイン）か IP だけ。ほかは断る（外のリレーは通さない）。
func meshRelayTarget(r *Roster, relay string) (addr netip.AddrPort, host string, err error) {
	u, err := url.Parse(relay)
	if err != nil || u.Scheme != "wss" || u.Host == "" {
		return addr, "", fmt.Errorf("リレー %q は wss:// のメッシュの中のものだけ使えます", relay)
	}
	host = strings.ToLower(u.Hostname())
	port := 443
	if p := u.Port(); p != "" {
		if port, err = strconv.Atoi(p); err != nil || port <= 0 || port > 65535 {
			return addr, "", fmt.Errorf("リレー %q のポートが不正です", relay)
		}
	}
	var mem *Member
	if ip, err := netip.ParseAddr(host); err == nil {
		for i := range r.Members {
			if r.Members[i].IP == ip.String() {
				mem = &r.Members[i]
			}
		}
	} else if r.Domain != "" && strings.HasSuffix(host, "."+strings.ToLower(r.Domain)) {
		mem = r.byName(host)
	}
	if mem == nil {
		return addr, "", fmt.Errorf("リレー %q はメッシュの中の端末ではありません。メッシュの外のリレーは使えません", relay)
	}
	ip, err := netip.ParseAddr(mem.IP)
	if err != nil {
		return addr, "", err
	}
	return netip.AddrPortFrom(ip, uint16(port)), host, nil
}

// meshDialer は、この端末の nmesh を通ってメッシュへつなぐもの：userspace は起動中の nmesh の SOCKS5、
// tun は OS（メッシュ IP への経路は utun）。
func meshDialer(st *State) (func(ctx context.Context, network, addr string) (net.Conn, error), error) {
	switch st.Cfg.Mode {
	case "tun":
		d := &net.Dialer{Timeout: 10 * time.Second}
		return d.DialContext, nil
	case "userspace", "":
		if st.Cfg.Socks == "" {
			return nil, errors.New("userspace モードで SOCKS5 がありません（config の socks）。メッシュへつなげません")
		}
		d, err := proxy.SOCKS5("tcp", st.Cfg.Socks, nil, &net.Dialer{Timeout: 10 * time.Second})
		if err != nil {
			return nil, err
		}
		cd, ok := d.(proxy.ContextDialer)
		if !ok {
			return nil, errors.New("SOCKS5 の dialer が使えません")
		}
		return cd.DialContext, nil
	}
	return nil, fmt.Errorf("%s モードではコマンドから署名役につなげません", st.Cfg.Mode)
}

// newBunkerSigner は、この端末（dir）の名簿と設定で、署名役 signerPub（relay）に頼むクライアントを作る。
func newBunkerSigner(dir, clientSK, signerPub, relay string) (*BunkerSigner, error) {
	st, err := loadState(dir)
	if err != nil {
		return nil, err
	}
	r, err := loadAcceptedRoster(st)
	if err != nil {
		return nil, err
	}
	addr, host, err := meshRelayTarget(r, relay)
	if err != nil {
		return nil, err
	}
	if r.CA == "" {
		return nil, errors.New("名簿に CA がありません（管理者が nmesh ca init を実行していない）。署名役の TLS を確かめられません")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(r.CA)) {
		return nil, errors.New("名簿の CA を読めません")
	}
	dial, err := meshDialer(st)
	if err != nil {
		return nil, err
	}
	pub, err := nostr.GetPublicKey(clientSK)
	if err != nil {
		return nil, err
	}
	ck, err := nip44.GenerateConversationKey(signerPub, clientSK)
	if err != nil {
		return nil, err
	}
	fixed := addr.String()
	return &BunkerSigner{
		clientSK: clientSK, clientPub: pub, signerPub: signerPub, relay: relay, ck: ck,
		// 宛先は確かめたメッシュの IP に固定する（名前を OS や SOCKS で引き直さない）
		dial:   func(ctx context.Context, network, _ string) (net.Conn, error) { return dial(ctx, network, fixed) },
		tlsCfg: &tls.Config{RootCAs: pool, ServerName: host, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}},
		Wait:   ownerSignerWait,
	}, nil
}

// OwnerConnect は bunker:// の文字列で署名役につなぎ（connect、nmesh の頼む側として sign_event:21780 を頼む）、
// owner-signer.json に保存する（nmesh owner connect）。本人の公開鍵を返す。
func OwnerConnect(ctx context.Context, dir, uri string, onWait func()) (string, error) {
	signerPub, relay, secret, err := parseBunkerURI(uri)
	if err != nil {
		return "", err
	}
	if secret == "" {
		return "", errors.New("bunker: secret がありません（nmesh signer bunker で出した文字列を使ってください）")
	}
	sk := nostr.GeneratePrivateKey()
	b, err := newBunkerSigner(dir, sk, signerPub, relay)
	if err != nil {
		return "", err
	}
	b.OnWait = onWait
	if _, err := b.rpc(ctx, "connect", []string{signerPub, secret, "sign_event:" + strconv.Itoa(KindAdminSet)}); err != nil {
		return "", fmt.Errorf("署名役につなげません: %w", err)
	}
	owner, err := b.GetPublicKey(ctx)
	if err != nil {
		return "", err
	}
	st, err := loadState(dir)
	if err != nil {
		return "", err
	}
	if st.Cfg.Owner != "" && st.Cfg.Owner != owner {
		return "", errors.New("署名役の本人の鍵が、このネットワークの持ち主ではありません")
	}
	f := ownerSignerFile{ClientSK: sk, Signer: signerPub, Relay: relay, Owner: owner}
	if err := saveJSON(ownerSignerPath(dir), f, 0600); err != nil {
		return "", err
	}
	return owner, nil
}

// loadOwnerSigner は owner-signer.json の署名役（なければ nil, nil）。
func loadOwnerSigner(dir string) (*BunkerSigner, error) {
	var f ownerSignerFile
	if err := loadJSON(ownerSignerPath(dir), &f); err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	return newBunkerSigner(dir, f.ClientSK, f.Signer, f.Relay)
}

func (b *BunkerSigner) GetPublicKey(ctx context.Context) (string, error) {
	if b.owner != "" {
		return b.owner, nil
	}
	pub, err := b.rpc(ctx, "get_public_key", nil)
	if err != nil {
		return "", err
	}
	if !nostr.IsValidPublicKey(pub) {
		return "", errors.New("署名役の答え（本人の公開鍵）が不正です")
	}
	b.owner = pub
	return pub, nil
}

// SignEvent は ev を本人に署名してもらう。答えの id と署名を確かめる（中身は呼ぶ側の signAdminSet も確かめる）。
func (b *BunkerSigner) SignEvent(ctx context.Context, ev *nostr.Event) error {
	body, _ := json.Marshal(ev)
	out, err := b.rpc(ctx, "sign_event", []string{string(body)})
	if err != nil {
		return err
	}
	var got nostr.Event
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		return errors.New("署名役の答え（イベント）が不正です")
	}
	if !got.CheckID() {
		return errors.New("署名役の答えの id が不正です")
	}
	if ok, _ := got.CheckSignature(); !ok {
		return errors.New("署名役の答えの署名が不正です")
	}
	*ev = got
	return nil
}

// rpc は 1 つの依頼を送り、答えを待つ。切れたらつなぎ直して購読し直す（Wait まで）。
func (b *BunkerSigner) rpc(ctx context.Context, method string, params []string) (string, error) {
	if params == nil {
		params = []string{}
	}
	id := randHex(8)
	reqBody, _ := json.Marshal(nip46Request{ID: id, Method: method, Params: params})
	ct, err := nip44.Encrypt(string(reqBody), b.ck)
	if err != nil {
		return "", err
	}
	ev := nostr.Event{Kind: KindNIP46, CreatedAt: nostr.Now(), Tags: nostr.Tags{{"p", b.signerPub}}, Content: ct}
	if err := ev.Sign(b.clientSK); err != nil {
		return "", err
	}
	wait := b.Wait
	if wait == 0 {
		wait = ownerSignerWait
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	sent, waiting := false, false
	var lastErr error
	for ctx.Err() == nil {
		res, done, err := b.round(ctx, &ev, id, !sent, func() {
			sent = true
			if !waiting && method != "get_public_key" && method != "ping" {
				waiting = true
				if b.OnWait != nil {
					b.OnWait()
				}
			}
		})
		if done {
			return res, err
		}
		lastErr = err
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
	if lastErr != nil {
		return "", fmt.Errorf("署名役の答えがありません: %w", lastErr)
	}
	return "", errors.New("署名役の答えがありません（時間切れ）")
}

// round は 1 本つなぎ、購読し、（send なら）依頼を送り、答えを待つ。done が false なら、つなぎ直してよい。
func (b *BunkerSigner) round(ctx context.Context, ev *nostr.Event, id string, send bool, onSent func()) (string, bool, error) {
	hc := &http.Client{Transport: &http.Transport{DialContext: b.dial, TLSClientConfig: b.tlsCfg, ForceAttemptHTTP2: false}}
	ws, _, err := websocket.Dial(ctx, b.relay, &websocket.DialOptions{HTTPClient: hc})
	if err != nil {
		return "", false, err
	}
	defer ws.CloseNow()
	ws.SetReadLimit(signerMaxMessage)
	write := func(env nostr.Envelope) error {
		raw, _ := env.MarshalJSON()
		return ws.Write(ctx, websocket.MessageText, raw)
	}
	since := nostr.Timestamp(time.Now().Add(-signerHeldTTL).Unix())
	sub := "n46-" + id
	if err := write(&nostr.ReqEnvelope{SubscriptionID: sub, Filters: nostr.Filters{{Kinds: []int{KindNIP46}, Authors: []string{b.signerPub}, Tags: nostr.TagMap{"p": {b.clientPub}}, Since: &since}}}); err != nil {
		return "", false, err
	}
	if send {
		if err := write(&nostr.EventEnvelope{Event: *ev}); err != nil {
			return "", false, err
		}
	}
	for {
		_, raw, err := ws.Read(ctx)
		if err != nil {
			return "", false, err
		}
		switch env := nostr.ParseMessage(string(raw)).(type) {
		case *nostr.OKEnvelope:
			if env.EventID == ev.ID {
				if !env.OK {
					return "", true, fmt.Errorf("署名役のリレーが断りました: %s", env.Reason)
				}
				onSent()
			}
		case *nostr.ClosedEnvelope:
			return "", true, fmt.Errorf("署名役のリレーが購読を断りました: %s", env.Reason)
		case *nostr.EventEnvelope:
			resp, ok := b.openResponse(&env.Event)
			if !ok || resp.ID != id {
				continue
			}
			if resp.Error != "" {
				return "", true, errors.New(resp.Error)
			}
			return resp.Result, true, nil
		}
	}
}

func (b *BunkerSigner) openResponse(ev *nostr.Event) (nip46Response, bool) {
	var resp nip46Response
	if ev.Kind != KindNIP46 || ev.PubKey != b.signerPub || !ev.CheckID() {
		return resp, false
	}
	if ok, _ := ev.CheckSignature(); !ok {
		return resp, false
	}
	plain, err := nip44.Decrypt(ev.Content, b.ck)
	if err != nil || json.Unmarshal([]byte(plain), &resp) != nil {
		return resp, false
	}
	return resp, true
}

var _ OwnerSigner = (*BunkerSigner)(nil)
