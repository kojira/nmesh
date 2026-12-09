package core

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

// ---- この iPhone の中の NIP-46（Amber のような署名役、DESIGN.md §19.8）----
//
// 本人の鍵は nmesh に、頼む側は同じ iPhone の Safari の web アプリなど。メッシュは使わない。
//   - リレーは 2 つの口で、署名役は 1 つ（頼む側・secret・Origin の決まり・policy は同じ）。どちらも 127.0.0.1 だけ
//     （0.0.0.0 では待たない。送り元が loopback でなければ 403）。
//     ws://127.0.0.1:<SignerLocalPort>/：ネイティブのアプリ向け。証明書はいらない。
//     wss://127.0.0.1:<SignerLocalTLSPort>/：Safari の web アプリ向け（https のページは ws:// を mixed content で止める）。
//     証明書は、この iPhone だけの CA から出す（signer_local_tls.go）。CA を 1 回信頼してもらう。
//   - bunker の secret は 10 分・1 回限り、種類は「ほかのアプリ」だけ（nmesh の kind は断る）。
//   - connect はアプリで 1 回だけ許す（決まり auto か ask を選ぶ）。auto の頼む側は、許した perms の中なら
//     承認なしで本人の鍵を使う。ask の頼む側は毎回アプリで確かめる。
//   - HTTP の Origin（ブラウザが付け、ページは偽れない）を頼む側の目印にする。同じ Origin をもう許していれば、
//     新しい頼む側の公開鍵（ログインし直し）でも同じ許可と決まりを使う。Origin が http(s) でない・"null" なら断る。

// SignerLocalPort と SignerLocalTLSPort は、この iPhone の中のリレーのポート（決まった値。bunker に書く）。
const (
	SignerLocalPort    = 4869 // ws://（アプリ向け）
	SignerLocalTLSPort = 4870 // wss://（Safari の web アプリ向け）
)

// signerLocalDevice は、この iPhone の中の頼む側の「端末」（名簿の端末の鍵の代わり。64 桁の hex ではない）。
const signerLocalDevice = "local"

// signerLocalRatePerMin は、この iPhone の中の頼む側の 1 分の依頼の数（DM を開くと復号がまとめて来る）。
const signerLocalRatePerMin = 600

// signerLocalRelayURL は bunker に書くリレー（useTLS なら wss://）。
func signerLocalRelayURL(port int, useTLS bool) string {
	if useTLS {
		return "wss://127.0.0.1:" + strconv.Itoa(port)
	}
	return "ws://127.0.0.1:" + strconv.Itoa(port)
}

// signerLocalLookup は送り元を確かめる：loopback だけを、この iPhone の中の頼む側にする。
func signerLocalLookup(ip netip.Addr) (Member, bool) {
	if !ip.IsLoopback() {
		return Member{}, false
	}
	return Member{Pubkey: signerLocalDevice}, true
}

// signerLocalOrigin は HTTP の Origin を確かめ、scheme://host[:port] に整える。なければ空（ブラウザでないアプリ）。
func signerLocalOrigin(r *http.Request) (string, error) {
	vals := r.Header.Values("Origin")
	if len(vals) == 0 {
		return "", nil
	}
	if len(vals) > 1 {
		return "", errors.New("more than one Origin")
	}
	o := strings.TrimSpace(vals[0])
	if o == "" || o == "null" {
		return "", errors.New("Origin null is not allowed")
	}
	u, err := url.Parse(o)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return "", errors.New("Origin must be http(s)")
	}
	return strings.ToLower(u.Scheme + "://" + u.Host), nil
}

// LocalSigner は、この iPhone の中のリレーで動いている署名役。
type LocalSigner struct {
	*Signer
	hs    *http.Server
	l, tl net.Listener
}

// Close はリレーを止める（両方の口）。
func (ls *LocalSigner) Close() error {
	err := ls.hs.Close()
	ls.l.Close()
	ls.tl.Close()
	return err
}

// Addr と TLSAddr は待っているアドレス（テスト用。port 0 で始めたとき）。
func (ls *LocalSigner) Addr() string    { return ls.l.Addr().String() }
func (ls *LocalSigner) TLSAddr() string { return ls.tl.Addr().String() }

// StartLocalSigner は、dir の signer.json の署名役を、127.0.0.1:port の ws:// と 127.0.0.1:tlsPort の wss:// で始める。
// wss:// の証明書は、この iPhone だけの CA（なければ作る）から出したもの。
// owner は本人の公開鍵（hex）。key は本人の鍵（決まりが auto の頼む側に使う。nil ならいつも approver に頼む）。
func StartLocalSigner(dir, owner string, port, tlsPort int, approver Approver, key OwnerKey, logf func(string, ...any)) (*LocalSigner, error) {
	s, err := newSigner(dir, "", owner, approver)
	if err != nil {
		return nil, err
	}
	s.key = key
	s.ratePerMin = signerLocalRatePerMin
	if logf != nil {
		s.logf = logf
	}
	s.devName = func(string) string { return "" }
	certs := &localCertSource{dir: dir, now: time.Now}
	if _, err := certs.get(nil); err != nil {
		return nil, fmt.Errorf("署名役: 証明書: %w", err)
	}
	l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return nil, fmt.Errorf("署名役: 127.0.0.1:%d で待てません: %w", port, err)
	}
	tl, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(tlsPort)))
	if err != nil {
		l.Close()
		return nil, fmt.Errorf("署名役: 127.0.0.1:%d で待てません: %w", tlsPort, err)
	}
	r := newSignerRelay(s, signerLocalLookup, s.logf)
	r.path = "/"
	r.origin = signerLocalOrigin
	hs := &http.Server{
		Handler:           r,
		ReadHeaderTimeout: 30 * time.Second,
		TLSNextProto:      map[string]func(*http.Server, *tls.Conn, http.Handler){}, // HTTP/1.1 だけ（WebSocket）
	}
	go hs.Serve(l)
	go hs.Serve(tls.NewListener(tl, &tls.Config{GetCertificate: certs.get, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}))
	s.logf("署名役: %s と %s（この端末の中だけ、署名役の鍵 %s）", signerLocalRelayURL(port, false), signerLocalRelayURL(tlsPort, true), shortKey(s.pub))
	return &LocalSigner{Signer: s, hs: hs, l: l, tl: tl}, nil
}

// LocalSignerBunker は、この iPhone の中の署名役につなぐ bunker://（ほかのアプリ、10 分、1 回限り）。
// relay は useTLS なら wss://127.0.0.1:port（Safari）、でなければ ws://127.0.0.1:port（アプリ）。secret はどちらの口でも使える。
// 名簿も参加もいらない（signer.json がなければ署名役の鍵を作る）。
func LocalSignerBunker(dir string, port int, useTLS bool, now time.Time) (string, error) {
	secret := randHex(16)
	sf, err := updateSignerFile(dir, now, func(sf *signerFile) error {
		sf.Secrets = append(sf.Secrets, signerSecretRec{Hash: secretHash(secret), Kind: SignerClientApp, Exp: now.Add(signerSecretTTL).Unix()})
		return nil
	})
	if err != nil {
		return "", err
	}
	pub, err := nostr.GetPublicKey(sf.SK)
	if err != nil {
		return "", err
	}
	// relay の値はそのまま（web アプリが URL を読み直さずに使えるように、エスケープしない）
	return "bunker://" + pub + "?relay=" + signerLocalRelayURL(port, useTLS) + "&secret=" + secret, nil
}

// SignerSetPolicy は頼む側 client の決まり（auto か ask）を変える。同じ Origin の頼む側もまとめて変える。
func SignerSetPolicy(dir, client, policy string) error {
	if policy != SignerPolicyAuto && policy != SignerPolicyAsk {
		return errors.New("決まりは auto か ask")
	}
	_, err := updateSignerFile(dir, time.Now(), func(sf *signerFile) error {
		var origin string
		found := false
		for _, c := range sf.Clients {
			if c.Client == client {
				origin, found = c.Origin, true
			}
		}
		if !found {
			return errors.New("その頼む側はつながっていません")
		}
		for i := range sf.Clients {
			if c := &sf.Clients[i]; c.Client == client || (origin != "" && c.Origin == origin) {
				c.Policy = policy
			}
		}
		return nil
	})
	return err
}

// SignerSetPerms は頼む側 client の許す perms（NIP-46 の形、カンマ区切り）を変える。同じ Origin の頼む側もまとめて。
// nmesh の kind は、ほかのアプリには許さない。
func SignerSetPerms(dir, client, perms string) error {
	_, err := updateSignerFile(dir, time.Now(), func(sf *signerFile) error {
		var origin, kind string
		found := false
		for _, c := range sf.Clients {
			if c.Client == client {
				origin, kind, found = c.Origin, c.Kind, true
			}
		}
		if !found {
			return errors.New("その頼む側はつながっていません")
		}
		p := grantPermsFor(kind, parsePerms(perms), false)
		if len(parsePerms(perms)) == 0 {
			p = []string{} // 何も許さない（get_public_key と ping だけ）
		}
		for i := range sf.Clients {
			if c := &sf.Clients[i]; c.Client == client || (origin != "" && c.Origin == origin) {
				c.Perms = p
			}
		}
		return nil
	})
	return err
}
