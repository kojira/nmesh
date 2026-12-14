package core

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ---- この iPhone の中の NIP-46（NIP-46 署名、DESIGN.md §19）----
//
// 本人の鍵は nmesh に、頼む側は同じ iPhone の Safari の web アプリなど。メッシュは使わない。
//   - リレーは 2 つの口で、NIP-46 署名は 1 つ（頼む側・secret・Origin の決まり・policy は同じ）。どちらも 127.0.0.1 だけ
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

// signerLocalDevice は、signer.json の頼む側の device（この iPhone の中）。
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

// LocalSigner は、この iPhone の中のリレーで動いているNIP-46 署名。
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

// StartLocalSigner は、dir の signer.json のNIP-46 署名を、127.0.0.1:port の ws:// と 127.0.0.1:tlsPort の wss:// で始める。
// wss:// の証明書は、この iPhone だけの CA（なければ作る）から出したもの。
// 本人の鍵とNIP-46 署名の鍵は signer.json の owners（依頼のたびに読む）。keyring は本人の鍵（決まりが auto の頼む側に、
// その頼む側の鍵で使う。nil ならいつも approver に頼む）。
func StartLocalSigner(dir string, port, tlsPort int, approver Approver, keyring OwnerKeyring, logf func(string, ...any)) (*LocalSigner, error) {
	s, err := newSigner(dir, approver)
	if err != nil {
		return nil, err
	}
	s.keyring = keyring
	s.ratePerMin = signerLocalRatePerMin
	if logf != nil {
		s.logf = logf
	}
	certs := &localCertSource{dir: dir, now: time.Now}
	if _, err := certs.get(nil); err != nil {
		return nil, fmt.Errorf(T("NIP-46 署名: 証明書: %w"), err)
	}
	l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return nil, fmt.Errorf(T("NIP-46 署名: 127.0.0.1:%d で待てません: %w"), port, err)
	}
	tl, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(tlsPort)))
	if err != nil {
		l.Close()
		return nil, fmt.Errorf(T("NIP-46 署名: 127.0.0.1:%d で待てません: %w"), tlsPort, err)
	}
	hs := &http.Server{
		Handler:           newSignerRelay(s, s.logf),
		ReadHeaderTimeout: 30 * time.Second,
		TLSNextProto:      map[string]func(*http.Server, *tls.Conn, http.Handler){}, // HTTP/1.1 だけ（WebSocket）
	}
	go hs.Serve(l)
	go hs.Serve(tls.NewListener(tl, &tls.Config{GetCertificate: certs.get, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}))
	s.logf(T("NIP-46 署名: %s と %s（この端末の中だけ）"), signerLocalRelayURL(port, false), signerLocalRelayURL(tlsPort, true))
	return &LocalSigner{Signer: s, hs: hs, l: l, tl: tl}, nil
}

// LocalSignerBunker は、この iPhone の中のNIP-46 署名につなぐ bunker://（ほかのアプリ、10 分、1 回限り）。本人の鍵 owner（hex）の
// ためのもの：bunker の公開鍵はその本人の鍵のNIP-46 署名の鍵（なければ作る）、つないだ頼む側はその本人の鍵に結ばれる。
// relay は useTLS なら wss://127.0.0.1:port（Safari）、でなければ ws://127.0.0.1:port（アプリ）。secret はどちらの口でも使える。
// 名簿も参加もいらない。
func LocalSignerBunker(dir, owner string, port int, useTLS bool, now time.Time) (string, error) {
	secret := randHex(16)
	var pub string
	_, err := updateSignerFile(dir, now, func(sf *signerFile) error {
		o, err := ensureOwner(sf, owner)
		if err != nil {
			return err
		}
		pub = o.Pub
		sf.Secrets = append(sf.Secrets, signerSecretRec{Owner: owner, Hash: secretHash(secret), Kind: SignerClientApp, Exp: now.Add(signerSecretTTL).Unix()})
		return nil
	})
	if err != nil {
		return "", err
	}
	// relay の値はそのまま（web アプリが URL を読み直さずに使えるように、エスケープしない）
	return "bunker://" + pub + "?relay=" + signerLocalRelayURL(port, useTLS) + "&secret=" + secret, nil
}

// SignerSetPolicy は、本人の鍵 ownerPub に結ばれた頼む側 client の決まり（auto か ask）を変える。
// 同じ本人の鍵・同じ Origin の頼む側もまとめて変える。
func SignerSetPolicy(dir, ownerPub, client, policy string) error {
	if policy != SignerPolicyAuto && policy != SignerPolicyAsk {
		return errors.New(T("決まりは auto か ask"))
	}
	_, err := updateSignerFile(dir, time.Now(), func(sf *signerFile) error {
		var origin, owner string
		found := false
		for _, c := range sf.Clients {
			if c.Owner == ownerPub && c.Client == client {
				origin, owner, found = c.Origin, c.Owner, true
			}
		}
		if !found {
			return errors.New(T("その頼む側はつながっていません"))
		}
		for i := range sf.Clients {
			if c := &sf.Clients[i]; c.Owner == owner && (c.Client == client || (origin != "" && c.Origin == origin)) {
				c.Policy = policy
			}
		}
		return nil
	})
	return err
}

// SignerSetPerms は、本人の鍵 ownerPub に結ばれた頼む側 client の許す perms（NIP-46 の形、カンマ区切り）を変える。
// 同じ本人の鍵・同じ Origin の頼む側もまとめて。nmesh の kind は、ほかのアプリには許さない。
func SignerSetPerms(dir, ownerPub, client, perms string) error {
	_, err := updateSignerFile(dir, time.Now(), func(sf *signerFile) error {
		var origin, owner string
		found := false
		for _, c := range sf.Clients {
			if c.Owner == ownerPub && c.Client == client {
				origin, owner, found = c.Origin, c.Owner, true
			}
		}
		if !found {
			return errors.New(T("その頼む側はつながっていません"))
		}
		p := grantPerms(parsePerms(perms))
		if len(parsePerms(perms)) == 0 {
			p = []string{} // 何も許さない（get_public_key と ping だけ）
		}
		for i := range sf.Clients {
			if c := &sf.Clients[i]; c.Owner == owner && (c.Client == client || (origin != "" && c.Origin == origin)) {
				c.Perms = p
			}
		}
		return nil
	})
	return err
}
