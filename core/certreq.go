package core

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

// サーバー証明書の自動の更新（DESIGN §18.2）。
// serve のあるメンバーは、自分で鍵を作り（鍵は端末の外へ出さない）、CSR を管理者の端末へメッシュの中の HTTP で送る。
// CA の鍵を持つ管理者の端末は、メッシュ IP の certReqPort で受け、送り元のメッシュ IP から名簿のメンバーを引き（reach も守る）、
// そのメンバーの名前と IP だけの証明書を出す（CSR の名前は見ない）。WireGuard の中なので HTTP のままでよい。

const (
	certReqPort     = 41819 // 管理者の端末が、メッシュ IP で証明書の依頼を受ける TCP のポート
	certReqPath     = "/cert"
	certIssueMinGap = 10 * time.Minute // 同じメンバーに出す間隔の下限
	certReqMaxBody  = 16 << 10
)

// 依頼の間隔（テストで縮める）。
var (
	certReqFirstWait  = 15 * time.Second // 起動してから最初に見るまで（WireGuard がつながるのを待つ）
	certReqCheckEvery = time.Minute      // 更新が要るかを見る間隔
	certReqRetryMin   = time.Minute      // 失敗したときの最初の待ち。倍にしていく
	certReqRetryMax   = time.Hour        // 待ちの上限
)

// ---- 管理者の端末：依頼を受けて出す ----

// certIssuer は、メンバーからの証明書の依頼に答える。
type certIssuer struct {
	dir    string
	roster func() *Roster
	lookup func(netip.Addr) (Member, bool) // 送り元のメッシュ IP → 今の名簿のメンバー（reach が許すものだけ）
	logf   func(string, ...any)
	now    func() time.Time

	mu   sync.Mutex
	last map[string]time.Time // メンバーの公開鍵 → 最後に出した時刻
}

func (s *certIssuer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != certReqPath {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "nmesh: POST only", http.StatusMethodNotAllowed)
		return
	}
	mem, ok := s.lookup(remoteAddr(r))
	if !ok {
		http.Error(w, "nmesh: not a member of this network", http.StatusForbidden)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, certReqMaxBody))
	if err != nil {
		http.Error(w, "nmesh: bad request", http.StatusBadRequest)
		return
	}
	pub, err := csrPublicKey(body)
	if err != nil {
		http.Error(w, "nmesh: bad CSR: "+err.Error(), http.StatusBadRequest)
		return
	}
	ro := s.roster()
	if ro == nil || ro.CA == "" {
		http.Error(w, "nmesh: no CA", http.StatusServiceUnavailable)
		return
	}
	now := s.now()
	s.mu.Lock() // 出し終わるまで持つ（同時の依頼で2つ出さない）
	defer s.mu.Unlock()
	if t, ok := s.last[mem.Pubkey]; ok && now.Sub(t) < certIssueMinGap {
		http.Error(w, "nmesh: too many requests", http.StatusTooManyRequests)
		return
	}
	certPEM, err := issueMemberCertFor(s.dir, ro, &mem, pub, now)
	if err != nil {
		s.logf(T("サーバー証明書を出せません: %v"), err)
		http.Error(w, "nmesh: cannot issue", http.StatusServiceUnavailable)
		return
	}
	s.last[mem.Pubkey] = now
	s.logf(T("サーバー証明書を出しました: %s（%s、90日）"), memberFQDN(ro, &mem), mem.IP)
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Write(certPEM)
}

// csrPublicKey は PEM（か DER）の CSR の署名を確かめ、ECDSA P-256 の公開鍵を返す。CSR の名前は使わない。
func csrPublicKey(b []byte) (*ecdsa.PublicKey, error) {
	if blk, _ := pem.Decode(b); blk != nil {
		b = blk.Bytes
	}
	csr, err := x509.ParseCertificateRequest(b)
	if err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, err
	}
	pub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, errors.New("ECDSA P-256 only")
	}
	return pub, nil
}

// startCertIssuer は、CA の鍵を持つ端末で、メッシュ IP の certReqPort で依頼を受け始める（もう受けていれば何もしない）。
func (m *Mesh) startCertIssuer() {
	if m.listenMesh == nil {
		return
	}
	if _, err := os.Stat(filepath.Join(m.st.Dir, caKeyFile)); err != nil {
		return
	}
	m.mu.Lock()
	if m.certIssuerOn {
		m.mu.Unlock()
		return
	}
	m.certIssuerOn = true
	m.mu.Unlock()
	l, err := m.listenMesh(certReqPort)
	if err != nil {
		m.logf(T("証明書の依頼を受けられません（ポート %d）: %v"), certReqPort, err)
		m.mu.Lock()
		m.certIssuerOn = false
		m.mu.Unlock()
		return
	}
	is := &certIssuer{dir: m.st.Dir, lookup: m.memberByIP, logf: m.logf, now: time.Now, last: map[string]time.Time{},
		roster: func() *Roster { m.mu.Lock(); defer m.mu.Unlock(); return m.roster }}
	hs := &http.Server{Handler: is, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second}
	m.onStop(func() { hs.Close(); l.Close() })
	go hs.Serve(l)
}

// ---- メンバー：更新が要れば頼む ----

// certRequestDial は、このネットワークのメッシュの中へ TCP でつなぐ関数（userspace は netstack、tun は OS）。packetflow は nil。
func (m *Mesh) certRequestDial() func(context.Context, netip.AddrPort) (net.Conn, error) {
	m.mu.Lock()
	dial := m.dialFn
	m.mu.Unlock()
	if dial != nil {
		return dial
	}
	if m.st.Cfg.Mode == "tun" {
		return func(ctx context.Context, ap netip.AddrPort) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", ap.String())
		}
	}
	return nil
}

// certRenewDue は、このメンバーが証明書を頼むべきか：serve があり、名簿に CA があり、CA の鍵を持たず（管理者は ensureSelfCert）、
// 証明書がないか、名前・IP が合わないか、残りが serverCertRenew より短い。
func certRenewDue(dir string, r *Roster, me *Member, serves int, now time.Time) bool {
	if r == nil || me == nil || r.CA == "" || serves == 0 {
		return false
	}
	if _, err := os.Stat(filepath.Join(dir, caKeyFile)); err == nil {
		return false
	}
	return certNeedsRenew(dir, r, me, now)
}

// certRenewLoop は、更新が要るあいだ、管理者の端末へ頼む。失敗したら待ちを倍にしていく（certReqRetryMax まで）。
func (m *Mesh) certRenewLoop(ctx context.Context) {
	wait := certReqFirstWait
	retry := certReqRetryMin
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = certReqCheckEvery
		m.mu.Lock()
		r, me := m.roster, m.me
		var mem Member
		if me != nil {
			mem = *me
		}
		m.mu.Unlock()
		if !certRenewDue(m.st.Dir, r, &mem, len(m.serveConfig()), time.Now()) {
			retry = certReqRetryMin
			continue
		}
		if err := m.requestCert(ctx, r, &mem); err != nil {
			if ctx.Err() != nil {
				return
			}
			m.logf(T("サーバー証明書を頼めません（%s 後にもう一度）: %v"), retry, err)
			wait = retry
			retry = min(retry*2, certReqRetryMax)
			continue
		}
		retry = certReqRetryMin
		m.logf(T("サーバー証明書を更新しました（%s）"), memberFQDN(r, &mem))
	}
}

// requestCert は鍵を作り、名簿の管理者（reach が許す端末）に順に頼み、受けた証明書を確かめてから書く。
func (m *Mesh) requestCert(ctx context.Context, r *Roster, me *Member) error {
	dial := m.certRequestDial()
	if dial == nil {
		return fmt.Errorf(T("%s モードでは頼めません"), m.st.Cfg.Mode)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: memberFQDN(r, me)}}, key)
	if err != nil {
		return err
	}
	csrPEM := pemBlock("CERTIFICATE REQUEST", csr)
	keyPEM, err := ecKeyPEM(key)
	if err != nil {
		return err
	}
	var errs []error
	for _, a := range r.Admins {
		m.mu.Lock()
		adm := r.member(a)
		ok := adm != nil && adm.Pubkey != me.Pubkey && m.allowsLocked(adm)
		m.mu.Unlock()
		if !ok {
			continue
		}
		ip, err := netip.ParseAddr(adm.IP)
		if err != nil {
			continue
		}
		certPEM, err := postCSR(ctx, dial, netip.AddrPortFrom(ip, certReqPort), csrPEM)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", adm.Name, err))
			continue
		}
		if err := checkIssuedCert(r, me, key, certPEM, time.Now()); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", adm.Name, err))
			continue
		}
		return writeCertPair(m.st.Dir, certPEM, keyPEM)
	}
	if len(errs) == 0 {
		return errors.New(T("頼める管理者の端末がありません"))
	}
	return errors.Join(errs...)
}

// checkIssuedCert は、受けた証明書が名簿の CA から出た、自分の名前と IP 向けの、key の公開鍵のものか確かめる。
func checkIssuedCert(r *Roster, me *Member, key *ecdsa.PrivateKey, certPEM []byte, now time.Time) error {
	leaf, err := parseCertPEM(certPEM)
	if err != nil {
		return err
	}
	if !key.PublicKey.Equal(leaf.PublicKey) {
		return errors.New(T("受けた証明書の鍵が違います"))
	}
	for _, h := range []string{memberFQDN(r, me), me.IP} {
		if err := verifyServerCert([]byte(r.CA), certPEM, h, now); err != nil {
			return err
		}
	}
	return nil
}

// postCSR は、メッシュの中の to へ CSR を送り、証明書（PEM）を受ける。
func postCSR(ctx context.Context, dial func(context.Context, netip.AddrPort) (net.Conn, error), to netip.AddrPort, csrPEM []byte) ([]byte, error) {
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dial(ctx, to)
	}}
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr, Timeout: 30 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+net.JoinHostPort(to.Addr().String(), strconv.Itoa(int(to.Port())))+certReqPath, bytes.NewReader(csrPEM))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/pkcs10")
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, certReqMaxBody))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, bytes.TrimSpace(b))
	}
	return b, nil
}
