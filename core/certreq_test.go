package core

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

// certIssuerFixture は、CA のある管理者の状態ディレクトリと、メンバー linux1 を足した名簿で certIssuer を作る。
func certIssuerFixture(t *testing.T) (*certIssuer, *Roster, *Member, *time.Time) {
	t.Helper()
	dir, _ := adminDir(t)
	if _, err := CAInit(dir); err != nil {
		t.Fatal(err)
	}
	pub, _ := nostr.GetPublicKey(nostr.GeneratePrivateKey())
	if _, err := AdminAdd(dir, pub, "linux1", nil); err != nil {
		t.Fatal(err)
	}
	r, err := loadAdminRoster(dir)
	if err != nil {
		t.Fatal(err)
	}
	mem := r.byName("linux1")
	now := time.Now()
	is := &certIssuer{dir: dir, roster: func() *Roster { return r }, logf: t.Logf, now: func() time.Time { return now }, last: map[string]time.Time{},
		lookup: func(ip netip.Addr) (Member, bool) {
			for _, m := range r.Members {
				if m.IP == ip.String() {
					return m, true
				}
			}
			return Member{}, false
		}}
	return is, r, mem, &now
}

func testCSR(t *testing.T, cn string, dns ...string) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}, DNSNames: dns}, key)
	if err != nil {
		t.Fatal(err)
	}
	return key, pemBlock("CERTIFICATE REQUEST", der)
}

func postIssuer(is *certIssuer, from string, body []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, certReqPath, bytes.NewReader(body))
	req.RemoteAddr = from + ":40000"
	w := httptest.NewRecorder()
	is.ServeHTTP(w, req)
	return w
}

// TestCertIssuerAuthzBySourceIP：送り元のメッシュ IP のメンバーにだけ、その名前と IP の証明書を出す。CSR の名前は見ない。
func TestCertIssuerAuthzBySourceIP(t *testing.T) {
	is, r, mem, now := certIssuerFixture(t)
	key, csr := testCSR(t, "mac.home.mesh", "mac.home.mesh", "evil.example.com")
	if w := postIssuer(is, "10.99.0.5", csr); w.Code != http.StatusForbidden {
		t.Fatal("名簿にない IP に答えた", w.Code)
	}
	w := postIssuer(is, mem.IP, csr)
	if w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body.String())
	}
	if err := checkIssuedCert(r, mem, key, w.Body.Bytes(), *now); err != nil {
		t.Fatal(err)
	}
	leaf, _ := parseCertPEM(w.Body.Bytes())
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "linux1.home.mesh" || leaf.Subject.CommonName != "linux1.home.mesh" {
		t.Fatal("CSR の名前を使った", leaf.DNSNames, leaf.Subject.CommonName)
	}
	if err := verifyServerCert([]byte(r.CA), w.Body.Bytes(), "mac.home.mesh", *now); err == nil {
		t.Fatal("ほかの端末の名前で通った")
	}
	// 自分の名前を求めた CSR でも、ほかの IP から来たら出さない（送り元で決める）
	if w := postIssuer(is, "10.99.0.6", csr); w.Code != http.StatusForbidden {
		t.Fatal(w.Code)
	}
	// 同じメンバーへは10分に1回まで
	if w := postIssuer(is, mem.IP, csr); w.Code != http.StatusTooManyRequests {
		t.Fatal("続けて出した", w.Code)
	}
	*now = now.Add(certIssueMinGap + time.Second)
	if w := postIssuer(is, mem.IP, csr); w.Code != http.StatusOK {
		t.Fatal("10分後に出さない", w.Code)
	}
	// 署名の合わない CSR は断る
	bad := bytes.Replace(csr, []byte("A"), []byte("B"), 1)
	*now = now.Add(certIssueMinGap + time.Second)
	if w := postIssuer(is, mem.IP, bad); w.Code != http.StatusBadRequest {
		t.Fatal("壊れた CSR", w.Code)
	}
	if w := postIssuer(is, mem.IP, []byte("x")); w.Code != http.StatusBadRequest {
		t.Fatal("CSR でない", w.Code)
	}
}

// TestCheckIssuedCertWrongName：受けた証明書が自分の名前・鍵でなければ使わない。
func TestCheckIssuedCertWrongName(t *testing.T) {
	is, r, mem, now := certIssuerFixture(t)
	key, csr := testCSR(t, "x")
	w := postIssuer(is, mem.IP, csr)
	if w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	other := r.byName("mac")
	if err := checkIssuedCert(r, other, key, w.Body.Bytes(), *now); err == nil {
		t.Fatal("ほかの端末の証明書を受け入れた")
	}
	key2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err := checkIssuedCert(r, mem, key2, w.Body.Bytes(), *now); err == nil {
		t.Fatal("鍵の違う証明書を受け入れた")
	}
}

// TestCertRenewDue：serve があり、CA の鍵を持たず、証明書がないか残り30日未満のときだけ頼む。
func TestCertRenewDue(t *testing.T) {
	is, r, mem, now := certIssuerFixture(t)
	dir := t.TempDir()
	if !certRenewDue(dir, r, mem, 1, *now) {
		t.Fatal("証明書がないのに頼まない")
	}
	if certRenewDue(dir, r, mem, 0, *now) {
		t.Fatal("serve がないのに頼んだ")
	}
	if certRenewDue(is.dir, r, r.byName("mac"), 1, *now) {
		t.Fatal("CA の鍵を持つ端末が頼んだ")
	}
	noCA := *r
	noCA.CA = ""
	if certRenewDue(dir, &noCA, mem, 1, *now) {
		t.Fatal("名簿に CA がないのに頼んだ")
	}
	c, k, err := issueMemberCert(is.dir, r, mem, *now)
	if err != nil {
		t.Fatal(err)
	}
	writeCertPair(dir, c, k)
	if certRenewDue(dir, r, mem, 1, now.Add(59*24*time.Hour)) {
		t.Fatal("残り31日で頼んだ")
	}
	if !certRenewDue(dir, r, mem, 1, now.Add(61*24*time.Hour)) {
		t.Fatal("残り29日で頼まない")
	}
	moved := *mem
	moved.IP = "10.77.0.99"
	if !certRenewDue(dir, r, &moved, 1, *now) {
		t.Fatal("IP が変わっても頼まない")
	}
	os.Remove(filepath.Join(dir, tlsKeyFile))
	if !certRenewDue(dir, r, mem, 1, *now) {
		t.Fatal("鍵がないのに頼まない")
	}
}

// TestCertRenewUserspaceE2E：serve のあるメンバー（証明書なし）が、メッシュの中で管理者の端末に頼んで証明書を受け、serve がそれで答える。
func TestCertRenewUserspaceE2E(t *testing.T) {
	first, every := certReqFirstWait, certReqCheckEvery
	certReqFirstWait, certReqCheckEvery = 500*time.Millisecond, 500*time.Millisecond
	t.Cleanup(func() { certReqFirstWait, certReqCheckEvery = first, every })

	adminTop, memberTop := t.TempDir(), t.TempDir()
	Init(adminTop)
	id := makeNetwork(t, adminTop, "boss", memberTop, "worker", "netc", "10.85.0.0/16", "c.mesh")
	memberNet := NetDir(memberTop, id)
	os.Remove(filepath.Join(memberNet, tlsCertFile))
	os.Remove(filepath.Join(memberNet, tlsKeyFile))
	back := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	defer back.Close()
	if err := ServeAdd(memberNet, ":443", back.URL); err != nil {
		t.Fatal(err)
	}
	admin := startE2ENode(t, "boss", adminTop, false)
	member := startE2ENode(t, "worker", memberTop, false)
	connect(t, id, admin, member)
	pingUntil(t, member, "boss.c.mesh", 20*time.Second)

	deadline := time.Now().Add(60 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(memberNet, tlsCertFile)); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("証明書を受けていない")
		}
		time.Sleep(200 * time.Millisecond)
	}
	if fi, _ := os.Stat(filepath.Join(memberNet, tlsKeyFile)); fi == nil || fi.Mode().Perm() != 0600 {
		t.Fatal("鍵の権限")
	}
	caPEM, _, _ := RosterCA(memberNet)
	body, _ := getUntilBody(t, socksClient(admin, caPEM), "https://worker.c.mesh/", 60*time.Second)
	if body != "ok" {
		t.Fatal(body)
	}
}
