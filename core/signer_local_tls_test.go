package core

import (
	"bytes"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// この iPhone だけの CA：Name Constraints（critical）は IP 127.0.0.1/32 と DNS localhost だけ。10 年。鍵は 0600。
// 2 回目は同じ CA を読む。
func TestLocalCAConstraints(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	ca, _, caPEM, err := ensureLocalCA(dir, now)
	if err != nil {
		t.Fatal(err)
	}
	if !ca.IsCA || !ca.MaxPathLenZero || ca.Subject.CommonName != localCAName {
		t.Fatalf("%+v", ca.Subject)
	}
	if !ca.PermittedDNSDomainsCritical || len(ca.PermittedDNSDomains) != 1 || ca.PermittedDNSDomains[0] != "localhost" {
		t.Fatal(ca.PermittedDNSDomains)
	}
	if len(ca.PermittedIPRanges) != 1 || ca.PermittedIPRanges[0].String() != "127.0.0.1/32" {
		t.Fatal(ca.PermittedIPRanges)
	}
	if ca.NotAfter.Sub(now) < 9*365*24*time.Hour {
		t.Fatal("CA の期限が短い", ca.NotAfter)
	}
	if st, err := os.Stat(filepath.Join(dir, localCAKeyFile)); err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("CA の鍵が 0600 でない", err)
	}
	_, _, again, err := ensureLocalCA(dir, now)
	if err != nil || !bytes.Equal(again, caPEM) {
		t.Fatal("CA を作り直した", err)
	}
	// CA の鍵で 127.0.0.1/localhost の外の証明書を出しても、検証で落ちる
	key, _ := parseECKeyPEM(mustRead(t, filepath.Join(dir, localCAKeyFile)))
	for _, c := range []struct{ name, ip string }{{"example.com", ""}, {"localhost.example.com", ""}, {"localhost", "10.77.0.2"}} {
		var ip net.IP
		if c.ip != "" {
			ip = net.ParseIP(c.ip)
		}
		tmpl := &x509.Certificate{SerialNumber: randSerial(), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{c.name}}
		if ip != nil {
			tmpl.IPAddresses = []net.IP{ip}
		}
		der, err := x509.CreateCertificate(nil, tmpl, ca, &key.PublicKey, key)
		if err != nil {
			continue
		}
		host := c.name
		if c.ip != "" {
			host = c.ip
		}
		if verifyServerCert(caPEM, pemBlock("CERTIFICATE", der), host, now) == nil {
			t.Fatal("制限の外の証明書が通った", c)
		}
	}
}

// サーバー証明書：SAN は IP 127.0.0.1 と DNS localhost だけ、1 年。30 日を切ったら出し直す。CA は変わらない。
func TestLocalCertSANsAndRenew(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	c, err := ensureLocalCert(dir, now)
	if err != nil {
		t.Fatal(err)
	}
	leaf := c.Leaf
	if len(leaf.IPAddresses) != 1 || !leaf.IPAddresses[0].Equal(net.IPv4(127, 0, 0, 1)) || strings.Join(leaf.DNSNames, ",") != "localhost" {
		t.Fatal(leaf.IPAddresses, leaf.DNSNames)
	}
	if d := leaf.NotAfter.Sub(now); d < 364*24*time.Hour || d > 366*24*time.Hour {
		t.Fatal("期限が 1 年でない", leaf.NotAfter)
	}
	caPEM, _ := LocalCAPEM(dir)
	certPEM := mustRead(t, filepath.Join(dir, localTLSCertFile))
	for _, h := range []string{"127.0.0.1", "localhost"} {
		if err := verifyServerCert(caPEM, certPEM, h, now); err != nil {
			t.Fatal(h, err)
		}
	}
	if st, _ := os.Stat(filepath.Join(dir, localTLSKeyFile)); st.Mode().Perm() != 0600 {
		t.Fatal("鍵が 0600 でない")
	}
	// まだ早いときは同じものを使う
	same, _ := ensureLocalCert(dir, now.Add(300*24*time.Hour))
	if same.Leaf.SerialNumber.Cmp(leaf.SerialNumber) != 0 {
		t.Fatal("早すぎる出し直し")
	}
	// 残りが 30 日を切ったら出し直す（CA は同じ）
	later := now.Add(340 * 24 * time.Hour)
	renewed, err := ensureLocalCert(dir, later)
	if err != nil || renewed.Leaf.SerialNumber.Cmp(leaf.SerialNumber) == 0 || renewed.Leaf.NotAfter.Sub(later) < 364*24*time.Hour {
		t.Fatal("出し直さなかった", err)
	}
	if again, _ := LocalCAPEM(dir); !bytes.Equal(again, caPEM) {
		t.Fatal("CA が変わった")
	}
	// 待ち受けの証明書の渡し役も、時計が進めば出し直す
	clock := now
	src := &localCertSource{dir: dir, now: func() time.Time { return clock }}
	a, _ := src.get(nil)
	clock = now.Add(2 * 365 * 24 * time.Hour)
	b, err := src.get(nil)
	if err != nil || a == b || !b.Leaf.NotAfter.After(clock.Add(300*24*time.Hour)) {
		t.Fatal("渡し役が出し直さなかった", err)
	}
}

// 構成プロファイルは、この iPhone だけの CA を root として入れる（ネットワークの CA とは別の識別子）。
func TestLocalCAMobileConfig(t *testing.T) {
	dir := t.TempDir()
	b, err := LocalCAMobileConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{"com.apple.security.root", "<string>nmesh.local-signer</string>", localCAName, "127.0.0.1 and localhost"} {
		if !strings.Contains(s, want) {
			t.Fatal("ない:", want)
		}
	}
	info, err := DescribeLocalCA(dir)
	if err != nil || info.Name != localCAName || len(info.IPRanges) != 1 || info.IPRanges[0] != "127.0.0.1/32" || info.DNS[0] != "localhost" || info.AdminDevice != "" {
		t.Fatalf("%+v %v", info, err)
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
