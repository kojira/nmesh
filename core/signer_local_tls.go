package core

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// ---- この iPhone の中のNIP-46 署名の TLS（wss://127.0.0.1:4870/、DESIGN.md §19）----
//
// https のページの Safari は ws://127.0.0.1 を mixed content として止めるので、NIP-46 署名は TLS の口も開く
// （ネイティブのアプリは ws://127.0.0.1:4869 で証明書はいらない）。
// 証明書は、この iPhone の上で nmesh が作る「この iPhone だけの CA」から出す。
//   - CA：ECDSA P-256、10 年。Name Constraints（critical）で IP 127.0.0.1/32 と DNS localhost だけ。中間 CA は作れない。
//   - CA の鍵は状態ディレクトリ（App Group）の local-ca-key.pem（0600）。書き出さない。CA の証明書は local-ca.pem。
//   - サーバー証明書：IP 127.0.0.1 と DNS localhost、1 年。残りが 30 日を切ったら、待ち受けたまま出し直す。
//   - ユーザーが構成プロファイルで CA を入れ、「証明書信頼設定」でオンにすると、Safari もネイティブのアプリも
//     （iOS のシステムの信頼の設定を使うので）wss://127.0.0.1:4870 につなげる。

const (
	localCAKeyFile   = "local-ca-key.pem"   // この iPhone だけの CA の秘密鍵（書き出さない）
	localCACertFile  = "local-ca.pem"       // その証明書（構成プロファイルに入れる）
	localTLSCertFile = "local-tls-cert.pem" // NIP-46 署名のサーバー証明書
	localTLSKeyFile  = "local-tls-key.pem"  // その秘密鍵

	localCAName          = "nmesh signer CA (this iPhone)" // 前の版は日本語の名前で作った（作り直さない）
	localCertValidity    = 365 * 24 * time.Hour
	localCertRenewBefore = 30 * 24 * time.Hour
)

var localLoopback = net.IPv4(127, 0, 0, 1).To4()

// newLocalCA は、この iPhone だけの CA を作る（127.0.0.1/32 と localhost だけに証明書を出せる）。
func newLocalCA(now time.Time) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:                randSerial(),
		Subject:                     pkix.Name{CommonName: localCAName, Organization: []string{"nmesh"}},
		NotBefore:                   now.Add(-time.Hour),
		NotAfter:                    now.Add(caValidity),
		IsCA:                        true,
		BasicConstraintsValid:       true,
		MaxPathLen:                  0,
		MaxPathLenZero:              true,
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         []string{"localhost"},
		PermittedIPRanges:           []*net.IPNet{{IP: localLoopback, Mask: net.CIDRMask(32, 32)}},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	kp, err := ecKeyPEM(key)
	if err != nil {
		return nil, nil, err
	}
	return pemBlock("CERTIFICATE", der), kp, nil
}

// issueLocalCert は、CA で 127.0.0.1 と localhost のサーバー証明書（1 年）を出す。
func issueLocalCert(ca *x509.Certificate, caKey *ecdsa.PrivateKey, now time.Time) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          randSerial(),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(localCertValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{localLoopback},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return nil, nil, err
	}
	kp, err := ecKeyPEM(key)
	if err != nil {
		return nil, nil, err
	}
	return pemBlock("CERTIFICATE", der), kp, nil
}

// writeFileAtomic は p に b を mode で書く（.tmp に書いてから置き換える）。
func writeFileAtomic(p string, b []byte, mode os.FileMode) error {
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// ensureLocalCA は、この iPhone だけの CA を読む。なければ作る（アプリと拡張が同時に呼んでも 1 つだけ）。
func ensureLocalCA(dir string, now time.Time) (*x509.Certificate, *ecdsa.PrivateKey, []byte, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, nil, nil, err
	}
	var caPEM, keyPEM []byte
	err := withFileLock(dir, func() error {
		var err error
		caPEM, err = os.ReadFile(filepath.Join(dir, localCACertFile))
		if err == nil {
			keyPEM, err = os.ReadFile(filepath.Join(dir, localCAKeyFile))
			return err
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if caPEM, keyPEM, err = newLocalCA(now); err != nil {
			return err
		}
		if err := writeFileAtomic(filepath.Join(dir, localCAKeyFile), keyPEM, 0600); err != nil {
			return err
		}
		return writeFileAtomic(filepath.Join(dir, localCACertFile), caPEM, 0644)
	})
	if err != nil {
		return nil, nil, nil, err
	}
	ca, err := parseCertPEM(caPEM)
	if err != nil {
		return nil, nil, nil, err
	}
	key, err := parseECKeyPEM(keyPEM)
	if err != nil {
		return nil, nil, nil, err
	}
	return ca, key, caPEM, nil
}

// localCertUsable は、certPEM が CA の 127.0.0.1 向けの証明書で、now から 30 日より先まで使えるか。
func localCertUsable(caPEM, certPEM []byte, now time.Time) bool {
	return verifyServerCert(caPEM, certPEM, "127.0.0.1", now.Add(localCertRenewBefore)) == nil
}

// ensureLocalCert は、NIP-46 署名のサーバー証明書を返す。なければ、CA が違えば、または残りが 30 日を切っていれば出し直す。
func ensureLocalCert(dir string, now time.Time) (*tls.Certificate, error) {
	ca, caKey, caPEM, err := ensureLocalCA(dir, now)
	if err != nil {
		return nil, err
	}
	cp, kp := filepath.Join(dir, localTLSCertFile), filepath.Join(dir, localTLSKeyFile)
	var certPEM, keyPEM []byte
	err = withFileLock(dir, func() error {
		certPEM, _ = os.ReadFile(cp)
		keyPEM, _ = os.ReadFile(kp)
		if certPEM != nil && keyPEM != nil && localCertUsable(caPEM, certPEM, now) {
			return nil
		}
		var err error
		if certPEM, keyPEM, err = issueLocalCert(ca, caKey, now); err != nil {
			return err
		}
		if err := writeFileAtomic(kp, keyPEM, 0600); err != nil {
			return err
		}
		return writeFileAtomic(cp, certPEM, 0644)
	})
	if err != nil {
		return nil, err
	}
	c, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// localCertSource は、待ち受けの TLS にサーバー証明書を渡す。期限が近づいたら出し直す（待ち受けは止めない）。
type localCertSource struct {
	dir string
	now func() time.Time

	mu   sync.Mutex
	cert *tls.Certificate
}

func (s *localCertSource) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if s.cert != nil && s.cert.Leaf != nil && now.Add(localCertRenewBefore).Before(s.cert.Leaf.NotAfter) {
		return s.cert, nil
	}
	c, err := ensureLocalCert(s.dir, now)
	if err != nil {
		return nil, err
	}
	s.cert = c
	return c, nil
}

// LocalCAPEM は、この iPhone だけの CA の証明書（PEM）。なければ作る。
func LocalCAPEM(dir string) ([]byte, error) {
	_, _, caPEM, err := ensureLocalCA(dir, time.Now())
	return caPEM, err
}

// DescribeLocalCA は、この iPhone だけの CA の要約（案内の画面に出す。なければ作る）。
func DescribeLocalCA(dir string) (*CAInfo, error) {
	caPEM, err := LocalCAPEM(dir)
	if err != nil {
		return nil, err
	}
	return DescribeCA(caPEM, nil)
}

// LocalCAMobileConfig は、この iPhone だけの CA を入れる構成プロファイル。
func LocalCAMobileConfig(dir string) ([]byte, error) {
	caPEM, err := LocalCAPEM(dir)
	if err != nil {
		return nil, err
	}
	return mobileConfig(caPEM, "nmesh.local-signer",
		"Made by nmesh on this iPhone for its Nostr signer. Only valid for 127.0.0.1 and localhost.")
}
