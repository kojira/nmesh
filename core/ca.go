package core

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

// メッシュの認証局（DESIGN §9.1、§18）。
// CA の鍵は管理者の状態ディレクトリだけに置き（ca-key.pem、0600）、CA の証明書（公開してよい部分）は名簿の `ca` に載せる。
// CA は Name Constraints で、名簿のドメインと CIDR の中だけに証明書を出せる。

const (
	caKeyFile   = "ca-key.pem"   // CA の秘密鍵（管理者だけ）
	caCertFile  = "ca.pem"       // CA の証明書（名簿の ca と同じ）
	tlsCertFile = "tls-cert.pem" // この端末のサーバー証明書（nmesh serve が使う）
	tlsKeyFile  = "tls-key.pem"  // その秘密鍵

	caValidity         = 10 * 365 * 24 * time.Hour
	serverCertValidity = 90 * 24 * time.Hour
	serverCertRenew    = 30 * 24 * time.Hour // 残りがこれより短ければ出し直す
)

func randSerial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	return n.Add(n, big.NewInt(1))
}

func pemBlock(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

func ecKeyPEM(k *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return nil, err
	}
	return pemBlock("EC PRIVATE KEY", der), nil
}

// parseCertPEM は PEM の最初の CERTIFICATE を読む。
func parseCertPEM(b []byte) (*x509.Certificate, error) {
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			return nil, errors.New(T("PEM の証明書がありません"))
		}
		if blk.Type == "CERTIFICATE" {
			return x509.ParseCertificate(blk.Bytes)
		}
	}
}

func parseECKeyPEM(b []byte) (*ecdsa.PrivateKey, error) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New(T("PEM の鍵がありません"))
	}
	if k, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New(T("ECDSA の鍵ではありません"))
	}
	return ek, nil
}

// caAdminDevicePrefix は、CA を作った管理者の端末の名前を CA の証明書の OU に書くときの前置き。
const caAdminDevicePrefix = "admin-device="

// caCommonName は新しい CA の名前（CN）。構成プロファイルの名前と、iPhone の「証明書信頼設定」に出る名前も同じ。
// 例：nmesh home CA (home.mesh)。ネットワーク名がなければ nmesh CA (home.mesh)。
func caCommonName(r *Roster) string {
	if n := strings.TrimSpace(r.Name); n != "" {
		return "nmesh " + n + " CA (" + r.Domain + ")"
	}
	return "nmesh CA (" + r.Domain + ")"
}

// newCA は名簿のネットワーク用の CA を、管理者の端末 adminDevice の上で作る。ECDSA P-256、自己署名、10年。
// Name Constraints（critical）で、DNS 名は r.Domain の中、IP は r.CIDR の中だけに限る。中間 CA は作れない（MaxPathLen 0）。
// 作った端末の名前は OU に "admin-device=<名前>" で残す（iPhone の案内に出す）。
func newCA(r *Roster, adminDevice string, now time.Time) (certPEM, keyPEM []byte, err error) {
	if r.Domain == "" {
		return nil, nil, errors.New(T("名簿にドメインがありません"))
	}
	pfx, err := netip.ParsePrefix(r.CIDR)
	if err != nil {
		return nil, nil, fmt.Errorf(T("cidr が不正: %w"), err)
	}
	pfx = pfx.Masked()
	ipnet := &net.IPNet{IP: pfx.Addr().AsSlice(), Mask: net.CIDRMask(pfx.Bits(), pfx.Addr().BitLen())}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	ou := []string{r.Domain}
	if adminDevice != "" {
		ou = append(ou, caAdminDevicePrefix+adminDevice)
	}
	tmpl := &x509.Certificate{
		SerialNumber:                randSerial(),
		Subject:                     pkix.Name{CommonName: caCommonName(r), Organization: []string{"nmesh"}, OrganizationalUnit: ou},
		NotBefore:                   now.Add(-time.Hour),
		NotAfter:                    now.Add(caValidity),
		IsCA:                        true,
		BasicConstraintsValid:       true,
		MaxPathLen:                  0,
		MaxPathLenZero:              true,
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         []string{strings.ToLower(r.Domain)},
		PermittedIPRanges:           []*net.IPNet{ipnet},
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

// issueServerCert は CA で、dnsName と ip を SAN に入れたサーバー証明書（ECDSA P-256、validity の間）を出す。
// 名前が CA の制限の外なら、出したあとの検査（verifyServerCert）で失敗する。
func issueServerCert(caCert *x509.Certificate, caKey *ecdsa.PrivateKey, dnsName string, ip netip.Addr, now time.Time, validity time.Duration) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	certPEM, err = signServerCert(caCert, caKey, &key.PublicKey, dnsName, ip, now, validity)
	if err != nil {
		return nil, nil, err
	}
	kp, err := ecKeyPEM(key)
	if err != nil {
		return nil, nil, err
	}
	return certPEM, kp, nil
}

// signServerCert は CA で、公開鍵 pub に dnsName と ip を SAN に入れたサーバー証明書を出す（鍵は持ち主の端末が作る）。
func signServerCert(caCert *x509.Certificate, caKey *ecdsa.PrivateKey, pub *ecdsa.PublicKey, dnsName string, ip netip.Addr, now time.Time, validity time.Duration) ([]byte, error) {
	tmpl := &x509.Certificate{
		SerialNumber:          randSerial(),
		Subject:               pkix.Name{CommonName: dnsName},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(validity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{strings.ToLower(dnsName)},
	}
	if ip.IsValid() {
		tmpl.IPAddresses = []net.IP{ip.AsSlice()}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, pub, caKey)
	if err != nil {
		return nil, err
	}
	return pemBlock("CERTIFICATE", der), nil
}

// verifyServerCert は certPEM が caPEM の CA から出た、host（名前か IP）向けの、now の時点で有効なサーバー証明書か確かめる。
// 名簿の ca を持つ端末なら、どこでも使える。
func verifyServerCert(caPEM, certPEM []byte, host string, now time.Time) error {
	ca, err := parseCertPEM(caPEM)
	if err != nil {
		return fmt.Errorf("CA: %w", err)
	}
	leaf, err := parseCertPEM(certPEM)
	if err != nil {
		return fmt.Errorf(T("証明書: %w"), err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	_, err = leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: host, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	return err
}

func loadCA(dir string) (*x509.Certificate, *ecdsa.PrivateKey, []byte, error) {
	cb, err := os.ReadFile(filepath.Join(dir, caCertFile))
	if err != nil {
		return nil, nil, nil, err
	}
	kb, err := os.ReadFile(filepath.Join(dir, caKeyFile))
	if err != nil {
		return nil, nil, nil, err
	}
	c, err := parseCertPEM(cb)
	if err != nil {
		return nil, nil, nil, err
	}
	k, err := parseECKeyPEM(kb)
	if err != nil {
		return nil, nil, nil, err
	}
	if !k.PublicKey.Equal(c.PublicKey) {
		return nil, nil, nil, errors.New(T("CA の鍵と証明書が合いません"))
	}
	return c, k, cb, nil
}

func memberFQDN(r *Roster, mem *Member) string {
	return strings.ToLower(mem.Name + "." + r.Domain)
}

// issueMemberCert は名簿のメンバー mem のサーバー証明書を、dir の CA で出し、検査してから返す。
func issueMemberCert(dir string, r *Roster, mem *Member, now time.Time) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	if certPEM, err = issueMemberCertFor(dir, r, mem, &key.PublicKey, now); err != nil {
		return nil, nil, err
	}
	if keyPEM, err = ecKeyPEM(key); err != nil {
		return nil, nil, err
	}
	return certPEM, keyPEM, nil
}

// issueMemberCertFor は、メンバー mem が作った鍵の公開鍵 pub に、mem の名前と IP のサーバー証明書を dir の CA で出し、検査してから返す。
func issueMemberCertFor(dir string, r *Roster, mem *Member, pub *ecdsa.PublicKey, now time.Time) ([]byte, error) {
	ca, key, caPEM, err := loadCA(dir)
	if err != nil {
		return nil, fmt.Errorf(T("CA がありません（nmesh ca init を先に）: %w"), err)
	}
	if strings.TrimSpace(r.CA) != strings.TrimSpace(string(caPEM)) {
		return nil, errors.New(T("名簿の ca と、この端末の CA が違います"))
	}
	ip, err := netip.ParseAddr(mem.IP)
	if err != nil {
		return nil, err
	}
	fqdn := memberFQDN(r, mem)
	certPEM, err := signServerCert(ca, key, pub, fqdn, ip, now, serverCertValidity)
	if err != nil {
		return nil, err
	}
	for _, h := range []string{fqdn, ip.String()} {
		if err := verifyServerCert(caPEM, certPEM, h, now); err != nil {
			return nil, fmt.Errorf(T("出した証明書を確かめられません（%s）: %w"), h, err)
		}
	}
	return certPEM, nil
}

// certNeedsRenew は dir の tls-cert.pem が、名簿の CA から出た mem 向け（名前と IP）で、残りが serverCertRenew 以上あるか見る。
func certNeedsRenew(dir string, r *Roster, mem *Member, now time.Time) bool {
	b, err := os.ReadFile(filepath.Join(dir, tlsCertFile))
	if err != nil {
		return true
	}
	if _, err := os.Stat(filepath.Join(dir, tlsKeyFile)); err != nil {
		return true
	}
	later := now.Add(serverCertRenew)
	for _, h := range []string{memberFQDN(r, mem), mem.IP} {
		if verifyServerCert([]byte(r.CA), b, h, later) != nil {
			return true
		}
	}
	return false
}

// ensureSelfCert は、CA の鍵を持つ管理者の端末で、自分のサーバー証明書を出す（なければ・名前や IP が変わった・残り30日未満のとき）。
// CA の鍵がない端末や、名簿に ca がないときは何もしない（false, nil）。
func ensureSelfCert(dir string, r *Roster, me *Member, now time.Time) (bool, error) {
	if r == nil || me == nil || r.CA == "" {
		return false, nil
	}
	if _, err := os.Stat(filepath.Join(dir, caKeyFile)); err != nil {
		return false, nil
	}
	if !certNeedsRenew(dir, r, me, now) {
		return false, nil
	}
	c, k, err := issueMemberCert(dir, r, me, now)
	if err != nil {
		return false, err
	}
	return true, writeCertPair(dir, c, k)
}

// writeCertPair は tls-cert.pem（0644）と tls-key.pem（0600）を書く。鍵を先に書き、証明書を最後に入れ替える。
func writeCertPair(dir string, certPEM, keyPEM []byte) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	for _, f := range []struct {
		name string
		b    []byte
		mode os.FileMode
	}{{tlsKeyFile, keyPEM, 0600}, {tlsCertFile, certPEM, 0644}} {
		p := filepath.Join(dir, f.name)
		tmp := p + ".tmp"
		if err := os.WriteFile(tmp, f.b, f.mode); err != nil {
			return err
		}
		if err := os.Rename(tmp, p); err != nil {
			return err
		}
	}
	return nil
}

// ---- 管理者の操作 ----

// CAInit は管理者の端末で CA を作り、名簿の ca に載せて署名し直す（ネットワーク鍵の世代は変えない）。
func CAInit(dir string) (*AdminResult, error) {
	dir, err := netDir(dir)
	if err != nil {
		return nil, err
	}
	st, err := loadState(dir)
	if err != nil {
		return nil, err
	}
	r, err := loadAdminRoster(dir)
	if err != nil {
		return nil, err
	}
	if r.CA != "" {
		return nil, errors.New(T("名簿には既に CA があります"))
	}
	if _, err := os.Stat(filepath.Join(dir, caKeyFile)); err == nil {
		return nil, fmt.Errorf(T("%s が既にあります"), filepath.Join(dir, caKeyFile))
	}
	device := ""
	if me := r.member(st.Pub); me != nil {
		device = me.Name
	}
	certPEM, keyPEM, err := newCA(r, device, time.Now())
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, caKeyFile), keyPEM, 0600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, caCertFile), certPEM, 0644); err != nil {
		return nil, err
	}
	r.CA = string(certPEM)
	r.CAHolder = st.Pub
	return adminPublish(st, r)
}

// AdminCert は管理者の端末で、メンバー name のサーバー証明書と鍵を outDir に書く（tls-cert.pem、tls-key.pem）。
// そのメンバーの状態ディレクトリへ、安全な方法で手で写す（ふだんは、serve のあるメンバーが自分で頼んで更新する。certreq.go）。
func AdminCert(dir, name, outDir string) (string, error) {
	dir, err := netDir(dir)
	if err != nil {
		return "", err
	}
	if _, err := loadState(dir); err != nil {
		return "", err
	}
	r, err := loadAdminRoster(dir)
	if err != nil {
		return "", err
	}
	if r.CA == "" {
		return "", errors.New(T("名簿に CA がありません（nmesh ca init を先に）"))
	}
	mem := r.byName(name)
	if mem == nil {
		return "", fmt.Errorf(T("見つかりません: %s"), name)
	}
	if _, err := os.Stat(filepath.Join(dir, caKeyFile)); err != nil {
		if h := r.member(r.caHolder()); h != nil {
			return "", fmt.Errorf(T("CA の鍵はこの端末にありません。%s で実行してください"), h.Name)
		}
	}
	c, k, err := issueMemberCert(dir, r, mem, time.Now())
	if err != nil {
		return "", err
	}
	if err := writeCertPair(outDir, c, k); err != nil {
		return "", err
	}
	return memberFQDN(r, mem), nil
}

// RosterCA は、手元の検査済みの名簿にある CA の証明書（PEM）と名簿を返す。どの端末でも使える。
func RosterCA(dir string) ([]byte, *Roster, error) {
	dir, err := netDir(dir)
	if err != nil {
		return nil, nil, err
	}
	st, err := loadState(dir)
	if err != nil {
		return nil, nil, err
	}
	var ev nostr.Event
	if err := loadJSON(filepath.Join(dir, "roster-event.json"), &ev); err != nil {
		return nil, nil, fmt.Errorf(T("名簿がありません: %w"), err)
	}
	r, err := acceptRoster(&ev, st.Cfg.Network, st.Cfg.Admins, nil, time.Now())
	if err != nil {
		return nil, nil, err
	}
	if r.CA == "" {
		return nil, r, errors.New(T("このネットワークには証明書がありません"))
	}
	return []byte(r.CA), r, nil
}

// CAInfo は CA の証明書の要約。nmesh ca show と、iPhone の案内の画面（mobile.CAInfo）が同じものを出す。
type CAInfo struct {
	Name             string   `json:"name"`                   // CN。構成プロファイルの名前も同じ
	FingerprintShort string   `json:"fingerprint_short"`      // SHA-256 の先頭16バイト（4桁×8組）。管理者の端末の画面と見比べる
	Fingerprint      string   `json:"fingerprint"`            // SHA-256 の全部（4桁×16組）
	Created          int64    `json:"created"`                // Unix 秒
	Expires          int64    `json:"expires"`                // Unix 秒
	DNS              []string `json:"dns"`                    // Name Constraints の DNS 名（この中だけ）
	IPRanges         []string `json:"ip_ranges"`              // Name Constraints の IP の範囲（この中だけ）
	AdminDevice      string   `json:"admin_device,omitempty"` // CA を作った管理者の端末の名前
	DER              []byte   `json:"der"`                    // CA の証明書（iPhone が信頼されているか確かめる）
}

// caFingerprint は DER の SHA-256 を、大文字の16進で4桁ずつ空白で区切る（全部と、先頭16バイト）。
func caFingerprint(der []byte) (full, short string) {
	sum := sha256.Sum256(der)
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	var groups []string
	for i := 0; i < len(h); i += 4 {
		groups = append(groups, h[i:i+4])
	}
	return strings.Join(groups, " "), strings.Join(groups[:8], " ")
}

// DescribeCA は caPEM の CA の要約を作る。作った端末の名前は証明書の OU から読む。
// OU にない CA（名前を残す前に作ったもの）は、名簿 r の CA の鍵を持つ端末の名前にする（§24）。
func DescribeCA(caPEM []byte, r *Roster) (*CAInfo, error) {
	c, err := parseCertPEM(caPEM)
	if err != nil {
		return nil, err
	}
	full, short := caFingerprint(c.Raw)
	info := &CAInfo{Name: c.Subject.CommonName, Fingerprint: full, FingerprintShort: short, DER: c.Raw,
		Created: c.NotBefore.Add(time.Hour).Unix(), Expires: c.NotAfter.Unix(), DNS: c.PermittedDNSDomains}
	for _, n := range c.PermittedIPRanges {
		info.IPRanges = append(info.IPRanges, n.String())
	}
	for _, ou := range c.Subject.OrganizationalUnit {
		if d, ok := strings.CutPrefix(ou, caAdminDevicePrefix); ok {
			info.AdminDevice = d
		}
	}
	if info.AdminDevice == "" && r != nil {
		if m := r.member(r.caHolder()); m != nil {
			info.AdminDevice = m.Name
		}
	}
	return info, nil
}

// CADescribe は CA の証明書の要約（nmesh ca show）。指紋の先頭は iPhone の案内の画面と同じ形。
func CADescribe(caPEM []byte, r *Roster) (string, error) {
	c, err := parseCertPEM(caPEM)
	if err != nil {
		return "", err
	}
	info, err := DescribeCA(caPEM, r)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Name:        %s\n", info.Name)
	fmt.Fprintf(&b, T("Fingerprint: %s   （iPhone の画面の指紋と同じか見比べる）\n"), info.FingerprintShort)
	fmt.Fprintf(&b, "SHA-256:     %s\n", info.Fingerprint)
	if info.AdminDevice != "" {
		fmt.Fprintf(&b, "Created:     %s on %s\n", time.Unix(info.Created, 0).Format("2006-01-02"), info.AdminDevice)
	} else {
		fmt.Fprintf(&b, "Created:     %s\n", time.Unix(info.Created, 0).Format("2006-01-02"))
	}
	fmt.Fprintf(&b, "Subject:     %s\n", c.Subject.String())
	fmt.Fprintf(&b, T("Valid:       %s 〜 %s\n"), c.NotBefore.UTC().Format(time.RFC3339), c.NotAfter.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "Permitted:   DNS %s / IP %s\n", strings.Join(info.DNS, ","), strings.Join(info.IPRanges, ","))
	return b.String(), nil
}

// ---- iOS の構成プロファイル ----

// uuidFrom は seed から決まった UUID（v4 の形）を作る。同じ CA なら同じプロファイルになる。
func uuidFrom(seed string) string {
	h := sha256.Sum256([]byte(seed))
	h[6] = (h[6] & 0x0f) | 0x40
	h[8] = (h[8] & 0x3f) | 0x80
	x := strings.ToUpper(hex.EncodeToString(h[:16]))
	return x[0:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:32]
}

func xmlEsc(s string) string {
	var b bytes.Buffer
	xml.EscapeText(&b, []byte(s))
	return b.String()
}

// MobileConfig は、CA を iOS に入れる構成プロファイル（com.apple.security.root）を作る。
// 識別子はネットワーク ID から作る（nmesh.<ネットワークID>）。名前は CA の CN（「証明書信頼設定」に出る名前と同じ）。
// 入れたあと「証明書信頼設定」でオンにする必要がある。
func MobileConfig(caPEM []byte, network, domain string) ([]byte, error) {
	return mobileConfig(caPEM, "nmesh."+network, "Root certificate of the nmesh network "+network+" (only valid for *."+domain+" and the mesh addresses)")
}

// mobileConfig は、CA caPEM を入れる構成プロファイル。識別子は id、証明書の説明は desc。UUID は id と CA の指紋から決める。
func mobileConfig(caPEM []byte, id, desc string) ([]byte, error) {
	c, err := parseCertPEM(caPEM)
	if err != nil {
		return nil, err
	}
	fp := sha256.Sum256(c.Raw)
	seed := strings.TrimPrefix(id, "nmesh.") + "/" + hex.EncodeToString(fp[:])
	name := c.Subject.CommonName
	der := base64.StdEncoding.EncodeToString(c.Raw)
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>PayloadCertificateFileName</key>
			<string>nmesh-ca.cer</string>
			<key>PayloadContent</key>
			<data>` + der + `</data>
			<key>PayloadDescription</key>
			<string>` + xmlEsc(desc) + `</string>
			<key>PayloadDisplayName</key>
			<string>` + xmlEsc(name) + `</string>
			<key>PayloadIdentifier</key>
			<string>` + xmlEsc(id+".ca") + `</string>
			<key>PayloadType</key>
			<string>com.apple.security.root</string>
			<key>PayloadUUID</key>
			<string>` + uuidFrom(seed+"/ca") + `</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
		</dict>
	</array>
	<key>PayloadDisplayName</key>
	<string>` + xmlEsc(name) + `</string>
	<key>PayloadIdentifier</key>
	<string>` + xmlEsc(id) + `</string>
	<key>PayloadRemovalDisallowed</key>
	<false/>
	<key>PayloadType</key>
	<string>Configuration</string>
	<key>PayloadUUID</key>
	<string>` + uuidFrom(seed+"/profile") + `</string>
	<key>PayloadVersion</key>
	<integer>1</integer>
</dict>
</plist>
`)
	return []byte(b.String()), nil
}

// CACommand は CLI の ca init|show|export。
func CACommand(dir string, args []string) error {
	if len(args) == 0 {
		args = []string{"show"}
	}
	switch args[0] {
	case "init":
		res, err := CAInit(dir)
		if err != nil {
			return err
		}
		desc, _ := CADescribe([]byte(res.Roster.CA), &res.Roster)
		fmt.Printf(T("CA を作り、名簿 v%d に載せました（鍵: %s、0600）\n%s"), res.Roster.Version, filepath.Join(dir, caKeyFile), desc)
		return nil
	case "show":
		caPEM, r, err := RosterCA(dir)
		if err != nil {
			return err
		}
		desc, err := CADescribe(caPEM, r)
		if err != nil {
			return err
		}
		fmt.Print(desc)
		os.Stdout.Write(caPEM)
		return nil
	case "export":
		fs := flag.NewFlagSet("export", flag.ExitOnError)
		format := fs.String("format", "pem", "pem | mobileconfig")
		out := fs.String("out", "", T("書き出すファイル（既定は標準出力）"))
		fs.Parse(args[1:])
		caPEM, r, err := RosterCA(dir)
		if err != nil {
			return err
		}
		var b []byte
		switch *format {
		case "pem":
			b = caPEM
		case "mobileconfig":
			if b, err = MobileConfig(caPEM, r.Network, r.Domain); err != nil {
				return err
			}
		default:
			return fmt.Errorf(T("不明な形式: %s（pem | mobileconfig）"), *format)
		}
		if *out == "" {
			_, err = os.Stdout.Write(b)
			return err
		}
		return os.WriteFile(*out, b, 0644)
	}
	return fmt.Errorf(T("不明: ca %s（init|show|export）"), args[0])
}

// ServeProfileOnce は、構成プロファイル profile を http://127.0.0.1:<空いたポート>/<name> で lifetime の間だけ出し、その URL を返す。
// iPhone のアプリが Safari に開かせる（Safari が application/x-apple-aspen-config を受けると、iOS がプロファイルを取り込む）。
// 待ち受けは 127.0.0.1 だけ。ほかのパスは 404。served（nil でもよい）は、プロファイルを出したときに呼ぶ（案内の画面の
// 「1. ダウンロード」の ✓）。
func ServeProfileOnce(profile []byte, name string, lifetime time.Duration, served func()) (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/"+name, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/x-apple-aspen-config")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		w.Header().Set("Cache-Control", "no-store")
		if _, err := w.Write(profile); err == nil && served != nil {
			served()
		}
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(ln)
	time.AfterFunc(lifetime, func() { srv.Close() })
	return "http://" + ln.Addr().String() + "/" + name, nil
}
