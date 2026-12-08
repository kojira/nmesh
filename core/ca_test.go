package core

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

func testCA(t *testing.T) (*Roster, []byte, []byte) {
	t.Helper()
	r := &Roster{Network: "abcd", CIDR: "10.77.0.0/16", Domain: "home.mesh"}
	c, k, err := newCA(r, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return r, c, k
}

func TestCANameConstraints(t *testing.T) {
	_, caPEM, keyPEM := testCA(t)
	ca, _ := parseCertPEM(caPEM)
	key, _ := parseECKeyPEM(keyPEM)
	if !ca.IsCA || !ca.PermittedDNSDomainsCritical || len(ca.PermittedDNSDomains) != 1 || ca.PermittedDNSDomains[0] != "home.mesh" {
		t.Fatalf("制限がない: %+v", ca.PermittedDNSDomains)
	}
	if ca.NotAfter.Sub(time.Now()) < 9*365*24*time.Hour {
		t.Fatal("CA の期限が短い", ca.NotAfter)
	}
	now := time.Now()
	ok, _, err := issueServerCert(ca, key, "mac.home.mesh", netip.MustParseAddr("10.77.0.2"), now, serverCertValidity)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"mac.home.mesh", "10.77.0.2"} {
		if err := verifyServerCert(caPEM, ok, h, now); err != nil {
			t.Fatalf("正しい証明書を拒否（%s）: %v", h, err)
		}
	}
	if verifyServerCert(caPEM, ok, "other.home.mesh", now) == nil {
		t.Fatal("名前の違うホストで通った")
	}
	if verifyServerCert(caPEM, ok, "mac.home.mesh", now.Add(91*24*time.Hour)) == nil {
		t.Fatal("期限切れで通った")
	}
	// ドメインの外の名前、範囲の外の IP の証明書は、CA の鍵で署名できても検証で落ちる
	bad, _, err := issueServerCert(ca, key, "www.example.com", netip.Addr{}, now, serverCertValidity)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyServerCert(caPEM, bad, "www.example.com", now); err == nil {
		t.Fatal("ドメインの外の証明書が通った")
	}
	bad2, _, _ := issueServerCert(ca, key, "x.home.mesh", netip.MustParseAddr("192.168.1.10"), now, serverCertValidity)
	if err := verifyServerCert(caPEM, bad2, "192.168.1.10", now); err == nil {
		t.Fatal("範囲の外の IP の証明書が通った")
	}
	// 似ているが別のドメイン
	bad3, _, _ := issueServerCert(ca, key, "evilhome.mesh", netip.Addr{}, now, serverCertValidity)
	if err := verifyServerCert(caPEM, bad3, "evilhome.mesh", now); err == nil {
		t.Fatal("別のドメイン（接尾辞だけ一致）の証明書が通った")
	}
}

// adminDir は CA つきの管理者の状態ディレクトリを作る。
func adminDir(t *testing.T) (string, *State) {
	t.Helper()
	dir := t.TempDir()
	if _, err := Init(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := AdminCreate(dir, "mac", "home", "", "home.mesh"); err != nil {
		t.Fatal(err)
	}
	st, _ := loadState(dir)
	return dir, st
}

func TestCAInitIssueRenew(t *testing.T) {
	dir, st := adminDir(t)
	res0, _ := AdminRoster(dir)
	res, err := CAInit(dir)
	if err != nil {
		t.Fatal(err)
	}
	if res.Roster.CA == "" || res.Gen != res0.Gen || res.Roster.Version <= res0.Roster.Version {
		t.Fatalf("CA を載せた名簿: gen %d→%d v%d→%d", res0.Gen, res.Gen, res0.Roster.Version, res.Roster.Version)
	}
	if fi, _ := os.Stat(filepath.Join(dir, caKeyFile)); fi.Mode().Perm() != 0600 {
		t.Fatal("CA の鍵の権限", fi.Mode())
	}
	if _, err := CAInit(dir); err == nil {
		t.Fatal("2回目の CA init が通った")
	}
	caPEM, r, err := RosterCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	me := r.member(st.Pub)
	now := time.Now()
	issued, err := ensureSelfCert(dir, r, me, now)
	if err != nil || !issued {
		t.Fatal("自分の証明書を出せない", err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, tlsKeyFile)); fi.Mode().Perm() != 0600 {
		t.Fatal("鍵の権限", fi.Mode())
	}
	cert1, _ := os.ReadFile(filepath.Join(dir, tlsCertFile))
	if err := verifyServerCert(caPEM, cert1, "mac.home.mesh", now); err != nil {
		t.Fatal(err)
	}
	if err := verifyServerCert(caPEM, cert1, me.IP, now); err != nil {
		t.Fatal(err)
	}
	if issued, _ := ensureSelfCert(dir, r, me, now.Add(59*24*time.Hour)); issued {
		t.Fatal("残り31日で出し直した")
	}
	if issued, _ := ensureSelfCert(dir, r, me, now.Add(61*24*time.Hour)); !issued {
		t.Fatal("残り29日で出し直さない")
	}
	cert2, _ := os.ReadFile(filepath.Join(dir, tlsCertFile))
	if string(cert1) == string(cert2) {
		t.Fatal("出し直していない")
	}
	// 名前が変わったら出し直す
	r2 := *r
	me2 := *me
	me2.Name = "mac2"
	if issued, _ := ensureSelfCert(dir, &r2, &me2, now); !issued {
		t.Fatal("名前が変わっても出し直さない")
	}
	// CA の鍵のない端末では何もしない
	other := t.TempDir()
	if issued, err := ensureSelfCert(other, r, me, now); issued || err != nil {
		t.Fatal("CA の鍵がないのに出した", err)
	}
}

func TestAdminCert(t *testing.T) {
	dir, _ := adminDir(t)
	if _, err := AdminCert(dir, "mac", t.TempDir()); err == nil {
		t.Fatal("CA なしで出せた")
	}
	if _, err := CAInit(dir); err != nil {
		t.Fatal(err)
	}
	pub, _ := nostr.GetPublicKey(nostr.GeneratePrivateKey())
	if _, err := AdminAdd(dir, pub, "linux1"); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "linux1")
	fqdn, err := AdminCert(dir, "linux1", out)
	if err != nil || fqdn != "linux1.home.mesh" {
		t.Fatal(fqdn, err)
	}
	caPEM, r, _ := RosterCA(dir)
	c, _ := os.ReadFile(filepath.Join(out, tlsCertFile))
	if err := verifyServerCert(caPEM, c, "linux1.home.mesh", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := verifyServerCert(caPEM, c, r.byName("linux1").IP, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := AdminCert(dir, "nobody", out); err == nil {
		t.Fatal("名簿にない端末に出せた")
	}
}

func TestRosterCARoundTrip(t *testing.T) {
	sk := nostr.GeneratePrivateKey()
	pub, _ := nostr.GetPublicKey(sk)
	r, caPEM, _ := testCA(t)
	r.Admins, r.Version = []string{pub}, 5
	r.Members = []Member{{Pubkey: pub, Name: "a", IP: "10.77.0.2"}}
	r.CA = string(caPEM)
	ev, err := r.sign(sk)
	if err != nil {
		t.Fatal(err)
	}
	got, err := acceptRoster(&ev, rosterTrust{Network: "abcd", Admins: []string{pub}}, nil, time.Now(), false)
	if err != nil || got.CA != string(caPEM) {
		t.Fatal("ca つきの名簿が往復しない", err)
	}
	// 前の版の端末：知らない項目 ca を読み飛ばし、署名もそのまま通る
	type oldRoster struct {
		Network string   `json:"network"`
		Name    string   `json:"name"`
		Version int64    `json:"version"`
		CIDR    string   `json:"cidr"`
		Domain  string   `json:"domain"`
		Admins  []string `json:"admins"`
		Members []Member `json:"members"`
	}
	var old oldRoster
	if err := json.Unmarshal([]byte(ev.Content), &old); err != nil || len(old.Members) != 1 || old.Version != 5 {
		t.Fatal("前の版の形で読めない", err)
	}
	if ok, _ := ev.CheckSignature(); !ok {
		t.Fatal("署名")
	}
	// ca のない名簿（前の版の管理者が出したもの）も通り、JSON に ca が出ない
	r.CA = ""
	ev2, _ := r.sign(sk)
	if strings.Contains(ev2.Content, `"ca"`) {
		t.Fatal("ca が空でも出ている")
	}
	if got, err := acceptRoster(&ev2, rosterTrust{Network: "abcd", Admins: []string{pub}}, nil, time.Now(), false); err != nil || got.CA != "" {
		t.Fatal(err)
	}
	// 壊れた ca は署名しない
	r.CA = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
	if _, err := r.sign(sk); err == nil {
		t.Fatal("壊れた ca を署名した")
	}
}

func TestMobileConfig(t *testing.T) {
	r, caPEM, _ := testCA(t)
	b, err := MobileConfig(caPEM, r.Network, r.Domain)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{"com.apple.security.root", "<string>nmesh.abcd</string>", "<string>nmesh.abcd.ca</string>", "<data>"} {
		if !strings.Contains(s, want) {
			t.Fatalf("%q がない", want)
		}
	}
	b2, _ := MobileConfig(caPEM, r.Network, r.Domain)
	if string(b) != string(b2) {
		t.Fatal("同じ CA でプロファイルが変わる")
	}
}
