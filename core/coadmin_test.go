package core

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

// 管理者を増やす（DESIGN §24）の単体テスト。

// どちらの管理者の署名でも受け付け、版の新しい方が勝つ。外された管理者の署名は、外した版から受け付けない。
func TestRosterAcceptFromEitherAdmin(t *testing.T) {
	skA, skB := nostr.GeneratePrivateKey(), nostr.GeneratePrivateKey()
	pubA, _ := nostr.GetPublicKey(skA)
	pubB, _ := nostr.GetPublicKey(skB)
	now := time.Now()
	base := Roster{Network: "n1", CIDR: "10.77.0.0/16", Admins: []string{pubA, pubB},
		Members: []Member{{Pubkey: pubA, Name: "a", IP: "10.77.0.1"}, {Pubkey: pubB, Name: "b", IP: "10.77.0.2"}}}
	admins := []string{pubA, pubB}

	rA := base
	rA.Version = 10
	evA, _ := rA.sign(skA)
	got, err := acceptRoster(&evA, "n1", admins, nil, now)
	if err != nil {
		t.Fatal("A の名簿:", err)
	}
	rB := base
	rB.Version = 11
	evB, _ := rB.sign(skB)
	if _, err := acceptRoster(&evB, "n1", admins, got, now); err != nil {
		t.Fatal("B の新しい名簿:", err)
	}
	// B の古い版は A の新しい版に負ける
	rB.Version = 9
	evB2, _ := rB.sign(skB)
	if _, err := acceptRoster(&evB2, "n1", admins, got, now); err == nil {
		t.Fatal("古い版を受け付けた")
	}
	// A が B を外した（v12）。そのあとの B の署名は、v12 の admins では受け付けない
	rA.Version, rA.Admins = 12, []string{pubA}
	evA2, _ := rA.sign(skA)
	cur, err := acceptRoster(&evA2, "n1", admins, got, now)
	if err != nil {
		t.Fatal(err)
	}
	rB.Version = 13
	evB3, _ := rB.sign(skB)
	if _, err := acceptRoster(&evB3, "n1", cur.Admins, cur, now); err == nil {
		t.Fatal("外された管理者の名簿を受け付けた")
	}
}

// 版はミリ秒の時刻。時計が遅れていても、前の版より大きくする。
func TestNextVersion(t *testing.T) {
	now := time.UnixMilli(1000)
	if v := nextVersion(500, now); v != 1000 {
		t.Fatal(v)
	}
	if v := nextVersion(5000, now); v != 5001 {
		t.Fatal("時計が遅れた端末の版が前の版以下:", v)
	}
}

// coAdmins は、A（作った端末、CA あり）と、A の名簿の B を作る。B の名簿は A から写す。
func coAdmins(t *testing.T) (aDir, bDir string, bPub string) {
	t.Helper()
	aDir, _ = adminDir(t)
	if _, err := CAInit(aDir); err != nil {
		t.Fatal(err)
	}
	bTop := t.TempDir()
	npub, err := NewPendingKey(bTop)
	if err != nil {
		t.Fatal(err)
	}
	add, err := AdminAdd(aDir, npub, "phone", nil)
	if err != nil {
		t.Fatal(err)
	}
	bDir, err = JoinNetwork(bTop, add.Invite)
	if err != nil {
		t.Fatal(err)
	}
	copyRoster(t, aDir, bDir)
	bPub, _ = decodePub(npub)
	return aDir, bDir, bPub
}

func TestAdminPromoteDemote(t *testing.T) {
	aDir, bDir, bPub := coAdmins(t)
	st, _ := loadState(aDir)
	if IsAdmin(bDir) {
		t.Fatal("まだ管理者ではない")
	}
	res0, _ := AdminRoster(aDir)
	res, err := AdminPromote(aDir, "phone")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.Roster.Admins, []string{st.Pub, bPub}) || res.Gen != res0.Gen {
		t.Fatalf("管理者 %v、世代 %d→%d", res.Roster.Admins, res0.Gen, res.Gen)
	}
	// 管理者を2人にする前に、CA の鍵を持つ端末を名簿に書く（Admins[0] に頼らない）
	if res.Roster.CAHolder != st.Pub {
		t.Fatal("ca_holder:", res.Roster.CAHolder)
	}
	if _, err := AdminPromote(aDir, "phone"); err == nil {
		t.Fatal("2回目の promote が通った")
	}
	// B は、受け取った名簿だけで管理者になる（admin-roster.json がまだなくても）
	copyRoster(t, aDir, bDir)
	if !IsAdmin(bDir) {
		t.Fatal("promote のあと、B が管理者ではない")
	}
	if _, err := AdminReach(bDir, "phone", []string{"mac"}); err != nil {
		t.Fatal("B の管理の操作:", err)
	}
	// B が名簿を変えた。A は、受け取った名簿を元にする（admin-roster.json より新しい）
	copyRoster(t, bDir, aDir)
	r, err := loadAdminRoster(aDir)
	if err != nil || !slices.Equal(r.byName("phone").Reach, []string{"mac"}) {
		t.Fatal("A が B の変更を元にしない:", r, err)
	}
	// 最後の管理者は戻せない。CA の鍵を持つ端末は外せない
	if _, err := AdminDemote(bDir, "mac"); err != nil {
		t.Fatal("A は最後ではない（CA の鍵を持つ端末も、管理者からは外せる）:", err)
	}
	copyRoster(t, bDir, aDir)
	if IsAdmin(aDir) {
		t.Fatal("外された A がまだ管理者")
	}
	if _, err := AdminDemote(bDir, "phone"); err == nil || !strings.Contains(err.Error(), "最後") {
		t.Fatal("最後の管理者を戻せた:", err)
	}
	if _, err := AdminRemove(bDir, "mac"); err == nil {
		t.Fatal("CA の鍵を持つ端末を外せた")
	}
	if _, err := AdminPromote(bDir, "mac"); err != nil {
		t.Fatal(err)
	}
	copyRoster(t, bDir, aDir)
	if !IsAdmin(aDir) {
		t.Fatal("A が管理者に戻らない")
	}
}

// 管理者を外すと、管理者からも外れる。
func TestAdminRemoveDemotes(t *testing.T) {
	aDir, _, bPub := coAdmins(t)
	if _, err := AdminPromote(aDir, "phone"); err != nil {
		t.Fatal(err)
	}
	res, err := AdminRemove(aDir, "phone")
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(res.Roster.Admins, bPub) || res.Roster.member(bPub) != nil {
		t.Fatal("外した端末が管理者に残った:", res.Roster.Admins)
	}
}

// 管理者として招待：同じ版で、メンバーで管理者。招待にほかの管理者も入る。
func TestAdminAddAsAdmin(t *testing.T) {
	aDir, _ := adminDir(t)
	st, _ := loadState(aDir)
	cTop := t.TempDir()
	npub, _ := NewPendingKey(cTop)
	res, err := AdminRun(aDir, []string{"add", npub, "ipad", "--admin"})
	if err != nil {
		t.Fatal(err)
	}
	cPub, _ := decodePub(npub)
	if !res.Roster.isAdmin(cPub) || res.Roster.member(cPub) == nil {
		t.Fatal("管理者として足していない")
	}
	iv, err := parseInvite(res.Invite)
	if err != nil || !slices.Equal(iv.Admins, []string{st.Pub, cPub}) {
		t.Fatal("招待の admins:", iv.Admins, err)
	}
	cDir, err := JoinNetwork(cTop, res.Invite)
	if err != nil {
		t.Fatal(err)
	}
	cst, _ := loadState(cDir)
	if !slices.Equal(cst.Cfg.Admins, []string{st.Pub, cPub}) {
		t.Fatal("参加した端末の admins:", cst.Cfg.Admins)
	}
	copyRoster(t, aDir, cDir)
	if !IsAdmin(cDir) {
		t.Fatal("招待された管理者が管理者ではない")
	}
}

// ca_holder のない前の名簿で、管理者が2人いて、CA の鍵がこの端末にないなら、管理者を増やさない（だれが CA か分からなくなる）。
func TestKeepCAHolder(t *testing.T) {
	aDir, _, _ := coAdmins(t)
	r, _ := loadAdminRoster(aDir)
	st, _ := loadState(aDir)
	r.CAHolder = ""
	if err := keepCAHolder(st, r); err != nil || r.CAHolder != st.Pub {
		t.Fatal(r.CAHolder, err)
	}
	os.Remove(filepath.Join(aDir, caKeyFile))
	r.CAHolder, r.Admins = "", []string{"x", "y"}
	if err := keepCAHolder(st, r); err == nil {
		t.Fatal("CA の鍵を持つ端末が分からないのに通した")
	}
}

// 世代の番号は、別の管理者が同じ番号で別の鍵を作らないよう、時刻から始める。
func TestNewGenNumber(t *testing.T) {
	now := time.Unix(2000, 0)
	if g := newGenNumber(&keyFile{Chains: []chainState{{Gen: 3}}}, now); g != 2000 {
		t.Fatal(g)
	}
	if g := newGenNumber(&keyFile{Chains: []chainState{{Gen: 2000}}}, now); g != 2001 {
		t.Fatal(g)
	}
}

// 管理者の変わった名簿をたどる：B を管理者にした名簿（A の署名）を先に受けると、B の署名の名簿も受け付ける。
// 外されたら、admin-roster.json を消し、外した版からの署名は受け付けない。
func TestMeshFollowsAdmins(t *testing.T) {
	aDir, bDir, bPub := coAdmins(t)
	cTop := t.TempDir()
	npub, _ := NewPendingKey(cTop)
	add, _ := AdminAdd(aDir, npub, "c", nil)
	cDir, _ := JoinNetwork(cTop, add.Invite)
	copyRoster(t, aDir, cDir, bDir)
	stC, _ := loadState(cDir)
	mc := newMesh(stC)
	mc.logFn = func(s string) { t.Log(s) }
	mc.loadCachedRoster()
	stB, _ := loadState(bDir)
	mb := newMesh(stB)
	mb.logFn = func(s string) { t.Log(s) }
	mb.loadCachedRoster()

	evOf := func(dir string) *nostr.Event {
		var ev nostr.Event
		if err := loadJSON(filepath.Join(dir, "roster-event.json"), &ev); err != nil {
			t.Fatal(err)
		}
		return &ev
	}
	AdminPromote(aDir, "phone")
	promoted := evOf(aDir)
	// B が promote の名簿を受ける：admin-roster.json を作る
	if !mb.offerRoster(promoted) || !IsAdmin(bDir) {
		t.Fatal("B が管理者にならない")
	}
	if _, err := os.Stat(adminRosterPath(bDir)); err != nil {
		t.Fatal("B の admin-roster.json がない")
	}
	// B が名簿を変える（B の署名）
	if _, err := AdminReach(bDir, "c", []string{"mac"}); err != nil {
		t.Fatal(err)
	}
	byB := evOf(bDir)
	// C は promote の名簿をまだ受けていない：B の署名は先には通らない。chain を先に受けると通る
	if mc.offerRoster(byB) {
		t.Fatal("C が、まだ管理者でない B の名簿を受けた")
	}
	// B は、管理者が変わった名簿（promote）を記録している。それを C への答えに付ける
	chain := mb.adminChainAfter(0)
	if len(chain) != 1 || chain[0].ID != promoted.ID {
		t.Fatal("chain:", len(chain))
	}
	for _, ev := range chain {
		mc.offerRoster(ev)
	}
	if !mc.offerRoster(byB) {
		t.Fatal("C が B の名簿を受けない")
	}
	if !slices.Contains(mc.trustedAdmins(), bPub) {
		t.Fatal("C が B を信じていない")
	}
	stC2, _ := loadState(cDir)
	if !slices.Contains(stC2.Cfg.Admins, bPub) {
		t.Fatal("C の config.json の admins に B がない")
	}
	// A が B の変更を受けてから B を戻す
	copyRoster(t, bDir, aDir)
	if _, err := AdminDemote(aDir, "phone"); err != nil {
		t.Fatal(err)
	}
	demoted := evOf(aDir)
	if !mc.offerRoster(demoted) || !mb.offerRoster(demoted) {
		t.Fatal("demote の名簿を受けない")
	}
	if IsAdmin(bDir) {
		t.Fatal("B がまだ管理者")
	}
	if _, err := os.Stat(adminRosterPath(bDir)); err == nil {
		t.Fatal("B の admin-roster.json が残った")
	}
	// B の手元で古い admin-roster.json から署名しても（攻撃のつもりで）、C は受け付けない
	r := *mb.roster
	r.Version++
	r.Admins = append(r.Admins, bPub)
	ev, _ := r.sign(stB.Keys.NostrSK)
	if mc.offerRoster(&ev) {
		t.Fatal("外された B の名簿を受け付けた")
	}
}
