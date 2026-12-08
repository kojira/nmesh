package core

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

// ownerFixture は持ち主・管理者の端末の鍵と、一覧・名簿を作る道具。
type ownerFixture struct {
	t        *testing.T
	net      string
	ownerSK  string
	owner    string
	adminSK  []string
	adminPub []string
	members  []Member
}

func newOwnerFixture(t *testing.T, admins int) *ownerFixture {
	f := &ownerFixture{t: t, net: "0123456789abcdef", ownerSK: nostr.GeneratePrivateKey()}
	f.owner, _ = nostr.GetPublicKey(f.ownerSK)
	for i := 0; i < admins; i++ {
		sk := nostr.GeneratePrivateKey()
		pub, _ := nostr.GetPublicKey(sk)
		f.adminSK = append(f.adminSK, sk)
		f.adminPub = append(f.adminPub, pub)
		f.members = append(f.members, Member{Pubkey: pub, Name: "admin" + string(rune('a'+i)), IP: "10.77.0." + string(rune('2'+i))})
	}
	return f
}

// set は sk（ふつうは持ち主）で署名した一覧。created と exp を選べる。
func (f *ownerFixture) set(sk, net string, epoch int64, admins []string, created, exp time.Time) *nostr.Event {
	f.t.Helper()
	s := AdminSet{V: 1, Type: "admins", Net: net, Epoch: epoch, Exp: exp.Unix()}
	for _, a := range admins {
		s.Admins = append(s.Admins, AdminSetEntry{Pubkey: a})
	}
	b, _ := json.Marshal(s)
	ev := &nostr.Event{Kind: KindAdminSet, CreatedAt: nostr.Timestamp(created.Unix()), Tags: nostr.Tags{}, Content: string(b)}
	if err := ev.Sign(sk); err != nil {
		f.t.Fatal(err)
	}
	return ev
}

// okSet は持ち主が今署名した、1 年の一覧。
func (f *ownerFixture) okSet(epoch int64, admins ...string) *nostr.Event {
	now := time.Now()
	return f.set(f.ownerSK, f.net, epoch, admins, now, now.Add(adminSetDefaultTTL))
}

// roster は sk で created に署名した名簿。set が nil なら owner のない名簿。
func (f *ownerFixture) roster(sk string, version int64, set *nostr.Event, created time.Time) *nostr.Event {
	f.t.Helper()
	r := Roster{Network: f.net, CIDR: "10.77.0.0/16", Domain: "mesh", Version: version, Admins: []string{f.adminPub[0]}, Members: f.members}
	if set != nil {
		r.Owner, r.AdminSet = set.PubKey, set
	}
	b, err := json.Marshal(r)
	if err != nil {
		f.t.Fatal(err)
	}
	ev := &nostr.Event{Kind: KindRoster, CreatedAt: nostr.Timestamp(created.Unix()), Tags: nostr.Tags{}, Content: string(b)}
	if err := ev.Sign(sk); err != nil {
		f.t.Fatal(err)
	}
	return ev
}

func (f *ownerFixture) ownerTrust() rosterTrust { return rosterTrust{Network: f.net, Owner: f.owner} }
func (f *ownerFixture) legacyTrust() rosterTrust {
	return rosterTrust{Network: f.net, Admins: []string{f.adminPub[0]}}
}

// mustCur は受け入れた名簿（cur に使う）。
func (f *ownerFixture) mustCur(ev *nostr.Event, trust rosterTrust) *Roster {
	f.t.Helper()
	r, err := acceptRoster(ev, trust, nil, time.Now(), false)
	if err != nil {
		f.t.Fatal(err)
	}
	return r
}

// §19.3 の確かめ方を、規則ごとに表で。
func TestAcceptRosterOwnerRules(t *testing.T) {
	f := newOwnerFixture(t, 3)
	a, b, c := f.adminPub[0], f.adminPub[1], f.adminPub[2]
	aSK, bSK, cSK := f.adminSK[0], f.adminSK[1], f.adminSK[2]
	now := time.Now()
	stranger := nostr.GeneratePrivateKey()

	set1 := f.okSet(1, a)
	set2 := f.okSet(2, a, b)
	cur2 := f.mustCur(f.roster(aSK, 100, set2, now), f.ownerTrust())
	// 期限切れの一覧（1 年前に作り、1 時間前に切れた）
	expired := f.set(f.ownerSK, f.net, 2, []string{a, b}, now.Add(-adminSetDefaultTTL), now.Add(-time.Hour))
	curExpired := &Roster{Owner: f.owner, AdminSet: expired, Version: 100}
	renewed := f.okSet(2, b, a) // 同じ epoch・同じ端末（順番は問わない）、新しい created_at と exp
	tampered := *set2
	tampered.Content = strings.Replace(set2.Content, `"epoch":2`, `"epoch":9`, 1)

	cases := []struct {
		name   string
		ev     *nostr.Event
		trust  rosterTrust
		cur    *Roster
		cached bool
		want   string // 空なら受け入れる。そうでなければエラーに含まれる文字列
	}{
		// 前の形のネットワーク（owner なし）は今までどおり
		{"前の形：config の管理者", f.roster(aSK, 1, nil, now), f.legacyTrust(), nil, false, ""},
		{"前の形：管理者でない署名者", f.roster(bSK, 1, nil, now), f.legacyTrust(), nil, false, "管理者でない署名者"},
		{"前の形：同じ版", f.roster(aSK, 5, nil, now), f.legacyTrust(), &Roster{Version: 5}, false, "古い版"},
		{"前の形：新しい版", f.roster(aSK, 6, nil, now), f.legacyTrust(), &Roster{Version: 5}, false, ""},
		// adopt：config の管理者が署名した名簿に owner がある
		{"adopt：config の管理者が署名", f.roster(aSK, 6, set1, now), f.legacyTrust(), &Roster{Version: 5}, false, ""},
		{"adopt：署名者が一覧にない", f.roster(aSK, 6, f.okSet(1, b), now), f.legacyTrust(), nil, false, "一覧にない"},
		// 持ち主を覚えていない端末には、持ち主は名簿でしか分からない。config の管理者が署名した名簿の owner を信じる（§19.3 の移り方）
		{"adopt：config の管理者が選んだ owner", f.roster(aSK, 6, f.set(stranger, f.net, 1, []string{a}, now, now.Add(time.Hour)), now), f.legacyTrust(), nil, false, ""},
		// 持ち主を覚えた端末
		{"正しい", f.roster(bSK, 1, set2, now), f.ownerTrust(), nil, false, ""},
		{"一覧の署名者が持ち主でない", f.roster(aSK, 1, f.set(stranger, f.net, 1, []string{a}, now, now.Add(time.Hour)), now), f.ownerTrust(), nil, false, "owner が違う"},
		{"一覧を書き換えた", f.roster(aSK, 1, &tampered, now), f.ownerTrust(), nil, false, "一覧: 署名が不正"},
		{"一覧がほかのネットワーク", f.roster(aSK, 1, f.set(f.ownerSK, "ffffffffffffffff", 1, []string{a}, now, now.Add(time.Hour)), now), f.ownerTrust(), nil, false, "一覧: ネットワーク違い"},
		{"名簿がほかのネットワーク", f.roster(aSK, 1, set1, now), rosterTrust{Network: "ffffffffffffffff", Owner: f.owner}, nil, false, "本文のネットワーク違い"},
		{"名簿の署名者が一覧にない", f.roster(cSK, 1, set2, now), f.ownerTrust(), nil, false, "一覧にない"},
		{"名簿の署名者が部外者", f.roster(stranger, 1, set2, now), f.ownerTrust(), nil, false, "一覧にない"},
		{"owner のない名簿へ戻す", f.roster(aSK, 1000, nil, now), f.ownerTrust(), cur2, false, "owner のない名簿"},
		{"owner のない名簿（cur なし）", f.roster(aSK, 1000, nil, now), f.ownerTrust(), nil, false, "owner のない名簿"},
		{"一覧の時刻が未来すぎる", f.roster(aSK, 1, f.set(f.ownerSK, f.net, 1, []string{a}, now.Add(time.Hour), now.Add(48*time.Hour)), now), f.ownerTrust(), nil, false, "未来すぎる"},
		{"期限が 2 年より長い", f.roster(aSK, 1, f.set(f.ownerSK, f.net, 1, []string{a}, now, now.Add(adminSetMaxTTL+time.Hour)), now), f.ownerTrust(), nil, false, "最大 2 年"},
		{"期限が作った時刻より前", f.roster(aSK, 1, f.set(f.ownerSK, f.net, 1, []string{a}, now, now.Add(-time.Second)), now), f.ownerTrust(), nil, false, "期限の長さ"},
		{"epoch 0", f.roster(aSK, 1, f.set(f.ownerSK, f.net, 0, []string{a}, now, now.Add(time.Hour)), now), f.ownerTrust(), nil, false, "epoch が不正"},
		// 期限切れ：運ばれてきた新しい名簿は受け入れない（名簿は変えられない）
		{"期限切れの一覧の新しい名簿", f.roster(aSK, 200, expired, now), f.ownerTrust(), curExpired, false, "期限切れ"},
		// 手元の名簿は、その名簿の時刻で確かめる（起動し直しても動き続ける）
		{"手元の名簿：作った時は有効", f.roster(aSK, 100, expired, now.Add(-2*time.Hour)), f.ownerTrust(), nil, true, ""},
		{"手元の名簿：作った時に切れていた", f.roster(aSK, 100, expired, now.Add(-time.Minute)), f.ownerTrust(), nil, true, "期限切れ"},
		{"手元の名簿でも今の時刻で未来すぎる一覧は断る", f.roster(aSK, 1, f.set(f.ownerSK, f.net, 1, []string{a}, now.Add(time.Hour), now.Add(48*time.Hour)), now), f.ownerTrust(), nil, true, "未来すぎる"},
		// 切れたあとの更新（同じ epoch・同じ端末・新しい exp）は受け入れる
		{"切れたあとの更新", f.roster(aSK, 101, renewed, now), f.ownerTrust(), curExpired, false, ""},
		// (epoch, 版) の比べ方
		{"epoch が小さい（版が大きくても負ける）", f.roster(aSK, 1_000_000_000_000, set1, now), f.ownerTrust(), cur2, false, "古い epoch"},
		{"epoch が大きい（版が小さくても勝つ）", f.roster(aSK, 1, f.okSet(3, a), now), f.ownerTrust(), cur2, false, ""},
		{"同じ epoch で端末を変えた", f.roster(aSK, 101, f.okSet(2, a, c), now), f.ownerTrust(), cur2, false, "同じ epoch 2 で管理者の端末の一覧が違う"},
		{"同じ epoch で端末を抜いた", f.roster(aSK, 101, f.okSet(2, a), now), f.ownerTrust(), cur2, false, "同じ epoch 2 で管理者の端末の一覧が違う"},
		{"同じ epoch・同じ一覧・新しい版", f.roster(bSK, 101, set2, now), f.ownerTrust(), cur2, false, ""},
		{"同じ epoch・同じ一覧・同じ版", f.roster(bSK, 100, set2, now), f.ownerTrust(), cur2, false, "古い版"},
		{"同じ epoch の古い一覧", f.roster(aSK, 101, f.set(f.ownerSK, f.net, 2, []string{a, b}, now.Add(-time.Hour), now.Add(time.Hour)), now), f.ownerTrust(), cur2, false, "同じ epoch 2 の古い一覧"},
		// 抜かれた端末（b）：一覧から抜かれたあと（epoch 3）、古い一覧（epoch 2）で大きな版の名簿が届く
		{"抜かれた端末の古い一覧の名簿", f.roster(bSK, 1_000_000_000_000, set2, now), f.ownerTrust(), f.mustCur(f.roster(aSK, 1, f.okSet(3, a), now), f.ownerTrust()), false, "古い epoch"},
		{"抜かれた端末が新しい一覧で署名", f.roster(bSK, 1_000_000_000_000, f.okSet(3, a), now), f.ownerTrust(), nil, false, "一覧にない"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := acceptRoster(tc.ev, tc.trust, tc.cur, now, tc.cached)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("受け入れない: %v", err)
				}
				if got == nil {
					t.Fatal("名簿が nil")
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
}

// adopt の名簿の owner は、一覧の署名者と同じでなければならない（owner だけを差し替えられない）。
func TestAcceptRosterOwnerMustMatchSetSigner(t *testing.T) {
	f := newOwnerFixture(t, 1)
	now := time.Now()
	set := f.okSet(1, f.adminPub[0])
	ev := f.roster(f.adminSK[0], 1, set, now)
	var r Roster
	json.Unmarshal([]byte(ev.Content), &r)
	other := nostr.GeneratePrivateKey()
	r.Owner, _ = nostr.GetPublicKey(other)
	b, _ := json.Marshal(r)
	forged := &nostr.Event{Kind: KindRoster, CreatedAt: nostr.Now(), Content: string(b), Tags: nostr.Tags{}}
	forged.Sign(f.adminSK[0])
	if _, err := acceptRoster(forged, f.legacyTrust(), nil, now, false); err == nil || !strings.Contains(err.Error(), "持ち主の署名ではない") {
		t.Fatal(err)
	}
	// owner だけ、または admin_set だけの名簿は形が不正
	r.AdminSet = nil
	if err := r.validate(); err == nil {
		t.Fatal("owner だけの名簿を通した")
	}
}

func TestRosterNewer(t *testing.T) {
	for _, c := range []struct {
		e, v, re, rv int64
		want         bool
	}{
		{0, 5, 0, 4, true},
		{0, 5, 0, 5, false},
		{2, 5, 0, 4, true},       // 相手が epoch を送らない：版だけ
		{2, 5, 1, 1 << 40, true}, // epoch が大きい：相手の版が大きくても渡す
		{1, 1 << 40, 2, 5, false},
		{2, 6, 2, 5, true},
		{2, 5, 2, 5, false},
	} {
		if got := rosterNewer(c.e, c.v, c.re, c.rv); got != c.want {
			t.Errorf("rosterNewer(%d,%d,%d,%d) = %v", c.e, c.v, c.re, c.rv, got)
		}
	}
}

// handleResp（NetKey）と handlePoke が使う isAdmin：持ち主を覚えたら config の admins ではなく、名簿の一覧。
func TestIsAdminUsesAdminSet(t *testing.T) {
	f := newOwnerFixture(t, 2)
	a, b := f.adminPub[0], f.adminPub[1]
	m := newMesh(&State{Dir: t.TempDir(), Cfg: Config{Network: f.net, Admins: []string{a}}})
	if !m.isAdmin(a) || m.isAdmin(b) {
		t.Fatal("前の形：config の admins で判定していない")
	}
	m.owner = f.owner
	if m.isAdmin(a) {
		t.Fatal("持ち主を覚えたのに、名簿なしで config の admins を信じた")
	}
	m.roster = f.mustCur(f.roster(f.adminSK[1], 1, f.okSet(1, b), time.Now()), f.ownerTrust())
	if m.isAdmin(a) || !m.isAdmin(b) {
		t.Fatal("一覧の端末で判定していない")
	}
	m.roster = &Roster{Version: 9} // owner のない名簿（受け入れないはずだが、念のため）
	if m.isAdmin(b) {
		t.Fatal("owner のない名簿で管理者とした")
	}
}

// 署名役（Signer）の答えを確かめる。NIP-46 の署名役もこの形で差し込む。
type tamperSigner struct {
	*testOwnerSigner
	mutate func(ev *nostr.Event)
}

func (s *tamperSigner) SignEvent(ctx context.Context, ev *nostr.Event) error {
	s.mutate(ev)
	return s.testOwnerSigner.SignEvent(ctx, ev)
}

func TestSignAdminSetChecksSigner(t *testing.T) {
	f := newOwnerFixture(t, 1)
	good, _ := newTestOwnerSigner(f.ownerSK)
	now := time.Now()
	admins := []AdminSetEntry{{Pubkey: f.adminPub[0], Name: "a"}}
	ev, err := newAdminSet(context.Background(), good, f.owner, f.net, 1, admins, now)
	if err != nil {
		t.Fatal(err)
	}
	s, err := verifyAdminSet(ev, f.owner, f.net, now, now)
	if err != nil || s.Epoch != 1 || time.Unix(s.Exp, 0).Sub(now) < adminSetDefaultTTL-time.Second {
		t.Fatal(s, err)
	}
	other, _ := newTestOwnerSigner(nostr.GeneratePrivateKey())
	if _, err := newAdminSet(context.Background(), other, f.owner, f.net, 1, admins, now); err == nil {
		t.Fatal("持ち主でない署名役を通した")
	}
	bad := &tamperSigner{good, func(ev *nostr.Event) { ev.Content = strings.Replace(ev.Content, `"epoch":1`, `"epoch":7`, 1) }}
	if _, err := newAdminSet(context.Background(), bad, f.owner, f.net, 1, admins, now); err == nil {
		t.Fatal("中身を変えた答えを通した")
	}
	if _, err := newTestOwnerSigner("nsec1notvalid"); err == nil {
		t.Fatal("壊れた nsec を受け入れた")
	}
}

func TestInviteV2(t *testing.T) {
	k := randKey()
	kh := hexKey(k)
	v2 := invite{V: 2, Net: "abc", Owner: kh, Gen: 1, T: 5, K: kh}
	got, err := parseInvite(v2.String())
	if err != nil || got.V != 2 || got.Owner != kh || got.Admin != "" {
		t.Fatal(got, err)
	}
	if s := v2.String(); strings.Contains(mustB64JSON(t, s), `"admin"`) {
		t.Fatal("v2 に admin が出た")
	}
	v1 := invite{V: 1, Net: "abc", Admin: kh, Gen: 1, T: 5, K: kh}
	if _, err := parseInvite(v1.String()); err != nil {
		t.Fatal("v1 を読めない", err)
	}
	for _, bad := range []invite{
		{V: 2, Net: "abc", Admin: kh, Gen: 1, K: kh},            // v2 なのに admin
		{V: 1, Net: "abc", Owner: kh, Gen: 1, K: kh},            // v1 なのに owner
		{V: 2, Net: "abc", Owner: kh, Admin: kh, Gen: 1, K: kh}, // 両方
	} {
		if _, err := parseInvite(bad.String()); err == nil || !strings.Contains(err.Error(), "壊れています") {
			t.Fatal(bad, err)
		}
	}
	if _, err := parseInvite(invite{V: 3, Net: "abc", Owner: kh, K: kh}.String()); err == nil || !strings.Contains(err.Error(), "新しい nmesh") {
		t.Fatal(err)
	}
}

func hexKey(k [32]byte) string { return hex.EncodeToString(k[:]) }

func mustB64JSON(t *testing.T, s string) string {
	t.Helper()
	iv, err := parseInvite(s)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(iv)
	return string(b)
}

// 管理者の端末：前の形のネットワークに adopt → 名簿と config に owner、招待は v2、v2 で join、
// 期限が切れたら名簿を変えられない。adopt は 2 回できない。
func TestOwnerAdoptAndInviteV2Join(t *testing.T) {
	admin, dev := t.TempDir(), t.TempDir()
	Init(admin)
	Init(dev)
	if err := Admin(admin, []string{"create", "a"}); err != nil {
		t.Fatal(err)
	}
	st, _ := loadState(admin)
	ownerSK := nostr.GeneratePrivateKey()
	owner, _ := nostr.GetPublicKey(ownerSK)
	signer, _ := newTestOwnerSigner(ownerSK)

	res, err := OwnerAdopt(context.Background(), admin, signer)
	if err != nil {
		t.Fatal(err)
	}
	if res.Roster.Owner != owner || res.Roster.adminEpoch() != 1 || len(res.Roster.Admins) != 1 || res.Roster.Admins[0] != st.Pub {
		t.Fatal(res.Roster)
	}
	st2, _ := loadState(admin)
	if st2.Cfg.Owner != owner || len(st2.Cfg.Admins) != 1 {
		t.Fatal("config に owner がない、または admins が消えた", st2.Cfg)
	}
	// 手元の名簿は、前の形の確かめ方（config の admins）でも、持ち主の確かめ方でも通る
	var ev nostr.Event
	loadJSON(filepath.Join(admin, "roster-event.json"), &ev)
	if _, err := acceptRoster(&ev, rosterTrust{Network: st.Cfg.Network, Admins: st.Cfg.Admins}, nil, time.Now(), true); err != nil {
		t.Fatal("前の版の確かめ方で通らない", err)
	}
	if _, err := acceptRoster(&ev, st2.trust(), nil, time.Now(), true); err != nil {
		t.Fatal(err)
	}
	// 前の版の端末（owner を知らない Roster の形）でも読めて、版と admins は同じ
	var old struct {
		Version int64    `json:"version"`
		Admins  []string `json:"admins"`
	}
	if json.Unmarshal([]byte(ev.Content), &old); old.Version != res.Roster.Version || old.Admins[0] != st.Pub {
		t.Fatal(old)
	}
	if _, err := OwnerAdopt(context.Background(), admin, signer); err == nil {
		t.Fatal("2 回 adopt できた")
	}

	devPub, _ := loadState(dev)
	add, err := AdminAdd(admin, devPub.Pub, "phone")
	if err != nil {
		t.Fatal(err)
	}
	iv, err := parseInvite(add.Invite)
	if err != nil || iv.V != 2 || iv.Owner != owner || iv.Admin != "" {
		t.Fatal(iv, err)
	}
	sum, err := ParseInvite(dev, add.Invite)
	if err != nil || sum.Owner != Npub(owner) || sum.Admin != "" || !sum.ForThisDev {
		t.Fatal(sum, err)
	}
	if err := Join(dev, add.Invite); err != nil {
		t.Fatal(err)
	}
	ds, _ := loadState(dev)
	if ds.Cfg.Owner != owner || len(ds.Cfg.Admins) != 0 || ds.Cfg.Network != st.Cfg.Network {
		t.Fatal(ds.Cfg)
	}
	if m := newMesh(ds); m.check() != nil || m.owner != owner {
		t.Fatal("v2 で参加した端末が起動の前提を満たさない")
	}

	// 期限が切れた一覧では、管理者の端末は名簿に署名しない（メンバーが受け入れないため）
	r, _ := loadAdminRoster(admin)
	r.AdminSet = newOwnerFixtureFor(t, ownerSK, r.Network).set(ownerSK, r.Network, 1, []string{st.Pub}, time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour))
	saveJSON(adminRosterPath(admin), r, 0600)
	if _, err := AdminRemove(admin, "phone"); err == nil || !strings.Contains(err.Error(), "期限切れ") {
		t.Fatal("期限切れの一覧で名簿を変えた", err)
	}
}

func newOwnerFixtureFor(t *testing.T, ownerSK, net string) *ownerFixture {
	pub, _ := nostr.GetPublicKey(ownerSK)
	return &ownerFixture{t: t, net: net, ownerSK: ownerSK, owner: pub}
}

// owner adopt の CLI：署名役がなければ断る。テスト用の道は、明示したファイル（か環境変数）と yes のときだけ。
func TestOwnerCommand(t *testing.T) {
	dir := t.TempDir()
	Init(dir)
	if err := Admin(dir, []string{"create", "a"}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NMESH_TEST_OWNER_NSEC", "")
	if err := OwnerCommand(dir, []string{"adopt", "--yes"}, strings.NewReader("")); err == nil || !strings.Contains(err.Error(), "署名役がありません") {
		t.Fatal(err)
	}
	nsecFile := filepath.Join(t.TempDir(), "owner.nsec")
	os.WriteFile(nsecFile, []byte(nostr.GeneratePrivateKey()+"\n"), 0600)
	if err := OwnerCommand(dir, []string{"adopt", "--test-owner-nsec-file", nsecFile}, strings.NewReader("no\n")); err == nil {
		t.Fatal("確認なしで adopt した")
	}
	if isOwned(t, dir) {
		t.Fatal("やめたのに owner がある")
	}
	if err := OwnerCommand(dir, []string{"adopt", "--test-owner-nsec-file", nsecFile}, strings.NewReader("yes\n")); err != nil {
		t.Fatal(err)
	}
	if !isOwned(t, dir) {
		t.Fatal("owner がない")
	}
	if err := OwnerCommand(dir, []string{"nope"}, nil); err == nil {
		t.Fatal("不明なサブコマンドを受け入れた")
	}
}

func isOwned(t *testing.T, dir string) bool {
	st, err := loadState(dir)
	if err != nil {
		t.Fatal(err)
	}
	return st.Cfg.Owner != ""
}

// config.json の owner だけを書き、ほかの項目（知らない項目も）はファイルのまま残す。
func TestSaveConfigOwnerKeepsOtherFields(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"network":"n","mode":"tun","future_field":"keep"}`), 0600)
	if err := saveConfigOwner(dir, strings.Repeat("ab", 32)); err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	loadJSON(filepath.Join(dir, "config.json"), &raw)
	if raw["owner"] != strings.Repeat("ab", 32) || raw["mode"] != "tun" || raw["future_field"] != "keep" {
		t.Fatal(raw)
	}
}

// 一覧から抜く（OwnerSetAdmins）は格下げ：メンバーのまま、鍵の世代はそのまま。
// admin remove で管理者の端末を外すと、鍵を回し、同じ変更で一覧（epoch +1）からも抜く。署名役がなければ断る。
func TestOwnerDemoteAndRemoveAdmin(t *testing.T) {
	a, b, c := t.TempDir(), t.TempDir(), t.TempDir()
	for _, d := range []string{a, b, c} {
		Init(d)
	}
	if err := Admin(a, []string{"create", "a"}); err != nil {
		t.Fatal(err)
	}
	pb, pc := mustState(t, b).Pub, mustState(t, c).Pub
	pa := mustState(t, a).Pub
	AdminAdd(a, pb, "b")
	AdminAdd(a, pc, "c")
	signer, _ := newTestOwnerSigner(nostr.GeneratePrivateKey())
	ctx := context.Background()
	if _, err := OwnerAdopt(ctx, a, signer); err != nil {
		t.Fatal(err)
	}
	res, err := OwnerSetAdmins(ctx, a, signer, []string{pa, pb, pc})
	if err != nil || res.Roster.adminEpoch() != 2 {
		t.Fatal(res, err)
	}
	gen0 := res.Gen
	// 格下げ：c を一覧から抜く。メンバーのまま、鍵の世代はそのまま
	res, err = OwnerSetAdmins(ctx, a, signer, []string{pa, pb})
	if err != nil {
		t.Fatal(err)
	}
	if res.Roster.adminEpoch() != 3 || res.Roster.member(pc) == nil || res.Gen != gen0 {
		t.Fatal("格下げで鍵の世代が変わった、またはメンバーから外れた", res.Roster.adminEpoch(), res.Gen, gen0)
	}
	if slices.Contains(res.Roster.adminSetBody().pubkeys(), pc) {
		t.Fatal("c が一覧に残っている")
	}
	// 一覧にいない端末の remove は、署名役なしでよい（今までどおり）。鍵を回す
	res, err = AdminRemove(a, "c")
	if err != nil || res.Gen == gen0 || res.Roster.member(pc) != nil || res.Roster.adminEpoch() != 3 {
		t.Fatal("一覧にない端末の remove", res, err)
	}
	gen1 := res.Gen
	// 一覧にいる端末（b）の remove：署名役がなければ断る（名簿も鍵も変えない）
	if _, err := AdminRemove(a, "b"); err == nil || !strings.Contains(err.Error(), "本人の署名") {
		t.Fatal(err)
	}
	if r, _ := loadAdminRoster(a); r.member(pb) == nil || r.adminEpoch() != 3 {
		t.Fatal("断ったのに名簿が変わった")
	}
	// 署名役があれば：メンバーから外し、鍵を回し、一覧からも抜く（epoch +1）
	res, err = AdminRemoveWithSigner(ctx, a, "b", signer)
	if err != nil {
		t.Fatal(err)
	}
	if res.Roster.member(pb) != nil || res.Gen == gen1 || res.Roster.adminEpoch() != 4 {
		t.Fatal(res.Roster.adminEpoch(), res.Gen)
	}
	if set := res.Roster.adminSetBody(); len(set.Admins) != 1 || set.Admins[0].Pubkey != pa {
		t.Fatal(set)
	}
	// メンバーは新しい名簿を受け入れる
	st := mustState(t, a)
	var ev nostr.Event
	loadJSON(filepath.Join(a, "roster-event.json"), &ev)
	if _, err := acceptRoster(&ev, st.trust(), nil, time.Now(), false); err != nil {
		t.Fatal(err)
	}
}

func mustState(t *testing.T, dir string) *State {
	t.Helper()
	st, err := loadState(dir)
	if err != nil {
		t.Fatal(err)
	}
	return st
}
