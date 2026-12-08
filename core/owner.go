package core

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip19"
)

// ---- 持ち主と管理者の端末の一覧（DESIGN.md §17・§19.3）----
//
// 名簿（kind 21779）に owner（本人の公開鍵）と admin_set（本人が署名した一覧、kind 21780）を足す。
// owner を覚えた端末は、Cfg.Admins ではなく、受け入れ済みの名簿の一覧の端末を管理者とする。

// KindAdminSet は管理者の端末の一覧（本人の鍵で署名）。リレーには出さず、名簿の中に入れて運ぶ。
const KindAdminSet = 21780

const (
	adminSetDefaultTTL = 365 * 24 * time.Hour // 既定 1 年（§19.7）
	adminSetMaxTTL     = 731 * 24 * time.Hour // 最大 2 年。期限なしは作らない
	clockSkew          = 10 * time.Minute     // 未来すぎる時刻の許し
)

// AdminSetEntry は一覧の1台。Name は表示だけ。
type AdminSetEntry struct {
	Pubkey string `json:"pubkey"`
	Name   string `json:"name"`
}

// AdminSet は kind 21780 の content。
type AdminSet struct {
	V      int             `json:"v"`
	Type   string          `json:"type"` // "admins"
	Net    string          `json:"net"`
	Epoch  int64           `json:"epoch"`
	Admins []AdminSetEntry `json:"admins"`
	Exp    int64           `json:"exp"`
}

func (s *AdminSet) pubkeys() []string {
	out := make([]string, 0, len(s.Admins))
	for _, a := range s.Admins {
		out = append(out, a.Pubkey)
	}
	return out
}

// OwnerSigner は本人の鍵で署名するもの。nostr.Signer と同じ形なので、go-nostr の
// nip46.BunkerClient（NIP-46 の署名役、§19.5 の 3–4）をそのまま差し込める。
type OwnerSigner interface {
	GetPublicKey(ctx context.Context) (string, error)
	SignEvent(ctx context.Context, ev *nostr.Event) error
}

// testOwnerSigner は手元の nsec で署名する。テスト用の道（nmesh owner adopt --test-owner-nsec-file、
// NMESH_TEST_OWNER_NSEC）だけで使う。本当の道は NIP-46 の署名役。
type testOwnerSigner struct{ sk string }

func newTestOwnerSigner(nsec string) (*testOwnerSigner, error) {
	nsec = strings.TrimSpace(nsec)
	sk := nsec
	if strings.HasPrefix(nsec, "nsec1") {
		_, v, err := nip19.Decode(nsec)
		if err != nil {
			return nil, errors.New("nsec の形式が不正です")
		}
		sk = v.(string)
	}
	if _, err := nostr.GetPublicKey(sk); err != nil || len(sk) != 64 {
		return nil, errors.New("nsec の形式が不正です")
	}
	return &testOwnerSigner{sk: sk}, nil
}

func (s *testOwnerSigner) GetPublicKey(context.Context) (string, error) {
	return nostr.GetPublicKey(s.sk)
}
func (s *testOwnerSigner) SignEvent(_ context.Context, ev *nostr.Event) error {
	return ev.Sign(s.sk)
}

// signAdminSet は一覧を本人に署名してもらい、返ってきたイベントを確かめる
// （署名役が中身や鍵を変えていないこと）。owner が空なら、署名役の公開鍵を持ち主とする。
func signAdminSet(ctx context.Context, signer OwnerSigner, owner string, set AdminSet, now time.Time) (*nostr.Event, error) {
	pub, err := signer.GetPublicKey(ctx)
	if err != nil {
		return nil, fmt.Errorf("署名役の公開鍵を取れません: %w", err)
	}
	if owner != "" && pub != owner {
		return nil, errors.New("署名役の鍵が、このネットワークの持ち主ではありません")
	}
	set.V, set.Type = 1, "admins"
	b, _ := json.Marshal(set)
	ev := &nostr.Event{Kind: KindAdminSet, CreatedAt: nostr.Timestamp(now.Unix()), Tags: nostr.Tags{}, Content: string(b)}
	if err := signer.SignEvent(ctx, ev); err != nil {
		return nil, fmt.Errorf("署名役が署名しませんでした: %w", err)
	}
	got, err := verifyAdminSet(ev, pub, set.Net, now, now)
	if err != nil {
		return nil, fmt.Errorf("署名役の答えが不正: %w", err)
	}
	if got.Epoch != set.Epoch || got.Exp != set.Exp || !slices.Equal(got.Admins, set.Admins) {
		return nil, errors.New("署名役の答えの中身が、頼んだものと違います")
	}
	return ev, nil
}

// verifyAdminSet は一覧を確かめる：kind 21780、owner の署名、net、未来すぎない（now）、
// 期限の長さ、時刻 at で有効（新しい名簿は at=now、手元の名簿は at=その名簿の created_at）。
func verifyAdminSet(ev *nostr.Event, owner, network string, at, now time.Time) (*AdminSet, error) {
	if ev == nil || ev.Kind != KindAdminSet {
		return nil, errors.New("一覧: kind 違い")
	}
	if ev.PubKey != owner {
		return nil, errors.New("一覧: 持ち主の署名ではない")
	}
	if ok, err := ev.CheckSignature(); !ok || err != nil {
		return nil, errors.New("一覧: 署名が不正")
	}
	created := ev.CreatedAt.Time()
	if created.After(now.Add(clockSkew)) || created.After(at.Add(clockSkew)) {
		return nil, errors.New("一覧: 時刻が未来すぎる")
	}
	var s AdminSet
	if err := json.Unmarshal([]byte(ev.Content), &s); err != nil {
		return nil, fmt.Errorf("一覧: %w", err)
	}
	if s.V != 1 || s.Type != "admins" {
		return nil, errors.New("一覧: 形式が違う")
	}
	if s.Net != network {
		return nil, errors.New("一覧: ネットワーク違い")
	}
	if s.Epoch < 1 {
		return nil, errors.New("一覧: epoch が不正")
	}
	exp := time.Unix(s.Exp, 0)
	if !exp.After(created) || exp.Sub(created) > adminSetMaxTTL {
		return nil, errors.New("一覧: 期限の長さが不正（最大 2 年）")
	}
	if !exp.After(at) {
		return nil, errors.New("一覧: 期限切れ")
	}
	if len(s.Admins) == 0 {
		return nil, errors.New("一覧: 管理者の端末がない")
	}
	seen := map[string]bool{}
	for _, a := range s.Admins {
		if len(a.Pubkey) != 64 || seen[a.Pubkey] {
			return nil, errors.New("一覧: 端末の鍵が不正か重複")
		}
		seen[a.Pubkey] = true
	}
	return &s, nil
}

// adminSetBody は名簿にある一覧の中身を、署名を確かめずに読む（受け入れ済みの名簿だけに使う）。
func (r *Roster) adminSetBody() *AdminSet {
	if r == nil || r.AdminSet == nil {
		return nil
	}
	var s AdminSet
	if json.Unmarshal([]byte(r.AdminSet.Content), &s) != nil {
		return nil
	}
	return &s
}

// adminEpoch は名簿の一覧の epoch（owner のない名簿は 0）。
func (r *Roster) adminEpoch() int64 {
	if s := r.adminSetBody(); s != nil {
		return s.Epoch
	}
	return 0
}

// rosterTrust は端末が覚えている確かめの根：ネットワークID と、持ち主（覚えていれば）か前の形の管理者の鍵。
type rosterTrust struct {
	Network string
	Admins  []string // config の admins（owner を覚えるまで使う）
	Owner   string   // config の owner（覚えたら Admins は使わない）
}

func (st *State) trust() rosterTrust {
	return rosterTrust{Network: st.Cfg.Network, Admins: st.Cfg.Admins, Owner: st.Cfg.Owner}
}

// saveConfigOwner は config.json の owner だけを書き換える（ほかの項目はファイルのまま）。
// 起動のときに上書きした設定（Start の configJSON）をファイルへ書かないため。
func saveConfigOwner(dir, owner string) error {
	return withFileLock(dir, func() error {
		path := filepath.Join(dir, "config.json")
		raw := map[string]json.RawMessage{}
		if err := loadJSON(path, &raw); err != nil {
			return err
		}
		b, _ := json.Marshal(owner)
		raw["owner"] = b
		return saveJSON(path, raw, 0600)
	})
}

// checkAdminCanSign は、管理者の端末が名簿に署名する前に、メンバーが受け入れる名簿になるかを確かめる。
// owner のある名簿では、自分が一覧にいて、一覧が今有効であること（切れたら owner renew まで名簿は変えられない）。
func checkAdminCanSign(st *State, r *Roster, now time.Time) error {
	if r.Owner == "" {
		return nil
	}
	set, err := verifyAdminSet(r.AdminSet, r.Owner, r.Network, now, now)
	if err != nil {
		return fmt.Errorf("管理者の端末の一覧が使えません（%v）。持ち主に一覧を更新してもらってください", err)
	}
	if !slices.Contains(set.pubkeys(), st.Pub) {
		return errors.New("この端末は、管理者の端末の一覧にありません")
	}
	return nil
}

// newAdminSet は epoch・端末の一覧で、今から既定の期限（1 年）の一覧を本人に署名してもらう。
func newAdminSet(ctx context.Context, signer OwnerSigner, owner, network string, epoch int64, admins []AdminSetEntry, now time.Time) (*nostr.Event, error) {
	set := AdminSet{Net: network, Epoch: epoch, Admins: admins, Exp: now.Add(adminSetDefaultTTL).Unix()}
	return signAdminSet(ctx, signer, owner, set, now)
}

// OwnerAdopt は、今の形のネットワークに持ち主を足す（nmesh owner adopt、§19.3 の移り方）。管理者の端末で実行する。
//  1. 本人に、一覧（epoch 1、今の管理者の端末の鍵）を署名してもらう。
//  2. 名簿に owner と admin_set を足し、版を上げて、今の管理者の端末の鍵で署名する。admins はそのまま
//     （前の版の端末は admins で確かめ続ける）。ネットワーク鍵の世代は変えない。
//
// 起動中のデーモンへは、使う側が Reload で知らせる。
func OwnerAdopt(ctx context.Context, dir string, signer OwnerSigner) (*AdminResult, error) {
	st, err := loadState(dir)
	if err != nil {
		return nil, err
	}
	r, err := loadAdminRoster(dir)
	if err != nil {
		return nil, err
	}
	if r.Owner != "" || st.Cfg.Owner != "" {
		return nil, errors.New("このネットワークには、もう持ち主がいます")
	}
	if !slices.Contains(r.Admins, st.Pub) {
		return nil, errors.New("この端末は名簿の管理者ではありません")
	}
	var admins []AdminSetEntry
	for _, a := range r.Admins {
		name := ""
		if mem := r.member(a); mem != nil {
			name = mem.Name
		}
		admins = append(admins, AdminSetEntry{Pubkey: a, Name: name})
	}
	owner, err := signer.GetPublicKey(ctx)
	if err != nil {
		return nil, fmt.Errorf("署名役の公開鍵を取れません: %w", err)
	}
	setEv, err := newAdminSet(ctx, signer, owner, r.Network, 1, admins, time.Now())
	if err != nil {
		return nil, err
	}
	r.Owner, r.AdminSet = owner, setEv
	res, err := adminPublish(st, r)
	if err != nil {
		return nil, err
	}
	if err := saveConfigOwner(dir, owner); err != nil {
		return nil, err
	}
	return res, nil
}

// ownerNsecForTest はテスト用の道の nsec を読む：--test-owner-nsec-file のファイル、なければ環境変数
// NMESH_TEST_OWNER_NSEC。どちらもなければ空。本当の道は NIP-46 の署名役（nmesh owner connect）。
func ownerNsecForTest(file string) (string, error) {
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(b)), nil
	}
	return strings.TrimSpace(os.Getenv("NMESH_TEST_OWNER_NSEC")), nil
}

// ownerSignerFor はコマンドが使う本人の署名役：テスト用の nsec（ファイルか環境変数）があればそれ、
// なければ nmesh owner connect でつないだ NIP-46 の署名役（メッシュの中だけ）。どちらもなければ nil, nil。
func ownerSignerFor(dir, nsecFile string) (OwnerSigner, error) {
	nsec, err := ownerNsecForTest(nsecFile)
	if err != nil {
		return nil, err
	}
	if nsec != "" {
		fmt.Fprintln(os.Stderr, "※ テスト用の道：手元の nsec で署名します（NIP-46 の署名役ではありません）。")
		return newTestOwnerSigner(nsec)
	}
	b, err := loadOwnerSigner(dir)
	if err != nil || b == nil {
		return nil, err
	}
	b.OnWait = func() {
		fmt.Fprintln(os.Stderr, "署名役（iPhone など）で承認してください（3 分待ちます）…")
	}
	return b, nil
}

var errNoOwnerSigner = errors.New("本人の鍵の署名役がありません。nmesh owner connect '<bunker://…>' で、メッシュの中の署名役につないでください" +
	"（テストでは --test-owner-nsec-file か NMESH_TEST_OWNER_NSEC）")

// OwnerCommand は nmesh owner connect|adopt|set-admins。
func OwnerCommand(dir string, args []string, stdin io.Reader) error {
	const use = "nmesh owner connect '<bunker://…>' / owner adopt [--yes] / owner set-admins <端末名>…（テスト用：--test-owner-nsec-file <ファイル>）"
	if len(args) == 0 {
		return errors.New(use)
	}
	fs := flag.NewFlagSet("owner", flag.ContinueOnError)
	nsecFile := fs.String("test-owner-nsec-file", "", "テスト用：本人の nsec を書いたファイル（本当の道は NIP-46 の署名役）")
	yes := fs.Bool("yes", false, "確認を出さない")
	var pos []string
	rest := args[1:]
	for len(rest) > 0 {
		if err := fs.Parse(rest); err != nil {
			return errors.New(use)
		}
		rest = fs.Args()
		if len(rest) > 0 {
			pos = append(pos, rest[0])
			rest = rest[1:]
		}
	}
	ctx := context.Background()
	switch args[0] {
	case "connect":
		if len(pos) != 1 {
			return errors.New(use)
		}
		fmt.Fprintln(os.Stderr, "署名役につないでいます。署名役（iPhone など）で、この端末からのつなぎを許してください…")
		owner, err := OwnerConnect(ctx, dir, pos[0], nil)
		if err != nil {
			return err
		}
		fmt.Printf("署名役につなぎました。本人の鍵: %s\n", Npub(owner))
		return nil
	case "adopt":
		if len(pos) != 0 {
			return errors.New(use)
		}
		signer, err := ownerSignerFor(dir, *nsecFile)
		if err != nil {
			return err
		}
		if signer == nil {
			return errNoOwnerSigner
		}
		if !*yes {
			fmt.Print("本人の鍵（元の nsec など）を、nmesh の外で持っていますか。なくすと管理者の端末の一覧を変えられなくなります。\n" +
				"持ち主を足すと、元の形には戻せません。続けるなら yes: ")
			line, _ := bufio.NewReader(stdin).ReadString('\n')
			if strings.TrimSpace(line) != "yes" {
				return errors.New("やめました")
			}
		}
		res, err := OwnerAdopt(ctx, dir, signer)
		if err != nil {
			return err
		}
		fmt.Printf("持ち主 %s を名簿 v%d に足しました（管理者の端末の一覧 epoch 1、期限 1 年）。\n"+
			"新しい nmesh のメンバーは、名簿が届くと持ち主を覚えます。前の版のメンバーは、今までどおり admins で確かめます。\n"+
			"全員が新しい nmesh になるまで、名簿に署名するのは今の管理者の端末だけにしてください。\n", Npub(res.Roster.Owner), res.Roster.Version)
		return nil
	case "set-admins":
		if len(pos) == 0 {
			return errors.New(use)
		}
		r, err := loadAdminRoster(dir)
		if err != nil {
			return err
		}
		var pubs []string
		for _, name := range pos {
			mem := r.byName(name)
			if mem == nil {
				return fmt.Errorf("見つかりません: %s", name)
			}
			pubs = append(pubs, mem.Pubkey)
		}
		signer, err := ownerSignerFor(dir, *nsecFile)
		if err != nil {
			return err
		}
		if signer == nil {
			return errNoOwnerSigner
		}
		res, err := OwnerSetAdmins(ctx, dir, signer, pubs)
		if err != nil {
			return err
		}
		fmt.Printf("管理者の端末の一覧を epoch %d にしました（名簿 v%d）。一覧から外した端末はメンバーのままです（鍵はそのまま）。\n", res.Roster.adminEpoch(), res.Roster.Version)
		return nil
	}
	return errors.New(use)
}

// OwnerSetAdmins は、管理者の端末の一覧を差し替える（端末を足す・抜く）。epoch を 1 上げ、本人に署名してもらい、
// この端末の鍵で名簿（版を上げる）に署名する。この端末は新しい一覧に入っていなければならない。
// 一覧から抜くのは格下げ（端末はメンバーのまま）なので、ネットワーク鍵の世代は変えない（§19.3）。
// 端末をネットワークから外すのは admin remove（鍵を回し、一覧からも抜く）。
// CLI（nmesh owner admins add|rm）は §19.5 の 4 で作る。
func OwnerSetAdmins(ctx context.Context, dir string, signer OwnerSigner, admins []string) (*AdminResult, error) {
	st, r, cur, err := loadOwnedAdminRoster(dir)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(admins, st.Pub) {
		return nil, errors.New("この端末を抜いた一覧は、この端末からは配れません（残る管理者の端末で実行してください）")
	}
	var entries []AdminSetEntry
	for _, a := range admins {
		mem := r.member(a)
		if mem == nil {
			return nil, fmt.Errorf("名簿にない端末は管理者にできません: %s", Npub(a))
		}
		entries = append(entries, AdminSetEntry{Pubkey: a, Name: mem.Name})
	}
	setEv, err := newAdminSet(ctx, signer, r.Owner, r.Network, cur.Epoch+1, entries, time.Now())
	if err != nil {
		return nil, err
	}
	r.AdminSet = setEv
	return adminPublish(st, r)
}

// OwnerRenew は、同じ一覧（同じ epoch・同じ端末）を新しい期限で署名し直してもらう（期限が切れたあとでもよい。§19.3）。
func OwnerRenew(ctx context.Context, dir string, signer OwnerSigner) (*AdminResult, error) {
	st, r, cur, err := loadOwnedAdminRoster(dir)
	if err != nil {
		return nil, err
	}
	setEv, err := newAdminSet(ctx, signer, r.Owner, r.Network, cur.Epoch, cur.Admins, time.Now())
	if err != nil {
		return nil, err
	}
	r.AdminSet = setEv
	return adminPublish(st, r)
}

// loadOwnedAdminRoster は持ち主のある管理者の名簿と、今の一覧（署名は確かめるが、期限は問わない）。
func loadOwnedAdminRoster(dir string) (*State, *Roster, *AdminSet, error) {
	st, err := loadState(dir)
	if err != nil {
		return nil, nil, nil, err
	}
	r, err := loadAdminRoster(dir)
	if err != nil {
		return nil, nil, nil, err
	}
	if r.Owner == "" {
		return nil, nil, nil, errors.New("このネットワークには持ち主がいません（先に nmesh owner adopt）")
	}
	created := r.AdminSet.CreatedAt.Time()
	cur, err := verifyAdminSet(r.AdminSet, r.Owner, r.Network, created, time.Now())
	if err != nil {
		return nil, nil, nil, err
	}
	return st, r, cur, nil
}

// adminSetWithout は、名簿の今の一覧から pub を抜いた一覧（epoch +1）を本人に署名してもらう（admin remove で、
// 外す端末が一覧にあるとき）。owner のない名簿や、pub が一覧にないときは nil を返す（一覧はそのまま）。
func adminSetWithout(ctx context.Context, signer OwnerSigner, r *Roster, pub string, now time.Time) (*nostr.Event, error) {
	if r.Owner == "" {
		return nil, nil
	}
	cur, err := verifyAdminSet(r.AdminSet, r.Owner, r.Network, r.AdminSet.CreatedAt.Time(), now)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(cur.pubkeys(), pub) {
		return nil, nil
	}
	var keep []AdminSetEntry
	for _, a := range cur.Admins {
		if a.Pubkey != pub {
			keep = append(keep, a)
		}
	}
	if len(keep) == 0 {
		return nil, errors.New("最後の管理者の端末は外せません")
	}
	if signer == nil {
		return nil, errors.New("外す端末は管理者の端末の一覧にあります。一覧から抜くには本人の署名が要ります（nmesh owner connect で署名役につないでから、もう一度）")
	}
	return newAdminSet(ctx, signer, r.Owner, r.Network, cur.Epoch+1, keep, now)
}
