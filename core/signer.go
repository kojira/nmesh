package core

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kojira/nmesh/core/nip44x"
	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip04"
)

// ---- NIP-46 のNIP-46 署名（この iPhone の中。DESIGN.md §19）----
//
// NIP-46 署名は、この iPhone の中の小さなリレー（signer_relay.go、signer_local.go）から依頼を受ける。やりとりはNIP-46 署名の鍵
// （本人の鍵ではない）で NIP-44 に包む。本人の鍵が要る method（sign_event、nip04_*、nip44_*）は、決まりが auto の
// 頼む側なら Signer.key で、ask なら Approver に承認を頼み、承認のときに渡された OwnerKey で行う。
// Approver と OwnerKey は gomobile で Swift から実装できる形（文字列とエラーだけ）にしてある。

// KindNIP46 は NIP-46 のやりとりのイベント。
const KindNIP46 = 24133

// SignerClientApp は頼む側の種類（signer.json の kind）。今は「ほかのアプリ」だけ。
const SignerClientApp = "app"

const (
	signerSecretTTL        = 10 * time.Minute  // bunker の secret（1 回限り）
	signerPendingTTL       = 120 * time.Second // 承認の待ち
	signerReqPast          = 120 * time.Second // 依頼の created_at：今より前の許し
	signerReqFuture        = 60 * time.Second  // 依頼の created_at：今より先の許し
	signerSeenTTL          = 10 * time.Minute  // 依頼の id とイベントの id を覚える時間
	signerSignSkew         = 10 * time.Minute  // 署名する中身の created_at の許し
	signerRatePerMin       = 10                // 頼む側ごとの、1 分の依頼の数
	signerApprovalsPerHour = 30                // 承認の依頼（通知）の、全体の 1 時間の数
	signerSecretMaxFails   = 5                 // secret をまちがえてよい回数（端末ごと）
	signerSecretBlock      = time.Hour         // まちがえすぎた端末の connect を断る時間
)

// signerKeyMethods は本人の鍵を使う method（perms で許すもの）。
var signerKeyMethods = []string{"sign_event", "nip04_encrypt", "nip04_decrypt", "nip44_encrypt", "nip44_decrypt"}

// isNmeshKind は nmesh の kind（21777〜21779）か。ほかのアプリには署名しない。
func isNmeshKind(k int) bool { return k >= KindAnnounce && k <= KindRoster }

// Approver は承認を頼む先（iOS ではアプリの画面、テストでは自動）。
// RequestApproval はすぐ戻る。結果はあとで Signer.Approve(id, keyring) か Signer.Deny(id) で返す。
// 120 秒のうちに返らなければ時間切れ。requestJSON は画面に出す中身（SignerApprovalRequest）。
type Approver interface {
	RequestApproval(id string, requestJSON string)
}

// OwnerKey は 1 つの本人の鍵の操作。scheme は "nip04" か "nip44"。
type OwnerKey interface {
	SignEvent(eventJSON string) (string, error)
	Encrypt(scheme, peerPubkey, plaintext string) (string, error)
	Decrypt(scheme, peerPubkey, ciphertext string) (string, error)
}

// OwnerKeyring は、いくつもの本人の鍵の操作（owner は本人の公開鍵の hex。iOS では Keychain の、その鍵の項目）。
// 決まりが auto の頼む側には、その頼む側の本人の鍵で承認なしで使う。承認（Signer.Approve）のときにも渡され、
// その 1 つの依頼に、その依頼の本人の鍵（SignerApprovalRequest.Owner）でだけ使う。
type OwnerKeyring interface {
	SignEvent(owner, eventJSON string) (string, error)
	Encrypt(owner, scheme, peerPubkey, plaintext string) (string, error)
	Decrypt(owner, scheme, peerPubkey, ciphertext string) (string, error)
}

// keyringKey は、OwnerKeyring の 1 つの本人の鍵を OwnerKey にしたもの。
type keyringKey struct {
	ring  OwnerKeyring
	owner string
}

func (k keyringKey) SignEvent(eventJSON string) (string, error) {
	return k.ring.SignEvent(k.owner, eventJSON)
}
func (k keyringKey) Encrypt(scheme, peer, text string) (string, error) {
	return k.ring.Encrypt(k.owner, scheme, peer, text)
}
func (k keyringKey) Decrypt(scheme, peer, text string) (string, error) {
	return k.ring.Decrypt(k.owner, scheme, peer, text)
}

// SignerApprovalRequest は承認の画面に出す中身（Approver に JSON で渡す）。
type SignerApprovalRequest struct {
	ID           string `json:"id"`
	Method       string `json:"method"`
	DevicePubkey string `json:"device_pubkey"` // いつも signerLocalDevice
	ClientPubkey string `json:"client_pubkey"`
	ClientKind   string `json:"client_kind"`
	// Owner は、この頼む側が結ばれた本人の公開鍵（hex）。承認の画面に「どの鍵で」を出し、その鍵で行う。
	Owner     string          `json:"owner"`
	Perms     []string        `json:"perms,omitempty"` // connect：許す perms
	EventKind int             `json:"event_kind,omitempty"`
	Event     json.RawMessage `json:"event,omitempty"`   // sign_event：署名する中身
	Peer      string          `json:"peer,omitempty"`    // 暗号化・復号の相手
	Preview   string          `json:"preview,omitempty"` // 暗号化する本文の先頭
	// Input は暗号化・復号の本文そのもの。iOS では承認のあとアプリが本人の鍵で操作するので、全部を渡す
	// （App Group の待ちのファイルに入り、答えたら消す。画面には Preview だけを出す）。
	Input string `json:"input,omitempty"`
	// Origin は、この iPhone の中のリレー（wss://127.0.0.1）へのつなぎの HTTP の Origin（ブラウザが付け、ページは偽れない）。
	Origin string `json:"origin,omitempty"`
}

// ---- 手元のファイル（signer.json、0600）----
// 本人の鍵ごとのNIP-46 署名の鍵、つないだ頼む側と許可、まだ使っていない secret。アプリが secret を足し（LocalSignerBunker）、
// 拡張の中のNIP-46 署名は依頼のたびに読み直す。
//
// 本人の鍵がいくつもあるとき（DESIGN.md §19「複数の鍵」）：NIP-46 署名の鍵（やりとりの鍵、bunker の公開鍵）は本人の鍵ごとに 1 つ。
// 頼む側・secret はどれも、どれか 1 つの本人の鍵に結ばれる（owner）。依頼は宛先（p タグ）のNIP-46 署名の鍵で、本人の鍵が決まる。
// 前の版（本人の鍵は 1 つ）の signer.json は sk だけ：それは、そのときの本人の鍵のNIP-46 署名の鍵になる（signerAdoptLegacy）。

// signerOwnerRec は、本人の鍵 1 つぶんのNIP-46 署名の鍵。
type signerOwnerRec struct {
	Owner string `json:"owner"` // 本人の公開鍵（hex）
	SK    string `json:"sk"`    // NIP-46 署名の鍵（本人の鍵ではない）
	Pub   string `json:"pub"`   // その公開鍵（bunker の remote-signer-pubkey）
}

type signerClientRec struct {
	Owner  string   `json:"owner,omitempty"` // 結ばれた本人の公開鍵（前の版の記録は、取り込みのときに付ける）
	Client string   `json:"client"`          // 頼む側の公開鍵
	Device string   `json:"device"`          // いつも signerLocalDevice（この iPhone の中）
	Kind   string   `json:"kind"`
	Perms  []string `json:"perms"`
	Added  int64    `json:"added"`
	// Origin はつないだときの HTTP の Origin（ブラウザの web アプリ）。同じ Origin の頼む側は許可と決まりを共にする。
	Origin string `json:"origin,omitempty"`
	// Policy は SignerPolicyAuto（承認なしで署名・暗号化）か SignerPolicyAsk（毎回アプリで確かめる）。空は ask。
	Policy   string `json:"policy,omitempty"`
	LastUsed int64  `json:"last_used,omitempty"`
	Count    int64  `json:"count,omitempty"` // 本人の鍵を使った依頼の数
}

// 頼む側ごとの決まり。auto は、許した perms の中なら承認なしで本人の鍵を使う（Signer.key があるとき）。
const (
	SignerPolicyAuto = "auto"
	SignerPolicyAsk  = "ask"
)

type signerSecretRec struct {
	Owner string `json:"owner,omitempty"` // この secret で結ぶ本人の公開鍵
	Hash  string `json:"hash"`            // sha256(secret) の hex
	Kind  string `json:"kind"`
	Exp   int64  `json:"exp"`
}

type signerFile struct {
	// SK は前の版（本人の鍵は 1 つ）のNIP-46 署名の鍵。まだどの本人の鍵にも結んでいないときだけある（signerAdoptLegacy）。
	SK      string            `json:"sk,omitempty"`
	Owners  []signerOwnerRec  `json:"owners,omitempty"`
	Clients []signerClientRec `json:"clients"`
	Secrets []signerSecretRec `json:"secrets"`
}

func signerPath(dir string) string { return filepath.Join(dir, "signer.json") }

// ownerByPub は、NIP-46 署名の公開鍵 pub の本人の鍵の記録（なければ nil）。
func (sf *signerFile) ownerByPub(pub string) *signerOwnerRec {
	for i := range sf.Owners {
		if sf.Owners[i].Pub == pub {
			return &sf.Owners[i]
		}
	}
	return nil
}

// ownerRec は、本人の公開鍵 owner の記録（なければ nil）。
func (sf *signerFile) ownerRec(owner string) *signerOwnerRec {
	for i := range sf.Owners {
		if sf.Owners[i].Owner == owner {
			return &sf.Owners[i]
		}
	}
	return nil
}

// clientRec は、本人の鍵 owner に結ばれた頼む側 client の記録（なければ nil）。
func (sf *signerFile) clientRec(owner, client string) *signerClientRec {
	for i := range sf.Clients {
		if c := &sf.Clients[i]; c.Owner == owner && c.Client == client {
			return c
		}
	}
	return nil
}

// signerAdoptLegacy は、前の版の signer.json（sk だけ、本人の鍵は 1 つ）を本人の鍵 owner のものにする：
// sk をその本人の鍵のNIP-46 署名の鍵に（bunker の公開鍵が変わらないので、つないだ頼む側はそのまま使える）、owner のない
// 頼む側と secret を owner に結ぶ。前の版のものがなければ何もしない。
func signerAdoptLegacy(sf *signerFile, owner string) error {
	if sf.SK == "" {
		return nil
	}
	if sf.ownerRec(owner) == nil {
		pub, err := nostr.GetPublicKey(sf.SK)
		if err != nil {
			return err
		}
		sf.Owners = append(sf.Owners, signerOwnerRec{Owner: owner, SK: sf.SK, Pub: pub})
	}
	for i := range sf.Clients {
		if sf.Clients[i].Owner == "" {
			sf.Clients[i].Owner = owner
		}
	}
	for i := range sf.Secrets {
		if sf.Secrets[i].Owner == "" {
			sf.Secrets[i].Owner = owner
		}
	}
	sf.SK = ""
	return nil
}

// ensureOwner は、本人の鍵 owner のNIP-46 署名の鍵を返す（なければ新しく作る）。前の版の鍵は、ここでは使わない
// （どの本人の鍵のものかは、アプリが Keychain を移すときに SignerAdoptLegacy で決める）。
func ensureOwner(sf *signerFile, owner string) (*signerOwnerRec, error) {
	if !nostr.IsValidPublicKey(owner) {
		return nil, errors.New(T("NIP-46 署名: 本人の公開鍵が不正です"))
	}
	if sf.ownerRec(owner) == nil {
		sk := nostr.GeneratePrivateKey()
		pub, err := nostr.GetPublicKey(sk)
		if err != nil {
			return nil, err
		}
		sf.Owners = append(sf.Owners, signerOwnerRec{Owner: owner, SK: sk, Pub: pub})
	}
	return sf.ownerRec(owner), nil
}

// SignerAdoptLegacy は、前の版の signer.json（本人の鍵は 1 つ）を本人の鍵 owner のものにする（signerAdoptLegacy）。
// アプリが、前の版の Keychain の項目（本人の鍵 1 つ）を移すときに呼ぶ。前の版のものがなければ何もしない。
func SignerAdoptLegacy(dir, owner string) error {
	if !nostr.IsValidPublicKey(owner) {
		return errors.New(T("NIP-46 署名: 本人の公開鍵が不正です"))
	}
	_, err := updateSignerFile(dir, time.Now(), func(sf *signerFile) error { return signerAdoptLegacy(sf, owner) })
	return err
}

// SignerOwnerPubkey は、本人の鍵 owner のNIP-46 署名の公開鍵（bunker の remote-signer-pubkey。なければ作る）。
func SignerOwnerPubkey(dir, owner string) (string, error) {
	var pub string
	_, err := updateSignerFile(dir, time.Now(), func(sf *signerFile) error {
		o, err := ensureOwner(sf, owner)
		if err != nil {
			return err
		}
		pub = o.Pub
		return nil
	})
	return pub, err
}

// SignerRemoveOwner は、本人の鍵 owner を消したとき：そのNIP-46 署名の鍵、結ばれた頼む側、secret を消す。
func SignerRemoveOwner(dir, owner string) error {
	_, err := updateSignerFile(dir, time.Now(), func(sf *signerFile) error {
		sf.Owners = slices.DeleteFunc(sf.Owners, func(x signerOwnerRec) bool { return x.Owner == owner })
		sf.Clients = slices.DeleteFunc(sf.Clients, func(x signerClientRec) bool { return x.Owner == owner })
		sf.Secrets = slices.DeleteFunc(sf.Secrets, func(x signerSecretRec) bool { return x.Owner == owner })
		return nil
	})
	return err
}

// updateSignerFile はロックを取って signer.json を読み、f で変え、保存する。
func updateSignerFile(dir string, now time.Time, f func(sf *signerFile) error) (*signerFile, error) {
	var out signerFile
	err := withFileLock(dir, func() error {
		var sf signerFile
		_ = loadJSON(signerPath(dir), &sf)
		sf.Secrets = slices.DeleteFunc(sf.Secrets, func(x signerSecretRec) bool { return x.Exp <= now.Unix() })
		if f != nil {
			if err := f(&sf); err != nil {
				return err
			}
		}
		out = sf
		return saveJSON(signerPath(dir), sf, 0600)
	})
	return &out, err
}

func secretHash(secret string) string {
	h := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(h[:])
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// parsePerms は NIP-46 の perms（method[:params] をカンマでつないだもの）を読む。本人の鍵を使う method だけを残す
// （ping などは、つないだらいつも使える）。
func parsePerms(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		method, param, hasParam := strings.Cut(p, ":")
		if !slices.Contains(signerKeyMethods, method) {
			continue
		}
		if hasParam {
			if method != "sign_event" {
				p = method // params は sign_event の kind だけ
			} else if k, err := strconv.Atoi(param); err != nil || k < 0 {
				continue
			} else {
				p = "sign_event:" + strconv.Itoa(k)
			}
		}
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// signerDefaultPerms は、頼む側が perms を頼まなかったときの既定。sign_event はどの kind でも
// （nmesh の kind は signEvent で断る）、暗号化と復号も。
var signerDefaultPerms = []string{"sign_event", "nip04_encrypt", "nip04_decrypt", "nip44_encrypt", "nip44_decrypt"}

// grantPerms は、頼まれた perms から nmesh の kind を外す（頼まれていなければ既定）。
func grantPerms(requested []string) []string {
	if len(requested) == 0 {
		return slices.Clone(signerDefaultPerms)
	}
	var out []string
	for _, p := range requested {
		if k, ok := strings.CutPrefix(p, "sign_event:"); ok {
			if n, _ := strconv.Atoi(k); isNmeshKind(n) {
				continue
			}
		}
		out = append(out, p)
	}
	return out
}

// permAllows は、許可 perms で method（sign_event なら kind も）が使えるか。
func permAllows(perms []string, method string, kind int) bool {
	if method == "sign_event" {
		return slices.Contains(perms, "sign_event") || slices.Contains(perms, "sign_event:"+strconv.Itoa(kind))
	}
	return slices.Contains(perms, method)
}

// ---- NIP-46 署名 ----

// Signer は NIP-46 のNIP-46 署名（鍵の要らない部分と、承認の待ち）。本人の鍵とNIP-46 署名の鍵は signer.json の owners
// （依頼のたびに読む。アプリが鍵を足したり消したりしても、止めずにそのまま使える）。
type Signer struct {
	dir      string
	approver Approver
	keyring  OwnerKeyring // 本人の鍵（決まりが auto の頼む側に、承認なしで使う）。nil なら、いつもアプリに頼む
	// ratePerMin は頼む側ごとの 1 分の依頼の数（0 なら signerRatePerMin）。
	ratePerMin int
	now        func() time.Time
	logf       func(string, ...any)

	mu        sync.Mutex
	pending   map[string]*signerPending // 承認の id → 待ち
	seenReq   map[string]time.Time      // 頼む側 + 依頼の id
	rate      map[string][]time.Time    // 頼む側 → 依頼の時刻
	approvals []time.Time
	fails     map[string]*signerFails // 端末 → secret のまちがい
}

type signerPending struct {
	client string // 本人の鍵 + 頼む側（clientKey）
	owner  string // 依頼の本人の鍵（承認で渡された OwnerKeyring の、この鍵だけを使う）
	done   chan signerDecision
}

type signerDecision struct {
	ok     bool
	ring   OwnerKeyring
	key    OwnerKey // ring の、依頼の本人の鍵（decide が作る）
	policy string   // connect：頼む側の決まり（SignerPolicyAuto か SignerPolicyAsk）
}

type signerFails struct {
	n     int
	until time.Time
}

// newSigner は dir の signer.json（なければ作る）でNIP-46 署名を作る。
func newSigner(dir string, approver Approver) (*Signer, error) {
	if approver == nil {
		return nil, errors.New(T("NIP-46 署名: 承認役がありません"))
	}
	if _, err := updateSignerFile(dir, time.Now(), nil); err != nil {
		return nil, err
	}
	return &Signer{dir: dir, approver: approver, now: time.Now, logf: func(string, ...any) {},
		pending: map[string]*signerPending{}, seenReq: map[string]time.Time{}, rate: map[string][]time.Time{}, fails: map[string]*signerFails{}}, nil
}

// clientKey は、本人の鍵 owner に結ばれた頼む側 client の、待ち・回数の制限・同じ依頼の目印（本人の鍵ごとに分ける）。
func clientKey(owner, client string) string { return owner + "/" + client }

// ownerFor は、依頼のイベントの宛先（p タグ）のNIP-46 署名の鍵の、本人の鍵の記録（なければ nil）。
func (s *Signer) ownerFor(ev *nostr.Event) *signerOwnerRec {
	p := ev.Tags.GetFirst([]string{"p", ""})
	if p == nil {
		return nil
	}
	var sf signerFile
	if loadJSON(signerPath(s.dir), &sf) != nil {
		return nil
	}
	return sf.ownerByPub((*p)[1])
}

// Approve は承認の待ち id を承認する。ring は本人の鍵の操作で、その依頼の本人の鍵だけを使う
// （connect のように鍵の要らない依頼では nil でよい）。
func (s *Signer) Approve(id string, ring OwnerKeyring) error {
	return s.decide(id, signerDecision{ok: true, ring: ring})
}

// ApproveConnect は connect の承認の待ち id を、頼む側の決まり policy（auto か ask）で許す。
func (s *Signer) ApproveConnect(id, policy string) error {
	if policy != SignerPolicyAuto && policy != SignerPolicyAsk {
		return errors.New(T("NIP-46 署名: 決まりは auto か ask"))
	}
	return s.decide(id, signerDecision{ok: true, policy: policy})
}

// Deny は承認の待ち id を断る。
func (s *Signer) Deny(id string) error { return s.decide(id, signerDecision{}) }

func (s *Signer) decide(id string, d signerDecision) error {
	s.mu.Lock()
	p := s.pending[id]
	delete(s.pending, id)
	s.mu.Unlock()
	if p == nil {
		return errors.New(T("NIP-46 署名: その承認の待ちはありません（時間切れか、もう答えた）"))
	}
	if d.ring != nil {
		d.key = keyringKey{ring: d.ring, owner: p.owner}
	}
	p.done <- d
	return nil
}

// checkRequestEvent は、リレーが受けた依頼のイベントの外側を確かめる（kind、宛先、時刻）。署名は呼ぶ側が確かめる。
func (s *Signer) checkRequestEvent(ev *nostr.Event) error {
	if ev.Kind != KindNIP46 {
		return errors.New("blocked: only kind 24133")
	}
	if s.ownerFor(ev) == nil {
		return errors.New("blocked: not for this signer")
	}
	now := s.now()
	t := ev.CreatedAt.Time()
	if t.Before(now.Add(-signerReqPast)) || t.After(now.Add(signerReqFuture)) {
		return errors.New("invalid: created_at out of range")
	}
	return nil
}

type nip46Request struct {
	ID     string   `json:"id"`
	Method string   `json:"method"`
	Params []string `json:"params"`
}

type nip46Response struct {
	ID     string `json:"id"`
	Result string `json:"result,omitempty"`
	Error  string `json:"error,omitempty"`
}

// handle は、device（signerLocalDevice）から来た依頼 ev に答える。答えのイベント（nil なら答えない）を返す。
// 承認の待ちのあいだ戻らない（最大 120 秒）。
func (s *Signer) handle(ctx context.Context, device string, ev *nostr.Event) *nostr.Event {
	return s.handleFrom(ctx, device, "", ev)
}

// handleFrom は handle と同じ。origin はつなぎの HTTP の Origin（なければ空）。
func (s *Signer) handleFrom(ctx context.Context, device, origin string, ev *nostr.Event) *nostr.Event {
	if s.checkRequestEvent(ev) != nil {
		return nil
	}
	o := s.ownerFor(ev)
	if o == nil {
		return nil
	}
	ck, err := nip44x.GenerateConversationKey(ev.PubKey, o.SK)
	if err != nil {
		return nil
	}
	plain, err := nip44x.Decrypt(ev.Content, ck)
	if err != nil {
		return nil
	}
	var req nip46Request
	if err := json.Unmarshal([]byte(plain), &req); err != nil || req.ID == "" {
		return nil
	}
	if !s.markRequest("event", ev.ID) || !s.markRequest(clientKey(o.Owner, ev.PubKey), req.ID) {
		return nil // 同じ依頼をもう一度（答えない）
	}
	result, err := s.dispatch(ctx, device, origin, o, ev.PubKey, req)
	resp := nip46Response{ID: req.ID, Result: result}
	if err != nil {
		resp = nip46Response{ID: req.ID, Error: err.Error()}
	}
	out, err := s.wrap(o.SK, ev.PubKey, ck, resp)
	if err != nil {
		return nil
	}
	return out
}

// wrap は答えを NIP-44 で包み、NIP-46 署名の鍵 sk で署名する。
func (s *Signer) wrap(sk, client string, ck [32]byte, resp nip46Response) (*nostr.Event, error) {
	b, _ := json.Marshal(resp)
	ct, err := nip44x.Encrypt(string(b), ck)
	if err != nil {
		return nil, err
	}
	out := &nostr.Event{Kind: KindNIP46, CreatedAt: nostr.Timestamp(s.now().Unix()), Tags: nostr.Tags{{"p", client}}, Content: ct}
	return out, out.Sign(sk)
}

// markRequest は頼む側の依頼の id を 10 分覚える。もう見たものなら false。
func (s *Signer) markRequest(client, id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for k, t := range s.seenReq {
		if now.Sub(t) > signerSeenTTL {
			delete(s.seenReq, k)
		}
	}
	k := client + "/" + id
	if _, ok := s.seenReq[k]; ok {
		return false
	}
	s.seenReq[k] = now
	return true
}

// allowRate は頼む側ごとの 1 分 10 件。
func (s *Signer) allowRate(client string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	ts := slices.DeleteFunc(s.rate[client], func(t time.Time) bool { return now.Sub(t) >= time.Minute })
	limit := signerRatePerMin
	if s.ratePerMin > 0 {
		limit = s.ratePerMin
	}
	if len(ts) >= limit {
		s.rate[client] = ts
		return false
	}
	s.rate[client] = append(ts, now)
	return true
}

// client は、本人の鍵 owner に結ばれた頼む側 client の記録（なければ nil）。
func (s *Signer) client(owner, client string) *signerClientRec {
	var sf signerFile
	if loadJSON(signerPath(s.dir), &sf) != nil {
		return nil
	}
	return sf.clientRec(owner, client)
}

func (s *Signer) dispatch(ctx context.Context, device, origin string, o *signerOwnerRec, client string, req nip46Request) (string, error) {
	if !s.allowRate(clientKey(o.Owner, client)) {
		return "", errors.New("rate limited")
	}
	if req.Method == "connect" {
		return s.connect(ctx, device, origin, o, client, req.Params)
	}
	c := s.client(o.Owner, client)
	if c == nil || c.Device == "" {
		return "", errors.New("not connected")
	}
	if c.Device != device {
		return "", errors.New("this client is connected from another device")
	}
	if c.Origin != origin {
		return "", errors.New("this client is connected from another origin")
	}
	switch req.Method {
	case "get_public_key", "sign_event", "nip04_encrypt", "nip04_decrypt", "nip44_encrypt", "nip44_decrypt":
		s.markUsed(o.Owner, client)
	}
	switch req.Method {
	case "ping":
		return "pong", nil
	case "get_public_key":
		return c.Owner, nil
	case "switch_relays":
		return "null", nil // 変えない（このリレーだけ）
	case "logout":
		_, err := updateSignerFile(s.dir, s.now(), func(sf *signerFile) error {
			sf.Clients = slices.DeleteFunc(sf.Clients, func(x signerClientRec) bool { return x.Owner == o.Owner && x.Client == client })
			return nil
		})
		if err != nil {
			return "", errors.New("internal error")
		}
		return "ack", nil
	case "sign_event":
		return s.signEvent(ctx, c, req.Params)
	case "nip04_encrypt", "nip04_decrypt", "nip44_encrypt", "nip44_decrypt":
		return s.crypt(ctx, c, req.Method, req.Params)
	}
	// get_relays、create_account（nmesh は鍵を作らない）など、今の仕様にないもの・知らないもの
	return "", fmt.Errorf("unknown method: %s", req.Method)
}

// connect は bunker の secret で頼む側を結ぶ。画面で 1 回だけ確かめ、決まり（auto か ask）を選んでもらう（Face ID はいらない）。
// 頼む側は、依頼の宛先のNIP-46 署名の鍵の本人の鍵 o に結ばれる（secret も o のものだけ）。
func (s *Signer) connect(ctx context.Context, device, origin string, o *signerOwnerRec, client string, params []string) (string, error) {
	if len(params) < 1 || params[0] != o.Pub {
		return "", errors.New("connect: wrong remote-signer-pubkey")
	}
	if c := s.client(o.Owner, client); c != nil && c.Device != "" {
		if c.Device != device {
			return "", errors.New("this client is connected from another device")
		}
		if c.Origin != origin {
			return "", errors.New("this client is connected from another origin")
		}
		return "ack", nil // もうつないでいる（つなぎ直し）
	}
	now := s.now()
	s.mu.Lock()
	f := s.fails[device]
	if f != nil && now.Before(f.until) {
		s.mu.Unlock()
		return "", errors.New("connect: too many wrong secrets; try again later")
	}
	s.mu.Unlock()
	secret := ""
	if len(params) >= 2 {
		secret = params[1]
	}
	var kind string
	if secret != "" {
		h := secretHash(secret)
		_, err := updateSignerFile(s.dir, now, func(sf *signerFile) error {
			for i, x := range sf.Secrets {
				if x.Hash == h && x.Owner == o.Owner {
					kind = x.Kind
					sf.Secrets = slices.Delete(sf.Secrets, i, i+1) // 1 回限り
					return nil
				}
			}
			return errors.New("no")
		})
		if err != nil {
			kind = ""
		}
	}
	if kind == "" {
		s.mu.Lock()
		f := s.fails[device]
		if f == nil || now.After(f.until) && !f.until.IsZero() {
			f = &signerFails{}
			s.fails[device] = f
		}
		f.n++
		if f.n >= signerSecretMaxFails {
			f.until = now.Add(signerSecretBlock)
		}
		s.mu.Unlock()
		return "", errors.New("connect: invalid or expired secret")
	}
	if kind != SignerClientApp {
		return "", errors.New("connect: only app clients")
	}
	requested := []string(nil)
	if len(params) >= 3 {
		requested = parsePerms(params[2])
	}
	perms := grantPerms(requested)
	var policy string
	// 同じ Origin（同じ web アプリ）をもう許していれば、その許可と決まりを使う（ログインし直しで、もう一度は聞かない）。
	// secret はそれでも要る（Origin を偽れるのはブラウザの外のアプリだけだが、secret がその門）。
	// 本人の鍵ごと（ほかの鍵で許した Origin は、この鍵では新しく許す）。
	if prev := s.originRec(o.Owner, device, origin, kind); prev != nil {
		perms, policy = prev.Perms, prev.Policy
	} else {
		d, err := s.approveDecision(ctx, clientKey(o.Owner, client), SignerApprovalRequest{Method: "connect", DevicePubkey: device, ClientPubkey: client, ClientKind: kind, Owner: o.Owner, Perms: perms, Origin: origin})
		if err != nil {
			return "", err
		}
		policy = d.policy
	}
	if policy == "" {
		policy = SignerPolicyAsk
	}
	_, err := updateSignerFile(s.dir, s.now(), func(sf *signerFile) error {
		if sf.ownerRec(o.Owner) == nil {
			return errors.New("owner removed")
		}
		sf.Clients = slices.DeleteFunc(sf.Clients, func(x signerClientRec) bool { return x.Owner == o.Owner && x.Client == client })
		sf.Clients = append(sf.Clients, signerClientRec{Owner: o.Owner, Client: client, Device: device, Kind: kind, Perms: perms, Added: s.now().Unix(), Origin: origin, Policy: policy})
		return nil
	})
	if err != nil {
		return "", errors.New("internal error")
	}
	s.logf(T("NIP-46 署名: 頼む側 %s をつなぎました（%s、%s、%s %s、本人の鍵 %s）"), shortKey(client), kind, strings.Join(perms, ","), policy, origin, shortKey(o.Owner))
	return "ack", nil
}

// originRec は、同じ本人の鍵・同じ端末・同じ Origin・同じ種類で、もう許した頼む側の記録（Origin が空なら nil）。
func (s *Signer) originRec(owner, device, origin, kind string) *signerClientRec {
	if origin == "" {
		return nil
	}
	var sf signerFile
	if loadJSON(signerPath(s.dir), &sf) != nil {
		return nil
	}
	for i := range sf.Clients {
		if c := &sf.Clients[i]; c.Owner == owner && c.Origin == origin && c.Device == device && c.Kind == kind {
			return c
		}
	}
	return nil
}

// markUsed は、頼む側の最後に使った時刻と数を記録する（つなぎ先の画面に出す）。
func (s *Signer) markUsed(owner, client string) {
	updateSignerFile(s.dir, s.now(), func(sf *signerFile) error {
		if c := sf.clientRec(owner, client); c != nil {
			c.LastUsed = s.now().Unix()
			c.Count++
		}
		return nil
	})
}

// ownerKeyFor は、頼む側 c の依頼 req に使う本人の鍵（c が結ばれた鍵）。決まりが auto で本人の鍵を持っていれば承認なしで、
// そうでなければ Approver に頼む。
func (s *Signer) ownerKeyFor(ctx context.Context, c *signerClientRec, req SignerApprovalRequest) (OwnerKey, error) {
	if c.Policy == SignerPolicyAuto && s.keyring != nil {
		return keyringKey{ring: s.keyring, owner: c.Owner}, nil
	}
	req.Origin = c.Origin
	req.Owner = c.Owner
	return s.approve(ctx, clientKey(c.Owner, c.Client), req)
}

func shortKey(k string) string {
	if len(k) > 12 {
		return k[:12]
	}
	return k
}

func (s *Signer) signEvent(ctx context.Context, c *signerClientRec, params []string) (string, error) {
	if len(params) != 1 {
		return "", errors.New("sign_event: bad params")
	}
	var ev nostr.Event
	if err := json.Unmarshal([]byte(params[0]), &ev); err != nil {
		return "", errors.New("sign_event: bad event")
	}
	if isNmeshKind(ev.Kind) {
		return "", errors.New("sign_event: nmesh kinds are not signed for apps")
	}
	if !permAllows(c.Perms, "sign_event", ev.Kind) {
		return "", fmt.Errorf("sign_event: kind %d is not permitted", ev.Kind)
	}
	now := s.now()
	if t := ev.CreatedAt.Time(); t.Before(now.Add(-signerSignSkew)) || t.After(now.Add(signerSignSkew)) {
		return "", errors.New("sign_event: created_at out of range")
	}
	ev.PubKey, ev.ID, ev.Sig = c.Owner, "", ""
	if ev.Tags == nil {
		ev.Tags = nostr.Tags{}
	}
	body, _ := json.Marshal(ev)
	areq := SignerApprovalRequest{Method: "sign_event", DevicePubkey: c.Device, ClientPubkey: c.Client, ClientKind: c.Kind, EventKind: ev.Kind, Event: body}
	key, err := s.ownerKeyFor(ctx, c, areq)
	if err != nil {
		return "", err
	}
	out, err := key.SignEvent(string(body))
	if err != nil {
		return "", errors.New("sign_event: owner key failed")
	}
	var got nostr.Event
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		return "", errors.New("sign_event: owner key returned a bad event")
	}
	if got.PubKey != c.Owner || got.Kind != ev.Kind || got.Content != ev.Content || got.CreatedAt != ev.CreatedAt || !slices.EqualFunc(got.Tags, ev.Tags, func(a, b nostr.Tag) bool { return slices.Equal(a, b) }) {
		return "", errors.New("sign_event: owner key changed the event")
	}
	if !got.CheckID() {
		return "", errors.New("sign_event: owner key returned a bad id")
	}
	if ok, _ := got.CheckSignature(); !ok {
		return "", errors.New("sign_event: owner key returned a bad signature")
	}
	b, _ := json.Marshal(got)
	return string(b), nil
}

func (s *Signer) crypt(ctx context.Context, c *signerClientRec, method string, params []string) (string, error) {
	if !permAllows(c.Perms, method, 0) {
		return "", fmt.Errorf("%s is not permitted", method)
	}
	if len(params) != 2 || !nostr.IsValidPublicKey(params[0]) {
		return "", fmt.Errorf("%s: bad params", method)
	}
	scheme, op, _ := strings.Cut(method, "_")
	req := SignerApprovalRequest{Method: method, DevicePubkey: c.Device, ClientPubkey: c.Client, ClientKind: c.Kind, Peer: params[0], Input: params[1]}
	if op == "encrypt" {
		req.Preview = preview(params[1])
	}
	key, err := s.ownerKeyFor(ctx, c, req)
	if err != nil {
		return "", err
	}
	var out string
	if op == "encrypt" {
		out, err = key.Encrypt(scheme, params[0], params[1])
	} else {
		out, err = key.Decrypt(scheme, params[0], params[1])
	}
	if err != nil {
		return "", fmt.Errorf("%s: failed", method)
	}
	return out, nil
}

func preview(s string) string {
	r := []rune(s)
	if len(r) > 80 {
		return string(r[:80]) + "…"
	}
	return s
}

// approve は Approver に承認を頼み、承認・拒否・時間切れまで待つ。頼む側ごとに待ちは 1 つ（2 つ目は busy）、
// 承認の依頼は全体で 1 時間 30 件まで。承認なら、渡された本人の鍵の操作を返す。
func (s *Signer) approve(ctx context.Context, client string, req SignerApprovalRequest) (OwnerKey, error) {
	d, err := s.approveDecision(ctx, client, req)
	return d.key, err
}

func (s *Signer) approveDecision(ctx context.Context, client string, req SignerApprovalRequest) (signerDecision, error) {
	s.mu.Lock()
	for _, p := range s.pending {
		if p.client == client {
			s.mu.Unlock()
			return signerDecision{}, errors.New("busy")
		}
	}
	now := s.now()
	s.approvals = slices.DeleteFunc(s.approvals, func(t time.Time) bool { return now.Sub(t) >= time.Hour })
	if len(s.approvals) >= signerApprovalsPerHour {
		s.mu.Unlock()
		return signerDecision{}, errors.New("rate limited")
	}
	s.approvals = append(s.approvals, now)
	id := randHex(16)
	p := &signerPending{client: client, owner: req.Owner, done: make(chan signerDecision, 1)}
	s.pending[id] = p
	s.mu.Unlock()

	req.ID = id
	b, _ := json.Marshal(req)
	s.approver.RequestApproval(id, string(b))
	timer := time.NewTimer(signerPendingTTL)
	defer timer.Stop()
	select {
	case d := <-p.done:
		if !d.ok {
			return signerDecision{}, errors.New("denied")
		}
		if req.Method != "connect" && d.key == nil {
			return signerDecision{}, errors.New("denied")
		}
		return d, nil
	case <-timer.C:
	case <-ctx.Done():
	}
	s.mu.Lock()
	delete(s.pending, id)
	s.mu.Unlock()
	return signerDecision{}, errors.New("timeout")
}

// ---- 手元の鍵での OwnerKey ----

// localOwnerKey は手元の hex の秘密鍵で OwnerKey をする（テストと、iOS のアプリの OwnerSignEvent など）。
type localOwnerKey struct{ sk string }

func (k localOwnerKey) SignEvent(eventJSON string) (string, error) {
	var ev nostr.Event
	if err := json.Unmarshal([]byte(eventJSON), &ev); err != nil {
		return "", err
	}
	if err := ev.Sign(k.sk); err != nil {
		return "", err
	}
	b, _ := json.Marshal(ev)
	return string(b), nil
}

func (k localOwnerKey) Encrypt(scheme, peer, text string) (string, error) {
	switch scheme {
	case "nip04":
		ss, err := nip04.ComputeSharedSecret(peer, k.sk)
		if err != nil {
			return "", err
		}
		return nip04.Encrypt(text, ss)
	case "nip44":
		ck, err := nip44x.GenerateConversationKey(peer, k.sk)
		if err != nil {
			return "", err
		}
		return nip44x.Encrypt(text, ck)
	}
	return "", errors.New("unknown scheme")
}

func (k localOwnerKey) Decrypt(scheme, peer, text string) (string, error) {
	switch scheme {
	case "nip04":
		ss, err := nip04.ComputeSharedSecret(peer, k.sk)
		if err != nil {
			return "", err
		}
		return nip04.Decrypt(text, ss)
	case "nip44":
		ck, err := nip44x.GenerateConversationKey(peer, k.sk)
		if err != nil {
			return "", err
		}
		return nip44x.Decrypt(text, ck)
	}
	return "", errors.New("unknown scheme")
}
