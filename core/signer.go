package core

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip04"
	"github.com/nbd-wtf/go-nostr/nip44"
)

// ---- NIP-46 の署名役（DESIGN.md §19.1・§19.4、§19.5 の 3）----
//
// 署名役は、メッシュの中の小さなリレー（signer_relay.go）から依頼を受ける。やりとりは署名役の鍵（本人の鍵ではない）
// で NIP-44 に包む。本人の鍵が要る method（sign_event、nip04_*、nip44_*）は、Approver に承認を頼み、承認のときに
// 渡された OwnerKey だけで行う。core は本人の鍵を持たない（iOS では Face ID と本人の鍵はアプリの中）。
// Approver と OwnerKey は gomobile で Swift から実装できる形（文字列とエラーだけ）にしてある。

// KindNIP46 は NIP-46 のやりとりのイベント。
const KindNIP46 = 24133

// 頼む側の種類（§19.1）。nmesh の kind（21777〜21780）は SignerClientNmesh の頼む側だけに許す。
const (
	SignerClientNmesh = "nmesh" // このネットワークの管理（nmesh のコマンド）
	SignerClientApp   = "app"   // ほかのアプリ（ログインなど）
)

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

// isNmeshKind は nmesh の kind（21777〜21780）か。
func isNmeshKind(k int) bool { return k >= KindAnnounce && k <= KindAdminSet }

// Approver は承認を頼む先（iOS ではアプリの画面と Face ID、テストでは自動）。
// RequestApproval はすぐ戻る。結果はあとで Signer.Approve(id, key) か Signer.Deny(id) で返す。
// 120 秒のうちに返らなければ時間切れ。requestJSON は画面に出す中身（SignerApprovalRequest）。
type Approver interface {
	RequestApproval(id string, requestJSON string)
}

// OwnerKey は本人の鍵の操作。承認（Signer.Approve）のときにだけ渡され、その 1 つの依頼にだけ使う。
// scheme は "nip04" か "nip44"。
type OwnerKey interface {
	SignEvent(eventJSON string) (string, error)
	Encrypt(scheme, peerPubkey, plaintext string) (string, error)
	Decrypt(scheme, peerPubkey, ciphertext string) (string, error)
}

// SignerApprovalRequest は承認の画面に出す中身（Approver に JSON で渡す）。
type SignerApprovalRequest struct {
	ID           string          `json:"id"`
	Method       string          `json:"method"`
	DeviceName   string          `json:"device_name"`
	DevicePubkey string          `json:"device_pubkey"`
	ClientPubkey string          `json:"client_pubkey"`
	ClientKind   string          `json:"client_kind"`
	Perms        []string        `json:"perms,omitempty"` // connect：許す perms
	EventKind    int             `json:"event_kind,omitempty"`
	Event        json.RawMessage `json:"event,omitempty"`   // sign_event：署名する中身
	Peer         string          `json:"peer,omitempty"`    // 暗号化・復号の相手
	Preview      string          `json:"preview,omitempty"` // 暗号化する本文の先頭
	// Input は暗号化・復号の本文そのもの。iOS では承認のあとアプリが本人の鍵で操作するので、全部を渡す
	// （App Group の待ちのファイルに入り、答えたら消す。画面には Preview だけを出す）。
	Input    string        `json:"input,omitempty"`
	AdminSet *AdminSetDiff `json:"admin_set,omitempty"` // 21780：今の一覧からの差（§19.4）
	// Origin は、この iPhone の中のリレー（wss://127.0.0.1）へのつなぎの HTTP の Origin（ブラウザが付け、ページは偽れない）。
	Origin string `json:"origin,omitempty"`
}

// ---- 手元のファイル（signer.json、0600）----
// 署名役の鍵、つないだ頼む側と許可、まだ使っていない secret。CLI（nmesh signer bunker）が secret を足し、
// 起動中の署名役は依頼のたびに読み直す。iOS ではアプリが書き、拡張が読む（§19.2）。

type signerClientRec struct {
	Client string   `json:"client"` // 頼む側の公開鍵
	Device string   `json:"device"` // つないだ端末の鍵（名簿）。この iPhone の中なら signerLocalDevice。nostrconnect でまだ結んでいなければ空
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

// 頼む側ごとの決まり（Amber と同じ）。auto は、許した perms の中なら承認なしで本人の鍵を使う（Signer.key があるとき）。
const (
	SignerPolicyAuto = "auto"
	SignerPolicyAsk  = "ask"
)

type signerSecretRec struct {
	Hash string `json:"hash"` // sha256(secret) の hex
	Kind string `json:"kind"`
	Exp  int64  `json:"exp"`
}

type signerNostrConnectRec struct {
	Client string   `json:"client"`
	Secret string   `json:"secret"`
	Kind   string   `json:"kind"`
	Perms  []string `json:"perms"`
	Exp    int64    `json:"exp"`
}

type signerFile struct {
	SK           string                  `json:"sk"`
	Clients      []signerClientRec       `json:"clients"`
	Secrets      []signerSecretRec       `json:"secrets"`
	NostrConnect []signerNostrConnectRec `json:"nostrconnect,omitempty"`
}

func signerPath(dir string) string { return filepath.Join(dir, "signer.json") }

// updateSignerFile はロックを取って signer.json を読み、f で変え、保存する。なければ署名役の鍵を作る。
func updateSignerFile(dir string, now time.Time, f func(sf *signerFile) error) (*signerFile, error) {
	var out signerFile
	err := withFileLock(dir, func() error {
		var sf signerFile
		_ = loadJSON(signerPath(dir), &sf)
		if sf.SK == "" {
			sf.SK = nostr.GeneratePrivateKey()
		}
		sf.Secrets = slices.DeleteFunc(sf.Secrets, func(x signerSecretRec) bool { return x.Exp <= now.Unix() })
		sf.NostrConnect = slices.DeleteFunc(sf.NostrConnect, func(x signerNostrConnectRec) bool { return x.Exp <= now.Unix() })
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

// grantPerms は、頼まれた perms から、頼む側の種類で許せるものだけを残す。頼まれていなければ種類の既定。
// 「ほかのアプリ」には nmesh の kind を許さない（perms に入っていても外す、§19.1）。
func grantPerms(kind string, requested []string) []string {
	return grantPermsFor(kind, requested, false)
}

// signerLocalDefaultPerms は、この iPhone の中の頼む側（wss://127.0.0.1）が perms を頼まなかったときの既定。
// sign_event はどの kind でも（nmesh の kind は signEvent で断る）、暗号化と復号も。
var signerLocalDefaultPerms = []string{"sign_event", "nip04_encrypt", "nip04_decrypt", "nip44_encrypt", "nip44_decrypt"}

func grantPermsFor(kind string, requested []string, local bool) []string {
	if len(requested) == 0 && local && kind == SignerClientApp {
		return slices.Clone(signerLocalDefaultPerms)
	}
	if len(requested) == 0 {
		if kind == SignerClientNmesh {
			return []string{"sign_event:" + strconv.Itoa(KindAdminSet)}
		}
		return []string{"sign_event:22242", "sign_event:27235"}
	}
	var out []string
	for _, p := range requested {
		if kind != SignerClientNmesh {
			if k, ok := strings.CutPrefix(p, "sign_event:"); ok {
				if n, _ := strconv.Atoi(k); isNmeshKind(n) {
					continue
				}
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

// ---- 署名役 ----

// Signer は NIP-46 の署名役（鍵の要らない部分と、承認の待ち）。
type Signer struct {
	dir      string
	network  string
	owner    string // 本人の公開鍵（get_public_key に答える。鍵は持たない）
	sk, pub  string // 署名役の鍵（やりとりの暗号化）
	approver Approver
	key      OwnerKey // 本人の鍵（決まりが auto の頼む側に、承認なしで使う）。nil なら、いつもアプリに頼む
	// ratePerMin は頼む側ごとの 1 分の依頼の数（0 なら signerRatePerMin）。
	ratePerMin int
	now        func() time.Time
	adminSet   func() *AdminSet           // 今の名簿の管理者の端末の一覧（なければ nil）
	devName    func(device string) string // 端末の鍵 → 名簿の名前（画面に出す）
	logf       func(string, ...any)

	mu        sync.Mutex
	pending   map[string]*signerPending // 承認の id → 待ち
	seenReq   map[string]time.Time      // 頼む側 + 依頼の id
	rate      map[string][]time.Time    // 頼む側 → 依頼の時刻
	approvals []time.Time
	fails     map[string]*signerFails // 端末 → secret のまちがい
}

type signerPending struct {
	client string
	done   chan signerDecision
}

type signerDecision struct {
	ok     bool
	key    OwnerKey
	policy string // connect：頼む側の決まり（SignerPolicyAuto か SignerPolicyAsk）
}

type signerFails struct {
	n     int
	until time.Time
}

// newSigner は dir の signer.json（なければ作る）の鍵で署名役を作る。
func newSigner(dir, network, owner string, approver Approver) (*Signer, error) {
	if !nostr.IsValidPublicKey(owner) {
		return nil, errors.New("署名役: 本人の公開鍵が不正です")
	}
	if approver == nil {
		return nil, errors.New("署名役: 承認役がありません")
	}
	sf, err := updateSignerFile(dir, time.Now(), nil)
	if err != nil {
		return nil, err
	}
	pub, err := nostr.GetPublicKey(sf.SK)
	if err != nil {
		return nil, err
	}
	return &Signer{dir: dir, network: network, owner: owner, sk: sf.SK, pub: pub, approver: approver, now: time.Now,
		adminSet: func() *AdminSet { return nil }, devName: func(string) string { return "" }, logf: func(string, ...any) {},
		pending: map[string]*signerPending{}, seenReq: map[string]time.Time{}, rate: map[string][]time.Time{}, fails: map[string]*signerFails{}}, nil
}

// Pubkey は署名役の公開鍵（bunker の文字列の、remote-signer-pubkey）。
func (s *Signer) Pubkey() string { return s.pub }

// Approve は承認の待ち id を承認する。key は本人の鍵の操作（connect のように鍵の要らない依頼では nil でよい）。
func (s *Signer) Approve(id string, key OwnerKey) error {
	return s.decide(id, signerDecision{ok: true, key: key})
}

// ApproveConnect は connect の承認の待ち id を、頼む側の決まり policy（auto か ask）で許す。
func (s *Signer) ApproveConnect(id, policy string) error {
	if policy != SignerPolicyAuto && policy != SignerPolicyAsk {
		return errors.New("署名役: 決まりは auto か ask")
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
		return errors.New("署名役: その承認の待ちはありません（時間切れか、もう答えた）")
	}
	p.done <- d
	return nil
}

// checkRequestEvent は、リレーが受けた依頼のイベントの外側を確かめる（kind、宛先、時刻）。署名は呼ぶ側が確かめる。
func (s *Signer) checkRequestEvent(ev *nostr.Event) error {
	if ev.Kind != KindNIP46 {
		return errors.New("blocked: only kind 24133")
	}
	if p := ev.Tags.GetFirst([]string{"p", ""}); p == nil || (*p)[1] != s.pub {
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

// handle は、端末 device（名簿の端末の鍵）から来た依頼 ev に答える。答えのイベント（nil なら答えない）を返す。
// 承認の待ちのあいだ戻らない（最大 120 秒）。
func (s *Signer) handle(ctx context.Context, device string, ev *nostr.Event) *nostr.Event {
	return s.handleFrom(ctx, device, "", ev)
}

// handleFrom は handle と同じ。origin はつなぎの HTTP の Origin（なければ空）。
func (s *Signer) handleFrom(ctx context.Context, device, origin string, ev *nostr.Event) *nostr.Event {
	if s.checkRequestEvent(ev) != nil {
		return nil
	}
	ck, err := nip44.GenerateConversationKey(ev.PubKey, s.sk)
	if err != nil {
		return nil
	}
	plain, err := nip44.Decrypt(ev.Content, ck)
	if err != nil {
		return nil
	}
	var req nip46Request
	if err := json.Unmarshal([]byte(plain), &req); err != nil || req.ID == "" {
		return nil
	}
	if !s.markRequest("event", ev.ID) || !s.markRequest(ev.PubKey, req.ID) {
		return nil // 同じ依頼をもう一度（答えない）
	}
	result, err := s.dispatch(ctx, device, origin, ev.PubKey, req)
	resp := nip46Response{ID: req.ID, Result: result}
	if err != nil {
		resp = nip46Response{ID: req.ID, Error: err.Error()}
	}
	out, err := s.wrap(ev.PubKey, ck, resp)
	if err != nil {
		return nil
	}
	return out
}

// wrap は答えを NIP-44 で包み、署名役の鍵で署名する。
func (s *Signer) wrap(client string, ck [32]byte, resp nip46Response) (*nostr.Event, error) {
	b, _ := json.Marshal(resp)
	ct, err := nip44.Encrypt(string(b), ck)
	if err != nil {
		return nil, err
	}
	out := &nostr.Event{Kind: KindNIP46, CreatedAt: nostr.Timestamp(s.now().Unix()), Tags: nostr.Tags{{"p", client}}, Content: ct}
	return out, out.Sign(s.sk)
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

func (s *Signer) client(client string) *signerClientRec {
	var sf signerFile
	if loadJSON(signerPath(s.dir), &sf) != nil {
		return nil
	}
	for i := range sf.Clients {
		if sf.Clients[i].Client == client {
			return &sf.Clients[i]
		}
	}
	return nil
}

func (s *Signer) dispatch(ctx context.Context, device, origin, client string, req nip46Request) (string, error) {
	if !s.allowRate(client) {
		return "", errors.New("rate limited")
	}
	if req.Method == "connect" {
		return s.connect(ctx, device, origin, client, req.Params)
	}
	c := s.client(client)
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
		s.markUsed(client)
	}
	switch req.Method {
	case "ping":
		return "pong", nil
	case "get_public_key":
		return s.owner, nil
	case "switch_relays":
		return "null", nil // 変えない（このリレーだけ）
	case "logout":
		_, err := updateSignerFile(s.dir, s.now(), func(sf *signerFile) error {
			sf.Clients = slices.DeleteFunc(sf.Clients, func(x signerClientRec) bool { return x.Client == client })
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

// connect は bunker の secret で頼む側を結ぶ（端末 + 頼む側の公開鍵）。画面で確かめる（Face ID はいらない）。
func (s *Signer) connect(ctx context.Context, device, origin, client string, params []string) (string, error) {
	if len(params) < 1 || params[0] != s.pub {
		return "", errors.New("connect: wrong remote-signer-pubkey")
	}
	if c := s.client(client); c != nil && c.Device != "" {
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
				if x.Hash == h {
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
	if device == signerLocalDevice && kind != SignerClientApp {
		return "", errors.New("connect: only app clients on this device")
	}
	requested := []string(nil)
	if len(params) >= 3 {
		requested = parsePerms(params[2])
	}
	perms := grantPermsFor(kind, requested, device == signerLocalDevice)
	var policy string
	// 同じ Origin（同じ web アプリ）をもう許していれば、その許可と決まりを使う（ログインし直しで、もう一度は聞かない）。
	// secret はそれでも要る（Origin を偽れるのはブラウザの外のアプリだけだが、secret がその門）。
	if prev := s.originRec(device, origin, kind); prev != nil {
		perms, policy = prev.Perms, prev.Policy
	} else {
		d, err := s.approveDecision(ctx, client, SignerApprovalRequest{Method: "connect", DevicePubkey: device, ClientPubkey: client, ClientKind: kind, Perms: perms, Origin: origin})
		if err != nil {
			return "", err
		}
		policy = d.policy
	}
	if policy == "" {
		policy = SignerPolicyAsk
	}
	_, err := updateSignerFile(s.dir, s.now(), func(sf *signerFile) error {
		sf.Clients = slices.DeleteFunc(sf.Clients, func(x signerClientRec) bool { return x.Client == client })
		sf.Clients = append(sf.Clients, signerClientRec{Client: client, Device: device, Kind: kind, Perms: perms, Added: s.now().Unix(), Origin: origin, Policy: policy})
		return nil
	})
	if err != nil {
		return "", errors.New("internal error")
	}
	s.logf("署名役: 頼む側 %s をつなぎました（%s、%s、%s %s）", shortKey(client), kind, strings.Join(perms, ","), policy, origin)
	return "ack", nil
}

// originRec は、同じ端末・同じ Origin・同じ種類で、もう許した頼む側の記録（Origin が空なら nil）。
func (s *Signer) originRec(device, origin, kind string) *signerClientRec {
	if origin == "" {
		return nil
	}
	var sf signerFile
	if loadJSON(signerPath(s.dir), &sf) != nil {
		return nil
	}
	for i := range sf.Clients {
		if c := &sf.Clients[i]; c.Origin == origin && c.Device == device && c.Kind == kind {
			return c
		}
	}
	return nil
}

// markUsed は、頼む側の最後に使った時刻と数を記録する（つなぎ先の画面に出す）。
func (s *Signer) markUsed(client string) {
	updateSignerFile(s.dir, s.now(), func(sf *signerFile) error {
		for i := range sf.Clients {
			if sf.Clients[i].Client == client {
				sf.Clients[i].LastUsed = s.now().Unix()
				sf.Clients[i].Count++
			}
		}
		return nil
	})
}

// ownerKeyFor は、頼む側 c の依頼 req に使う本人の鍵。決まりが auto で本人の鍵を持っていれば承認なしで、
// そうでなければ Approver に頼む。
func (s *Signer) ownerKeyFor(ctx context.Context, c *signerClientRec, req SignerApprovalRequest) (OwnerKey, error) {
	if c.Policy == SignerPolicyAuto && s.key != nil {
		return s.key, nil
	}
	req.Origin = c.Origin
	return s.approve(ctx, c.Client, req)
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
	if isNmeshKind(ev.Kind) && c.Kind != SignerClientNmesh {
		return "", errors.New("sign_event: nmesh kinds are only for the nmesh client")
	}
	if !permAllows(c.Perms, "sign_event", ev.Kind) {
		return "", fmt.Errorf("sign_event: kind %d is not permitted", ev.Kind)
	}
	now := s.now()
	if t := ev.CreatedAt.Time(); t.Before(now.Add(-signerSignSkew)) || t.After(now.Add(signerSignSkew)) {
		return "", errors.New("sign_event: created_at out of range")
	}
	if ev.Kind == KindAdminSet {
		if err := s.checkAdminSetRequest(&ev); err != nil {
			return "", err
		}
	}
	ev.PubKey, ev.ID, ev.Sig = s.owner, "", ""
	if ev.Tags == nil {
		ev.Tags = nostr.Tags{}
	}
	body, _ := json.Marshal(ev)
	areq := SignerApprovalRequest{Method: "sign_event", DevicePubkey: c.Device, ClientPubkey: c.Client, ClientKind: c.Kind, EventKind: ev.Kind, Event: body}
	if ev.Kind == KindAdminSet {
		areq.AdminSet = adminSetDiff(ev.Content, s.adminSet())
	}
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
	if got.PubKey != s.owner || got.Kind != ev.Kind || got.Content != ev.Content || got.CreatedAt != ev.CreatedAt || !slices.EqualFunc(got.Tags, ev.Tags, func(a, b nostr.Tag) bool { return slices.Equal(a, b) }) {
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

// checkAdminSetRequest は、管理者の端末の一覧（21780）の依頼を確かめる：このネットワーク宛てで、
// 今の一覧と同じ epoch なら端末も同じ（同じ epoch で中身を変えさせない、§19.3）。
func (s *Signer) checkAdminSetRequest(ev *nostr.Event) error {
	var set AdminSet
	if err := json.Unmarshal([]byte(ev.Content), &set); err != nil || set.Type != "admins" {
		return errors.New("sign_event: bad admin set")
	}
	if set.Net != s.network {
		return errors.New("sign_event: admin set for another network")
	}
	cur := s.adminSet()
	if cur != nil && set.Epoch == cur.Epoch {
		a, b := slices.Clone(set.pubkeys()), slices.Clone(cur.pubkeys())
		slices.Sort(a)
		slices.Sort(b)
		if !slices.Equal(a, b) {
			return errors.New("sign_event: same epoch with different admins")
		}
	}
	return nil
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
	p := &signerPending{client: client, done: make(chan signerDecision, 1)}
	s.pending[id] = p
	s.mu.Unlock()

	req.ID = id
	req.DeviceName = s.devName(req.DevicePubkey)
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

// ---- nostrconnect://（頼む側が先に文字列を出す形）----

// SignerNostrConnect は nostrconnect:// の文字列を受ける。relay が自分のリレー（ownRelay）だけのときに受け、
// 頼む側が自分のリレーで購読したら、connect の答え（secret）を渡して結ぶ。ほかのリレーが書いてあれば断る（§19.1）。
func SignerNostrConnect(dir, ownRelay, uri, kind string, now time.Time) error {
	if kind != SignerClientNmesh && kind != SignerClientApp {
		return fmt.Errorf("頼む側の種類は %s か %s", SignerClientNmesh, SignerClientApp)
	}
	client, relays, secret, perms, err := parseNostrConnect(uri)
	if err != nil {
		return err
	}
	for _, r := range relays {
		if !sameRelayURL(r, ownRelay) {
			return fmt.Errorf("nostrconnect: このリレー以外は使えません（%s）。外のリレーは通しません", r)
		}
	}
	_, err = updateSignerFile(dir, now, func(sf *signerFile) error {
		sf.NostrConnect = slices.DeleteFunc(sf.NostrConnect, func(x signerNostrConnectRec) bool { return x.Client == client })
		sf.NostrConnect = append(sf.NostrConnect, signerNostrConnectRec{Client: client, Secret: secret, Kind: kind, Perms: grantPerms(kind, parsePerms(perms)), Exp: now.Add(signerSecretTTL).Unix()})
		return nil
	})
	return err
}

func parseQuery(q string) (map[string][]string, error) {
	v, err := url.ParseQuery(q)
	if err != nil {
		return nil, errors.New("クエリが不正です")
	}
	return v, nil
}

// sameRelayURL は 2 つのリレーの URL が同じか（wss だけ、ホストは小文字、末尾の / は問わない）。
func sameRelayURL(a, b string) bool {
	ua, err1 := url.Parse(a)
	ub, err2 := url.Parse(b)
	if err1 != nil || err2 != nil || ua.Scheme != "wss" || ub.Scheme != "wss" {
		return false
	}
	pa, pb := strings.TrimSuffix(ua.Path, "/"), strings.TrimSuffix(ub.Path, "/")
	return strings.EqualFold(ua.Host, ub.Host) && pa == pb
}

func parseNostrConnect(uri string) (client string, relays []string, secret, perms string, err error) {
	rest, ok := strings.CutPrefix(uri, "nostrconnect://")
	if !ok {
		return "", nil, "", "", errors.New("nostrconnect:// ではありません")
	}
	client, q, _ := strings.Cut(rest, "?")
	if !nostr.IsValidPublicKey(client) {
		return "", nil, "", "", errors.New("nostrconnect: 頼む側の公開鍵が不正です")
	}
	vals, err := parseQuery(q)
	if err != nil {
		return "", nil, "", "", err
	}
	relays = vals["relay"]
	if len(relays) == 0 {
		return "", nil, "", "", errors.New("nostrconnect: relay がありません")
	}
	if len(vals["secret"]) != 1 || vals["secret"][0] == "" {
		return "", nil, "", "", errors.New("nostrconnect: secret がありません")
	}
	if len(vals["perms"]) > 0 {
		perms = vals["perms"][0]
	}
	return client, relays, vals["secret"][0], perms, nil
}

// takeNostrConnect は、端末 device の接続が client 宛てを購読したとき、待っている nostrconnect があれば結び、
// 頼む側へ渡す connect の答え（result は secret）を返す。
func (s *Signer) takeNostrConnect(ctx context.Context, device, client string) *nostr.Event {
	var cur signerFile
	if loadJSON(signerPath(s.dir), &cur) != nil || !slices.ContainsFunc(cur.NostrConnect, func(x signerNostrConnectRec) bool { return x.Client == client }) {
		return nil // 待っているものがなければ、ファイルは書かない
	}
	var rec *signerNostrConnectRec
	sf, err := updateSignerFile(s.dir, s.now(), func(sf *signerFile) error {
		for i, x := range sf.NostrConnect {
			if x.Client == client {
				r := x
				rec = &r
				sf.NostrConnect = slices.Delete(sf.NostrConnect, i, i+1)
				break
			}
		}
		if rec == nil {
			return errors.New("none")
		}
		return nil
	})
	if err != nil || rec == nil || sf == nil {
		return nil
	}
	if _, err := s.approve(ctx, client, SignerApprovalRequest{Method: "connect", DevicePubkey: device, ClientPubkey: client, ClientKind: rec.Kind, Perms: rec.Perms}); err != nil {
		return nil
	}
	if _, err := updateSignerFile(s.dir, s.now(), func(sf *signerFile) error {
		sf.Clients = slices.DeleteFunc(sf.Clients, func(x signerClientRec) bool { return x.Client == client })
		sf.Clients = append(sf.Clients, signerClientRec{Client: client, Device: device, Kind: rec.Kind, Perms: rec.Perms, Added: s.now().Unix()})
		return nil
	}); err != nil {
		return nil
	}
	ck, err := nip44.GenerateConversationKey(client, s.sk)
	if err != nil {
		return nil
	}
	ev, err := s.wrap(client, ck, nip46Response{ID: randHex(8), Result: rec.Secret})
	if err != nil {
		return nil
	}
	return ev
}

// ---- 手元の鍵での OwnerKey と、テスト用の承認役（自動の承認は、配る nmesh のふつうの道では使わない）----

// localOwnerKey は手元の hex の秘密鍵で OwnerKey をする（テストと、iOS のアプリ）。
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
		ck, err := nip44.GenerateConversationKey(peer, k.sk)
		if err != nil {
			return "", err
		}
		return nip44.Encrypt(text, ck)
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
		ck, err := nip44.GenerateConversationKey(peer, k.sk)
		if err != nil {
			return "", err
		}
		return nip44.Decrypt(text, ck)
	}
	return "", errors.New("unknown scheme")
}

// testOnlyAutoApprover は、すべての依頼を手元の鍵ですぐ承認する（テスト用だけ。NMESH_TEST_ONLY_SIGNER_AUTO_APPROVE）。
type testOnlyAutoApprover struct {
	mu  sync.Mutex
	s   *Signer
	key OwnerKey
}

func (a *testOnlyAutoApprover) bind(s *Signer) {
	a.mu.Lock()
	a.s = s
	a.mu.Unlock()
}

func (a *testOnlyAutoApprover) RequestApproval(id, _ string) {
	a.mu.Lock()
	s := a.s
	a.mu.Unlock()
	go s.Approve(id, a.key)
}
