// Package nmesh は iOS（gomobile bind）向けの、小さな入口。
// NEPacketTunnelProvider から呼ぶ。プロセスの中で動かす nmesh は1つだけ。
//
//	SetLogger / SetPacketWriter → Start(stateDir, configJSON) → WritePacket …
//	NWPathMonitor の変化で NetworkChanged、終わるときに Stop。
package nmesh

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/kojira/nmesh/core"
)

// Logger は1行ずつログを受け取る（Swift 側で実装する）。
type Logger interface {
	Log(line string)
}

// PacketWriter は、メッシュから OS へ渡す IP パケットを受け取る（packetFlow.writePackets へ）。
// 渡すバイト列は呼び出しの間だけ有効なので、必要ならコピーする。
type PacketWriter interface {
	WritePacket(pkt []byte)
}

var (
	mu     sync.Mutex
	node   *core.Node
	logger Logger
	writer PacketWriter
)

// SetLogger はログの受け取り先。Start の前に呼ぶ。nil なら標準のログへ。
func SetLogger(l Logger) {
	mu.Lock()
	logger = l
	mu.Unlock()
}

// SetPacketWriter はメッシュから OS へのパケットの受け取り先。いつ呼んでもよい。
func SetPacketWriter(w PacketWriter) {
	mu.Lock()
	writer = w
	n := node
	mu.Unlock()
	if n != nil {
		n.SetPacketWriter(packetFunc(w))
	}
}

func packetFunc(w PacketWriter) func([]byte) {
	if w == nil {
		return nil
	}
	return w.WritePacket
}

// Start は stateDir（App Group のコンテナ）の鍵と config.json を読み、
// configJSON（config.json と同じ形。空でもよい）で上書きして起動する。
// iOS では {"mode":"packetflow","socks":"","dns":""} を渡す。
// 名簿を受け取るまでは、パケットは流れない（Status の me が null のまま）。
func Start(stateDir, configJSON string) error {
	mu.Lock()
	defer mu.Unlock()
	if node != nil {
		node.Stop()
		node = nil
	}
	var logf func(string)
	if l := logger; l != nil {
		logf = l.Log
	}
	n, err := core.Start(stateDir, []byte(configJSON), logf)
	if err != nil {
		return err
	}
	n.SetPacketWriter(packetFunc(writer))
	node = n
	return nil
}

// Stop は止まるまで待つ。起動していなければ何もしない。
func Stop() {
	mu.Lock()
	n := node
	node = nil
	mu.Unlock()
	if n != nil {
		n.Stop()
	}
}

// Status は1つのネットワークの状態の JSON（core.Status の形）。起動していなければ "{}"。
// cidr（経路）、domain、dns_ip（packetflow の DNS、198.18.0.53）、me.ip（自分のアドレス）を、
// NEPacketTunnelNetworkSettings に使う。core は複数のネットワークを持てるが（DESIGN §21）、
// アプリはまだ1つだけを使うので、最初のネットワークを返す。
func Status() string {
	mu.Lock()
	n := node
	mu.Unlock()
	if n == nil {
		return "{}"
	}
	var ns core.NodeStatus
	if err := json.Unmarshal(n.Status(), &ns); err != nil || len(ns.Networks) == 0 {
		return "{}"
	}
	st := ns.Networks[0]
	st.Mem = ns.Mem
	if st.Running {
		st.DNSIP = ns.DNSIP
	} else {
		st.DNSIP = "" // 名簿を待っている間は、トンネルの設定をまだしない（dns_ip が出るのを待つ）
	}
	b, _ := json.Marshal(st)
	return string(b)
}

// NodeStatus は、すべてのネットワークの状態の JSON（core.NodeStatus の形：{"dns_ip","networks":[…],"mem"}）。
// 起動していなければ "{}"。拡張は、running で me のあるネットワークを全部トンネルの設定に入れる（DESIGN §21.7）。
func NodeStatus() string {
	mu.Lock()
	n := node
	mu.Unlock()
	if n == nil {
		return "{}"
	}
	return string(n.Status())
}

// Running は、core が起動していて、まだ止まっていないか（動いているネットワークが全部エラーで止まると、core も止まる）。
func Running() bool { return liveNode() != nil }

// liveNode は、止まっていない core（なければ nil）。
func liveNode() *core.Node {
	mu.Lock()
	n := node
	mu.Unlock()
	if n == nil {
		return nil
	}
	select {
	case <-n.Done():
		return nil
	default:
		return n
	}
}

// ---- ネットワークの一覧、オン・オフ、参加・作る・抜ける（DESIGN §21.7）----

// MaxEnabledNetworks は、iOS で同時にオンにできるネットワークの数（§21.7。拡張のメモリの上限のため）。
const MaxEnabledNetworks = 4

// Networks は、この端末のネットワークの一覧（core.NetEntry の JSON 配列）。起動中なら、動いているか・
// つながっている数・ぶつかりも入る。
func Networks(stateDir string) (string, error) {
	n := liveNode()
	if n != nil {
		return toJSON(nonNil(n.Networks()), nil)
	}
	l, err := core.ListNetworks(stateDir)
	return toJSON(nonNil(l), err)
}

func nonNil(l []core.NetEntry) []core.NetEntry {
	if l == nil {
		return []core.NetEntry{}
	}
	return l
}

// NetDir は、ネットワーク id の状態ディレクトリ。Info・Admin*・CA* にこれを渡すと、そのネットワークを扱う。
func NetDir(stateDir, id string) string { return core.NetDir(stateDir, id) }

// SetNetworkEnabled は、ネットワーク id をオン・オフする（config.json に書く）。起動中なら止めずに反映する
// （オフ：その Mesh を止める。オン：起動する。トンネルの設定は拡張が NodeStatus を見てやり直す）。
// オンにして MaxEnabledNetworks を超えるときはエラー。
func SetNetworkEnabled(stateDir, id string, on bool) error {
	l, err := core.ListNetworks(stateDir)
	if err != nil {
		return err
	}
	if on {
		if err := checkEnabledLimit(l, id); err != nil {
			return err
		}
	}
	n := liveNode()
	if n != nil {
		return n.SetEnabled(id, on)
	}
	return core.SetEnabled(core.NetDir(stateDir, id), on)
}

// SetExit は、この iPhone が使う出口を決める（name が空ならやめる、DESIGN §25）。id は出口のあるネットワーク。
// 名簿には書かない（この端末の、そのネットワークの config.json の exit）。動いていれば止めずに反映する。
func SetExit(stateDir, id, name string) error {
	if n := liveNode(); n != nil {
		return n.SetExit(id, name)
	}
	return core.SetExit(stateDir, id, name, "packetflow")
}

// ErrTooManyNetworks は、オンのネットワークが MaxEnabledNetworks を超えるとき。
var ErrTooManyNetworks error = tooManyNetworks{}

type tooManyNetworks struct{}

func (tooManyNetworks) Error() string {
	return fmt.Sprintf(core.T("同時にオンにできるネットワークは %d つまでです。ほかのネットワークをオフにしてください"), MaxEnabledNetworks)
}

func checkEnabledLimit(l []core.NetEntry, id string) error {
	on := 0
	for _, e := range l {
		if e.Enabled && e.ID != id {
			on++
		}
	}
	if on >= MaxEnabledNetworks {
		return ErrTooManyNetworks
	}
	return nil
}

// limitNewNetwork は、参加した・作ったネットワーク id を足すと MaxEnabledNetworks を超えるなら、オフにしておく。
// オフにしたら true（画面で知らせる）。
func limitNewNetwork(stateDir, id string) bool {
	l, err := core.ListNetworks(stateDir)
	if err != nil || checkEnabledLimit(l, id) == nil {
		return false
	}
	return core.SetEnabled(core.NetDir(stateDir, id), false) == nil
}

// NewJoinID は、招待で参加する画面を開いたとき：新しい参加の前の鍵を作り（30日より古いものは消す）、その npub を返す（§21.7）。
func NewJoinID(stateDir string) (string, error) { return core.NewJoinID(stateDir, time.Now()) }

// joinResult は JoinNetwork・CreateNetwork の結果（JSON で返す）。
type joinResult struct {
	Network  string            `json:"network"`            // ネットワーク ID
	Disabled bool              `json:"disabled,omitempty"` // オンのネットワークが多すぎるので、オフで足した
	Admin    *core.AdminResult `json:"admin,omitempty"`    // 作ったとき
}

// JoinNetwork は招待で参加する（ぶつかりを調べ、networks/<ID>/ を作る）。起動中なら止めずに足す。
// 結果は {"network","disabled"}。
func JoinNetwork(stateDir, invite string) (string, error) {
	dir, err := core.JoinNetwork(stateDir, core.InviteFromLink(invite))
	if err != nil {
		return "", err
	}
	res := joinResult{Network: filepath.Base(dir)}
	res.Disabled = limitNewNetwork(stateDir, res.Network)
	reloadNetworks()
	return toJSON(res, nil)
}

// CreateNetwork は新しい鍵で新しいネットワークを作る（範囲は乱数の /16、§21.2）。起動中なら止めずに足す。
// 結果は {"network","disabled","admin":core.AdminResult}。
func CreateNetwork(stateDir, deviceName, netName, domain string) (string, error) {
	r, err := core.AdminCreate(stateDir, deviceName, netName, "", domain)
	if err != nil {
		return "", err
	}
	res := joinResult{Network: r.Roster.Network, Admin: r}
	res.Disabled = limitNewNetwork(stateDir, res.Network)
	reloadNetworks()
	return toJSON(res, nil)
}

// LeaveNetwork はネットワーク id から抜ける（networks/<ID>/ を鍵ごと消す）。起動中なら、先にそれだけを止める。
// ほかのネットワークとNIP-46 署名は動き続ける。
func LeaveNetwork(stateDir, id string) error {
	n := liveNode()
	if n != nil {
		if err := n.SetEnabled(id, false); err != nil {
			return err
		}
	}
	if err := core.LeaveNetwork(core.NetDir(stateDir, id)); err != nil {
		return err
	}
	reloadNetworks()
	return nil
}

// ReloadNetworks は、状態ディレクトリを読み直し、足されたネットワークを起動し、なくなった・オフのものを止める
// （アプリが参加・作る・抜けるをしたあと、拡張が呼ぶ）。起動していなければ何もしない。
func ReloadNetworks() error {
	n := liveNode()
	if n == nil {
		return nil
	}
	return n.ReloadNetworks()
}

func reloadNetworks() {
	if err := ReloadNetworks(); err != nil {
		logLine(fmt.Sprintf(core.T("ネットワークを読み直せません: %v"), err))
	}
}

func logLine(s string) {
	mu.Lock()
	l := logger
	mu.Unlock()
	if l != nil {
		l.Log(s)
	}
}

// SetLang は Go の文言（エラー、ログ）の言語。アプリの言語（"ja" か "en"）を渡す。ほかは英語。
func SetLang(lang string) { core.SetLang(lang) }

// SetMemoryLimit は Go のメモリの上限（MB）。拡張（上限 約50MB）は 30 にする（DESIGN §16、§21.7）。
func SetMemoryLimit(mb int) { debug.SetMemoryLimit(int64(mb) << 20) }

// WritePacket は packetFlow.readPackets で受けた IP パケットをメッシュへ入れる。
func WritePacket(pkt []byte) error {
	mu.Lock()
	n := node
	mu.Unlock()
	if n == nil {
		return nil
	}
	return n.WritePacket(pkt)
}

// Init は stateDir に鍵と config.json を作り、この端末の npub を返す（nmesh init）。
func Init(stateDir string) (string, error) { return core.Init(stateDir) }

// ID は stateDir の鍵の npub（nmesh id）。鍵がなければエラー。
func ID(stateDir string) (string, error) { return core.ID(stateDir) }

// Join は招待文字列（admin add が出したもの）で参加の設定をする（nmesh join）。起動の前に呼ぶ。
func Join(stateDir, invite string) error { return core.Join(stateDir, invite) }

// NetworkChanged は NWPathMonitor の変化を知らせる。何度呼んでもよい（core が1.5秒待って1回にまとめ、
// 変わっていればリレーと UDP ソケットをつなぎ直す）。
func NetworkChanged() {
	mu.Lock()
	n := node
	mu.Unlock()
	if n != nil {
		n.NetworkChanged()
	}
}

// ---- アプリの画面向け（JSON で返す。形は core の型の json タグ）----

func toJSON(v any, err error) (string, error) {
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(v)
	return string(b), err
}

// Info はネットワークの要約（core.NetworkInfo）。起動していなくても読める。
func Info(stateDir string) (string, error) { return toJSON(core.Info(stateDir)) }

// ParseInvite は招待の要約（core.InviteSummary）。参加の確認の画面に出す。鍵は入らない。
func ParseInvite(stateDir, invite string) (string, error) {
	return toJSON(core.ParseInvite(stateDir, invite))
}

// InviteLink は招待文字列をリンク（nmesh://invite/…）にする。共有するときに使う。
func InviteLink(invite string) (string, error) { return core.InviteLink(invite) }

// InviteFromLink はリンクの形なら招待文字列に戻す（Join の前に通す）。
func InviteFromLink(s string) string { return core.InviteFromLink(s) }

// Npub は hex の公開鍵を npub にする（名簿の pubkey を画面に出すとき）。
func Npub(hex string) string { return core.Npub(hex) }

// Leave はネットワークから抜ける（この端末の鍵は残す）。起動していれば先に止める。
func Leave(stateDir string) error {
	Stop()
	return core.Leave(stateDir)
}

// AdminCreate は新しいネットワークを作る（nmesh admin create）。結果は core.AdminResult。
func AdminCreate(stateDir, deviceName, netName, domain string) (string, error) {
	return toJSON(core.AdminCreate(stateDir, deviceName, netName, "", domain))
}

// AdminAdd は端末を名簿に足す（nmesh admin add）。結果の invite を相手に渡す。
// reach は話してよい端末の名前をカンマで区切ったもの（DESIGN §20）。空なら全員。
func AdminAdd(stateDir, pubkey, name, reach string) (string, error) {
	return toJSON(core.AdminAdd(stateDir, pubkey, name, splitNames(reach)))
}

// AdminAddAsAdmin は AdminAdd と同じだが、その端末を管理者にもする（nmesh admin add --admin、DESIGN §24）。
func AdminAddAsAdmin(stateDir, pubkey, name, reach string) (string, error) {
	return toJSON(core.AdminAddAsAdmin(stateDir, pubkey, name, splitNames(reach)))
}

// AdminPromote は、メンバー name を管理者にする（nmesh admin promote、DESIGN §24）。
func AdminPromote(stateDir, name string) (string, error) {
	return toJSON(core.AdminPromote(stateDir, name))
}

// AdminDemote は、管理者 name をふつうのメンバーに戻す（nmesh admin demote、DESIGN §24）。
func AdminDemote(stateDir, name string) (string, error) {
	return toJSON(core.AdminDemote(stateDir, name))
}

// AdminReach は端末 name の reach を変える（nmesh admin reach）。reach が空なら全員。
func AdminReach(stateDir, name, reach string) (string, error) {
	return toJSON(core.AdminReach(stateDir, name, splitNames(reach)))
}

// AdminRelay は、端末 name に中継を任せるか（名簿の relay、nmesh admin relay、DESIGN §23）を変える。
func AdminRelay(stateDir, name string, on bool) (string, error) {
	return toJSON(core.AdminRelay(stateDir, name, on))
}

// AdminExit は、端末を出口にするか（DESIGN §25）。Mac・Linux だけが出口になる。
func AdminExit(stateDir, name string, on bool) (string, error) {
	return toJSON(core.AdminExit(stateDir, name, on))
}

func splitNames(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// AdminRouteAdd は、端末 via を通して外のネットワークへ届く経路を足す（同じ via があれば置き換える、nmesh admin route add、DESIGN §22）。
// cidrs・dns・users はカンマ区切り。users が空なら、reach が全員の端末。
func AdminRouteAdd(stateDir, via, cidrs, dns, users string) (string, error) {
	return toJSON(core.AdminRouteAdd(stateDir, via, splitNames(cidrs), splitNames(dns), splitNames(users)))
}

// AdminRouteRemove は、端末 via を通す経路を外す（nmesh admin route rm）。
func AdminRouteRemove(stateDir, via string) (string, error) {
	return toJSON(core.AdminRouteRemove(stateDir, via))
}

// AdminRemove は端末を名簿から外す（nmesh admin remove）。
func AdminRemove(stateDir, name string) (string, error) {
	return toJSON(core.AdminRemove(stateDir, name))
}

// AdminShow は管理者の名簿（nmesh admin show）。
func AdminShow(stateDir string) (string, error) { return toJSON(core.AdminRoster(stateDir)) }

// Reload は、管理の操作で変えた名簿と鍵を、起動中の nmesh に読み直させ、メンバーへ合図を送る（動いている全部）。
// 起動していなければ何もしない。数秒かかることがあるので、画面のスレッドでは呼ばない。
func Reload() { ReloadNetwork("") }

// ReloadNetwork は Reload を、ネットワーク id（空なら動いている全部）だけにする。
func ReloadNetwork(id string) {
	mu.Lock()
	n := node
	mu.Unlock()
	if n != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		n.Reload(ctx, id)
	}
}

// Ping はメッシュ内の端末（名前か IP）へ ping し、往復の時間（ミリ秒）を返す。ネットワークは宛先から選ぶ
// （IP なら範囲、名前ならドメイン）。
func Ping(to string) (float64, error) {
	mu.Lock()
	n := node
	mu.Unlock()
	if n == nil {
		return 0, errors.New(core.T("起動していません"))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, d, err := n.Ping(ctx, "", to)
	if err != nil {
		return 0, err
	}
	return float64(d.Microseconds()) / 1000, nil
}

// OwnerNpub は nsec（か hex の秘密鍵）の npub。
func OwnerNpub(nsec string) (string, error) { return core.OwnerNpub(nsec) }

// ---- 本人の鍵（DESIGN.md §19。nmesh は作らない・書き出さない）----
// アプリが取り込み（ParseOwnerSecret）、共有の Keychain に hex で置き、1 回の操作にだけ渡す。

// ParseOwnerSecret は nsec・ncryptsec（passphrase で解く）を読み、hex の秘密鍵を返す。
func ParseOwnerSecret(secret, passphrase string) (string, error) {
	return core.ParseOwnerSecret(secret, passphrase)
}

// OwnerPubkey は hex の秘密鍵の hex の公開鍵。
func OwnerPubkey(sk string) (string, error) { return core.OwnerPubkey(sk) }

// OwnerSignEvent は hex の秘密鍵で eventJSON に署名する。
func OwnerSignEvent(sk, eventJSON string) (string, error) { return core.OwnerSignEvent(sk, eventJSON) }

// OwnerEncrypt は hex の秘密鍵で peer 宛てに暗号化する（scheme は nip04 か nip44）。
func OwnerEncrypt(sk, scheme, peer, plaintext string) (string, error) {
	return core.OwnerEncrypt(sk, scheme, peer, plaintext)
}

// OwnerDecrypt は hex の秘密鍵で peer からの暗号文を復号する。
func OwnerDecrypt(sk, scheme, peer, ciphertext string) (string, error) {
	return core.OwnerDecrypt(sk, scheme, peer, ciphertext)
}

// DefaultDomain は §17.1 の既定のドメイン（<ネットワーク名>.<持ち主の npub の先頭8文字>.nostr）。
func DefaultDomain(netName, ownerNpub string) (string, error) {
	return core.DefaultDomain(netName, ownerNpub)
}

// ---- この iPhone の中の NIP-46 のNIP-46 署名（同じ iPhone のアプリと web アプリから。DESIGN.md §19）----
// 拡張が StartLocalSigner で始める。決まりが ask の頼む側の依頼は Approver.RequestApproval で知らせ、アプリが
// SignerApprove で、その 1 つの依頼にだけ使う OwnerKeyring を渡す（依頼の本人の鍵だけを使う）。拒否は SignerDeny。
// 本人の鍵はいくつでも（DESIGN.md §19「複数の鍵」）：bunker は本人の鍵ごと（LocalSignerBunker の owner）、
// 頼む側はその鍵に結ばれる。

// Approver は承認の依頼を受け取る（Swift 側で実装する）。すぐ戻ること。requestJSON は画面に出す中身。
type Approver interface {
	RequestApproval(id string, requestJSON string)
}

// OwnerKeyring は本人の鍵の操作（Swift 側で実装する）。owner は本人の公開鍵（hex）、scheme は "nip04" か "nip44"。
type OwnerKeyring interface {
	SignEvent(owner, eventJSON string) (string, error)
	Encrypt(owner, scheme, peerPubkey, plaintext string) (string, error)
	Decrypt(owner, scheme, peerPubkey, ciphertext string) (string, error)
}

// runningLocalSigner は動いているNIP-46 署名（なければ nil）。
func runningLocalSigner() (*core.LocalSigner, error) {
	mu.Lock()
	defer mu.Unlock()
	if localSigner == nil {
		return nil, errors.New(core.T("NIP-46 署名が動いていません"))
	}
	return localSigner, nil
}

// SignerApprove は承認の依頼 id を承認する。ring は本人の鍵の操作（その依頼の本人の鍵だけを使う。
// connect のように鍵の要らない依頼では nil）。
func SignerApprove(id string, ring OwnerKeyring) error {
	ls, err := runningLocalSigner()
	if err != nil {
		return err
	}
	if ring == nil {
		return ls.Approve(id, nil)
	}
	return ls.Approve(id, ring)
}

// SignerApproveConnect は connect の依頼 id を、頼む側の決まり policy（"auto" か "ask"）で許す。
func SignerApproveConnect(id, policy string) error {
	ls, err := runningLocalSigner()
	if err != nil {
		return err
	}
	return ls.ApproveConnect(id, policy)
}

// SignerDeny は承認の依頼 id を断る。
func SignerDeny(id string) error {
	ls, err := runningLocalSigner()
	if err != nil {
		return err
	}
	return ls.Deny(id)
}

// LocalSignerPort は ws://127.0.0.1 のポート（アプリ向け）、LocalSignerTLSPort は wss://127.0.0.1 のポート
// （Safari の web アプリ向け、この iPhone だけの CA）。決まった値。
const (
	LocalSignerPort    = core.SignerLocalPort
	LocalSignerTLSPort = core.SignerLocalTLSPort
)

var localSigner *core.LocalSigner

// StartLocalSigner は、ws://127.0.0.1:LocalSignerPort/ と wss://127.0.0.1:LocalSignerTLSPort/ でNIP-46 署名を始める（メッシュはいらない）。
// ring は本人の鍵の操作（決まりが auto の頼む側に、その頼む側の本人の鍵で承認なしで使う）。もう動いていれば何もしない。
// 本人の鍵を足したり消したりしても、止めなくてよい（依頼のたびに signer.json を読む）。
func StartLocalSigner(stateDir string, a Approver, ring OwnerKeyring) error {
	mu.Lock()
	defer mu.Unlock()
	if localSigner != nil {
		return nil
	}
	var logf func(string, ...any)
	if l := logger; l != nil {
		logf = func(f string, args ...any) { l.Log(fmt.Sprintf(f, args...)) }
	}
	ls, err := core.StartLocalSigner(stateDir, LocalSignerPort, LocalSignerTLSPort, a, ring, logf)
	if err != nil {
		return err
	}
	localSigner = ls
	return nil
}

// StopLocalSigner は、この iPhone の中のNIP-46 署名を止める（本人の鍵を消したとき・VPN を止めたとき）。
func StopLocalSigner() {
	mu.Lock()
	ls := localSigner
	localSigner = nil
	mu.Unlock()
	if ls != nil {
		ls.Close()
	}
}

// LocalSignerRunning は、この iPhone の中のNIP-46 署名が動いているか。
func LocalSignerRunning() bool {
	mu.Lock()
	defer mu.Unlock()
	return localSigner != nil
}

// LocalSignerBunker は、この iPhone の中のNIP-46 署名につなぐ bunker://（10 分、1 回限り）を、本人の鍵 owner（hex）のために出す。
// useTLS なら wss://127.0.0.1:LocalSignerTLSPort（Safari の web アプリ）、でなければ ws://127.0.0.1:LocalSignerPort（アプリ）。
func LocalSignerBunker(stateDir, owner string, useTLS bool) (string, error) {
	port := LocalSignerPort
	if useTLS {
		port = LocalSignerTLSPort
	}
	return core.LocalSignerBunker(stateDir, owner, port, useTLS, time.Now())
}

// SignerAdoptLegacy は、前の版の signer.json（本人の鍵は 1 つ）のNIP-46 署名の鍵・頼む側・secret を本人の鍵 owner（hex）に結ぶ。
// アプリと拡張が、前の版の Keychain の項目を移すときに呼ぶ。前の版のものがなければ何もしない。
func SignerAdoptLegacy(stateDir, owner string) error { return core.SignerAdoptLegacy(stateDir, owner) }

// SignerRemoveOwner は、本人の鍵 owner（hex）を消したとき、その鍵に結ばれた頼む側と secret を消す。
func SignerRemoveOwner(stateDir, owner string) error { return core.SignerRemoveOwner(stateDir, owner) }

// SignerSetPolicy は、本人の鍵 owner の頼む側 client の決まり（"auto" か "ask"）を変える（同じ鍵・同じ Origin の頼む側もまとめて）。
func SignerSetPolicy(stateDir, owner, client, policy string) error {
	return core.SignerSetPolicy(stateDir, owner, client, policy)
}

// SignerSetPerms は、本人の鍵 owner の頼む側 client の許す perms（"sign_event:1,nip44_encrypt" の形）を変える
// （同じ鍵・同じ Origin もまとめて）。
func SignerSetPerms(stateDir, owner, client, perms string) error {
	return core.SignerSetPerms(stateDir, owner, client, perms)
}

// SignerClients はつないだ頼む側の一覧（core.SignerClient の JSON 配列。owner はその頼む側の本人の鍵）。
func SignerClients(stateDir string) (string, error) { return toJSON(core.SignerClients(stateDir)) }

// SignerRevoke は、本人の鍵 owner（hex）の頼む側 client（hex）を外す。
func SignerRevoke(stateDir, owner, client string) error { return core.SignerRevoke(stateDir, owner, client) }

// CAProfile は名簿の CA の構成プロファイル（.mobileconfig）。
func CAProfile(stateDir string) ([]byte, error) {
	caPEM, r, err := core.RosterCA(stateDir)
	if err != nil {
		return nil, err
	}
	return core.MobileConfig(caPEM, r.Network, r.Domain)
}

// CAInfo は名簿の CA の要約（core.CAInfo の JSON）。iPhone の案内の画面に出す。名簿に CA がなければエラー。
func CAInfo(stateDir string) (string, error) {
	caPEM, r, err := core.RosterCA(stateDir)
	if err != nil {
		return "", err
	}
	return toJSON(core.DescribeCA(caPEM, r))
}

// CAInit は管理者の端末で CA を作る（nmesh ca init）。iPhone のアプリでは Debug の見本の画面だけが使う。
func CAInit(stateDir string) error {
	_, err := core.CAInit(stateDir)
	return err
}

// ServeCAProfile は、名簿の CA の構成プロファイルを http://127.0.0.1:<port>/ca.mobileconfig で、
// lifetimeSec 秒の間だけ出す（Safari で開くと、iOS が「プロファイルがダウンロードされました」を出す）。
// 待ち受けは 127.0.0.1 だけ。返すのは URL。
func ServeCAProfile(stateDir string, lifetimeSec int) (string, error) {
	b, err := CAProfile(stateDir)
	if err != nil {
		return "", err
	}
	return serveProfile(b, "ca.mobileconfig", lifetimeSec)
}

// profileServed は、ServeCAProfile・ServeLocalCAProfile の URL のうち、もう出したもの（Safari が受け取った）。
var profileServed sync.Map

func serveProfile(b []byte, name string, lifetimeSec int) (string, error) {
	var url string
	url, err := core.ServeProfileOnce(b, name, time.Duration(lifetimeSec)*time.Second, func() { profileServed.Store(url, true) })
	return url, err
}

// ProfileServed は、url（ServeCAProfile・ServeLocalCAProfile が返したもの）のプロファイルを、もう出したか
// （案内の画面の「1. ダウンロード」の ✓。アプリが見に来る）。
func ProfileServed(url string) bool {
	_, ok := profileServed.Load(url)
	return ok
}

// ---- この iPhone だけの CA（NIP-46 署名の wss://127.0.0.1 の証明書、DESIGN.md §19）----

// LocalCAInfo は、この iPhone だけの CA の要約（core.CAInfo の JSON）。なければ作る。
func LocalCAInfo(stateDir string) (string, error) { return toJSON(core.DescribeLocalCA(stateDir)) }

// LocalCAProfile は、この iPhone だけの CA の構成プロファイル（.mobileconfig）。
func LocalCAProfile(stateDir string) ([]byte, error) { return core.LocalCAMobileConfig(stateDir) }

// ServeLocalCAProfile は、この iPhone だけの CA の構成プロファイルを http://127.0.0.1:<port>/local-ca.mobileconfig で
// lifetimeSec 秒の間だけ出し、その URL を返す。
func ServeLocalCAProfile(stateDir string, lifetimeSec int) (string, error) {
	b, err := core.LocalCAMobileConfig(stateDir)
	if err != nil {
		return "", err
	}
	return serveProfile(b, "local-ca.mobileconfig", lifetimeSec)
}
