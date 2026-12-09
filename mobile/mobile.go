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
		signer = nil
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
	signer = nil
	mu.Unlock()
	if n != nil {
		n.Stop()
	}
}

// Status は status.json と同じ形の JSON。起動していなければ "{}"。
// cidr（経路）、domain、dns_ip（packetflow の DNS）、me.ip（自分のアドレス）を、
// NEPacketTunnelNetworkSettings に使う。
func Status() string {
	mu.Lock()
	n := node
	mu.Unlock()
	if n == nil {
		return "{}"
	}
	return string(n.Status())
}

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
func AdminAdd(stateDir, pubkey, name string) (string, error) {
	return toJSON(core.AdminAdd(stateDir, pubkey, name))
}

// AdminRemove は端末を名簿から外す（nmesh admin remove）。
func AdminRemove(stateDir, name string) (string, error) {
	return toJSON(core.AdminRemove(stateDir, name))
}

// AdminShow は管理者の名簿（nmesh admin show）。
func AdminShow(stateDir string) (string, error) { return toJSON(core.AdminRoster(stateDir)) }

// Reload は、管理の操作で変えた名簿と鍵を、起動中の nmesh に読み直させ、メンバーへ合図を送る。
// 起動していなければ何もしない。数秒かかることがあるので、画面のスレッドでは呼ばない。
func Reload() {
	mu.Lock()
	n := node
	mu.Unlock()
	if n != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		n.Reload(ctx)
	}
}

// Ping はメッシュ内の端末（名前か IP）へ ping し、往復の時間（ミリ秒）を返す。
func Ping(to string) (float64, error) {
	mu.Lock()
	n := node
	mu.Unlock()
	if n == nil {
		return 0, errors.New("起動していません")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, d, err := n.Ping(ctx, to)
	if err != nil {
		return 0, err
	}
	return float64(d.Microseconds()) / 1000, nil
}

// OwnerNpub は nsec（か hex の秘密鍵）の npub。
func OwnerNpub(nsec string) (string, error) { return core.OwnerNpub(nsec) }

// ---- 本人の鍵（§19.2・§19.4。nmesh は作らない・書き出さない）----
// アプリが取り込み（ParseOwnerSecret）、Keychain に hex で置き、Face ID のあとで 1 回の操作にだけ渡す。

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

// ---- NIP-46 の署名役（DESIGN.md §19.1・§19.2）----
// 拡張が StartSigner で始める。本人の鍵は core に渡さない：承認の依頼は Approver.RequestApproval で知らせ、
// アプリが Face ID のあと SignerApprove で、その 1 つの依頼にだけ使う OwnerKey を渡す。拒否は SignerDeny。

// Approver は承認の依頼を受け取る（Swift 側で実装する）。すぐ戻ること。requestJSON は画面に出す中身。
type Approver interface {
	RequestApproval(id string, requestJSON string)
}

// OwnerKey は本人の鍵の操作（Swift 側で実装する。Face ID のあとにだけ渡す）。scheme は "nip04" か "nip44"。
type OwnerKey interface {
	SignEvent(eventJSON string) (string, error)
	Encrypt(scheme, peerPubkey, plaintext string) (string, error)
	Decrypt(scheme, peerPubkey, ciphertext string) (string, error)
}

var signer *core.Signer

// StartSigner は、起動中の nmesh で、持ち主 ownerPubkey（hex）の署名役を始める（起動を待つ）。
// 署名役の公開鍵（bunker の文字列に使う）を返す。
func StartSigner(ownerPubkey string, a Approver) (string, error) {
	mu.Lock()
	n := node
	mu.Unlock()
	if n == nil {
		return "", errors.New("nmesh が起動していません")
	}
	s, err := n.StartSigner(ownerPubkey, a)
	if err != nil {
		return "", err
	}
	mu.Lock()
	signer = s
	mu.Unlock()
	return s.Pubkey(), nil
}

// signers は動いている署名役（この iPhone の中のと、メッシュの）。承認の待ちの id はどちらかにある。
func signers() []*core.Signer {
	mu.Lock()
	defer mu.Unlock()
	var out []*core.Signer
	if localSigner != nil {
		out = append(out, localSigner.Signer)
	}
	if signer != nil {
		out = append(out, signer)
	}
	return out
}

// eachSigner は、承認の待ち id を持つ署名役に f を使う。
func eachSigner(f func(*core.Signer) error) error {
	err := errors.New("署名役が動いていません")
	for _, s := range signers() {
		if err = f(s); err == nil {
			return nil
		}
	}
	return err
}

// SignerApprove は承認の依頼 id を承認する。key は本人の鍵の操作（connect のように鍵の要らない依頼では nil）。
func SignerApprove(id string, key OwnerKey) error {
	return eachSigner(func(s *core.Signer) error {
		if key == nil {
			return s.Approve(id, nil)
		}
		return s.Approve(id, key)
	})
}

// SignerApproveConnect は connect の依頼 id を、頼む側の決まり policy（"auto" か "ask"）で許す。
func SignerApproveConnect(id, policy string) error {
	return eachSigner(func(s *core.Signer) error { return s.ApproveConnect(id, policy) })
}

// SignerDeny は承認の依頼 id を断る。
func SignerDeny(id string) error {
	return eachSigner(func(s *core.Signer) error { return s.Deny(id) })
}

// ---- この iPhone の中の署名役（Amber のように、同じ iPhone のアプリと web アプリから。DESIGN.md §19.8）----

// LocalSignerPort は ws://127.0.0.1 のポート（アプリ向け）、LocalSignerTLSPort は wss://127.0.0.1 のポート
// （Safari の web アプリ向け、この iPhone だけの CA）。決まった値。
const (
	LocalSignerPort    = core.SignerLocalPort
	LocalSignerTLSPort = core.SignerLocalTLSPort
)

var localSigner *core.LocalSigner

// StartLocalSigner は、ws://127.0.0.1:LocalSignerPort/ と wss://127.0.0.1:LocalSignerTLSPort/ で署名役を始める（メッシュはいらない）。key は本人の鍵の
// 操作（決まりが auto の頼む側に、承認なしで使う）。署名役の公開鍵を返す。もう動いていれば何もしない。
func StartLocalSigner(stateDir, ownerPubkey string, a Approver, key OwnerKey) (string, error) {
	mu.Lock()
	defer mu.Unlock()
	if localSigner != nil {
		return localSigner.Pubkey(), nil
	}
	var logf func(string, ...any)
	if l := logger; l != nil {
		logf = func(f string, args ...any) { l.Log(fmt.Sprintf(f, args...)) }
	}
	ls, err := core.StartLocalSigner(stateDir, ownerPubkey, LocalSignerPort, LocalSignerTLSPort, a, key, logf)
	if err != nil {
		return "", err
	}
	localSigner = ls
	return ls.Pubkey(), nil
}

// StopLocalSigner は、この iPhone の中の署名役を止める（本人の鍵を消したとき・VPN を止めたとき）。
func StopLocalSigner() {
	mu.Lock()
	ls := localSigner
	localSigner = nil
	mu.Unlock()
	if ls != nil {
		ls.Close()
	}
}

// LocalSignerRunning は、この iPhone の中の署名役が動いているか。
func LocalSignerRunning() bool {
	mu.Lock()
	defer mu.Unlock()
	return localSigner != nil
}

// LocalSignerBunker は、この iPhone の中の署名役につなぐ bunker://（10 分、1 回限り）。useTLS なら
// wss://127.0.0.1:LocalSignerTLSPort（Safari の web アプリ）、でなければ ws://127.0.0.1:LocalSignerPort（アプリ）。
func LocalSignerBunker(stateDir string, useTLS bool) (string, error) {
	port := LocalSignerPort
	if useTLS {
		port = LocalSignerTLSPort
	}
	return core.LocalSignerBunker(stateDir, port, useTLS, time.Now())
}

// SignerSetPolicy は頼む側 client の決まり（"auto" か "ask"）を変える（同じ Origin の頼む側もまとめて）。
func SignerSetPolicy(stateDir, client, policy string) error {
	return core.SignerSetPolicy(stateDir, client, policy)
}

// SignerSetPerms は頼む側 client の許す perms（"sign_event:1,nip44_encrypt" の形）を変える（同じ Origin もまとめて）。
func SignerSetPerms(stateDir, client, perms string) error {
	return core.SignerSetPerms(stateDir, client, perms)
}

// SignerBunker は、この端末の署名役につなぐ bunker:// を出す（kind は "nmesh" か "app"。10 分、1 回限り）。
func SignerBunker(stateDir, kind string) (string, error) {
	return core.SignerBunker(stateDir, kind, time.Now())
}

// SignerClients はつないだ頼む側の一覧（core.SignerClient の JSON 配列）。
func SignerClients(stateDir string) (string, error) { return toJSON(core.SignerClients(stateDir)) }

// SignerRevoke は頼む側 client（hex）を外す。
func SignerRevoke(stateDir, client string) error { return core.SignerRevoke(stateDir, client) }

// SignerRunning は、このプロセスで署名役が動いているか。
func SignerRunning() bool {
	mu.Lock()
	defer mu.Unlock()
	return signer != nil
}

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

// ---- この iPhone だけの CA（署名役の wss://127.0.0.1 の証明書、DESIGN.md §19.8）----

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
