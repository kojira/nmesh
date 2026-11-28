// Package nmesh は iOS（gomobile bind）向けの、小さな入口。
// NEPacketTunnelProvider から呼ぶ。プロセスの中で動かす nmesh は1つだけ。
//
//	SetLogger / SetPacketWriter → Start(stateDir, configJSON) → WritePacket …
//	NWPathMonitor の変化で NetworkChanged、終わるときに Stop。
package nmesh

import (
	"sync"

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

// NetworkChanged は NWPathMonitor の変化を知らせる。5秒ごとの見回りを待たずに住所を確かめ直す。
func NetworkChanged() {
	mu.Lock()
	n := node
	mu.Unlock()
	if n != nil {
		n.NetworkChanged()
	}
}
