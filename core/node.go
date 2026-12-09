package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

// Node は1つの nmesh を、プロセスの中で起動・停止するための入口。
// CLI（nmesh up）も iOS の拡張も、これを使う。シグナルや ctl.sock は使う側が持つ。
type Node struct {
	m      *Mesh
	cancel context.CancelFunc
	done   chan struct{}
	err    error

	mu     sync.Mutex
	ptun   *PacketTun
	writer func([]byte)

	serveMu sync.Mutex // ServeAdd・ServeRemove を1つずつ
	adminMu sync.Mutex // Admin を1つずつ
}

// Start は dir の鍵と config.json を読み、configJSON（空でもよい）の項目で上書きして起動する。
// 設定や鍵が足りないときは、ここでエラーを返す。起動後のエラーは Wait で受け取る。
// logf が nil なら log パッケージへ出す。
func Start(dir string, configJSON []byte, logf func(string)) (*Node, error) {
	st, err := loadState(dir)
	if err != nil {
		return nil, err
	}
	if len(configJSON) > 0 {
		if err := json.Unmarshal(configJSON, &st.Cfg); err != nil {
			return nil, fmt.Errorf("設定の JSON が不正: %w", err)
		}
	}
	if st.Cfg.MTU == 0 {
		st.Cfg.MTU = 1280
	}
	m := newMesh(st)
	m.logFn = logf
	ctx, cancel := context.WithCancel(context.Background())
	n := &Node{m: m, cancel: cancel, done: make(chan struct{})}
	var mk func(m *Mesh, me *Member) (tun.Device, error)
	switch st.Cfg.Mode {
	case "userspace", "":
		if err := validateForwards(st.Cfg.Forward); err != nil {
			cancel()
			return nil, err
		}
		mk = userspaceMode(ctx)
	case "tun":
		mk = tunMode
	case "packetflow":
		mk = n.packetflowMode
	default:
		cancel()
		return nil, fmt.Errorf("不明なモード: %s", st.Cfg.Mode)
	}
	if err := m.check(); err != nil {
		cancel()
		return nil, err
	}
	go func() {
		n.err = m.Run(ctx, mk)
		close(n.done)
	}()
	return n, nil
}

// Stop は止まるまで待つ。何度呼んでもよい。
func (n *Node) Stop() {
	n.cancel()
	<-n.done
}

// Wait は止まるまで待ち、Run のエラーを返す。
func (n *Node) Wait() error {
	<-n.done
	return n.err
}

// Done は止まったら閉じる。
func (n *Node) Done() <-chan struct{} { return n.done }

// Ready は WireGuard が起動したら閉じる（名簿に自分が載るまでは閉じない）。
func (n *Node) Ready() <-chan struct{} { return n.m.ready }

// Status は status.json と同じ形の JSON（mem 付き）。
func (n *Node) Status() []byte {
	s := n.m.snapshot()
	s.Mem = readMemStats()
	b, _ := json.Marshal(s)
	return b
}

// NetworkChanged は、ネットワークが変わったことを知らせる。続けて来た知らせは1.5秒待って1回にまとめ、
// 住所と外から見えた住所を確かめる。変わっていれば、リレーと UDP ソケットを開き直し、相手の住所を選び直して、
// 問い合わせを送る（netchange.go）。
func (n *Node) NetworkChanged() {
	select {
	case n.m.netCh <- struct{}{}:
	default:
	}
}

// Reload は管理コマンドが書いた名簿と鍵を読み直し、メンバーへ合図を送る。
func (n *Node) Reload(ctx context.Context) { n.m.reload(ctx) }

// Admin は admin add|reach|remove|show（AdminRun）を、この nmesh の状態ディレクトリで実行し、
// 名簿を変えたら読み直してメンバーへ合図を送る（ctl.sock の /admin が使う、DESIGN §20）。
func (n *Node) Admin(ctx context.Context, args []string) (*AdminResult, error) {
	n.adminMu.Lock()
	defer n.adminMu.Unlock()
	res, err := AdminRun(n.m.st.Dir, args)
	if err == nil && args[0] != "show" {
		n.m.reload(ctx)
	}
	return res, err
}

// Ping はメッシュ内の端末へ ping する（userspace と packetflow のとき）。
func (n *Node) Ping(ctx context.Context, to string) (netip.Addr, time.Duration, error) {
	m := n.m
	ip, ok := m.resolve(to)
	if !ok || !m.inMesh(ip) {
		return netip.Addr{}, 0, errors.New("メッシュ内の端末ではありません")
	}
	select {
	case <-m.ready:
	default:
		return ip, 0, errors.New("まだ起動していません（名簿を待っています）")
	}
	if m.pingFn == nil {
		return ip, 0, errors.New("TUN モードでは OS の ping を使ってください")
	}
	d, err := m.pingFn(ctx, ip)
	if err != nil {
		return ip, 0, errors.New("応答なし: " + err.Error())
	}
	return ip, d, nil
}

// ---- packetflow モード ----

// SetPacketWriter は、メッシュから OS へ渡すパケットの受け取り先（packetflow モード）。
// 渡すスライスは呼び出しの間だけ有効。
func (n *Node) SetPacketWriter(w func([]byte)) {
	n.mu.Lock()
	n.writer = w
	t := n.ptun
	n.mu.Unlock()
	if t != nil {
		t.SetWriter(w)
	}
}

// WritePacket は OS から来たパケットをメッシュへ入れる（packetflow モード）。
func (n *Node) WritePacket(pkt []byte) error {
	n.mu.Lock()
	t := n.ptun
	n.mu.Unlock()
	if t == nil {
		return errors.New("まだ起動していません（packetflow モードで、名簿を待っている間など）")
	}
	return t.Inject(pkt)
}

func (n *Node) packetflowMode(m *Mesh, me *Member) (tun.Device, error) {
	m.mu.Lock()
	cidr, domain := m.roster.CIDR, m.roster.Domain
	m.mu.Unlock()
	pfx, err := netip.ParsePrefix(cidr)
	if err != nil {
		return nil, err
	}
	t := NewPacketTun(m.st.Cfg.MTU)
	// DNS は、トンネルの中の1つのアドレス（範囲の最後）で答える。WireGuard には渡さない
	dnsIP := lastHost(pfx)
	t.filter = func(pkt []byte) bool { return m.answerTunnelDNS(t, dnsIP, pkt) }
	n.mu.Lock()
	n.ptun = t
	t.SetWriter(n.writer)
	n.mu.Unlock()
	m.mu.Lock()
	m.dnsIP = dnsIP.String()
	m.mu.Unlock()
	src, _ := netip.ParseAddr(me.IP)
	m.pingFn = func(ctx context.Context, dst netip.Addr) (time.Duration, error) { return t.Ping(ctx, src, dst) }
	m.logf("packetflow: %s（経路 %s、DNS %s で *.%s）", me.IP, cidr, dnsIP, domain)
	return t, nil
}

// lastHost は IPv4 の範囲の、ブロードキャストの1つ前のアドレス（10.77.0.0/16 なら 10.77.255.254）。
func lastHost(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	v |= (1<<(32-p.Bits()) - 1)
	v--
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}
