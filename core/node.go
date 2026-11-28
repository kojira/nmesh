package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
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
		mk = userspaceMode(ctx)
	case "tun":
		mk = tunMode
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

// Status は status.json と同じ形の JSON。
func (n *Node) Status() []byte {
	b, _ := json.Marshal(n.m.snapshot())
	return b
}

// NetworkChanged は、ネットワークが変わったことを知らせる。5秒ごとの見回りを待たずに住所を確かめ直す。
func (n *Node) NetworkChanged() {
	select {
	case n.m.netCh <- struct{}{}:
	default:
	}
}

// Reload は管理コマンドが書いた名簿と鍵を読み直し、メンバーへ合図を送る。
func (n *Node) Reload(ctx context.Context) { n.m.reload(ctx) }

// Ping はメッシュ内の端末へ ping する（userspace モードのとき）。
func (n *Node) Ping(ctx context.Context, to string) (netip.Addr, time.Duration, error) {
	m := n.m
	ip, ok := m.resolve(to)
	if !ok || !m.inMesh(ip) {
		return netip.Addr{}, 0, errors.New("メッシュ内の端末ではありません")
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

