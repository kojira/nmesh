//go:build !ios && !windows

package nmesh

// Android（VpnService）向け：VpnService.Builder.establish() の tun のファイル記述子を Go が読み書きする
// （DESIGN §27）。iOS の packetFlow と同じく packetflow モードで動かし、OS とのパケットの受け渡しだけを fd にする。
// iOS の枠組みには入れない（//go:build !ios）。

import (
	"net/netip"
	"os"
	"strings"
	"sync"
	"syscall"

	"github.com/kojira/nmesh/core"
)

var (
	tunMu   sync.Mutex
	tunFile *os.File
)

// tunMaxPacket は tun から一度に読む大きさ（MTU 1280 より大きいものは core が捨てる）。
const tunMaxPacket = 65535

// StartTunFd は、VpnService の tun の fd（ParcelFileDescriptor.detachFd() したもの）を受け取り、
// その fd から読んだパケットを WritePacket へ、メッシュからのパケットを fd へ書く。fd は Go が持ち、閉じる。
// 前の fd があれば閉じて置き換える（経路を変えて establish() し直したとき）。Start の前でも後でもよい。
func StartTunFd(fd int) error {
	// 非ブロッキングにして Go の poller に載せる（Close で Read が戻るように）
	if err := syscall.SetNonblock(fd, true); err != nil {
		syscall.Close(fd)
		return err
	}
	f := os.NewFile(uintptr(fd), "tun")
	tunMu.Lock()
	old := tunFile
	tunFile = f
	tunMu.Unlock()
	SetPacketWriter(tunWriter{f})
	if old != nil {
		old.Close()
	}
	go readTun(f)
	return nil
}

// StopTun は tun の fd を閉じ、メッシュからのパケットの書き出しをやめる。fd がなければ何もしない。
func StopTun() {
	tunMu.Lock()
	f := tunFile
	tunFile = nil
	tunMu.Unlock()
	if f == nil {
		return
	}
	SetPacketWriter(nil)
	f.Close()
}

// tunWriter はメッシュから OS へのパケットを tun の fd に書く（1回の write が1パケット）。
type tunWriter struct{ f *os.File }

func (w tunWriter) WritePacket(pkt []byte) {
	w.f.Write(pkt) // 閉じたあと・あふれたときは捨てる（ふつうの NIC と同じ）
}

// readTun は fd が閉じられるまで、OS からのパケットをメッシュへ入れる。
func readTun(f *os.File) {
	buf := make([]byte, tunMaxPacket)
	for {
		n, err := f.Read(buf)
		if err != nil {
			return
		}
		if n > 0 {
			WritePacket(buf[:n]) // まだ名簿を待っている・宛先がない、は捨てる（core が数える）
		}
	}
}

// SetInterfaceAddrs は、この端末のインターフェースのアドレスを渡す（Android 11 からは Go が netlink で読めないため。
// DESIGN §27）。list は "名前 アドレス/長さ" を改行で区切ったもの（例 "wlan0 192.168.1.5/24\nwlan0 2001:db8::5/64"）。
// 空なら「アドレスなし」（オフライン）。読めない行は飛ばす。ネットワークが変わるたびに、NetworkChanged の前に呼ぶ。
func SetInterfaceAddrs(list string) {
	core.SetLocalInterfaces(parseInterfaceAddrs(list))
}

// SetUpstreamDNS は、トンネルの DNS（dns_ip）が、メッシュの外の名前を渡す DNS サーバーを決める（DESIGN §27）。
// list は外へ出るネットワークの DNS サーバーのアドレスを改行で区切ったもの（読めない行・リンクローカルは飛ばす）。
// Android の VPN はドメインごとに DNS を分けられないので、VPN の DNS を dns_ip だけにし、ほかの名前はここへ渡す。
// ネットワークが変わるたびに呼ぶ。
func SetUpstreamDNS(list string) {
	core.SetUpstreamDNS(parseDNSServers(list))
}

func parseDNSServers(list string) []netip.Addr {
	out := []netip.Addr{}
	for _, line := range strings.Split(list, "\n") {
		a, err := netip.ParseAddr(strings.TrimSpace(line))
		if err != nil || a.Zone() != "" || a.IsLinkLocalUnicast() || a.IsLoopback() {
			continue // リンクローカルはインターフェースなしでは届かない
		}
		out = append(out, a)
	}
	return out
}

func parseInterfaceAddrs(list string) []core.IfaceAddr {
	out := []core.IfaceAddr{}
	for _, line := range strings.Split(list, "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		p, err := netip.ParsePrefix(f[1])
		if err != nil {
			continue
		}
		out = append(out, core.IfaceAddr{Name: f[0], Prefix: p})
	}
	return out
}
