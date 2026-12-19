//go:build !ios && !windows

package nmesh

import (
	"bytes"
	"syscall"
	"testing"
	"time"
)

// StartTunFd：メッシュからのパケットが fd へ1パケットずつ書かれ、StopTun で書き出し先が外れて fd が閉じること
// （tun の代わりに SOCK_DGRAM の socketpair を使う）。
func TestStartTunFdWritesAndStops(t *testing.T) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fds[1])
	if err := StartTunFd(fds[0]); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	w := writer
	mu.Unlock()
	if w == nil {
		t.Fatal("書き出し先がない")
	}
	pkt := []byte{0x45, 0, 0, 20, 1, 2, 3, 4}
	w.WritePacket(pkt)
	syscall.SetNonblock(fds[1], false)
	tv := syscall.NsecToTimeval(int64(2 * time.Second))
	syscall.SetsockoptTimeval(fds[1], syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	buf := make([]byte, 64)
	n, err := syscall.Read(fds[1], buf)
	if err != nil || !bytes.Equal(buf[:n], pkt) {
		t.Fatalf("読めたもの %x %v", buf[:max(n, 0)], err)
	}
	// 起動していないとき、OS から来たパケットは捨てる（読み取りの goroutine が止まらないこと）
	syscall.Write(fds[1], pkt)

	StopTun()
	mu.Lock()
	w = writer
	mu.Unlock()
	if w != nil {
		t.Fatal("StopTun のあとも書き出し先が残っている")
	}
	if _, err := syscall.Write(fds[1], pkt); err == nil {
		// 相手が閉じていれば、いずれ書けなくなる（閉じたことの確かめ）
		time.Sleep(50 * time.Millisecond)
		if _, err := syscall.Write(fds[1], pkt); err == nil {
			t.Fatal("StopTun のあとも fd が開いている")
		}
	}
	StopTun() // 2回目は何もしない
}

// SetInterfaceAddrs の行の読み方：名前とアドレス/長さ。読めない行は飛ばし、空なら「アドレスなし」（nil ではない）。
func TestParseInterfaceAddrs(t *testing.T) {
	got := parseInterfaceAddrs("wlan0 192.168.1.5/24\n\nbad\nrmnet0 2001:db8::5/64\nx 1.2.3/8\n")
	if len(got) != 2 || got[0].Name != "wlan0" || got[0].Prefix.String() != "192.168.1.5/24" || got[1].Prefix.String() != "2001:db8::5/64" {
		t.Fatal(got)
	}
	if l := parseInterfaceAddrs(""); l == nil || len(l) != 0 {
		t.Fatal("空", l)
	}
}

// SetUpstreamDNS の行の読み方：アドレスだけ。読めない行・リンクローカル・ループバックは飛ばし、空なら空（nil ではない）。
func TestParseDNSServers(t *testing.T) {
	got := parseDNSServers("192.168.1.1\n\n fe80::1 \nbad\n2001:db8::53\n127.0.0.1\n")
	if len(got) != 2 || got[0].String() != "192.168.1.1" || got[1].String() != "2001:db8::53" {
		t.Fatal(got)
	}
	if l := parseDNSServers(""); l == nil || len(l) != 0 {
		t.Fatal("空", l)
	}
}
