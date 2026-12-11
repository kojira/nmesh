package core

import (
	"testing"
	"time"
)

// tunRouteInstaller は onStop（m.mu を取る）を呼ぶ。m.mu を持ったまま呼ぶと止まる（2026-12 の常駐の止まり）。
// tunMode と同じ順に、m.mu の外で作ってから入れて、止まらないことを確かめる。
func TestTunRouteInstallerOutsideLock(t *testing.T) {
	m := newMesh(&State{Dir: t.TempDir(), Cfg: Config{Mode: "tun"}})
	done := make(chan struct{})
	go func() {
		m.mu.Lock()
		m.tunName = "utun99"
		m.mu.Unlock()
		installer := tunRouteInstaller(m, "utun99")
		m.mu.Lock()
		m.onClientRoutes = installer
		m.mu.Unlock()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("tunRouteInstaller が m.mu で止まりました")
	}
	if !m.mu.TryLock() {
		t.Fatal("m.mu が取られたままです")
	}
	m.mu.Unlock()
}
