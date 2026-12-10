package core

import (
	"net/netip"
	"os"
	"testing"
)

// TestMain：テストでは、この端末の本物のインターフェース（動いている nmesh の utun など）を LAN の検査に使わない。
// LAN の検査は、overlap_test.go で一覧を渡して確かめる。
func TestMain(m *testing.M) {
	lanCheck = func([]netip.Prefix) []lanIface { return nil }
	os.Exit(m.Run())
}
