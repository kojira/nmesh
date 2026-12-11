package core

import (
	"net/netip"
	"os"
	"testing"
)

// TestMain：テストの文言は日本語。テストでは、この端末の本物のインターフェース（動いている nmesh の utun など）を LAN の検査に使わない。
// LAN の検査は、overlap_test.go で一覧を渡して確かめる。
func TestMain(m *testing.M) {
	SetLang("ja") // 既存のテストは日本語の文言を確かめる（英語は i18n_test.go）
	lanCheck = func([]netip.Prefix) []lanIface { return nil }
	os.Exit(m.Run())
}
