package main

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/kojira/nmesh/core"
)

// TestMain：テストの文言は日本語（英語は i18n_test.go）。
func TestMain(m *testing.M) {
	core.SetLang("ja")
	os.Exit(m.Run())
}

// help と CLI の出力が、言語で変わる。
func TestCLIOutputLanguages(t *testing.T) {
	defer core.SetLang("ja")
	dir := t.TempDir()
	capture := func() string {
		r, w, _ := os.Pipe()
		old := os.Stdout
		os.Stdout = w
		err := run(dir, "", []string{"networks"})
		w.Close()
		os.Stdout = old
		b, _ := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	core.SetLang("en")
	if !strings.HasPrefix(usage(), "nmesh — a WireGuard mesh VPN") || strings.Contains(usage(), "ネットワーク") {
		t.Fatal("英語の help")
	}
	if out := capture(); out != "(no networks; use nmesh join or nmesh admin create)\n" {
		t.Fatalf("英語: %q", out)
	}
	if err := run(dir, "", []string{"bogus"}); err == nil || err.Error() != "Unknown command: bogus" {
		t.Fatal(err)
	}
	core.SetLang("ja")
	if !strings.Contains(usage(), "使い方: nmesh") {
		t.Fatal("日本語の help")
	}
	if out := capture(); out != "（ネットワークはありません。nmesh join か nmesh admin create で）\n" {
		t.Fatalf("日本語: %q", out)
	}
}
