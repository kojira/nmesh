package core

import (
	"strings"
	"testing"
)

func TestStartChecksBeforeRunning(t *testing.T) {
	dir := t.TempDir()
	if _, err := initState(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := Start(dir, nil, nil); err == nil || !strings.Contains(err.Error(), "ネットワーク未設定") {
		t.Fatal(err)
	}
	if _, err := Start(dir, []byte(`{"mode":"nope"}`), nil); err == nil || !strings.Contains(err.Error(), "不明なモード") {
		t.Fatal(err)
	}
	if _, err := Start(dir, []byte(`{`), nil); err == nil {
		t.Fatal("壊れた JSON を受け入れた")
	}
}
