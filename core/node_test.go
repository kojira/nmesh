package core

import (
	"strings"
	"testing"
	"time"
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

// Init / ID / Join は CLI（nmesh init・id・join）と iOS のアプリが使う。
func TestInitIDJoin(t *testing.T) {
	admin, dev := t.TempDir(), t.TempDir()
	if _, err := Init(admin); err != nil {
		t.Fatal(err)
	}
	if err := Admin(admin, []string{"create", "a"}); err != nil {
		t.Fatal(err)
	}
	npub, err := Init(dev)
	if err != nil || !strings.HasPrefix(npub, "npub1") {
		t.Fatal(npub, err)
	}
	if _, err := Init(dev); err == nil {
		t.Fatal("2回目の Init で鍵を上書きした")
	}
	if id, err := ID(dev); err != nil || id != npub {
		t.Fatal(id, err)
	}
	pub, _ := decodePub(npub)
	other, _ := decodePub(Npub(strings.Repeat("ab", 32)))
	adminNet, _ := SingleNetworkDir(admin)
	st, _ := loadState(adminNet)
	kr := &keyring{dir: adminNet}
	kr.update(time.Now(), nil)
	cur, _ := kr.current()
	mk := func(forPub string) string {
		return invite{V: 1, Net: st.Cfg.Network, Admin: st.Pub, For: forPub, Gen: cur.Gen, T: cur.T, K: cur.K}.String()
	}
	if err := Join(dev, mk(other)); err == nil || !strings.Contains(err.Error(), "どの ID 宛てでもありません") {
		t.Fatal("別の端末向けの招待を受け入れた", err)
	}
	if err := Join(dev, mk(pub)); err != nil {
		t.Fatal(err)
	}
	if err := Join(dev, mk("")); err == nil || !strings.Contains(err.Error(), "既に入っています") {
		t.Fatal("同じネットワークへ2回参加した", err)
	}
	devNet, _ := SingleNetworkDir(dev)
	ds, _ := loadState(devNet)
	if Npub(ds.Pub) != npub {
		t.Fatal("pending/ の鍵を使っていない")
	}
	if ds.Cfg.Network != st.Cfg.Network || len(ds.Cfg.Admins) != 1 || ds.Cfg.Admins[0] != st.Pub {
		t.Fatal(ds.Cfg)
	}
	if _, err := Start(dev, []byte(`{"mode":"nope"}`), nil); err == nil || !strings.Contains(err.Error(), "不明なモード") {
		t.Fatal(err)
	}
}
