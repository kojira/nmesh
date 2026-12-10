package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"slices"
	"testing"

	"github.com/nbd-wtf/go-nostr"
)

// TestMainFormatStateDir は、main の形の config.json と名簿（roster-event.json）を、そのまま読めること。
// 常駐の nmesh が今持っている状態ディレクトリと同じ形（持ち主もなく、名簿の項目は下の 8 つだけ）。
// 読み直した名簿と、書き直した config にも、ほかの項目は出ない。
func TestMainFormatStateDir(t *testing.T) {
	dir := t.TempDir()
	if err := initMainFormat(dir); err != nil {
		t.Fatal(err)
	}
	st, err := loadState(dir)
	if err != nil {
		t.Fatal(err)
	}
	r, caPEM, _ := testCA(t)
	other, _ := nostr.GetPublicKey(nostr.GeneratePrivateKey())
	members, _ := json.Marshal([]Member{{Pubkey: st.Pub, Name: "mac", IP: "10.77.0.1"}, {Pubkey: other, Name: "iphone", IP: "10.77.0.2"}})
	caJSON, _ := json.Marshal(string(caPEM))
	content := `{"network":"` + r.Network + `","name":"home","version":1700000000000,"cidr":"10.77.0.0/16","domain":"home.mesh",` +
		`"admins":["` + st.Pub + `"],"members":` + string(members) + `,"ca":` + string(caJSON) + `}`
	ev := nostr.Event{Kind: KindRoster, CreatedAt: nostr.Now(), Tags: nostr.Tags{}, Content: content}
	if err := ev.Sign(st.Keys.NostrSK); err != nil {
		t.Fatal(err)
	}
	if err := saveJSON(filepath.Join(dir, "roster-event.json"), ev, 0600); err != nil {
		t.Fatal(err)
	}
	// 管理者の端末の手元の名簿（admin-roster.json）も同じ中身
	if err := os.WriteFile(adminRosterPath(dir), []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := `{"network":"` + r.Network + `","admins":["` + st.Pub + `"],"relays":["wss://relay.example.com"],"stun":[],` +
		`"listen_port":41960,"mode":"tun","socks":"","expose":null,"tun_name":"","mtu":1280,"dns":"","dns_install":true,` +
		`"serve":[{"listen":":443","to":"http://127.0.0.1:8780"}]}`
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}

	keysBefore, _ := os.ReadFile(filepath.Join(dir, "keys.json"))
	// どのコマンドでも、最初に1回だけ新しい形へ移す（§21.6）。鍵、ポート、IP は同じ
	if moved, err := Migrate(dir); err != nil || !moved {
		t.Fatal(moved, err)
	}
	if moved, err := Migrate(dir); err != nil || moved {
		t.Fatal("2回目も移した", moved, err)
	}
	nd := NetDir(dir, r.Network)
	if b, _ := os.ReadFile(filepath.Join(nd, "keys.json")); string(b) != string(keysBefore) {
		t.Fatal("鍵が変わった")
	}
	if _, err := os.Stat(filepath.Join(dir, "keys.json")); !os.IsNotExist(err) {
		t.Fatal("一番上に keys.json が残った")
	}
	var top map[string]json.RawMessage
	loadJSON(filepath.Join(dir, "config.json"), &top)
	if string(top["mode"]) != `"tun"` || string(top["dns_install"]) != "true" || top["network"] != nil || top["serve"] != nil {
		t.Fatal("一番上の config.json", top)
	}
	st, err = loadState(nd)
	if err != nil || st.Cfg.ListenPort != 41960 || st.Cfg.Mode != "tun" || !st.Cfg.DNSInstall || len(st.Cfg.Serve) != 1 || st.Cfg.Network != r.Network {
		t.Fatal("ネットワークの設定", st.Cfg, err)
	}
	m := newMesh(st)
	m.loadCachedRoster()
	if m.roster == nil || m.roster.Version != 1700000000000 || len(m.roster.Members) != 2 || m.me == nil || m.me.Name != "mac" {
		t.Fatalf("手元の名簿を読めない: %+v", m.roster)
	}
	if !m.isAdmin(st.Pub) || m.isAdmin(other) {
		t.Fatal("管理者の判定")
	}
	info, err := Info(dir)
	if err != nil || info.Roster == nil || !info.IsAdmin || info.Me == nil {
		t.Fatalf("%+v %v", info, err)
	}
	if got, _, err := RosterCA(dir); err != nil || string(got) != string(caPEM) {
		t.Fatal("名簿の CA", err)
	}
	if l, err := ServeList(dir); err != nil || len(l) != 1 || l[0].To != "http://127.0.0.1:8780" {
		t.Fatal(l, err)
	}

	// 管理者の名簿（admin show が読むもの）も main の形のまま
	res, err := AdminRoster(dir)
	if err != nil {
		t.Fatal(err)
	}
	var keys map[string]json.RawMessage
	b, _ := json.Marshal(res.Roster)
	json.Unmarshal(b, &keys)
	var got []string
	for k := range keys {
		got = append(got, k)
	}
	slices.Sort(got)
	if want := []string{"admins", "ca", "cidr", "domain", "members", "name", "network", "version"}; !slices.Equal(got, want) {
		t.Fatal("名簿の項目", got)
	}
	if err := st.saveConfig(); err != nil {
		t.Fatal(err)
	}
	var cfgKeys map[string]json.RawMessage
	cb, _ := os.ReadFile(filepath.Join(nd, "config.json"))
	json.Unmarshal(cb, &cfgKeys)
	if _, ok := cfgKeys["owner"]; ok {
		t.Fatal("config.json に owner が出る")
	}
	if _, ok := cfgKeys["mode"]; ok {
		t.Fatal("ネットワークの config.json に端末の項目が出る")
	}
}

// initMainFormat は、main（前の版）の nmesh init と同じ形の状態ディレクトリを作る（一番上に keys.json と config.json）。
func initMainFormat(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	k := Keys{NostrSK: nostr.GeneratePrivateKey(), WgSK: newWgKey()}
	if err := saveJSON(filepath.Join(dir, "keys.json"), k, 0600); err != nil {
		return err
	}
	c := Config{Relays: defaultRelays, Stun: defaultStun, ListenPort: 41820, Mode: "userspace", Socks: "127.0.0.1:1080", MTU: 1280, TunName: "nmesh0", DNS: "127.0.0.1:53053"}
	return saveJSON(filepath.Join(dir, "config.json"), c, 0600)
}

// TestMigrateMainFormat は、前の形の3つの状態（参加済み、管理者、鍵だけ）を移すこと。途中で止まったあとの続きもする。
func TestMigrateMainFormat(t *testing.T) {
	// 鍵だけ：keys.json を pending/ へ。npub は同じ
	only := t.TempDir()
	if err := initMainFormat(only); err != nil {
		t.Fatal(err)
	}
	var k Keys
	loadJSON(filepath.Join(only, "keys.json"), &k)
	pub, _ := nostr.GetPublicKey(k.NostrSK)
	if id, err := ID(only); err != nil || id != Npub(pub) {
		t.Fatal("鍵だけの移り方", id, err)
	}
	if p := listPending(only); len(p) != 1 || p[0].pub != pub {
		t.Fatal(p)
	}

	// 管理者（main の形で admin create したもの）。途中で止まった（ネットワークの config.json と一部のファイルだけ移した）あとの続き
	adm := t.TempDir()
	Init(adm)
	if _, err := AdminCreate(adm, "mac", "home", "10.77.0.0/16", "mesh"); err != nil {
		t.Fatal(err)
	}
	flattenToMainFormat(t, adm)
	st, _ := loadState(adm)
	if st.Top != "" || st.Cfg.Mode != "userspace" {
		t.Fatal("前の形に戻せていない", st.Top)
	}
	id := st.Cfg.Network
	nd := NetDir(adm, id)
	os.MkdirAll(nd, 0700)
	os.Rename(filepath.Join(adm, "netkeys.json"), filepath.Join(nd, "netkeys.json"))
	if moved, err := Migrate(adm); err != nil || !moved {
		t.Fatal(moved, err)
	}
	l, err := ListNetworks(adm)
	if err != nil || len(l) != 1 || l[0].ID != id || l[0].Npub != Npub(st.Pub) || !l[0].IsAdmin || l[0].Me == nil || l[0].Me.IP != "10.77.0.1" || l[0].Port != 41820 {
		t.Fatal(l, err)
	}
	for _, f := range []string{"netkeys.json", "roster-event.json", "admin-roster.json", "keys.json", "config.json"} {
		if _, err := os.Stat(filepath.Join(nd, f)); err != nil {
			t.Fatal("移っていない", f)
		}
	}
	if _, err := AdminRun(adm, []string{"show"}); err != nil {
		t.Fatal("移したあとの admin show", err)
	}
}

// flattenToMainFormat は、新しい形の1つのネットワークを、main（前の版）の形へ戻す（一番上に全部、config.json は1つ）。
func flattenToMainFormat(t *testing.T, dir string) {
	t.Helper()
	nd, err := SingleNetworkDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := map[string]json.RawMessage{}
	loadJSON(filepath.Join(dir, "config.json"), &cfg)
	var nc map[string]json.RawMessage
	loadJSON(filepath.Join(nd, "config.json"), &nc)
	for k, v := range nc {
		cfg[k] = v
	}
	ents, _ := os.ReadDir(nd)
	for _, e := range ents {
		if e.Name() != "config.json" {
			os.Rename(filepath.Join(nd, e.Name()), filepath.Join(dir, e.Name()))
		}
	}
	os.RemoveAll(filepath.Join(dir, networksDir))
	os.RemoveAll(filepath.Join(dir, pendingDir))
	saveJSON(filepath.Join(dir, "config.json"), cfg, 0600)
}

// ネットワークの状態ディレクトリ（networks/<ID>/、keys.json がある）を Migrate に渡しても、移さない
// （CLI の admin add が、ネットワークのディレクトリで Migrate を呼んでいた）。
func TestMigrateIgnoresNetworkDir(t *testing.T) {
	top := t.TempDir()
	if _, err := Init(top); err != nil {
		t.Fatal(err)
	}
	r, err := AdminCreate(top, "mac", "home", "", "")
	if err != nil {
		t.Fatal(err)
	}
	nd := NetDir(top, r.Roster.Network)
	if moved, err := Migrate(nd); moved || err != nil {
		t.Fatal("ネットワークのディレクトリを移した", moved, err)
	}
	if err := Admin(nd, []string{"add", Npub(r.Roster.Admins[0]), "x"}); err == nil || strings.Contains(err.Error(), "鍵がありません") {
		// 同じ鍵（自分）は足せないが、鍵がないエラーにはならない
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(nd, "keys.json")); err != nil {
		t.Fatal("鍵が動いた", err)
	}
}
