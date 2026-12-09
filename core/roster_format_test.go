package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/nbd-wtf/go-nostr"
)

// TestMainFormatStateDir は、main の形の config.json と名簿（roster-event.json）を、そのまま読めること。
// 常駐の nmesh が今持っている状態ディレクトリと同じ形（持ち主もなく、名簿の項目は下の 8 つだけ）。
// 読み直した名簿と、書き直した config にも、ほかの項目は出ない。
func TestMainFormatStateDir(t *testing.T) {
	dir := t.TempDir()
	if _, err := Init(dir); err != nil {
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

	st, err = loadState(dir)
	if err != nil {
		t.Fatal(err)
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
	cb, _ := os.ReadFile(filepath.Join(dir, "config.json"))
	json.Unmarshal(cb, &cfgKeys)
	if _, ok := cfgKeys["owner"]; ok {
		t.Fatal("config.json に owner が出る")
	}
}
