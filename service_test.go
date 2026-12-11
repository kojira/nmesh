package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kojira/nmesh/core"
)

const wantPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>nmesh</string>
	<key>ProgramArguments</key>
	<array>
		<string>/usr/local/bin/nmesh</string>
		<string>--dir</string>
		<string>/Library/Application Support/nmesh</string>
		<string>up</string>
		<string>--mode</string>
		<string>tun</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ThrottleInterval</key>
	<integer>10</integer>
	<key>ExitTimeOut</key>
	<integer>20</integer>
	<key>StandardOutPath</key>
	<string>/Library/Logs/nmesh.log</string>
	<key>StandardErrorPath</key>
	<string>/Library/Logs/nmesh.log</string>
</dict>
</plist>
`

func TestLaunchdPlist(t *testing.T) {
	got := launchdPlist(daemonSpec{Label: defaultLabel, Bin: systemBinPath, Dir: systemStateDir, Log: daemonLogPath})
	if got != wantPlist {
		t.Fatalf("plist が違う:\n%s", got)
	}
	// XML で特別な文字はエスケープする
	got = launchdPlist(daemonSpec{Label: "a&b", Bin: "/x/<y>", Dir: "/d", Log: "/l"})
	if !strings.Contains(got, "<string>a&amp;b</string>") || !strings.Contains(got, "<string>/x/&lt;y&gt;</string>") {
		t.Fatal(got)
	}
}

func TestServiceLabel(t *testing.T) {
	for _, ok := range []string{"nmesh", "nmesh.daemon", "my-mesh_2"} {
		if !labelRE.MatchString(ok) {
			t.Error(ok)
		}
	}
	for _, bad := range []string{"", "../x", "a/b", ".hidden", "a b"} {
		if labelRE.MatchString(bad) {
			t.Error(bad)
		}
	}
}

func TestDaemonConfig(t *testing.T) {
	in := `{"network":"n","mode":"userspace","socks":"127.0.0.1:1080","dns":"","dns_install":false,"listen_port":41860,"expose":[{"port":80,"to":"127.0.0.1:8798"}],"future":1}`
	b, err := daemonConfig([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	json.Unmarshal(b, &c)
	if c["mode"] != "tun" || c["dns_install"] != true || c["socks"] != "" || c["dns"] != defaultDNSAddr {
		t.Fatal(c)
	}
	if c["listen_port"].(float64) != 41860 || c["future"].(float64) != 1 || c["network"] != "n" {
		t.Fatal("ほかの項目が消えた", c)
	}
	b, _ = daemonConfig([]byte(`{"dns":"127.0.0.1:5300"}`))
	json.Unmarshal(b, &c)
	if c["dns"] != "127.0.0.1:5300" {
		t.Fatal("決めてある DNS の待ち受けを変えた")
	}
	if _, err := daemonConfig([]byte("{")); err == nil {
		t.Fatal("壊れた JSON")
	}
}

func TestImportState(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	for f, body := range map[string]string{"keys.json": "k", "netkeys.json": "n", "config.json": "{}", "roster-event.json": "r",
		"ca.pem": "c", "ca-key.pem": "ck", "status.json": "s", "lock": ""} {
		os.WriteFile(filepath.Join(src, f), []byte(body), 0644)
	}
	got, err := importState(src, dst)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "keys.json,netkeys.json,config.json,roster-event.json,ca-key.pem,ca.pem" {
		t.Fatal(got)
	}
	for f, mode := range map[string]os.FileMode{"keys.json": 0600, "ca-key.pem": 0600, "ca.pem": 0644} {
		fi, err := os.Stat(filepath.Join(dst, f))
		if err != nil || fi.Mode().Perm() != mode {
			t.Fatalf("%s: %v %v", f, fi.Mode(), err)
		}
	}
	for _, f := range []string{"status.json", "lock", "ctl.sock"} {
		if _, err := os.Stat(filepath.Join(dst, f)); err == nil {
			t.Fatalf("%s を写した", f)
		}
	}
	if _, err := importState(src, dst); err == nil {
		t.Fatal("既にある鍵を上書きした")
	}
	if _, err := importState(t.TempDir(), t.TempDir()); err == nil {
		t.Fatal("鍵のないディレクトリから写した")
	}
}

// 新しい形（networks/<ID>/、§21.6）の状態ディレクトリからも写せる。写したあと移り方は何もしない。
func TestImportStateNewFormat(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	if _, err := core.Init(src); err != nil {
		t.Fatal(err)
	}
	if _, err := core.AdminCreate(src, "mac", "home", "10.91.0.0/16", "home.mesh"); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(src, "status.json"), []byte("{}"), 0644)
	got, err := importState(src, dst)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(got, ","), "keys.json") {
		t.Fatal(got)
	}
	if moved, err := core.Migrate(dst); err != nil || moved {
		t.Fatal(moved, err)
	}
	a, _ := core.ListNetworks(src)
	b, err := core.ListNetworks(dst)
	if err != nil || len(b) != 1 || b[0].ID != a[0].ID || b[0].Npub != a[0].Npub || b[0].Me == nil || b[0].Me.IP != "10.91.0.1" {
		t.Fatal(b, err)
	}
	if _, err := os.Stat(filepath.Join(dst, "status.json")); err == nil {
		t.Fatal("status.json を写した")
	}
	if _, err := importState(src, dst); err == nil {
		t.Fatal("既にある鍵を上書きした")
	}
}
