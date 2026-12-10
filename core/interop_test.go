//go:build !race

package core

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// TestInteropWithMainBinary は、前の版（main のビルド）と新しい版（§21）が、同じネットワークの中で話せること。
// 手元のテスト用リレー（fakeRelay）と、2つの実行ファイルを使う。ふだんは飛ばす：
//
//	NMESH_OLD_BIN=<main のビルド> NMESH_NEW_BIN=<このブランチのビルド> go test ./core -run TestInteropWithMainBinary
//
//	old-admin：前の版。ネットワークを作り（10.84.0.0/16、old.mesh）、CA を出す
//	old-member：前の版で参加した状態ディレクトリを、新しい版で起動する（起動のときに移る）
//	new-joiner：新しい版で、id --new → 前の版の管理者が admin add → join
//
// ping（両方向）と serve（新しい版の serve を前の版から、前の版の serve を新しい版から）が通ること。
func TestInteropWithMainBinary(t *testing.T) {
	oldBin, newBin := os.Getenv("NMESH_OLD_BIN"), os.Getenv("NMESH_NEW_BIN")
	if oldBin == "" || newBin == "" {
		t.Skip("NMESH_OLD_BIN と NMESH_NEW_BIN を設定すると動く")
	}
	relay := newFakeRelay(t, false)
	base, terr := os.MkdirTemp("/tmp", "nmi") // ctl.sock のパスの長さの上限（104）に収める
	if terr != nil {
		t.Fatal(terr)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	admin, member, joiner := filepath.Join(base, "old-admin"), filepath.Join(base, "old-member"), filepath.Join(base, "new-joiner")

	run := func(bin, dir string, args ...string) string {
		t.Helper()
		out, err := exec.Command(bin, append([]string{"--dir", dir}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %v\n%s", filepath.Base(bin), args, err, out)
		}
		return string(out)
	}
	npubRe := regexp.MustCompile(`npub1[0-9a-z]+`)
	inviteRe := regexp.MustCompile(`nmesh-invite:[A-Za-z0-9_-]+`)
	// editCfg は config.json の項目を書き換える（前の版は一番上、新しい版はネットワークの config.json と一番上）
	editCfg := func(path string, kv map[string]any) {
		t.Helper()
		var c map[string]any
		if err := loadJSON(path, &c); err != nil {
			t.Fatal(err)
		}
		for k, v := range kv {
			c[k] = v
		}
		if err := saveJSON(path, c, 0600); err != nil {
			t.Fatal(err)
		}
	}
	netCfg := map[string]any{"relays": []string{relay.url()}, "stun": []string{}, "listen_port": 0}

	// 前の版：管理者がネットワークを作る
	run(oldBin, admin, "init")
	editCfg(filepath.Join(admin, "config.json"), netCfg)
	run(oldBin, admin, "admin", "create", "oldadmin", "--name", "old", "--cidr", "10.84.0.0/16", "--domain", "old.mesh")
	run(oldBin, admin, "ca", "init")

	// 前の版：メンバーが参加する（前の形の状態ディレクトリ）
	mnpub := npubRe.FindString(run(oldBin, member, "init"))
	inv := inviteRe.FindString(run(oldBin, admin, "admin", "add", mnpub, "oldmember"))
	run(oldBin, member, "join", inv)
	run(oldBin, admin, "admin", "cert", "oldmember", "--out", member)
	if _, err := os.Stat(filepath.Join(member, "keys.json")); err != nil {
		t.Fatal("前の形ではない", err)
	}

	// 新しい版：id --new → admin add（前の版）→ join
	jnpub := npubRe.FindString(run(newBin, joiner, "id", "--new"))
	inv = inviteRe.FindString(run(oldBin, admin, "admin", "add", jnpub, "newjoiner"))
	run(newBin, joiner, "join", inv)
	jl, err := ListNetworks(joiner)
	if err != nil || len(jl) != 1 || jl[0].Npub != jnpub {
		t.Fatal("新しい版の参加", jl, err)
	}
	run(oldBin, admin, "admin", "cert", "newjoiner", "--out", jl[0].Dir)

	// serve：old-admin（前の版）と new-joiner（新しい版）と old-member（移したもの）が、それぞれ :443 で
	back := func(who string) *httptest.Server {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "%s from %s", who, r.Header.Get(HeaderPeerName))
		}))
		t.Cleanup(s.Close)
		return s
	}
	run(oldBin, admin, "serve", "add", ":443", back("oldadmin").URL)
	run(newBin, joiner, "serve", "add", ":443", back("newjoiner").URL)

	// 起動：前の版は一番上の config.json、新しい版は一番上（端末の項目）
	socks := map[string]string{}
	up := func(bin, dir, name string) {
		t.Helper()
		socks[name] = freeLoopbackAddr(t)
		top := map[string]any{"mode": "userspace", "socks": socks[name], "dns": ""}
		editCfg(filepath.Join(dir, "config.json"), top)
		ctx, cancel := context.WithCancel(context.Background())
		cmd := exec.CommandContext(ctx, bin, "--dir", dir, "up")
		cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
		pr, pw := io.Pipe()
		cmd.Stdout, cmd.Stderr = pw, pw
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		go func() {
			sc := bufio.NewScanner(pr)
			for sc.Scan() {
				if !t.Failed() {
					t.Logf("%s: %s", name, sc.Text())
				}
			}
		}()
		t.Cleanup(func() {
			cancel()
			cmd.Wait()
			pw.Close()
		})
	}
	editCfg(filepath.Join(member, "config.json"), netCfg)
	editCfg(filepath.Join(jl[0].Dir, "config.json"), netCfg)
	up(oldBin, admin, "oldadmin")
	up(newBin, member, "oldmember") // 前の形を新しい版で起動する（移る）
	up(newBin, joiner, "newjoiner")

	ping := func(bin, dir, to string) {
		t.Helper()
		deadline := time.Now().Add(60 * time.Second)
		for {
			out, _ := exec.Command(bin, "--dir", dir, "ping", to).CombinedOutput()
			if strings.Contains(string(out), "ms") || strings.Contains(string(out), "µs") {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("ping %s → %s: %s", dir, to, out)
			}
			time.Sleep(time.Second)
		}
	}
	ping(oldBin, admin, "newjoiner.old.mesh")
	ping(newBin, joiner, "oldadmin")
	ping(newBin, member, "oldadmin.old.mesh")
	ping(oldBin, admin, "oldmember")
	ping(newBin, joiner, "oldmember")
	if _, err := os.Stat(filepath.Join(member, "keys.json")); !os.IsNotExist(err) {
		t.Fatal("新しい版の起動で移っていない")
	}
	ml, _ := ListNetworks(member)
	if len(ml) != 1 || ml[0].Npub != mnpub {
		t.Fatal("移したあとの鍵", ml)
	}

	caPEM, _, err := RosterCA(jl[0].Dir)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	get := func(from, u, want string) {
		t.Helper()
		px, _ := url.Parse("socks5://" + socks[from])
		c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(px), TLSClientConfig: &tls.Config{RootCAs: pool}}}
		deadline := time.Now().Add(30 * time.Second)
		for {
			r, err := c.Get(u)
			if err == nil {
				b, _ := io.ReadAll(r.Body)
				r.Body.Close()
				if string(b) != want {
					t.Fatalf("%s %s: %q", from, u, b)
				}
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s %s: %v", from, u, err)
			}
			time.Sleep(time.Second)
		}
	}
	get("oldadmin", "https://newjoiner.old.mesh/", "newjoiner from oldadmin") // 新しい版の serve を、前の版から
	get("newjoiner", "https://oldadmin.old.mesh/", "oldadmin from newjoiner") // 前の版の serve を、新しい版から
	get("oldmember", "https://newjoiner.old.mesh/", "newjoiner from oldmember")

	// 新しい版の status は、ネットワークごと
	var st NodeStatus
	b, _ := os.ReadFile(filepath.Join(joiner, "status.json"))
	json.Unmarshal(b, &st)
	if len(st.Networks) != 1 || st.Networks[0].Domain != "old.mesh" {
		t.Fatal(string(b))
	}
}
