package core

import (
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/nbd-wtf/go-nostr/nip19"
)

// CLI の、デーモンを使わないコマンド（鍵・名簿・状態ファイルを読み書きするだけ）。
func decodePub(s string) (string, error) {
	if strings.HasPrefix(s, "npub1") {
		_, v, err := nip19.Decode(s)
		if err != nil {
			return "", err
		}
		return v.(string), nil
	}
	if len(s) == 64 {
		return strings.ToLower(s), nil
	}
	return "", fmt.Errorf("公開鍵の形式が不正: %s", s)
}

// Npub は hex の公開鍵を npub にする。
func Npub(hex string) string { s, _ := nip19.EncodePublicKey(hex); return s }

// Init は dir に鍵と config.json を作り、この端末の npub を返す（nmesh init）。
func Init(dir string) (string, error) {
	st, err := initState(dir)
	if err != nil {
		return "", err
	}
	return Npub(st.Pub), nil
}

// ID は dir の鍵の npub（nmesh id）。
func ID(dir string) (string, error) {
	st, err := loadState(dir)
	if err != nil {
		return "", err
	}
	return Npub(st.Pub), nil
}

// Join は admin add が出した招待文字列で、ネットワークの設定と鍵を dir に保存する（nmesh join）。
func Join(dir, inviteStr string) error {
	st, err := loadState(dir)
	if err != nil {
		return err
	}
	iv, err := parseInvite(inviteStr)
	if err != nil {
		return err
	}
	if iv.For != "" && iv.For != st.Pub {
		return errors.New("この招待は別の端末向けです")
	}
	st.Cfg.Network, st.Cfg.Admins = iv.Net, []string{iv.Admin}
	if len(iv.Relays) > 0 {
		st.Cfg.Relays = iv.Relays
	}
	kr := &keyring{dir: dir}
	if err := kr.update(time.Now(), func(kf *keyFile) error {
		if !addGen(kf, chainState{Gen: iv.Gen, T: iv.T, K: iv.K}, time.Now()) {
			return errors.New("この招待より新しい鍵を既に持っています")
		}
		return nil
	}); err != nil {
		return err
	}
	return st.saveConfig()
}

// ErrUnknownCommand は Command が扱わないコマンド。
var ErrUnknownCommand = errors.New("不明なコマンド")

// Command は init / id / join / status を実行する（デーモンを使わないもの）。
func Command(dir string, args []string) error {
	switch args[0] {
	case "init":
		npub, err := Init(dir)
		if err != nil {
			return err
		}
		fmt.Printf("鍵を作りました: %s\n公開鍵: %s\n", dir, npub)
		return nil
	case "id":
		npub, err := ID(dir)
		if err != nil {
			return err
		}
		fmt.Println(npub)
		return nil
	case "join":
		if len(args) != 2 {
			return errors.New("nmesh join <招待文字列>")
		}
		if err := Join(dir, args[1]); err != nil {
			return err
		}
		fmt.Println("参加の設定をしました。nmesh up で起動してください。")
		return nil
	case "status":
		var s Status
		if err := loadJSON(filepath.Join(dir, "status.json"), &s); err != nil {
			return fmt.Errorf("状態がありません（起動していない？）: %w", err)
		}
		t, _ := time.Parse(time.RFC3339, s.Updated)
		if time.Since(t) > 30*time.Second {
			fmt.Printf("※ 最終更新 %s（デーモンが止まっている可能性）\n", s.Updated)
		}
		me := "-"
		if s.Me != nil {
			me = s.Me.Name + " " + s.Me.IP
		}
		fmt.Printf("ネットワーク %s（名簿 v%d）  自分: %s  モード: %s  UDP %d\n外から見えた住所: %s\n\n", s.Network, s.Roster, me, s.Mode, s.Port, strings.Join(s.External, ", "))
		for _, p := range s.Peers {
			fmt.Printf("%-16s %-12s %-18s %-30s rx %d / tx %d\n", p.Name, p.IP, p.State, p.Endpoint, p.Rx, p.Tx)
		}
		return nil
	}
	return ErrUnknownCommand
}

// ---- 管理者 ----

// Admin は admin create|add|remove|show。show 以外が成功したら、使う側が起動中のデーモンへ知らせる。
func Admin(dir string, args []string) error {
	if len(args) == 0 {
		return errors.New("nmesh admin create|add|remove|show")
	}
	st, err := loadState(dir)
	if err != nil {
		return err
	}
	rp := filepath.Join(dir, "admin-roster.json")
	var r Roster
	if args[0] != "create" {
		if err := loadJSON(rp, &r); err != nil {
			return fmt.Errorf("この端末は管理者ではありません（admin create 未実行）")
		}
	}
	switch args[0] {
	case "create":
		if _, err := os.Stat(rp); err == nil {
			return fmt.Errorf("既に作成済み: %s", rp)
		}
		fs := flag.NewFlagSet("create", flag.ExitOnError)
		cidr := fs.String("cidr", "10.77.0.0/16", "メッシュのアドレス範囲")
		domain := fs.String("domain", "mesh", "名前のドメイン")
		name := fs.String("name", "", "ネットワーク名")
		var pos []string
		rest := args[1:]
		for len(rest) > 0 {
			fs.Parse(rest)
			rest = fs.Args()
			if len(rest) > 0 {
				pos = append(pos, rest[0])
				rest = rest[1:]
			}
		}
		if len(pos) != 1 {
			return errors.New("nmesh admin create <この端末の名前> [--name ネットワーク名]")
		}
		r = Roster{Network: newNetworkID(), Name: *name, CIDR: *cidr, Domain: *domain, Admins: []string{st.Pub}}
		ip, err := r.nextIP()
		if err != nil {
			return err
		}
		r.Members = []Member{{Pubkey: st.Pub, Name: pos[0], IP: ip.String()}}
		st.Cfg.Network, st.Cfg.Admins = r.Network, []string{st.Pub}
		if err := st.saveConfig(); err != nil {
			return err
		}
	case "add":
		if len(args) != 3 {
			return errors.New("nmesh admin add <npub|hex> <端末名>")
		}
		pub, err := decodePub(args[1])
		if err != nil {
			return err
		}
		if r.member(pub) != nil || r.byName(args[2]) != nil {
			return fmt.Errorf("既に名簿にあります")
		}
		ip, err := r.nextIP()
		if err != nil {
			return err
		}
		r.Members = append(r.Members, Member{Pubkey: pub, Name: args[2], IP: ip.String()})
	case "remove":
		if len(args) != 2 {
			return errors.New("nmesh admin remove <端末名>")
		}
		mem := r.byName(args[1])
		if mem == nil {
			return fmt.Errorf("見つかりません: %s", args[1])
		}
		if mem.Pubkey == st.Pub {
			return fmt.Errorf("自分は外せません")
		}
		var keep []Member
		for _, x := range r.Members {
			if x.Pubkey != mem.Pubkey {
				keep = append(keep, x)
			}
		}
		r.Members = keep
	case "show":
		gen := -1
		kr := &keyring{dir: dir}
		if kr.update(time.Now(), nil) == nil {
			if c, ok := kr.current(); ok {
				gen = c.Gen
			}
		}
		fmt.Printf("ネットワークID: %s  名前: %s  範囲: %s  ドメイン: %s  版: %d  鍵の世代: %d\n管理者: %s\n", r.Network, r.Name, r.CIDR, r.Domain, r.Version, gen, Npub(r.Admins[0]))
		for _, x := range r.Members {
			fmt.Printf("  %-16s %-14s %s\n", x.Name, x.IP, Npub(x.Pubkey))
		}
		return nil
	default:
		return fmt.Errorf("不明: admin %s", args[0])
	}
	r.Version = time.Now().UnixMilli()
	ev, err := r.sign(st.Keys.NostrSK)
	if err != nil {
		return err
	}
	// 出入りがあればネットワーク鍵を新しい世代にする（外された端末は新しい鍵を受け取れない）
	kr := &keyring{dir: dir}
	var newGen chainState
	if err := kr.update(time.Now(), func(kf *keyFile) error {
		g := 0
		for _, c := range kf.Chains {
			if c.Gen >= g {
				g = c.Gen + 1
			}
		}
		k := randKey()
		newGen = chainState{Gen: g, T: minuteOf(time.Now()) - 1, K: hex.EncodeToString(k[:])}
		addGen(kf, newGen, time.Now())
		return nil
	}); err != nil {
		return err
	}
	if err := saveJSON(rp, r, 0600); err != nil {
		return err
	}
	if err := saveJSON(filepath.Join(dir, "roster-event.json"), ev, 0600); err != nil {
		return err
	}
	fmt.Printf("名簿 v%d を保存しました（メンバー %d、ネットワーク鍵 世代 %d）\n", r.Version, len(r.Members), newGen.Gen)
	if args[0] == "add" {
		cur, _ := kr.current()
		pub, _ := decodePub(args[1])
		iv := invite{V: 1, Net: r.Network, Admin: st.Pub, For: pub, Relays: st.Cfg.Relays, Gen: cur.Gen, T: cur.T, K: cur.K}
		fmt.Printf("\n追加する端末で、次を実行してください（Nostr を通さず、安全な方法で渡してください）:\n  nmesh join %s\n\n", iv)
	}
	return nil
}
