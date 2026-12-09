package core

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// ---- 管理者 ----
// AdminCreate / AdminAdd / AdminRemove / AdminRoster は CLI（nmesh admin …）と iOS のアプリが使う。
// どれも状態ディレクトリのファイルを書き換えるだけ。起動中の nmesh へは、使う側が Reload で知らせる。

// AdminResult は名簿を変えたあとの結果。Invite は AdminAdd のときだけ入る。
type AdminResult struct {
	Roster Roster `json:"roster"`
	Gen    int    `json:"gen"`
	Invite string `json:"invite,omitempty"`
}

func adminRosterPath(dir string) string { return filepath.Join(dir, "admin-roster.json") }

// IsAdmin は、この端末が管理者か（admin create を済ませたか）。
func IsAdmin(dir string) bool {
	_, err := os.Stat(adminRosterPath(dir))
	return err == nil
}

func loadAdminRoster(dir string) (*Roster, error) {
	var r Roster
	if err := loadJSON(adminRosterPath(dir), &r); err != nil {
		return nil, fmt.Errorf("この端末は管理者ではありません（admin create 未実行）")
	}
	return &r, nil
}

// AdminCreate は新しいネットワークを作り、この端末を管理者・メンバー（deviceName）にする。
// cidr・domain が空なら 10.77.0.0/16・mesh。
func AdminCreate(dir, deviceName, netName, cidr, domain string) (*AdminResult, error) {
	st, err := loadState(dir)
	if err != nil {
		return nil, err
	}
	if IsAdmin(dir) {
		return nil, fmt.Errorf("既に作成済み: %s", adminRosterPath(dir))
	}
	if deviceName == "" {
		return nil, errors.New("この端末の名前が必要です")
	}
	if cidr == "" {
		cidr = "10.77.0.0/16"
	}
	if domain == "" {
		domain = "mesh"
	}
	r := Roster{Network: newNetworkID(), Name: netName, CIDR: cidr, Domain: domain, Admins: []string{st.Pub}}
	ip, err := r.nextIP()
	if err != nil {
		return nil, err
	}
	r.Members = []Member{{Pubkey: st.Pub, Name: deviceName, IP: ip.String()}}
	st.Cfg.Network, st.Cfg.Admins = r.Network, []string{st.Pub}
	if err := st.saveConfig(); err != nil {
		return nil, err
	}
	return adminCommit(st, &r)
}

// AdminAdd は端末（npub か hex）を名前 name で名簿に足し、その端末向けの招待文字列を返す。
func AdminAdd(dir, pubkey, name string) (*AdminResult, error) {
	st, err := loadState(dir)
	if err != nil {
		return nil, err
	}
	r, err := loadAdminRoster(dir)
	if err != nil {
		return nil, err
	}
	pub, err := decodePub(pubkey)
	if err != nil {
		return nil, err
	}
	if name == "" {
		return nil, errors.New("端末の名前が必要です")
	}
	if r.member(pub) != nil || r.byName(name) != nil {
		return nil, fmt.Errorf("既に名簿にあります")
	}
	ip, err := r.nextIP()
	if err != nil {
		return nil, err
	}
	r.Members = append(r.Members, Member{Pubkey: pub, Name: name, IP: ip.String()})
	res, err := adminCommit(st, r)
	if err != nil {
		return nil, err
	}
	kr := &keyring{dir: dir}
	if err := kr.update(time.Now(), nil); err != nil {
		return nil, err
	}
	cur, _ := kr.current()
	iv := invite{V: 1, Net: r.Network, Admin: st.Pub, For: pub, Relays: st.Cfg.Relays, Gen: cur.Gen, T: cur.T, K: cur.K,
		Name: r.Name, Domain: r.Domain, Device: name}
	if r.Owner != "" {
		// 持ち主のあるネットワーク：招待 v2（admin の代わりに owner。§19.3）
		iv.V, iv.Admin, iv.Owner = 2, "", r.Owner
	}
	res.Invite = iv.String()
	return res, nil
}

// AdminRemove は名前（または 名前.ドメイン）の端末を名簿から外す。自分は外せない。
// 持ち主のあるネットワークで、外す端末が管理者の端末の一覧にあるときは、本人の署名が要る（AdminRemoveWithSigner）。
func AdminRemove(dir, name string) (*AdminResult, error) {
	return AdminRemoveWithSigner(context.Background(), dir, name, nil)
}

// AdminRemoveWithSigner は AdminRemove と同じく端末を外し、ネットワーク鍵を新しい世代にする。外す端末が
// 管理者の端末の一覧にあれば、同じ変更で、その端末を抜いた一覧（epoch +1）を signer に署名してもらう（§19.3）。
func AdminRemoveWithSigner(ctx context.Context, dir, name string, signer OwnerSigner) (*AdminResult, error) {
	st, err := loadState(dir)
	if err != nil {
		return nil, err
	}
	r, err := loadAdminRoster(dir)
	if err != nil {
		return nil, err
	}
	mem := r.byName(name)
	if mem == nil {
		return nil, fmt.Errorf("見つかりません: %s", name)
	}
	if mem.Pubkey == st.Pub {
		return nil, fmt.Errorf("自分は外せません")
	}
	var keep []Member
	for _, x := range r.Members {
		if x.Pubkey != mem.Pubkey {
			keep = append(keep, x)
		}
	}
	setEv, err := adminSetWithout(ctx, signer, r, mem.Pubkey, time.Now())
	if err != nil {
		return nil, err
	}
	if setEv != nil {
		r.AdminSet = setEv
	}
	r.Members = keep
	return adminCommit(st, r)
}

// AdminRoster は管理者の名簿と、今のネットワーク鍵の世代（なければ -1）。
func AdminRoster(dir string) (*AdminResult, error) {
	if _, err := loadState(dir); err != nil {
		return nil, err
	}
	r, err := loadAdminRoster(dir)
	if err != nil {
		return nil, err
	}
	gen := -1
	kr := &keyring{dir: dir}
	if kr.update(time.Now(), nil) == nil {
		if c, ok := kr.current(); ok {
			gen = c.Gen
		}
	}
	return &AdminResult{Roster: *r, Gen: gen}, nil
}

// adminPublish は名簿の版を上げて署名し、保存する。ネットワーク鍵の世代は変えない（メンバーが変わらないとき。CA を載せるなど）。
func adminPublish(st *State, r *Roster) (*AdminResult, error) {
	if err := checkAdminCanSign(st, r, time.Now()); err != nil {
		return nil, err
	}
	r.Version = time.Now().UnixMilli()
	ev, err := r.sign(st.Keys.NostrSK)
	if err != nil {
		return nil, err
	}
	if err := saveJSON(adminRosterPath(st.Dir), r, 0600); err != nil {
		return nil, err
	}
	if err := saveJSON(filepath.Join(st.Dir, "roster-event.json"), ev, 0600); err != nil {
		return nil, err
	}
	gen := -1
	kr := &keyring{dir: st.Dir}
	if kr.update(time.Now(), nil) == nil {
		if c, ok := kr.current(); ok {
			gen = c.Gen
		}
	}
	return &AdminResult{Roster: *r, Gen: gen}, nil
}

// adminCommit は名簿の版を上げて署名し、ネットワーク鍵を新しい世代にして保存する
// （外された端末は新しい鍵を受け取れない）。
func adminCommit(st *State, r *Roster) (*AdminResult, error) {
	if err := checkAdminCanSign(st, r, time.Now()); err != nil {
		return nil, err
	}
	r.Version = time.Now().UnixMilli()
	ev, err := r.sign(st.Keys.NostrSK)
	if err != nil {
		return nil, err
	}
	kr := &keyring{dir: st.Dir}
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
		return nil, err
	}
	if err := saveJSON(adminRosterPath(st.Dir), r, 0600); err != nil {
		return nil, err
	}
	if err := saveJSON(filepath.Join(st.Dir, "roster-event.json"), ev, 0600); err != nil {
		return nil, err
	}
	return &AdminResult{Roster: *r, Gen: newGen.Gen}, nil
}

// Admin は CLI の admin create|add|remove|show。show 以外が成功したら、使う側が起動中のデーモンへ知らせる。
func Admin(dir string, args []string) error {
	if len(args) == 0 {
		return errors.New("nmesh admin create|add|remove|show|cert")
	}
	if _, err := loadState(dir); err != nil {
		return err
	}
	if args[0] != "create" && !IsAdmin(dir) {
		return fmt.Errorf("この端末は管理者ではありません（admin create 未実行）")
	}
	var res *AdminResult
	var err error
	switch args[0] {
	case "create":
		if IsAdmin(dir) {
			return fmt.Errorf("既に作成済み: %s", adminRosterPath(dir))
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
		res, err = AdminCreate(dir, pos[0], *name, *cidr, *domain)
	case "add":
		if len(args) != 3 {
			return errors.New("nmesh admin add <npub|hex> <端末名>")
		}
		res, err = AdminAdd(dir, args[1], args[2])
	case "remove":
		if len(args) != 2 {
			return errors.New("nmesh admin remove <端末名>")
		}
		var signer OwnerSigner
		if signer, err = ownerSignerFor(dir, ""); err != nil {
			return err
		}
		res, err = AdminRemoveWithSigner(context.Background(), dir, args[1], signer)
	case "cert":
		fs := flag.NewFlagSet("cert", flag.ExitOnError)
		out := fs.String("out", "", "書き出すディレクトリ（既定 ./<端末名>-cert）")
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
			return errors.New("nmesh admin cert <端末名> [--out ディレクトリ]")
		}
		if *out == "" {
			*out = pos[0] + "-cert"
		}
		fqdn, err := AdminCert(dir, pos[0], *out)
		if err != nil {
			return err
		}
		fmt.Printf("%s のサーバー証明書（90日）を書きました: %s/%s, %s/%s\nその端末の状態ディレクトリへ、安全な方法で写してください（鍵は 0600 のまま）。\n", fqdn, *out, tlsCertFile, *out, tlsKeyFile)
		return nil
	case "show":
		res, err = AdminRoster(dir)
		if err != nil {
			return err
		}
		r := res.Roster
		fmt.Printf("ネットワークID: %s  名前: %s  範囲: %s  ドメイン: %s  版: %d  鍵の世代: %d\n管理者: %s\n", r.Network, r.Name, r.CIDR, r.Domain, r.Version, res.Gen, Npub(r.Admins[0]))
		if set := r.adminSetBody(); set != nil {
			fmt.Printf("持ち主: %s\n管理者の端末の一覧: epoch %d、期限 %s\n", Npub(r.Owner), set.Epoch, time.Unix(set.Exp, 0).Format("2006-01-02"))
			for _, a := range set.Admins {
				fmt.Printf("  %-16s %s\n", a.Name, Npub(a.Pubkey))
			}
		}
		for _, x := range r.Members {
			fmt.Printf("  %-16s %-14s %s\n", x.Name, x.IP, Npub(x.Pubkey))
		}
		if r.CA != "" {
			if info, err := DescribeCA([]byte(r.CA), &r); err == nil {
				fmt.Printf("CA: %s  指紋 %s（nmesh ca show で全部）\n", info.Name, info.FingerprintShort)
			}
		}
		return nil
	default:
		return fmt.Errorf("不明: admin %s", args[0])
	}
	if err != nil {
		return err
	}
	fmt.Printf("名簿 v%d を保存しました（メンバー %d、ネットワーク鍵 世代 %d）\n", res.Roster.Version, len(res.Roster.Members), res.Gen)
	if res.Invite != "" {
		fmt.Printf("\n追加する端末で、次を実行してください（Nostr を通さず、安全な方法で渡してください）:\n  nmesh join %s\n\n", res.Invite)
	}
	return nil
}
