package core

import (
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nbd-wtf/go-nostr"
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

// IsAdmin は、この端末が管理者か（admin create をした、または名簿の管理者にされた、§24）。
func IsAdmin(dir string) bool {
	if d, err := netDir(dir); err == nil {
		dir = d
	}
	_, err := loadAdminRoster(dir)
	return err == nil
}

// loadAdminRoster は、この端末が管理の操作の元にする名簿を読む。
// 管理者の名簿（admin-roster.json）と、受け取った名簿（roster-event.json、検査済み）の新しい方（§24）：
// ほかの管理者の変更を起動中の nmesh がまだ admin-roster.json に写していないとき、
// 管理者にされたばかりで admin-roster.json がまだないとき（iPhone のアプリとトンネルは別のプロセス）も、受け取った名簿を使う。
// 新しい方の名簿でこの端末が管理者でなければ、管理者ではない。
func loadAdminRoster(dir string) (*Roster, error) {
	notAdmin := errors.New(T("この端末は管理者ではありません（admin create 未実行）"))
	var own *Roster
	var r Roster
	if loadJSON(adminRosterPath(dir), &r) == nil {
		own = &r
	}
	st, err := loadState(dir)
	if err != nil {
		if own == nil {
			return nil, notAdmin
		}
		return own, nil
	}
	var ev nostr.Event
	var got *Roster
	if loadJSON(filepath.Join(dir, "roster-event.json"), &ev) == nil {
		admins := st.Cfg.Admins
		if own != nil {
			// 起動中の nmesh が config.json の admins をまだ直していなくても、この端末の管理者の名簿の管理者は信じる
			admins = append(slices.Clone(admins), own.Admins...)
		}
		got, _ = acceptRoster(&ev, st.Cfg.Network, admins, own, time.Now())
	}
	switch {
	case got != nil && got.isAdmin(st.Pub):
		return got, nil
	case got != nil && own != nil:
		return nil, fmt.Errorf(T("この端末は管理者から外れました（名簿 v%d）"), got.Version)
	case own != nil:
		return own, nil
	}
	return nil, notAdmin
}

// AdminCreate は新しいネットワークを作り、この端末を管理者・メンバー（deviceName）にする。
// dir が一番上の状態ディレクトリなら、新しい鍵で networks/<ID>/ を作る（§21.6）。cidr が空なら乱数の /16、domain が空なら mesh。
// dir が前の形なら、先に移す。
func AdminCreate(dir, deviceName, netName, cidr, domain string) (*AdminResult, error) {
	if t := topOf(dir); t != "" {
		dir = t
	}
	if _, err := Migrate(dir); err != nil {
		return nil, err
	}
	return CreateNetwork(dir, deviceName, netName, cidr, domain)
}

func adminCreateWithID(dir, id, deviceName, netName, cidr, domain string) (*AdminResult, error) {
	st, err := loadState(dir)
	if err != nil {
		return nil, err
	}
	if IsAdmin(dir) {
		return nil, fmt.Errorf(T("既に作成済み: %s"), adminRosterPath(dir))
	}
	if deviceName == "" {
		return nil, errors.New(T("この端末の名前が必要です"))
	}
	r := Roster{Network: id, Name: netName, CIDR: cidr, Domain: domain, Admins: []string{st.Pub}}
	ip, err := r.nextIP()
	if err != nil {
		return nil, err
	}
	r.Members = []Member{{Pubkey: st.Pub, Name: deviceName, IP: ip.String()}}
	st.Cfg.Network, st.Cfg.Admins = r.Network, []string{st.Pub}
	st.Cfg.CIDR, st.Cfg.Domain = cidr, domain
	if err := st.saveConfig(); err != nil {
		return nil, err
	}
	return adminCommit(st, &r)
}

// checkReach は reach の名前を整える（前後の空白を除き、重複を除く）。名簿にない名前は受け付けない。
// "all" だけ、または空なら nil（全員、DESIGN §20）。
func checkReach(r *Roster, reach []string) ([]string, error) {
	var out []string
	for _, n := range reach {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		if strings.EqualFold(n, "all") && len(reach) == 1 {
			return nil, nil
		}
		mem := r.byName(n)
		if mem == nil {
			return nil, fmt.Errorf(T("端末がありません: %s"), n)
		}
		if !slices.Contains(out, mem.Name) {
			out = append(out, mem.Name)
		}
	}
	return out, nil
}

// AdminAdd は端末（npub か hex）を名前 name で名簿に足し、その端末向けの招待文字列を返す。
// reach が空でなければ、その端末が話してよい端末の名前（§20）。空なら全員。
func AdminAdd(dir, pubkey, name string, reach []string) (*AdminResult, error) {
	return adminAdd(dir, pubkey, name, reach, false)
}

// AdminAddAsAdmin は AdminAdd と同じだが、同じ名簿の版で、その端末を管理者にもする（§24）。
func AdminAddAsAdmin(dir, pubkey, name string, reach []string) (*AdminResult, error) {
	return adminAdd(dir, pubkey, name, reach, true)
}

func adminAdd(dir, pubkey, name string, reach []string, asAdmin bool) (*AdminResult, error) {
	dir, err := netDir(dir)
	if err != nil {
		return nil, err
	}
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
		return nil, errors.New(T("端末の名前が必要です"))
	}
	if r.member(pub) != nil || r.byName(name) != nil {
		return nil, errors.New(T("その端末か名前は既にあります"))
	}
	reach, err = checkReach(r, reach)
	if err != nil {
		return nil, err
	}
	ip, err := r.nextIP()
	if err != nil {
		return nil, err
	}
	r.Members = append(r.Members, Member{Pubkey: pub, Name: name, IP: ip.String(), Reach: reach})
	if asAdmin {
		if err := keepCAHolder(st, r); err != nil {
			return nil, err
		}
		r.Admins = append(r.Admins, pub)
	}
	res, err := adminCommit(st, r)
	if err != nil {
		return nil, err
	}
	kr := &keyring{dir: dir}
	if err := kr.update(time.Now(), nil); err != nil {
		return nil, err
	}
	cur, _ := kr.current()
	res.Invite = invite{V: 1, Net: r.Network, Admin: st.Pub, Admins: r.Admins, For: pub, Relays: st.Cfg.Relays, Gen: cur.Gen, T: cur.T, K: cur.K,
		Name: r.Name, Domain: r.Domain, Device: name, CIDR: r.CIDR}.String()
	return res, nil
}

// AdminReach は端末 name の reach（話してよい端末の名前、§20）を変える。nil か ["all"] で全員。
// メンバーは変わらないので、ネットワーク鍵の世代は変えない。
func AdminReach(dir, name string, reach []string) (*AdminResult, error) {
	dir, err := netDir(dir)
	if err != nil {
		return nil, err
	}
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
		return nil, fmt.Errorf(T("見つかりません: %s"), name)
	}
	if mem.Reach, err = checkReach(r, reach); err != nil {
		return nil, err
	}
	return adminPublish(st, r)
}

// AdminRelay は端末 name に中継を任せるか（名簿の relay、§23）を変える。
// メンバーは変わらないので、ネットワーク鍵の世代は変えない。iOS の端末にも付けられるが、その端末は中継しない。
func AdminRelay(dir, name string, on bool) (*AdminResult, error) {
	dir, err := netDir(dir)
	if err != nil {
		return nil, err
	}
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
		return nil, fmt.Errorf(T("見つかりません: %s"), name)
	}
	mem.Relay = on
	return adminPublish(st, r)
}

// AdminExit は端末 name を出口にするか（名簿の exit、§25）を変える。
// メンバーは変わらないので、ネットワーク鍵の世代は変えない。iOS の端末にも付けられるが、その端末は出口にならない。
func AdminExit(dir, name string, on bool) (*AdminResult, error) {
	dir, err := netDir(dir)
	if err != nil {
		return nil, err
	}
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
		return nil, fmt.Errorf(T("見つかりません: %s"), name)
	}
	mem.Exit = on
	return adminPublish(st, r)
}

// parseOnOff は on|off。
func parseOnOff(s string) (bool, error) {
	switch strings.ToLower(s) {
	case "on":
		return true, nil
	case "off":
		return false, nil
	}
	return false, fmt.Errorf(T("on か off を指定してください: %s"), s)
}

// AdminRemove は名前（または 名前.ドメイン）の端末を名簿から外す。自分は外せない。
func AdminRemove(dir, name string) (*AdminResult, error) {
	dir, err := netDir(dir)
	if err != nil {
		return nil, err
	}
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
		return nil, fmt.Errorf(T("見つかりません: %s"), name)
	}
	if mem.Pubkey == st.Pub {
		return nil, errors.New(T("自分は外せません"))
	}
	if r.CA != "" && mem.Pubkey == r.caHolder() {
		return nil, errors.New(T("CA の鍵を持つ端末は外せません（外すと証明書を更新できなくなる）"))
	}
	if r.isAdmin(mem.Pubkey) {
		// 管理者を外すときは、管理者からも外す（§24）
		if err := demoteIn(r, mem); err != nil {
			return nil, err
		}
	}
	var keep []Member
	for _, x := range r.Members {
		if x.Pubkey != mem.Pubkey {
			keep = append(keep, x)
		}
	}
	r.Members = keep
	// その端末を通す経路も外す（§22）。users に残った名前は消さない（空になると「全員」に変わるため、§20 の reach と同じ）
	var routes []Route
	for _, x := range r.Routes {
		if !strings.EqualFold(x.Via, mem.Name) {
			routes = append(routes, x)
		}
	}
	r.Routes = routes
	return adminCommit(st, r)
}

// demoteIn は名簿 r の管理者から mem を外す。最後の管理者と、CA の鍵を持つ端末は外せない（§24）。
func demoteIn(r *Roster, mem *Member) error {
	if !r.isAdmin(mem.Pubkey) {
		return fmt.Errorf(T("%s は管理者ではありません"), mem.Name)
	}
	if len(r.Admins) == 1 {
		return errors.New(T("最後の管理者は外せません"))
	}
	r.Admins = slices.DeleteFunc(slices.Clone(r.Admins), func(a string) bool { return a == mem.Pubkey })
	return nil
}

// AdminPromote は、名簿のメンバー name を管理者にする（§24）。メンバーは変わらないので、ネットワーク鍵の世代は変えない。
// その端末は、次の名簿を受け取ると管理者の名簿（admin-roster.json）を自分で作る。
func AdminPromote(dir, name string) (*AdminResult, error) {
	dir, err := netDir(dir)
	if err != nil {
		return nil, err
	}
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
		return nil, fmt.Errorf(T("見つかりません: %s"), name)
	}
	if r.isAdmin(mem.Pubkey) {
		return nil, fmt.Errorf(T("%s は既に管理者です"), mem.Name)
	}
	if err := keepCAHolder(st, r); err != nil {
		return nil, err
	}
	r.Admins = append(r.Admins, mem.Pubkey)
	return adminPublish(st, r)
}

// AdminDemote は、管理者 name を、ふつうのメンバーに戻す（§24）。自分も戻せる（最後の管理者でなければ）。
// その端末の署名した名簿は、この版からほかの端末に受け付けられない。
func AdminDemote(dir, name string) (*AdminResult, error) {
	dir, err := netDir(dir)
	if err != nil {
		return nil, err
	}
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
		return nil, fmt.Errorf(T("見つかりません: %s"), name)
	}
	if err := demoteIn(r, mem); err != nil {
		return nil, err
	}
	return adminPublish(st, r)
}

// nextVersion は名簿の新しい版：今の時刻（ミリ秒）。時計が遅れていても、前の版より必ず大きくする
// （ほかの管理者の時計が進んでいても、自分の変更が古い版として捨てられないように、§24）。
func nextVersion(prev int64, now time.Time) int64 {
	return max(now.UnixMilli(), prev+1)
}

// markCAHolder は、名簿に CA があり、CA の鍵を持つ端末がまだ書かれていなくて、この端末が CA の鍵を持つなら、
// この端末を ca_holder に書く（ca_holder を書く前に作った CA、§24）。
func markCAHolder(st *State, r *Roster) {
	if r.CA == "" || r.CAHolder != "" {
		return
	}
	if _, err := os.Stat(filepath.Join(st.Dir, caKeyFile)); err == nil {
		r.CAHolder = st.Pub
	}
}

// keepCAHolder は、管理者を2人以上にする前に、CA の鍵を持つ端末を名簿に書く（§24）。
// ca_holder のない前の名簿では、管理者が1人のあいだだけ、その端末を CA の鍵を持つ端末とみなせるため。
func keepCAHolder(st *State, r *Roster) error {
	markCAHolder(st, r)
	if r.CA != "" && r.CAHolder == "" {
		if h := r.caHolder(); h != "" {
			r.CAHolder = h
		} else {
			return errors.New(T("名簿に CA の鍵を持つ端末が書かれていません（CA の鍵を持つ端末で実行してください）"))
		}
	}
	return nil
}

// AdminRoster は管理者の名簿と、今のネットワーク鍵の世代（なければ -1）。
func AdminRoster(dir string) (*AdminResult, error) {
	dir, err := netDir(dir)
	if err != nil {
		return nil, err
	}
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
	r.Version = nextVersion(r.Version, time.Now())
	markCAHolder(st, r)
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

// newGenNumber は新しいネットワーク鍵の世代の番号：今の世代より大きく、Unix 秒より小さくない。
// 管理者が2人以上いるとき、別々の端末が同じ番号で違う鍵を作らないように（同じ秒でなければ番号が違う、§24）。
func newGenNumber(kf *keyFile, now time.Time) int {
	g := int(now.Unix())
	for _, c := range kf.Chains {
		if c.Gen >= g {
			g = c.Gen + 1
		}
	}
	return g
}

// adminCommit は名簿の版を上げて署名し、ネットワーク鍵を新しい世代にして保存する
// （外された端末は新しい鍵を受け取れない）。
func adminCommit(st *State, r *Roster) (*AdminResult, error) {
	r.Version = nextVersion(r.Version, time.Now())
	markCAHolder(st, r)
	ev, err := r.sign(st.Keys.NostrSK)
	if err != nil {
		return nil, err
	}
	kr := &keyring{dir: st.Dir}
	var newGen chainState
	if err := kr.update(time.Now(), func(kf *keyFile) error {
		g := newGenNumber(kf, time.Now())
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

// parseFlagsAnywhere は、位置の引数とフラグが混ざった args を読む（フラグは位置の引数の後ろにも書ける）。
func parseFlagsAnywhere(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	rest := args
	for len(rest) > 0 {
		if err := fs.Parse(rest); err != nil {
			return nil, err
		}
		rest = fs.Args()
		if len(rest) > 0 {
			pos = append(pos, rest[0])
			rest = rest[1:]
		}
	}
	return pos, nil
}

// splitReach は "mac,server" を名前の並びにする。
func splitReach(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// AdminRun は admin add|reach|remove|show を実行する（CLI と、起動中の nmesh の ctl.sock の /admin が使う）。
// 名簿を変えたら、使う側が起動中の nmesh へ知らせる。フラグの誤りでもプロセスは止めない。
func AdminRun(dir string, args []string) (*AdminResult, error) {
	dir, err := netDir(dir)
	if err != nil {
		return nil, err
	}
	if len(args) == 0 {
		return nil, errors.New("nmesh admin add|reach|relay|exit|remove|promote|demote|show")
	}
	if _, err := loadState(dir); err != nil {
		return nil, err
	}
	if !IsAdmin(dir) {
		return nil, errors.New(T("この端末は管理者ではありません（admin create 未実行）"))
	}
	switch args[0] {
	case "add":
		fs := flag.NewFlagSet("add", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		reach := fs.String("reach", "", T("この端末が話してよい端末の名前（カンマ区切り。省くと全員）"))
		asAdmin := fs.Bool("admin", false, T("同じ版で管理者にもする"))
		pos, err := parseFlagsAnywhere(fs, args[1:])
		if err != nil || len(pos) != 2 {
			return nil, errors.New(T("nmesh admin add <npub|hex> <端末名> [--reach 端末名,…] [--admin]"))
		}
		return adminAdd(dir, pos[0], pos[1], splitReach(*reach), *asAdmin)
	case "reach":
		if len(args) != 3 {
			return nil, errors.New(T("nmesh admin reach <端末名> <端末名,…|all>"))
		}
		return AdminReach(dir, args[1], splitReach(args[2]))
	case "relay":
		if len(args) != 3 {
			return nil, errors.New(T("nmesh admin relay <端末名> on|off"))
		}
		on, err := parseOnOff(args[2])
		if err != nil {
			return nil, err
		}
		return AdminRelay(dir, args[1], on)
	case "exit":
		if len(args) != 3 {
			return nil, errors.New(T("nmesh admin exit <端末名> on|off"))
		}
		on, err := parseOnOff(args[2])
		if err != nil {
			return nil, err
		}
		return AdminExit(dir, args[1], on)
	case "remove":
		if len(args) != 2 {
			return nil, errors.New(T("nmesh admin remove <端末名>"))
		}
		return AdminRemove(dir, args[1])
	case "promote":
		if len(args) != 2 {
			return nil, errors.New(T("nmesh admin promote <端末名>"))
		}
		return AdminPromote(dir, args[1])
	case "demote":
		if len(args) != 2 {
			return nil, errors.New(T("nmesh admin demote <端末名>"))
		}
		return AdminDemote(dir, args[1])
	case "show":
		return AdminRoster(dir)
	case "route":
		return adminRouteRun(dir, args[1:])
	}
	return nil, fmt.Errorf(T("不明: admin %s"), args[0])
}

// PrintAdminResult は AdminRun の結果を CLI に出す。
func PrintAdminResult(sub string, res *AdminResult) {
	r := res.Roster
	if sub == "show" {
		var names []string
		for _, a := range r.Admins {
			if m := r.member(a); m != nil {
				names = append(names, m.Name)
			} else {
				names = append(names, Npub(a))
			}
		}
		admin := strings.Join(names, ", ")
		fmt.Printf(T("ネットワークID: %s  名前: %s  範囲: %s  ドメイン: %s  版: %d  鍵の世代: %d\n管理者: %s\n"), r.Network, r.Name, r.CIDR, r.Domain, r.Version, res.Gen, admin)
		for _, x := range r.Members {
			reach := T("全員")
			if len(x.Reach) > 0 {
				reach = strings.Join(x.Reach, ",")
			}
			relay := ""
			if x.Relay {
				relay = T("  中継: する")
			}
			if x.Exit {
				relay += T("  出口: する")
			}
			fmt.Printf(T("  %-16s %-14s %s  届く先: %s\n"), x.Name, x.IP, Npub(x.Pubkey), reach+relay)
		}
		for _, rt := range r.Routes {
			users := T("reach が全員の端末")
			if len(rt.Users) > 0 {
				users = strings.Join(rt.Users, ",")
			}
			dns := "-"
			if len(rt.DNS) > 0 {
				dns = strings.Join(rt.DNS, ",")
			}
			fmt.Printf(T("経路: %s を通して %s  名前: %s  使える端末: %s\n"), rt.Via, strings.Join(rt.CIDRs, ","), dns, users)
		}
		if r.CA != "" {
			if info, err := DescribeCA([]byte(r.CA), &r); err == nil {
				fmt.Printf(T("CA: %s  指紋 %s（nmesh ca show で全部）\n"), info.Name, info.FingerprintShort)
			}
		}
		return
	}
	fmt.Printf(T("名簿 v%d を保存しました（メンバー %d、ネットワーク鍵 世代 %d）\n"), r.Version, len(r.Members), res.Gen)
	if res.Invite != "" {
		fmt.Printf(T("\n追加する端末で、次を実行してください（Nostr を通さず、安全な方法で渡してください）:\n  nmesh join %s\n\n"), res.Invite)
	}
}

// Admin は CLI の admin create|add|reach|remove|show|cert（状態ディレクトリを直接書く）。
// show と cert 以外が成功したら、使う側が起動中のデーモンへ知らせる。
func Admin(dir string, args []string) error {
	if len(args) == 0 {
		return errors.New("nmesh admin create|add|reach|relay|exit|remove|promote|demote|show|cert")
	}
	if _, err := Migrate(dir); err != nil {
		return err
	}
	if args[0] == "create" && topOf(dir) == "" {
		// 一番上の状態ディレクトリ：新しい鍵で新しいネットワークを作る（§21.6）
		fs := flag.NewFlagSet("create", flag.ExitOnError)
		cidr := fs.String("cidr", "", T("メッシュのアドレス範囲（省くと 10.64〜10.191 の /16 から乱数）"))
		domain := fs.String("domain", "mesh", T("名前のドメイン"))
		name := fs.String("name", "", T("ネットワーク名"))
		pos, _ := parseFlagsAnywhere(fs, args[1:])
		if len(pos) != 1 {
			return errors.New(T("nmesh admin create <この端末の名前> [--name ネットワーク名] [--cidr 範囲] [--domain ドメイン]"))
		}
		res, err := CreateNetwork(dir, pos[0], *name, *cidr, *domain)
		if err != nil {
			return err
		}
		PrintAdminResult("create", res)
		return nil
	}
	dir, err := netDir(dir)
	if err != nil {
		return err
	}
	if _, err := loadState(dir); err != nil {
		return err
	}
	if args[0] != "create" && !IsAdmin(dir) {
		return errors.New(T("この端末は管理者ではありません（admin create 未実行）"))
	}
	var res *AdminResult
	switch args[0] {
	case "create":
		if IsAdmin(dir) {
			return fmt.Errorf(T("既に作成済み: %s"), adminRosterPath(dir))
		}
		fs := flag.NewFlagSet("create", flag.ExitOnError)
		cidr := fs.String("cidr", "10.77.0.0/16", T("メッシュのアドレス範囲"))
		domain := fs.String("domain", "mesh", T("名前のドメイン"))
		name := fs.String("name", "", T("ネットワーク名"))
		pos, _ := parseFlagsAnywhere(fs, args[1:])
		if len(pos) != 1 {
			return errors.New(T("nmesh admin create <この端末の名前> [--name ネットワーク名]"))
		}
		res, err = AdminCreate(dir, pos[0], *name, *cidr, *domain)
	case "cert":
		fs := flag.NewFlagSet("cert", flag.ExitOnError)
		out := fs.String("out", "", T("書き出すディレクトリ（既定 ./<端末名>-cert）"))
		pos, _ := parseFlagsAnywhere(fs, args[1:])
		if len(pos) != 1 {
			return errors.New(T("nmesh admin cert <端末名> [--out ディレクトリ]"))
		}
		if *out == "" {
			*out = pos[0] + "-cert"
		}
		fqdn, err := AdminCert(dir, pos[0], *out)
		if err != nil {
			return err
		}
		fmt.Printf(T("%s のサーバー証明書（90日）を書きました: %s/%s, %s/%s\nその端末の状態ディレクトリへ、安全な方法で写してください（鍵は 0600 のまま）。\n"), fqdn, *out, tlsCertFile, *out, tlsKeyFile)
		return nil
	default:
		res, err = AdminRun(dir, args)
	}
	if err != nil {
		return err
	}
	PrintAdminResult(args[0], res)
	return nil
}
