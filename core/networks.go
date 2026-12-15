package core

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

// 1台で、いくつものネットワークに入る（DESIGN §21.6）。状態ディレクトリの形：
//
//	<dir>/config.json            端末に1つ（mode、socks、dns、dns_install、mtu）
//	<dir>/status.json            全部のネットワークの状態（{"networks":[…]}）
//	<dir>/pending/<npub の先頭16文字>/keys.json   参加の前の端末の鍵
//	<dir>/networks/<ネットワークID>/              1つのネットワーク（今の1台分の状態）
const (
	networksDir = "networks"
	pendingDir  = "pending"
	firstPort   = 41820
)

func validNetworkID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, c := range id {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// NetDir は、ネットワーク id の状態ディレクトリ。
func NetDir(top, id string) string { return filepath.Join(top, networksDir, id) }

func pendingKeyDir(top string, k Keys) (string, error) {
	pub, err := nostr.GetPublicKey(k.NostrSK)
	if err != nil {
		return "", err
	}
	return filepath.Join(top, pendingDir, Npub(pub)[:16]), nil
}

// NetEntry は、この端末の1つのネットワーク（起動していなくても読める）。
type NetEntry struct {
	ID       string    `json:"id"`
	Dir      string    `json:"-"`
	Name     string    `json:"name,omitempty"`
	Domain   string    `json:"domain,omitempty"`
	CIDR     string    `json:"cidr,omitempty"`
	Enabled  bool      `json:"enabled"`
	Npub     string    `json:"device_npub"`
	Me       *Member   `json:"me,omitempty"`
	Members  int       `json:"members"` // 手元の名簿のメンバーの数（自分を含む。名簿がまだなければ 0）
	Port     int       `json:"listen_port"`
	TunName  string    `json:"tun_name,omitempty"`
	IsAdmin  bool      `json:"is_admin"`
	Conflict string    `json:"conflict,omitempty"` // 起動中のときだけ（Node.Networks）
	Peers    int       `json:"peers_connected"`    // 起動中のときだけ
	Running  bool      `json:"running"`
	joined   time.Time // keys.json の時刻（参加した順。名簿でぶつかったとき、後から入った方を止める）
}

// ListNetworks は top の networks/ を読む（ID の順）。必要なら先に移り方をする。
func ListNetworks(top string) ([]NetEntry, error) {
	if _, err := Migrate(top); err != nil {
		return nil, err
	}
	ents, err := os.ReadDir(filepath.Join(top, networksDir))
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	var out []NetEntry
	for _, e := range ents {
		if !e.IsDir() || !validNetworkID(e.Name()) {
			continue
		}
		ne, err := readNetEntry(NetDir(top, e.Name()))
		if err != nil {
			continue // 鍵のない、途中のディレクトリなど
		}
		out = append(out, ne)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func readNetEntry(dir string) (NetEntry, error) {
	st, err := loadState(dir)
	if err != nil {
		return NetEntry{}, err
	}
	ne := NetEntry{ID: filepath.Base(dir), Dir: dir, Enabled: st.Cfg.enabled(), Npub: Npub(st.Pub), Port: st.Cfg.ListenPort,
		TunName: st.Cfg.TunName, CIDR: st.Cfg.CIDR, Domain: st.Cfg.Domain, IsAdmin: IsAdmin(dir)}
	if fi, err := os.Stat(filepath.Join(dir, "keys.json")); err == nil {
		ne.joined = fi.ModTime()
	}
	var ev nostr.Event
	if loadJSON(filepath.Join(dir, "roster-event.json"), &ev) == nil {
		if r, err := acceptRoster(&ev, st.Cfg.Network, st.Cfg.Admins, nil, time.Now()); err == nil {
			ne.Name, ne.Domain, ne.CIDR = r.Name, r.Domain, r.CIDR
			ne.Me = r.member(st.Pub)
			ne.Members = len(r.Members)
		}
	}
	return ne, nil
}

// ErrNoNetwork は、ネットワークに入っていないとき。
var ErrNoNetwork error = Msg("ネットワーク未設定（nmesh join か nmesh admin create を先に）")

// SelectNetwork は --net（名前、ドメイン、ID の先頭の一部）でネットワークを選ぶ。sel が空なら、1つだけのときそれ。
func SelectNetwork(top, sel string) (NetEntry, error) {
	l, err := ListNetworks(top)
	if err != nil {
		return NetEntry{}, err
	}
	return selectFrom(l, sel)
}

// SelectFrom は、l から --net で選ぶ（SelectNetwork と同じ選び方。status.json の一覧など、ディレクトリを読めないとき）。
func SelectFrom(l []NetEntry, sel string) (NetEntry, error) { return selectFrom(l, sel) }

func selectFrom(l []NetEntry, sel string) (NetEntry, error) {
	if len(l) == 0 {
		return NetEntry{}, ErrNoNetwork
	}
	if sel == "" {
		if len(l) == 1 {
			return l[0], nil
		}
		return NetEntry{}, fmt.Errorf(T("ネットワークが %d つあります。--net で選んでください:\n%s"), len(l), netList(l))
	}
	s := strings.ToLower(sel)
	var hit []NetEntry
	for _, e := range l {
		if strings.EqualFold(e.Name, sel) || strings.EqualFold(e.Domain, sel) || e.ID == s {
			hit = append(hit, e)
		}
	}
	if len(hit) == 0 {
		for _, e := range l {
			if strings.HasPrefix(e.ID, s) {
				hit = append(hit, e)
			}
		}
	}
	switch len(hit) {
	case 1:
		return hit[0], nil
	case 0:
		return NetEntry{}, fmt.Errorf(T("ネットワーク %q はありません:\n%s"), sel, netList(l))
	}
	return NetEntry{}, fmt.Errorf(T("ネットワーク %q があいまいです:\n%s"), sel, netList(hit))
}

func netList(l []NetEntry) string {
	var b strings.Builder
	for _, e := range l {
		fmt.Fprintf(&b, "  %-16s %-12s %-20s %s\n", e.Name, e.ID, e.Domain, e.CIDR)
	}
	return strings.TrimRight(b.String(), "\n")
}

// SingleNetworkDir は、dir が1つのネットワークの状態ディレクトリ（keys.json がある）ならそのまま、
// 一番上なら、ネットワークが1つだけのときのそのディレクトリ（iOS のアプリなど、1つのネットワークの使い方）。
func SingleNetworkDir(dir string) (string, error) {
	if _, err := os.Stat(filepath.Join(dir, "keys.json")); err == nil && topOf(dir) != "" {
		return dir, nil
	}
	e, err := SelectNetwork(dir, "")
	if err != nil {
		return "", err
	}
	return e.Dir, nil
}

// ---- 参加の前の鍵（pending/） ----

type pendingKey struct {
	dir  string
	keys Keys
	pub  string
	mod  time.Time
}

func listPending(top string) []pendingKey {
	ents, _ := os.ReadDir(filepath.Join(top, pendingDir))
	var out []pendingKey
	for _, e := range ents {
		d := filepath.Join(top, pendingDir, e.Name())
		var k Keys
		if loadJSON(filepath.Join(d, "keys.json"), &k) != nil {
			continue
		}
		pub, err := nostr.GetPublicKey(k.NostrSK)
		if err != nil {
			continue
		}
		fi, _ := os.Stat(filepath.Join(d, "keys.json"))
		pk := pendingKey{dir: d, keys: k, pub: pub}
		if fi != nil {
			pk.mod = fi.ModTime()
		}
		out = append(out, pk)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].mod.After(out[j].mod) }) // 新しい順
	return out
}

func ensureTopConfig(top string) error {
	if err := os.MkdirAll(top, 0700); err != nil {
		return err
	}
	cp := filepath.Join(top, "config.json")
	if _, err := os.Stat(cp); err == nil {
		return nil
	}
	c := defaultDeviceConfig()
	return saveJSON(cp, map[string]any{"mode": c.Mode, "socks": c.Socks, "dns": c.DNS, "dns_install": false, "mtu": c.MTU}, 0600)
}

// NewPendingKey は参加のための新しい端末の鍵を pending/ に作り、npub を返す（nmesh id --new）。
func NewPendingKey(top string) (string, error) {
	if _, err := Migrate(top); err != nil {
		return "", err
	}
	if err := ensureTopConfig(top); err != nil {
		return "", err
	}
	k := Keys{NostrSK: nostr.GeneratePrivateKey(), WgSK: newWgKey()}
	d, err := pendingKeyDir(top, k)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(d, 0700); err != nil {
		return "", err
	}
	if err := saveJSON(filepath.Join(d, "keys.json"), k, 0600); err != nil {
		return "", err
	}
	pub, _ := nostr.GetPublicKey(k.NostrSK)
	return Npub(pub), nil
}

// pendingMaxAge は、使われなかった参加の前の鍵を消すまでの日数（§21.7）。
const pendingMaxAge = 30 * 24 * time.Hour

// NewJoinID は、招待で参加する画面を開いたときの端末の ID（§21.7）：30日より古い参加の前の鍵を消し、
// 新しい鍵を pending/ に作って npub を返す（2人の管理者に同じ ID を見せない。使われなかった鍵は後で消える）。
func NewJoinID(top string, now time.Time) (string, error) {
	if _, err := Migrate(top); err != nil {
		return "", err
	}
	for _, p := range listPending(top) {
		if !p.mod.IsZero() && now.Sub(p.mod) > pendingMaxAge {
			os.RemoveAll(p.dir)
		}
	}
	return NewPendingKey(top)
}

// ---- 一番上のコマンド（init、id、join、create） ----

// Init は一番上の config.json と、最初の参加の前の鍵を作り、その npub を返す（nmesh init）。
// 既に鍵（ネットワークか pending/）があればエラー。
func Init(top string) (string, error) {
	if _, err := Migrate(top); err != nil {
		return "", err
	}
	if l, _ := ListNetworks(top); len(l) > 0 {
		return "", fmt.Errorf(T("%s には既に鍵があります（ネットワーク %d 個）"), top, len(l))
	}
	if p := listPending(top); len(p) > 0 {
		return "", fmt.Errorf(T("%s には既に鍵があります（%s）"), top, filepath.Join(p[0].dir, "keys.json"))
	}
	return NewPendingKey(top)
}

// ID は、この端末の npub。ネットワークが1つならその npub、なければ参加の前の鍵（新しいもの）の npub。
func ID(top string) (string, error) {
	if _, err := os.Stat(filepath.Join(top, "keys.json")); err == nil && topOf(top) != "" {
		st, err := loadState(top)
		if err != nil {
			return "", err
		}
		return Npub(st.Pub), nil
	}
	l, err := ListNetworks(top)
	if err != nil {
		return "", err
	}
	if len(l) == 1 {
		return l[0].Npub, nil
	}
	if len(l) > 1 {
		return "", fmt.Errorf(T("ネットワークが %d つあります。--net で選んでください:\n%s"), len(l), netList(l))
	}
	if p := listPending(top); len(p) > 0 {
		return Npub(p[0].pub), nil
	}
	return "", errors.New(T("鍵がありません（nmesh init を先に）"))
}

// IDs は nmesh id（--net なし）：各ネットワークでの npub と、pending/ の npub。
func IDs(top string) ([]string, error) {
	l, err := ListNetworks(top)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range l {
		out = append(out, fmt.Sprintf(T("%s  %s（%s）"), e.Npub, e.Name, e.ID))
	}
	for _, p := range listPending(top) {
		out = append(out, fmt.Sprintf(T("%s  （参加の前）"), Npub(p.pub)))
	}
	if len(out) == 0 {
		return nil, errors.New(T("鍵がありません（nmesh init を先に）"))
	}
	return out, nil
}

// Join は招待で参加する（nmesh join）。招待の for と同じ鍵を pending/ から使う（for が空なら新しい鍵）。
// ぶつかり（§21.2）を調べ、ポートと tun の名前を割り当て、networks/<ID>/ を作る。作ったディレクトリを返す。
func Join(top, inviteStr string) error {
	_, err := JoinNetwork(top, inviteStr)
	return err
}

// JoinNetwork は Join と同じ。参加したネットワークの状態ディレクトリを返す。
func JoinNetwork(top, inviteStr string) (string, error) {
	iv, err := parseInvite(InviteFromLink(inviteStr))
	if err != nil {
		return "", err
	}
	if !validNetworkID(iv.Net) {
		return "", errors.New(T("招待のネットワーク ID が不正です"))
	}
	l, err := ListNetworks(top)
	if err != nil {
		return "", err
	}
	if err := joinCheck(l, iv); err != nil {
		return "", err
	}
	var keys Keys
	var from string
	if iv.For != "" {
		for _, p := range listPending(top) {
			if p.pub == iv.For {
				keys, from = p.keys, p.dir
			}
		}
		if from == "" {
			return "", errors.New(T("この招待は、この端末のどの ID 宛てでもありません"))
		}
	} else {
		keys = Keys{NostrSK: nostr.GeneratePrivateKey(), WgSK: newWgKey()}
	}
	if err := ensureTopConfig(top); err != nil {
		return "", err
	}
	relays := defaultRelays
	if len(iv.Relays) > 0 {
		relays = iv.Relays
	}
	admins := []string{iv.Admin}
	for _, a := range iv.Admins {
		if len(a) == 64 && !slices.Contains(admins, a) {
			admins = append(admins, a)
		}
	}
	cfg := Config{Network: iv.Net, Admins: admins, Relays: relays, Stun: defaultStun,
		ListenPort: allocPort(l), TunName: allocTunName(l), CIDR: iv.CIDR, Domain: iv.Domain}
	dir, err := makeNetDir(top, iv.Net, keys, cfg)
	if err != nil {
		return "", err
	}
	kr := &keyring{dir: dir}
	if err := kr.update(time.Now(), func(kf *keyFile) error {
		addGen(kf, chainState{Gen: iv.Gen, T: iv.T, K: iv.K}, time.Now())
		return nil
	}); err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	if from != "" {
		os.RemoveAll(from) // 使った鍵は pending/ から消す（2つのネットワークで同じ鍵を使わない）
	}
	return dir, nil
}

// joinCheck は、招待 iv で参加できるか（同じネットワークにもう入っていないか、§21.2 のぶつかり）。
func joinCheck(l []NetEntry, iv invite) error {
	for _, e := range l {
		if e.ID == iv.Net {
			return fmt.Errorf(T("ネットワーク %s（%s）には既に入っています"), displayName(e), e.ID)
		}
	}
	return checkConflicts(iv.CIDR, iv.Domain, "", l, lanCheck(nil))
}

// joinConflict は、参加の確認の画面に出す、参加できない理由（なければ空）。
func joinConflict(top string, iv invite) string {
	l, err := ListNetworks(top)
	if err != nil {
		return err.Error()
	}
	if err := joinCheck(l, iv); err != nil {
		return err.Error()
	}
	return ""
}

// makeNetDir は networks/<id>/ に鍵と config.json を書く（keys.json を最後に。途中で止まっても一覧に出ない）。
func makeNetDir(top, id string, keys Keys, cfg Config) (string, error) {
	dir := NetDir(top, id)
	if _, err := os.Stat(filepath.Join(dir, "keys.json")); err == nil {
		return "", fmt.Errorf(T("%s は既にあります"), dir)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	if err := saveJSON(filepath.Join(dir, "config.json"), netConfigJSON(cfg), 0600); err != nil {
		return "", err
	}
	if err := saveJSON(filepath.Join(dir, "keys.json"), keys, 0600); err != nil {
		return "", err
	}
	return dir, nil
}

// CreateNetwork は新しい鍵で新しいネットワークを作る（admin create、§21.6）。cidr が空なら、
// ほかのネットワークと LAN に重ならない乱数の /16。domain が空なら mesh。
func CreateNetwork(top, deviceName, netName, cidr, domain string) (*AdminResult, error) {
	l, err := ListNetworks(top)
	if err != nil {
		return nil, err
	}
	if deviceName == "" {
		return nil, errors.New(T("この端末の名前が必要です"))
	}
	lan := lanCheck(nil)
	if cidr == "" {
		if cidr, err = pickCIDR(l, lan); err != nil {
			return nil, err
		}
	}
	if domain == "" {
		domain = "mesh"
	}
	if err := checkConflicts(cidr, domain, "", l, lan); err != nil {
		if errors.As(err, new(domainClashError)) {
			err = fmt.Errorf(T("%w（--domain でほかの名前を指定してください）"), err)
		}
		return nil, err
	}
	if err := ensureTopConfig(top); err != nil {
		return nil, err
	}
	keys := Keys{NostrSK: nostr.GeneratePrivateKey(), WgSK: newWgKey()}
	id := newNetworkID()
	cfg := Config{Network: id, Relays: defaultRelays, Stun: defaultStun, ListenPort: allocPort(l), TunName: allocTunName(l)}
	dir, err := makeNetDir(top, id, keys, cfg)
	if err != nil {
		return nil, err
	}
	res, err := adminCreateWithID(dir, id, deviceName, netName, cidr, domain)
	if err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	return res, nil
}

// allocPort は、ほかのネットワークが使っておらず、実際に開ける UDP のポート（41820、41821…、§21.1）。
func allocPort(l []NetEntry) int {
	used := map[int]bool{}
	for _, e := range l {
		used[e.Port] = true
	}
	for p := firstPort; p < firstPort+100; p++ {
		if used[p] {
			continue
		}
		c, err := net.ListenUDP("udp", &net.UDPAddr{Port: p})
		if err != nil {
			continue
		}
		c.Close()
		return p
	}
	return 0
}

// allocTunName は Linux の tun の名前（nmesh0、nmesh1…）のうち、ほかのネットワークが使っていないもの。
func allocTunName(l []NetEntry) string {
	used := map[string]bool{}
	for _, e := range l {
		used[e.TunName] = true
	}
	for i := 0; ; i++ {
		n := fmt.Sprintf("nmesh%d", i)
		if !used[n] {
			if _, err := net.InterfaceByName(n); err == nil {
				continue // 別のプロセスが使っている
			}
			return n
		}
	}
}

// LeaveNetwork は networks/<id>/ を丸ごと消す（鍵も）。ほかのネットワークには触らない。
func LeaveNetwork(dir string) error {
	if topOf(dir) == "" {
		return Leave(dir)
	}
	return os.RemoveAll(dir)
}

// SetEnabled はネットワークのオン・オフを config.json に書く（§21.7）。
func SetEnabled(dir string, on bool) error {
	st, err := loadState(dir)
	if err != nil {
		return err
	}
	st.Cfg.Enabled = &on
	if on {
		st.Cfg.Enabled = nil
	}
	return st.saveConfig()
}

// netDir は、1つのネットワークを扱う関数の dir を決める（--net を省いたとき）：
// dir がネットワークの状態ディレクトリならそのまま。一番上なら（前の形なら移してから）、ネットワークが1つだけのときのそれ。
func netDir(dir string) (string, error) {
	if topOf(dir) != "" {
		return dir, nil
	}
	if _, err := Migrate(dir); err != nil {
		return "", err
	}
	if _, err := os.Stat(filepath.Join(dir, "keys.json")); err == nil {
		return dir, nil
	}
	return SingleNetworkDir(dir)
}
