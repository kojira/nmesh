package core

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

type Member struct {
	Pubkey string `json:"pubkey"`
	Name   string `json:"name"`
	IP     string `json:"ip"`
	// Reach は、この端末が話してよい端末の名前（DESIGN §20）。空なら全員。
	Reach []string `json:"reach,omitempty"`
	// Relay は、管理者がこの端末に中継を任せたか（DESIGN §23）。iOS（packetflow）の端末では使わない。
	Relay bool `json:"relay,omitempty"`
	// Exit は、管理者がこの端末を出口にしたか（DESIGN §25）。iOS（packetflow）の端末では使わない。
	Exit bool `json:"exit,omitempty"`
}

// reaches は、この端末の reach が name の端末を許すか（空なら全員）。
func (m *Member) reaches(name string) bool {
	if len(m.Reach) == 0 {
		return true
	}
	for _, n := range m.Reach {
		if strings.EqualFold(n, name) {
			return true
		}
	}
	return false
}

// canTalk は a と b がつながってよいか：両方の reach が相手を許すときだけ（DESIGN §20）。
func canTalk(a, b *Member) bool {
	return a != nil && b != nil && a.reaches(b.Name) && b.reaches(a.Name)
}

type Roster struct {
	Network string   `json:"network"`
	Name    string   `json:"name"`
	Version int64    `json:"version"`
	CIDR    string   `json:"cidr"`
	Domain  string   `json:"domain"`
	Admins  []string `json:"admins"`
	Members []Member `json:"members"`
	// CA はメッシュの認証局の証明書（PEM、§9.1・§18）。省略可。前の版の端末は知らない項目として読み飛ばす
	CA string `json:"ca,omitempty"`
	// Routes は、メンバーを通して外のネットワークへ届く経路（DESIGN §22）。省略可。前の版の端末は読み飛ばす
	Routes []Route `json:"routes,omitempty"`
	// CAHolder は、CA の秘密鍵を持つ管理者の端末の pubkey（§24）。証明書の更新はこの端末へ頼む。省略可
	CAHolder string `json:"ca_holder,omitempty"`
}

// caHolder は、CA の鍵を持つ端末の pubkey（§24）。ca_holder がない名簿（ca_holder を書く前）は、
// 管理者が1人だけならその端末（それまでは管理者が1人で、その端末が CA を作った）。分からなければ空。
func (r *Roster) caHolder() string {
	if r == nil {
		return ""
	}
	if r.CAHolder != "" {
		return r.CAHolder
	}
	if len(r.Admins) == 1 {
		return r.Admins[0]
	}
	return ""
}

// isAdmin は pub がこの名簿の管理者か。
func (r *Roster) isAdmin(pub string) bool { return r != nil && slices.Contains(r.Admins, pub) }

func newNetworkID() string {
	var b [8]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (r *Roster) member(pub string) *Member {
	for i := range r.Members {
		if r.Members[i].Pubkey == pub {
			return &r.Members[i]
		}
	}
	return nil
}

func (r *Roster) byName(name string) *Member {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	for i := range r.Members {
		n := strings.ToLower(r.Members[i].Name)
		if n == name || (r.Domain != "" && n+"."+r.Domain == name) {
			return &r.Members[i]
		}
	}
	return nil
}

// nextIP は CIDR 内で未使用の最小アドレス（.0 と .1 の網・予約を避ける）を返す。
func (r *Roster) nextIP() (netip.Addr, error) {
	p, err := netip.ParsePrefix(r.CIDR)
	if err != nil {
		return netip.Addr{}, err
	}
	used := map[netip.Addr]bool{}
	for _, m := range r.Members {
		if a, err := netip.ParseAddr(m.IP); err == nil {
			used[a] = true
		}
	}
	a := p.Masked().Addr().Next()
	for p.Contains(a) {
		b := a.As4()
		if b[3] != 0 && b[3] != 255 && !used[a] {
			return a, nil
		}
		a = a.Next()
	}
	return netip.Addr{}, fmt.Errorf(T("%s に空きがありません"), r.CIDR)
}

func (r *Roster) validate() error {
	p, err := netip.ParsePrefix(r.CIDR)
	if err != nil || !p.Addr().Is4() {
		return fmt.Errorf(T("cidr が不正: %q"), r.CIDR)
	}
	seenIP, seenPub, seenName := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, m := range r.Members {
		a, err := netip.ParseAddr(m.IP)
		if err != nil || !p.Contains(a) {
			return fmt.Errorf(T("%s の IP %q が範囲外"), m.Name, m.IP)
		}
		if len(m.Pubkey) != 64 {
			return fmt.Errorf(T("%s の pubkey が不正"), m.Name)
		}
		if seenIP[m.IP] || seenPub[m.Pubkey] || seenName[strings.ToLower(m.Name)] {
			return fmt.Errorf(T("重複: %s"), m.Name)
		}
		seenIP[m.IP], seenPub[m.Pubkey], seenName[strings.ToLower(m.Name)] = true, true, true
		for _, n := range m.Reach {
			if n == "" {
				return fmt.Errorf(T("%s の reach に空の名前"), m.Name)
			}
		}
	}
	if r.CA != "" {
		c, err := parseCertPEM([]byte(r.CA))
		if err != nil || !c.IsCA {
			return errors.New(T("ca が不正"))
		}
	}
	return r.validateRoutes()
}

func (r *Roster) sign(sk string) (nostr.Event, error) {
	if err := r.validate(); err != nil {
		return nostr.Event{}, err
	}
	b, _ := json.Marshal(r)
	ev := nostr.Event{
		Kind:      KindRoster,
		CreatedAt: nostr.Now(),
		Tags:      nostr.Tags{},
		Content:   string(b),
	}
	return ev, ev.Sign(sk)
}

// acceptRoster は受け取った名簿イベントを検査する。cur は現在の名簿（なければ nil）。
// 設定された管理者の署名で、同じネットワーク、版が新しく、未来すぎないものだけ通す。
func acceptRoster(ev *nostr.Event, network string, admins []string, cur *Roster, now time.Time) (*Roster, error) {
	if ev.Kind != KindRoster {
		return nil, errors.New(T("kind 違い"))
	}
	if !slices.Contains(admins, ev.PubKey) {
		return nil, errors.New(T("管理者でない署名者"))
	}
	if ok, err := ev.CheckSignature(); !ok || err != nil {
		return nil, errors.New(T("署名が不正"))
	}
	if ev.CreatedAt.Time().After(now.Add(10 * time.Minute)) {
		return nil, errors.New(T("時刻が未来すぎる"))
	}
	var r Roster
	if err := json.Unmarshal([]byte(ev.Content), &r); err != nil {
		return nil, err
	}
	if r.Network != network {
		return nil, errors.New(T("本文のネットワーク違い"))
	}
	if err := r.validate(); err != nil {
		return nil, err
	}
	if cur != nil && r.Version <= cur.Version {
		return nil, fmt.Errorf("%w %d <= %d", errOldRoster, r.Version, cur.Version)
	}
	return &r, nil
}

// errOldRoster は、今の名簿より古いか同じ版の名簿（ログに出さない）。
var errOldRoster error = Msg("古い版")
