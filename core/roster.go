package core

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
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
	// Owner は持ち主の本人の公開鍵（hex）、AdminSet は本人が署名した管理者の端末の一覧（kind 21780、§19.3）。
	// どちらも省略可（前の形のネットワーク）。前の版の端末は知らない項目として読み飛ばし、Admins で確かめる
	Owner    string       `json:"owner,omitempty"`
	AdminSet *nostr.Event `json:"admin_set,omitempty"`
}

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

// nextIP は CIDR 内で未使用の最小アドレス（.0 と .255、トンネル内の DNS と署名役用のアドレスを避ける）を返す。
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
	// 範囲の最後の 2 つ（トンネル内の DNS と、署名役用のアドレス、§16・§19.1）は、どの端末にも割り当てない
	used[lastHost(p)], used[signerHost(p)] = true, true
	a := p.Masked().Addr().Next()
	for p.Contains(a) {
		b := a.As4()
		if b[3] != 0 && b[3] != 255 && !used[a] {
			return a, nil
		}
		a = a.Next()
	}
	return netip.Addr{}, fmt.Errorf("%s に空きがありません", r.CIDR)
}

func (r *Roster) validate() error {
	p, err := netip.ParsePrefix(r.CIDR)
	if err != nil || !p.Addr().Is4() {
		return fmt.Errorf("cidr が不正: %q", r.CIDR)
	}
	seenIP, seenPub, seenName := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, m := range r.Members {
		a, err := netip.ParseAddr(m.IP)
		if err != nil || !p.Contains(a) {
			return fmt.Errorf("%s の IP %q が範囲外", m.Name, m.IP)
		}
		if len(m.Pubkey) != 64 {
			return fmt.Errorf("%s の pubkey が不正", m.Name)
		}
		if seenIP[m.IP] || seenPub[m.Pubkey] || seenName[strings.ToLower(m.Name)] {
			return fmt.Errorf("重複: %s", m.Name)
		}
		seenIP[m.IP], seenPub[m.Pubkey], seenName[strings.ToLower(m.Name)] = true, true, true
	}
	if r.CA != "" {
		c, err := parseCertPEM([]byte(r.CA))
		if err != nil || !c.IsCA {
			return fmt.Errorf("ca が不正")
		}
	}
	if (r.Owner == "") != (r.AdminSet == nil) || (r.Owner != "" && len(r.Owner) != 64) {
		return fmt.Errorf("owner と admin_set は両方そろえる")
	}
	return nil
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
// cached は手元のファイル（roster-event.json）から読むとき：一覧の期限を、名簿の created_at の時刻で確かめる
// （期限が切れても、手元の名簿でメッシュは動き続ける。§19.3）。運ばれてきた名簿は now で確かめる。
//
//   - 持ち主を覚えていない（trust.Owner が空）：今までどおり、config の管理者（trust.Admins）の署名だけを通す。
//     その名簿に owner があれば（adopt）、一覧も確かめる。呼ぶ側は、その owner を覚える。
//   - 持ち主を覚えている：名簿の owner が同じで、一覧が正しく、署名者が一覧の中にいること。
//     owner のない名簿は二度と受け入れない。
//
// 新しいかどうかは (一覧の epoch, 名簿の版) で比べる。epoch が大きいほうが勝つ（版がどれだけ大きくても）。
// epoch が同じなら、一覧の端末は同じでなければならず（同じ epoch で中身を変えさせない）、版が大きいほうが勝つ。
func acceptRoster(ev *nostr.Event, trust rosterTrust, cur *Roster, now time.Time, cached bool) (*Roster, error) {
	if ev.Kind != KindRoster {
		return nil, fmt.Errorf("kind 違い")
	}
	if trust.Owner == "" && !slices.Contains(trust.Admins, ev.PubKey) {
		return nil, fmt.Errorf("管理者でない署名者")
	}
	if ok, err := ev.CheckSignature(); !ok || err != nil {
		return nil, fmt.Errorf("署名が不正")
	}
	if ev.CreatedAt.Time().After(now.Add(clockSkew)) {
		return nil, fmt.Errorf("時刻が未来すぎる")
	}
	var r Roster
	if err := json.Unmarshal([]byte(ev.Content), &r); err != nil {
		return nil, err
	}
	if r.Network != trust.Network {
		return nil, fmt.Errorf("本文のネットワーク違い")
	}
	if err := r.validate(); err != nil {
		return nil, err
	}
	if trust.Owner != "" && r.Owner != trust.Owner {
		if r.Owner == "" {
			return nil, fmt.Errorf("owner のない名簿（持ち主のあるネットワークでは受け入れない）")
		}
		return nil, fmt.Errorf("owner が違う")
	}
	if cur != nil && cur.Owner != "" && r.Owner != cur.Owner {
		return nil, fmt.Errorf("owner が違う")
	}
	var set *AdminSet
	if r.Owner != "" {
		at := now
		if cached {
			at = ev.CreatedAt.Time()
		}
		var err error
		if set, err = verifyAdminSet(r.AdminSet, r.Owner, r.Network, at, now); err != nil {
			return nil, err
		}
		if !slices.Contains(set.pubkeys(), ev.PubKey) {
			return nil, fmt.Errorf("署名者が管理者の端末の一覧にない")
		}
	}
	if cur != nil {
		curEpoch, newEpoch := cur.adminEpoch(), int64(0)
		if set != nil {
			newEpoch = set.Epoch
		}
		switch {
		case newEpoch < curEpoch:
			return nil, fmt.Errorf("古い epoch %d < %d", newEpoch, curEpoch)
		case newEpoch == curEpoch:
			if set != nil {
				cs := cur.adminSetBody()
				a, b := slices.Clone(set.pubkeys()), slices.Clone(cs.pubkeys())
				slices.Sort(a)
				slices.Sort(b)
				if !slices.Equal(a, b) {
					return nil, fmt.Errorf("同じ epoch %d で管理者の端末の一覧が違う", newEpoch)
				}
				if r.AdminSet.CreatedAt < cur.AdminSet.CreatedAt {
					return nil, fmt.Errorf("同じ epoch %d の古い一覧", newEpoch)
				}
			}
			if r.Version <= cur.Version {
				return nil, fmt.Errorf("古い版 %d <= %d", r.Version, cur.Version)
			}
		}
	}
	return &r, nil
}
