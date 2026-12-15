package core

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip19"
)

// iOS のアプリの画面に出すための、状態ディレクトリの読み取りと小さな操作。CLI は使わない。

// InviteSummary は参加の確認の画面に出す、招待の中身（鍵は入れない）。
type InviteSummary struct {
	Network    string   `json:"network"`    // ネットワークID
	Name       string   `json:"name"`       // ネットワーク名（前の版の招待では空）
	Domain     string   `json:"domain"`     // 前の版の招待では空
	Device     string   `json:"device"`     // 管理者が付けた、この端末の名前（前の版の招待では空）
	Admin      string   `json:"admin_npub"` // 招待を出した管理者
	For        string   `json:"for_npub"`   // 招待の宛先の端末（空なら誰でも）
	Relays     []string `json:"relays"`
	ForThisDev bool     `json:"for_this_device"` // dir の鍵と宛先が合っているか（dir が空なら false）
	CIDR       string   `json:"cidr,omitempty"`  // 前の版の招待では空
	// Conflict は、この端末で参加できない理由（もう入っている、範囲・名前・LAN とぶつかる、§21.2）。dir が一番上のときだけ調べる
	Conflict string `json:"conflict,omitempty"`
}

// ParseInvite は招待文字列を読み、確認用の要約を返す。dir（空でもよい）の鍵と宛先を比べる。
// リンクの形（nmesh://invite/…）でもよい。
func ParseInvite(dir, s string) (*InviteSummary, error) {
	iv, err := parseInvite(InviteFromLink(s))
	if err != nil {
		return nil, err
	}
	out := &InviteSummary{Network: iv.Net, Name: iv.Name, Domain: iv.Domain, Device: iv.Device, Admin: Npub(iv.Admin), Relays: iv.Relays, CIDR: iv.CIDR}
	if iv.For != "" {
		out.For = Npub(iv.For)
	}
	if dir != "" {
		if topOf(dir) != "" {
			if st, err := loadState(dir); err == nil {
				out.ForThisDev = iv.For == "" || iv.For == st.Pub
			}
		} else if _, err := Migrate(dir); err == nil {
			// 参加の前の鍵（pending/）のどれかと合えば、この端末宛て（§21.6）
			out.ForThisDev = iv.For == ""
			for _, p := range listPending(dir) {
				if p.pub == iv.For {
					out.ForThisDev = true
				}
			}
			out.Conflict = joinConflict(dir, iv)
		}
	}
	return out, nil
}

// NetworkInfo は、この端末が参加しているネットワークの要約（起動していなくても読める）。
type NetworkInfo struct {
	DeviceNpub string   `json:"device_npub"`
	Joined     bool     `json:"joined"`
	Network    string   `json:"network,omitempty"`
	Admins     []string `json:"admins_npub,omitempty"`
	Relays     []string `json:"relays"`
	IsAdmin    bool     `json:"is_admin"`
	Roster     *Roster  `json:"roster,omitempty"` // 手元にある、検査済みの名簿（まだ受け取っていなければ nil）
	Me         *Member  `json:"me,omitempty"`
}

// Info は dir の鍵・設定・手元の名簿から、ネットワークの要約を作る。
// dir が一番上で、ネットワークがまだなければ、参加の前の鍵（新しいもの）の npub を DeviceNpub に出す（§21.6）。
func Info(dir string) (*NetworkInfo, error) {
	if topOf(dir) == "" {
		if _, err := Migrate(dir); err != nil {
			return nil, err
		}
		if l, err := ListNetworks(dir); err == nil && len(l) == 0 {
			p := listPending(dir)
			if len(p) == 0 {
				return nil, errors.New(T("鍵がありません（nmesh init を先に）"))
			}
			return &NetworkInfo{DeviceNpub: Npub(p[0].pub), Relays: defaultRelays}, nil
		}
	}
	dir, err := netDir(dir)
	if err != nil {
		return nil, err
	}
	st, err := loadState(dir)
	if err != nil {
		return nil, err
	}
	out := &NetworkInfo{DeviceNpub: Npub(st.Pub), Joined: st.Cfg.Network != "", Network: st.Cfg.Network, Relays: st.Cfg.Relays, IsAdmin: IsAdmin(dir)}
	for _, a := range st.Cfg.Admins {
		out.Admins = append(out.Admins, Npub(a))
	}
	var ev nostr.Event
	if out.Joined && loadJSON(filepath.Join(dir, "roster-event.json"), &ev) == nil {
		if r, err := acceptRoster(&ev, st.Cfg.Network, st.Cfg.Admins, nil, time.Now()); err == nil {
			out.Roster = r
			out.Me = r.member(st.Pub)
		}
	}
	return out, nil
}

// Leave はネットワークから抜ける。この端末の鍵（keys.json）は残し、ネットワークの設定・鍵・名簿を消す。
// 管理者の端末なら、管理者の名簿も消える（そのネットワークは、ほかの端末からは管理できなくなる）。
// 起動中なら、先に止めておく。
//
// dir が一番上なら（ネットワークが1つだけのとき）、networks/<ID>/ を丸ごと消し（鍵も、§21.6）、
// 参加の前の鍵がなければ新しく作る（次の参加に使う ID。iOS のアプリはいつも ID を出す）。
func Leave(dir string) error {
	if topOf(dir) == "" {
		if _, err := Migrate(dir); err != nil {
			return err
		}
		if _, err := os.Stat(filepath.Join(dir, "keys.json")); err != nil {
			nd, err := SingleNetworkDir(dir)
			if err != nil {
				return err
			}
			if err := os.RemoveAll(nd); err != nil {
				return err
			}
			if len(listPending(dir)) == 0 {
				_, err = NewPendingKey(dir)
			}
			return err
		}
	}
	dir, err := netDir(dir)
	if err != nil {
		return err
	}
	st, err := loadState(dir)
	if err != nil {
		return err
	}
	return withFileLock(dir, func() error {
		st.Cfg.Network, st.Cfg.Admins = "", nil
		if err := st.saveConfig(); err != nil {
			return err
		}
		for _, f := range []string{"netkeys.json", "roster-event.json", "admin-roster.json", "admin-chain.json", "status.json", caKeyFile, caCertFile, tlsCertFile, tlsKeyFile} {
			if err := os.Remove(filepath.Join(dir, f)); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
		return nil
	})
}

// ---- 本人の鍵（§17）----
// 本人の鍵の nsec は、使う側（iOS の Keychain）が持つ。ここでは作ることと npub にすることだけ。

// GenerateOwnerKey は新しい本人の鍵を作り、nsec を返す。
func GenerateOwnerKey() (string, error) {
	return nip19.EncodePrivateKey(nostr.GeneratePrivateKey())
}

// OwnerNpub は nsec（か hex の秘密鍵）の npub。形式が違えばエラー（中身はエラーに入れない）。
func OwnerNpub(nsec string) (string, error) {
	nsec = strings.TrimSpace(nsec)
	sk := nsec
	if strings.HasPrefix(nsec, "nsec1") {
		_, v, err := nip19.Decode(nsec)
		if err != nil {
			return "", errors.New(T("nsec の形式が不正です"))
		}
		sk = v.(string)
	}
	if len(sk) != 64 {
		return "", errors.New(T("nsec の形式が不正です"))
	}
	pub, err := nostr.GetPublicKey(sk)
	if err != nil {
		return "", errors.New(T("nsec の形式が不正です"))
	}
	return Npub(pub), nil
}

// DefaultDomain は §17.1 の既定のドメイン：<ネットワーク名>.<持ち主の npub の先頭8文字>.nostr。
func DefaultDomain(netName, ownerNpub string) (string, error) {
	if !strings.HasPrefix(ownerNpub, "npub1") || len(ownerNpub) < 13 {
		return "", errors.New(T("npub の形式が不正です"))
	}
	n := strings.ToLower(strings.TrimSpace(netName))
	if n == "" || strings.ContainsAny(n, ". /") {
		return "", errors.New(T("ネットワーク名は空でなく、. や空白を含まない名前にしてください"))
	}
	return n + "." + ownerNpub[5:13] + ".nostr", nil
}

// InviteLinkPrefix は招待のリンク（nmesh://invite/<招待の本体>）。アプリの URL スキームで開く。
const InviteLinkPrefix = "nmesh://invite/"

// InviteLink は招待文字列をリンクの形にする。
func InviteLink(inviteStr string) (string, error) {
	if _, err := parseInvite(inviteStr); err != nil {
		return "", err
	}
	return InviteLinkPrefix + strings.TrimPrefix(strings.TrimSpace(inviteStr), invitePrefix), nil
}

// InviteFromLink は、リンクの形（nmesh://invite/…）なら招待文字列に戻す。ほかはそのまま返す。
func InviteFromLink(s string) string {
	s = strings.TrimSpace(s)
	if rest, ok := strings.CutPrefix(s, InviteLinkPrefix); ok {
		return invitePrefix + rest
	}
	return s
}
