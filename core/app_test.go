package core

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// AdminCreate / AdminAdd / AdminRemove / AdminRoster と、アプリ向けの ParseInvite / Info / Leave。
func TestAdminFunctionsAndAppHelpers(t *testing.T) {
	admin, dev := t.TempDir(), t.TempDir()
	if _, err := Init(admin); err != nil {
		t.Fatal(err)
	}
	devNpub, _ := Init(dev)
	if IsAdmin(admin) {
		t.Fatal("create の前に管理者になっている")
	}
	if _, err := AdminAdd(admin, devNpub, "phone", nil); err == nil {
		t.Fatal("create の前に add できた")
	}
	res, err := AdminCreate(admin, "mac", "home", "", "home.abcd1234.nostr")
	if err != nil {
		t.Fatal(err)
	}
	if !IsAdmin(admin) || res.Roster.Name != "home" || res.Roster.Domain != "home.abcd1234.nostr" || !strings.HasPrefix(res.Roster.CIDR, "10.") || !strings.HasSuffix(res.Roster.CIDR, ".0.0/16") || len(res.Roster.Members) != 1 {
		t.Fatal(res)
	}
	// 2つ目のネットワークは作れる（§21）。ただしドメインがぶつかるものは断る
	if _, err := AdminCreate(admin, "mac", "home", "", "abcd1234.nostr"); err == nil || !strings.Contains(err.Error(), "ぶつかります") {
		t.Fatal("ドメインがぶつかる create", err)
	}
	add, err := AdminAdd(admin, devNpub, "phone", nil)
	if err != nil || !strings.HasPrefix(add.Invite, invitePrefix) || add.Gen <= res.Gen {
		t.Fatal(add, err)
	}
	if _, err := AdminAdd(admin, devNpub, "phone2", nil); err == nil {
		t.Fatal("同じ端末を2回足した")
	}

	sum, err := ParseInvite(dev, add.Invite)
	if err != nil {
		t.Fatal(err)
	}
	adminNpub, _ := ID(admin)
	if sum.Name != "home" || sum.Domain != "home.abcd1234.nostr" || sum.Device != "phone" || sum.Admin != adminNpub || sum.For != devNpub || !sum.ForThisDev || sum.Network != res.Roster.Network {
		t.Fatal(sum)
	}
	if s2, _ := ParseInvite(admin, add.Invite); s2.ForThisDev {
		t.Fatal("別の端末向けを、この端末向けとした")
	}
	link, err := InviteLink(add.Invite)
	if err != nil || !strings.HasPrefix(link, InviteLinkPrefix) || InviteFromLink(link) != add.Invite || InviteFromLink(add.Invite) != add.Invite {
		t.Fatal(link, err)
	}
	if s3, err := ParseInvite(dev, link); err != nil || s3.Network != sum.Network {
		t.Fatal("リンクの形", err)
	}
	if _, err := ParseInvite("", invitePrefix+"xx"); err == nil {
		t.Fatal("壊れた招待")
	}

	if info, _ := Info(dev); info.Joined || info.IsAdmin || info.DeviceNpub != devNpub {
		t.Fatal(info)
	}
	if err := Join(dev, add.Invite); err != nil {
		t.Fatal(err)
	}
	// 名簿はまだ届いていない（ふつうは起動して受け取る）。管理者の名簿を置いて Info が読めることを見る
	adminNet, _ := SingleNetworkDir(admin)
	devNet, err := SingleNetworkDir(dev)
	if err != nil {
		t.Fatal(err)
	}
	if len(listPending(dev)) != 0 {
		t.Fatal("使った鍵が pending/ に残っている")
	}
	ev, _ := os.ReadFile(filepath.Join(adminNet, "roster-event.json"))
	os.WriteFile(filepath.Join(devNet, "roster-event.json"), ev, 0600)
	info, err := Info(dev)
	if err != nil || !info.Joined || info.IsAdmin || info.Roster == nil || info.Me == nil || info.Me.Name != "phone" || info.Admins[0] != adminNpub {
		t.Fatal(info, err)
	}
	if ai, _ := Info(admin); !ai.IsAdmin || ai.Me == nil || ai.Me.Name != "mac" {
		t.Fatal(ai)
	}

	if _, err := AdminRemove(admin, "mac"); err == nil {
		t.Fatal("自分を外せた")
	}
	rm, err := AdminRemove(admin, "phone.home.abcd1234.nostr")
	if err != nil || len(rm.Roster.Members) != 1 {
		t.Fatal(rm, err)
	}
	show, err := AdminRoster(admin)
	if err != nil || show.Gen != rm.Gen || show.Roster.Version != rm.Roster.Version {
		t.Fatal(show, err)
	}

	if err := Leave(dev); err != nil {
		t.Fatal(err)
	}
	// 抜けると networks/<ID>/ を丸ごと消し（鍵も）、次の参加のための新しい鍵を pending/ に作る（§21.6）
	info, _ = Info(dev)
	if info.Joined || info.Roster != nil || info.DeviceNpub == devNpub || !strings.HasPrefix(info.DeviceNpub, "npub1") {
		t.Fatal("抜けたあとの状態", info)
	}
	if _, err := os.Stat(devNet); !os.IsNotExist(err) {
		t.Fatal("ネットワークのディレクトリが残っている")
	}
}

// CLI の admin（表示は前と同じ）。
func TestAdminCLIStillWorks(t *testing.T) {
	dir := t.TempDir()
	Init(dir)
	if err := Admin(dir, []string{"create", "a", "--name", "n", "--domain", "x"}); err != nil {
		t.Fatal(err)
	}
	if err := Admin(dir, []string{"add", Npub(strings.Repeat("ab", 32)), "b"}); err != nil {
		t.Fatal(err)
	}
	if err := Admin(dir, []string{"remove", "b"}); err != nil {
		t.Fatal(err)
	}
	if err := Admin(dir, []string{"show"}); err != nil {
		t.Fatal(err)
	}
	r, _ := AdminRoster(dir)
	if r.Roster.Domain != "x" || r.Roster.Name != "n" || len(r.Roster.Members) != 1 {
		t.Fatal(r)
	}
}

func TestOwnerKeyAndDefaultDomain(t *testing.T) {
	nsec, err := GenerateOwnerKey()
	if err != nil || !strings.HasPrefix(nsec, "nsec1") {
		t.Fatal(err)
	}
	npub, err := OwnerNpub(nsec)
	if err != nil || !strings.HasPrefix(npub, "npub1") {
		t.Fatal(npub, err)
	}
	if _, err := OwnerNpub("nsec1bad"); err == nil || strings.Contains(err.Error(), "nsec1bad") {
		t.Fatal("壊れた nsec（エラーに中身を入れない）", err)
	}
	d, err := DefaultDomain("Home", npub)
	if err != nil || d != "home."+npub[5:13]+".nostr" {
		t.Fatal(d, err)
	}
	if _, err := DefaultDomain("a.b", npub); err == nil {
		t.Fatal("点を含む名前")
	}
}

// packetflow の ping：入れたエコー要求が WireGuard 側へ出て、応答は OS へ渡さずに Ping が受け取る。
func TestPacketTunPing(t *testing.T) {
	pt := NewPacketTun(1280)
	var toOS int
	pt.SetWriter(func([]byte) { toOS++ })
	src, dst := netip.MustParseAddr("10.77.0.2"), netip.MustParseAddr("10.77.0.3")
	go func() {
		// 相手の代わり：要求を読み、type を 0 にして返す
		bufs := [][]byte{make([]byte, 1500)}
		sizes := []int{0}
		if _, err := pt.Read(bufs, sizes, 0); err != nil {
			return
		}
		b := append([]byte(nil), bufs[0][:sizes[0]]...)
		copy(b[12:16], dst.AsSlice())
		copy(b[16:20], src.AsSlice())
		b[20] = 0
		pt.Write([][]byte{b}, 0)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := pt.Ping(ctx, src, dst); err != nil {
		t.Fatal(err)
	}
	if toOS != 0 {
		t.Fatal("ping の応答を OS へ渡した")
	}
	pkt := icmpEcho4(src.As4(), dst.As4(), 1, 1, nil)
	if ipChecksum(pkt[:20], 0) != 0 || ipChecksum(pkt[20:], 0) != 0 {
		t.Fatal("チェックサム")
	}
}
