#!/bin/sh
# iOS シミュレータで、アプリの中で動かした core が Mac の nmesh とつながるかを確かめる（Packet Tunnel は使わない）。
#
#   DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer ios/sim-test.sh [シミュレータの名前か UDID]
#
# やること:
#   1. Debug のアプリを作り（CONFIGURATION=Debug build-app.sh）、シミュレータを起動して入れる
#   2. 一時ディレクトリに Mac 側のテスト用メッシュを作る（admin create、userspace、既定と違うポート）
#   3. アプリを -nmeshAuto 1 で起動して鍵を作らせ、その npub を admin add して、招待をアプリのコンテナへ置く
#   4. アプリを起動し直す（join → Start）。Mac のメッシュ IP へ ICMP エコーを送らせる
#   5. アプリが書く debug-status.json を読み、名簿・接続・ping の応答・メモリを表示する
#   5b. Mac がアプリの端末を管理者にし（admin promote）、アプリに管理者の名簿が届くのを確かめる（§24）
#   6. core のテストを、シミュレータ用（GOOS=ios）にビルドしてシミュレータの中で動かす
#   最後に、アプリと Mac の nmesh を止め、シミュレータを終了し、一時ディレクトリを消す。
#
# 環境変数:
#   NMESH_BUNDLE_ID=…    アプリの bundle ID（既定は Local.xcconfig か Config.xcconfig の値）
#   NMESH_SKIP_BUILD=1   アプリを作り直さない     WAIT=秒  つながるまで待つ上限（既定 60）
#   IDLE=秒              つながってから待つ時間（既定 30。メモリを測る）
#   LOAD=1               最後に ping を多めに流してメモリを測る（1200 バイト × 64 個を 20ms ごと、20秒）
#   KEEP=1               終わっても止めない・消さない（調べるとき）
# 実際のリレー（config の既定）と STUN を使うので、インターネットにつながっている必要がある。
set -eu
cd "$(dirname "$0")"
IOS=$(pwd)
ROOT=$(cd .. && pwd)
: "${DEVELOPER_DIR:=$(xcode-select -p)}"
export DEVELOPER_DIR
SIM=${1:-iPhone 17 Pro}
. ./xcconfig.sh
BUNDLE=$(xcconfig_value NMESH_BUNDLE_ID) # Local.xcconfig、なければ Config.xcconfig（環境変数 NMESH_BUNDLE_ID で上書き）
MAC_PORT=41950 # 既定（41820）と違うポート。シミュレータは Mac と同じポートの空間を使う
APP_PORT=41960
WAIT=${WAIT:-60}
IDLE=${IDLE:-30}

TMP=$(mktemp -d "${TMPDIR:-/tmp}/nmesh-sim.XXXXXX")
MACPID=
BOOTED_HERE=
UDID=
cleanup() {
	[ -n "${KEEP:-}" ] && { echo "KEEP=1: $TMP を残しました"; return; }
	[ -n "$UDID" ] && xcrun simctl terminate "$UDID" "$BUNDLE" 2>/dev/null || true
	[ -n "$MACPID" ] && kill "$MACPID" 2>/dev/null && wait "$MACPID" 2>/dev/null || true
	[ -n "$BOOTED_HERE" ] && xcrun simctl shutdown "$UDID" 2>/dev/null || true
	rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

# ---- シミュレータ ----
UDID=$(xcrun simctl list devices available -j | python3 -c '
import json, sys
want = sys.argv[1]
devs = [(rt, d) for rt, ds in json.load(sys.stdin)["devices"].items() for d in ds]
# 名前で選ぶときは、新しい iOS を優先する
devs.sort(key=lambda x: [int(v) if v.isdigit() else 0 for v in x[0].rsplit(".", 1)[-1].split("-")], reverse=True)
for rt, d in devs:
    if d["udid"] == want or d["name"] == want:
        print(d["udid"]); break
' "$SIM")
[ -n "$UDID" ] || { echo "シミュレータが見つかりません: $SIM" >&2; exit 1; }
if ! xcrun simctl list devices | grep "$UDID" | grep -q Booted; then
	xcrun simctl boot "$UDID"
	BOOTED_HERE=1
fi
xcrun simctl bootstatus "$UDID" -b >/dev/null
echo "シミュレータ: $SIM ($UDID)"

# ---- アプリ ----
if [ -z "${NMESH_SKIP_BUILD:-}" ]; then
	CONFIGURATION=Debug ./build-app.sh
fi
APP="$IOS/DerivedData/Build/Products/Debug-iphonesimulator/NMesh.app"
xcrun simctl terminate "$UDID" "$BUNDLE" 2>/dev/null || true
xcrun simctl uninstall "$UDID" "$BUNDLE" 2>/dev/null || true # 前の鍵と状態を残さない
xcrun simctl install "$UDID" "$APP"
DATA=$(xcrun simctl get_app_container "$UDID" "$BUNDLE" data)
STATE="$DATA/Library/Application Support/nmesh"

# init だけさせる（ネットワークの設定がないので Start は失敗する）
xcrun simctl launch "$UDID" "$BUNDLE" -nmeshAuto 1 >/dev/null
for _ in $(seq 20); do [ -s "$STATE/npub.txt" ] && break; sleep 0.5; done
NPUB=$(cat "$STATE/npub.txt")
xcrun simctl terminate "$UDID" "$BUNDLE"
echo "アプリの鍵を作りました（状態はアプリのコンテナの Library/Application Support/nmesh）"

# ---- Mac 側のテスト用メッシュ ----
go build -C "$ROOT" -o "$TMP/nmesh" .
MAC="$TMP/mac"
"$TMP/nmesh" --dir "$MAC" init >/dev/null
"$TMP/nmesh" --dir "$MAC" admin create macnode >/dev/null # 範囲は乱数の /16（この Mac の常駐の 10.77 と重ならない）
MACNET=$(ls "$MAC/networks") # 状態ディレクトリの形は networks/<ID>/（DESIGN §21.6）
python3 - "$MAC" "$MACNET" "$MAC_PORT" <<'EOF'
import json, sys
top, net, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
def upd(p, **kw):
    c = json.load(open(p)); c.update(kw); json.dump(c, open(p, "w"), indent=2)
upd(top + "/config.json", mode="userspace", socks="127.0.0.1:%d" % (port + 1), dns="")
upd(top + "/networks/" + net + "/config.json", listen_port=port)
EOF
NMESH_DEBUG_MEM=1 "$TMP/nmesh" --dir "$MAC" up >"$TMP/mac.log" 2>&1 &
MACPID=$!
"$TMP/nmesh" --dir "$MAC" admin add "$NPUB" sim1 | grep -o 'nmesh-invite:[A-Za-z0-9_-]*' >"$STATE/invite.txt"
MESHIP=$(python3 -c 'import json,sys; print([m["ip"] for m in json.load(open(sys.argv[1]))["members"] if m["name"]=="macnode"][0])' "$MAC/networks/$MACNET/admin-roster.json")
echo "Mac のノード: macnode $MESHIP（userspace、UDP $MAC_PORT）"

# ---- アプリで join → Start、Mac へ ping ----
T0=$(date +%s)
xcrun simctl launch "$UDID" "$BUNDLE" -nmeshAuto 1 -nmeshPort "$APP_PORT" -nmeshPing "$MESHIP" >/dev/null
report() {
	python3 - "$STATE/debug-status.json" "$1" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
node = d.get("core") or {}
c = (node.get("networks") or [{}])[0] # すべてのネットワークの状態（§21）。この試験では1つ
me = c.get("me") or {}
mb = lambda v: "%.1fMB" % (v / 1048576)
mem = node.get("mem") or {}
print("[%s] 自分 %s %s  名簿 v%s  外から見えた住所 %d 件" % (sys.argv[2], me.get("name", "-"), me.get("ip", "-"), c.get("roster_version"), len(c.get("external") or [])))
for p in c.get("peers") or []:
    print("  %-10s %-10s %-6s 候補 %2d  rx %d tx %d  ハンドシェイク %s" % (p["name"], p["ip"], p["state"], p["cands"], p["rx_bytes"], p["tx_bytes"], p.get("last_handshake", "-")))
pg = d["ping"]
print("  ping %d/%d  rtt avg %.1fms min %.1fms max %.1fms" % (pg["received"], pg["sent"], pg["rtt_ms"]["avg"], pg["rtt_ms"]["min"], pg["rtt_ms"]["max"]))
print("  メモリ（シミュレータでの見積もり）: footprint %s  Go heap %s sys %s goroutines %s" % (mb(d["footprint_bytes"]), mb(mem.get("heap_alloc", 0)), mb(mem.get("sys", 0)), mem.get("goroutines")))
EOF
}
connected() {
	python3 - "$STATE/debug-status.json" <<'EOF' 2>/dev/null
import json, sys
d = json.load(open(sys.argv[1]))
ok = any(p.get("rx_bytes", 0) > 0 and p.get("last_handshake") for n in (d.get("core") or {}).get("networks") or [] for p in n.get("peers") or [])
sys.exit(0 if ok and d["ping"]["received"] > 0 else 1)
EOF
}
while ! connected; do
	if [ $(($(date +%s) - T0)) -ge "$WAIT" ]; then
		echo "失敗: ${WAIT}秒以内につながりませんでした" >&2
		[ -f "$STATE/debug-status.json" ] && report "失敗"
		sed 's/npub1[a-z0-9]*/npub1…/' "$STATE/debug.log" >&2 || true
		exit 1
	fi
	sleep 1
done
echo "つながりました（起動から $(($(date +%s) - T0)) 秒）"
report "接続"
sed 's/npub1[a-z0-9]*/npub1…/' "$STATE/debug.log" | cut -d' ' -f2- | sed 's/^/  app: /'

APPPID=$(pgrep -n -f "NMesh.app/NMesh" || true)
footprint_now() {
	[ -n "$APPPID" ] && footprint -p "$APPPID" 2>/dev/null | awk '/phys_footprint:/ {print "  footprint(1): " $2 " " $3} /phys_footprint_peak:/ {print "  footprint(1) peak: " $2 " " $3}' || true
}
sleep "$IDLE"
report "待機 ${IDLE}秒後"
footprint_now

# ---- 管理者を増やす（DESIGN §24）：Mac がアプリの端末を管理者にする → アプリの core が管理者の名簿を受け取る ----
"$TMP/nmesh" --dir "$MAC" admin promote sim1 >/dev/null
APPNET="$STATE/networks/$MACNET"
for _ in $(seq 60); do [ -s "$APPNET/admin-roster.json" ] && break; sleep 1; done
if [ ! -s "$APPNET/admin-roster.json" ]; then
	echo "失敗: 管理者にしても、アプリに管理者の名簿が届きませんでした" >&2
	exit 1
fi
python3 -c 'import json,sys; r=json.load(open(sys.argv[1])); n={m["pubkey"]: m["name"] for m in r["members"]}; print("管理者にしました: 名簿 v%s  管理者 %s" % (r["version"], ", ".join(n.get(a, "?") for a in r["admins"])))' "$APPNET/admin-roster.json"

if [ -n "${LOAD:-}" ]; then
	xcrun simctl terminate "$UDID" "$BUNDLE"
	APP_T0=$(date +%s)
	xcrun simctl launch "$UDID" "$BUNDLE" -nmeshAuto 1 -nmeshPort "$APP_PORT" -nmeshPing "$MESHIP" \
		-nmeshPingSize 1200 -nmeshPingBurst 64 -nmeshPingInterval 0.02 >/dev/null
	APPPID=$(pgrep -n -f "NMesh.app/NMesh" || true)
	sleep 20
	report "ping 1200B×64/20ms を約 $(($(date +%s) - APP_T0)) 秒"
	footprint_now
fi

# ---- core のテストをシミュレータの中で（GOOS=ios、Mac の -tags ios では固まる。DESIGN §16）----
SDK=$(xcrun --sdk iphonesimulator --show-sdk-path)
CC="$(xcrun --sdk iphonesimulator -f clang) -isysroot $SDK -target arm64-apple-ios15.0-simulator" \
	GOOS=ios GOARCH=arm64 CGO_ENABLED=1 go test -C "$ROOT" -c -o "$TMP/core-sim.test" ./core
(cd "$TMP" && xcrun simctl spawn "$UDID" "$TMP/core-sim.test" -test.count=1) | tail -1
echo "完了"
