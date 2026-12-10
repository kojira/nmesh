#!/bin/sh
# iOS シミュレータで、前の版（1つのネットワークだけの形、DESIGN §21.6 の前）の状態ディレクトリを App Group のコンテナに置き、
# 新しい版のアプリが自動で移して（networks/<ID>/）、参加し直さずにそのまま動くかを確かめる。
# Packet Tunnel は使わない（Debug のアプリ内の実行。状態ディレクトリは App Group、拡張と同じ場所）。
#
#   DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer ios/sim-migrate-test.sh [シミュレータの名前か UDID]
#
# やること:
#   1. 前の版（OLD_REV、既定 69cfb99 = #29 の前の main）の nmesh を作り、管理者の端末（macnode、10.77.0.0/16、ドメイン mesh）と、
#      iPhone の見立ての端末（phone）を前の形で作る（init → admin add → join → 一度起動して名簿を受け取る）
#   2. phone の状態ディレクトリを、そのまま App Group のコンテナの nmesh/ へ写す（上げる前の iPhone と同じ形）
#   3. 新しい版のアプリ（Debug、ad-hoc の署名で App Group を使う）を -nmeshAuto 1 で起動する（参加し直さない）
#   4. networks/<ID>/ へ移ったこと、npub と IP が前と同じこと、macnode（前の版のまま）へ ping が返ることを確かめる
# 環境変数: NMESH_SKIP_BUILD=1、OLD_REV=<コミット>、WAIT=秒（既定 60）、KEEP=1
set -eu
cd "$(dirname "$0")"
IOS=$(pwd)
ROOT=$(cd .. && pwd)
: "${DEVELOPER_DIR:=$(xcode-select -p)}"
export DEVELOPER_DIR
SIM=${1:-iPhone 17 Pro}
OLD_REV=${OLD_REV:-69cfb99}
. ./xcconfig.sh
BUNDLE=$(xcconfig_value NMESH_BUNDLE_ID)
ADM_PORT=41990
PH_PORT=41992
WAIT=${WAIT:-60}

TMP=$(mktemp -d "${TMPDIR:-/tmp}/nmesh-simmig.XXXXXX")
ADMPID=
BOOTED_HERE=
UDID=
cleanup() {
	[ -n "${KEEP:-}" ] && { echo "KEEP=1: $TMP を残しました"; return; }
	[ -n "$UDID" ] && xcrun simctl terminate "$UDID" "$BUNDLE" 2>/dev/null || true
	[ -n "$ADMPID" ] && kill "$ADMPID" 2>/dev/null && wait "$ADMPID" 2>/dev/null || true
	[ -n "$BOOTED_HERE" ] && xcrun simctl shutdown "$UDID" 2>/dev/null || true
	rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

UDID=$(xcrun simctl list devices available -j | python3 -c '
import json, sys
want = sys.argv[1]
devs = [(rt, d) for rt, ds in json.load(sys.stdin)["devices"].items() for d in ds]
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

# ---- 前の版の nmesh で、前の形の状態を作る ----
mkdir -p "$TMP/old-src"
git -C "$ROOT" archive "$OLD_REV" | tar -x -C "$TMP/old-src"
go build -C "$TMP/old-src" -o "$TMP/nmesh-old" .
OLD="$TMP/nmesh-old"
ADM="$TMP/adm"
PH="$TMP/phone"
setcfg() { # setcfg <dir> <port>：前の形の config.json（1つ）
	python3 - "$1/config.json" "$2" <<'EOF'
import json, sys
p, port = sys.argv[1], int(sys.argv[2])
c = json.load(open(p))
c.update(listen_port=port, mode="userspace", socks="127.0.0.1:%d" % (port + 1), dns="")
json.dump(c, open(p, "w"), indent=2)
EOF
}
"$OLD" --dir "$ADM" init >/dev/null
"$OLD" --dir "$ADM" admin create macnode --cidr 10.77.0.0/16 --domain mesh >/dev/null
setcfg "$ADM" "$ADM_PORT"
"$OLD" --dir "$ADM" up >"$TMP/adm.log" 2>&1 &
ADMPID=$!
PH_NPUB=$("$OLD" --dir "$PH" init 2>/dev/null | grep -o 'npub1[a-z0-9]*' | head -1)
"$OLD" --dir "$PH" join "$("$OLD" --dir "$ADM" admin add "$PH_NPUB" phone | grep -o 'nmesh-invite:[A-Za-z0-9_-]*')" >/dev/null
setcfg "$PH" "$PH_PORT"
# 一度起動して名簿を受け取る（上げる前の iPhone は、名簿を手元に持っている）
"$OLD" --dir "$PH" up >"$TMP/ph.log" 2>&1 &
PHPID=$!
for _ in $(seq 60); do [ -s "$PH/roster-event.json" ] && break; sleep 1; done
kill "$PHPID" 2>/dev/null; wait "$PHPID" 2>/dev/null || true
[ -s "$PH/roster-event.json" ] || { echo "失敗: 前の版の phone が名簿を受け取れません" >&2; exit 1; }
[ -f "$PH/keys.json" ] && [ ! -d "$PH/networks" ] || { echo "失敗: 前の形になっていません" >&2; exit 1; }
PH_IP=$(python3 -c 'import json,sys; print([m["ip"] for m in json.load(open(sys.argv[1]))["members"] if m["name"]=="phone"][0])' "$ADM/admin-roster.json")
ADM_IP=$(python3 -c 'import json,sys; print([m["ip"] for m in json.load(open(sys.argv[1]))["members"] if m["name"]=="macnode"][0])' "$ADM/admin-roster.json")
echo "前の版（$OLD_REV）: macnode $ADM_IP、phone $PH_IP（前の形の状態ディレクトリ）"

# ---- 新しい版のアプリ、App Group に前の形の状態を写す ----
if [ -z "${NMESH_SKIP_BUILD:-}" ]; then
	SIM_ADHOC_SIGN=1 CONFIGURATION=Debug ./build-app.sh
fi
APP="$IOS/DerivedData/Build/Products/Debug-iphonesimulator/NMesh.app"
xcrun simctl terminate "$UDID" "$BUNDLE" 2>/dev/null || true
xcrun simctl uninstall "$UDID" "$BUNDLE" 2>/dev/null || true
xcrun simctl install "$UDID" "$APP"
GROUP=$(xcrun simctl get_app_container "$UDID" "$BUNDLE" "group.$BUNDLE" 2>/dev/null || true)
[ -n "$GROUP" ] || { echo "App Group のコンテナがありません（ad-hoc の署名で entitlements が入っていない。SIM_ADHOC_SIGN=1 で作る）" >&2; exit 1; }
STATE="$GROUP/Library/Application Support/nmesh"
mkdir -p "$STATE"
for f in keys.json config.json netkeys.json roster-event.json; do cp -p "$PH/$f" "$STATE/"; done
# 上げる前の iPhone の config.json（拡張が packetflow で上書きするので、ふだんの値のまま）

T0=$(date +%s)
xcrun simctl launch "$UDID" "$BUNDLE" -nmeshAuto 1 -nmeshPort "$PH_PORT" -nmeshPing "$ADM_IP" >/dev/null
while ! python3 - "$STATE/debug-status.json" <<'EOF' 2>/dev/null; do
import json, sys
d = json.load(open(sys.argv[1]))
sys.exit(0 if d["ping"]["received"] > 0 else 1)
EOF
	if [ $(($(date +%s) - T0)) -ge "$WAIT" ]; then
		echo "失敗: ${WAIT}秒以内に macnode から ping が返りません" >&2
		sed 's/npub1[a-z0-9]*/npub1…/' "$STATE/debug.log" | tail -20 >&2 || true
		exit 1
	fi
	sleep 1
done
echo "OK: macnode（前の版）から ping が返る（$(($(date +%s) - T0)) 秒、参加し直していない）"
[ ! -f "$STATE/keys.json" ] || { echo "失敗: 一番上に keys.json が残っています" >&2; exit 1; }
NETS=$(ls "$STATE/networks")
[ "$(echo "$NETS" | wc -l | tr -d ' ')" = 1 ] || { echo "失敗: networks/ が1つではありません: $NETS" >&2; exit 1; }
cmp -s "$PH/keys.json" "$STATE/networks/$NETS/keys.json" || { echo "失敗: 鍵が変わりました" >&2; exit 1; }
python3 - "$STATE/debug-status.json" "$PH_IP" "$PH_NPUB" "$STATE/npub.txt" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
n = d["core"]["networks"][0]
assert n["me"]["ip"] == sys.argv[2], ("IP が変わった", n["me"]["ip"])
assert open(sys.argv[4]).read().strip() == sys.argv[3], "npub が変わった"
print("OK: networks/%s/ へ移り、鍵・npub・IP（%s）は前と同じ。ドメイン %s、範囲 %s" % (n["network"], n["me"]["ip"], n.get("domain"), n.get("cidr")))
EOF
echo "完了"
