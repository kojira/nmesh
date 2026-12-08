#!/bin/sh
# iOS シミュレータで、この iPhone の中の NIP-46 の署名役（ws://127.0.0.1:4869、DESIGN.md §19.8）を確かめる。
#
#   DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer ios/sim-local-signer-test.sh [シミュレータの名前か UDID]
#
# シミュレータでは Packet Tunnel の拡張は動かないので、Debug のアプリの中で同じ署名役を動かす（-nmeshLocalSigner 1）。
# 承認役は拡張と同じ SignerBridge、本人の鍵は拡張と同じ Keychain の項目（KeychainOwnerKey）。メッシュも参加もいらない。
# シミュレータの 127.0.0.1 は Mac と同じなので、Mac の nak（NIP-46 のクライアント）から bunker:// でつなぐ。
#
#   1. 使い捨ての本人の鍵を owner-import.txt に置き、アプリが Keychain に取り込む
#   2. アプリが ws://127.0.0.1:4869 で署名役を始め、bunker:// を local-bunker.txt に書く
#   3. nak が bunker で connect（アプリの「許可」を -nmeshSignerAutoApprove 1 で押す。決まりは「自動で署名」）
#   4. nak が kind 1 に署名させる。署名が本人の鍵のもので、正しいこと
#   5. もう一度（同じ頼む側）：自動で署名なので、承認の画面を通らないこと（アプリのログに承認が 1 回だけ）
#
# 要るもの: nak（go install github.com/fiatjaf/nak@latest）。インターネットはいらない。
# 環境変数: NMESH_BUNDLE_ID、NMESH_SKIP_BUILD=1、WAIT=秒（既定 60）、KEEP=1
set -eu
cd "$(dirname "$0")"
: "${DEVELOPER_DIR:=$(xcode-select -p)}"
export DEVELOPER_DIR
SIM=${1:-iPhone 17 Pro}
. ./xcconfig.sh
BUNDLE=$(xcconfig_value NMESH_BUNDLE_ID)
WAIT=${WAIT:-60}
command -v nak >/dev/null || { echo "nak がありません: go install github.com/fiatjaf/nak@latest" >&2; exit 1; }
if lsof -nP -iTCP:4869 -sTCP:LISTEN >/dev/null 2>&1; then
	echo "127.0.0.1:4869 をほかのものが使っています" >&2
	exit 1
fi

TMP=$(mktemp -d "${TMPDIR:-/tmp}/nmesh-sim-local.XXXXXX")
BOOTED_HERE=
UDID=
cleanup() {
	[ -n "${KEEP:-}" ] && { echo "KEEP=1: $TMP を残しました"; return; }
	[ -n "$UDID" ] && xcrun simctl terminate "$UDID" "$BUNDLE" 2>/dev/null || true
	[ -n "$BOOTED_HERE" ] && xcrun simctl shutdown "$UDID" 2>/dev/null || true
	rm -rf "$TMP"
}
trap cleanup EXIT INT TERM
hide() { sed -E 's/npub1[a-z0-9]+/npub1…/g; s/nsec1[a-z0-9]+/nsec1…/g; s/[0-9a-f]{64}/<hex>/g; s/secret=[0-9a-f]+/secret=…/g'; }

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
echo "シミュレータ: $SIM"

if [ -z "${NMESH_SKIP_BUILD:-}" ]; then
	SIM_ADHOC_SIGN=1 CONFIGURATION=Debug ./build-app.sh
fi
APP="$(pwd)/DerivedData/Build/Products/Debug-iphonesimulator/NMesh.app"
xcrun simctl terminate "$UDID" "$BUNDLE" 2>/dev/null || true
xcrun simctl uninstall "$UDID" "$BUNDLE" 2>/dev/null || true
xcrun simctl install "$UDID" "$APP"
GROUP=$(xcrun simctl get_app_container "$UDID" "$BUNDLE" "group.$BUNDLE" 2>/dev/null || true)
[ -n "$GROUP" ] || { echo "App Group のコンテナがありません（ad-hoc の署名で entitlements が入っていない）" >&2; exit 1; }
STATE="$GROUP/Library/Application Support/nmesh"
mkdir -p "$STATE"

OWNER_SK=$(openssl rand -hex 32)
OWNER_PUB=$(nak key public "$OWNER_SK")
printf '%s\n' "$OWNER_SK" >"$STATE/owner-import.txt"
chmod 600 "$STATE/owner-import.txt"

T0=$(date +%s)
xcrun simctl launch "$UDID" "$BUNDLE" -nmeshLocalSigner 1 -nmeshSignerAutoApprove 1 >/dev/null
while [ ! -s "$STATE/local-bunker.txt" ]; do
	if [ $(($(date +%s) - T0)) -ge "$WAIT" ]; then
		echo "失敗: 署名役が始まりませんでした" >&2
		cat "$STATE/owner-import.result" 2>/dev/null >&2 || true
		hide <"$STATE/debug.log" 2>/dev/null | tail -20 >&2 || true
		hide <"$STATE/app.log" 2>/dev/null | tail -20 >&2 || true
		exit 1
	fi
	sleep 1
done
grep -q '^ok ' "$STATE/owner-import.result" || { echo "失敗: 本人の鍵の取り込み: $(hide <"$STATE/owner-import.result")" >&2; exit 1; }
BUNKER=$(cat "$STATE/local-bunker.txt")
case "$BUNKER" in bunker://*\?relay=ws://127.0.0.1:4869\&secret=*) ;; *) echo "失敗: bunker の形: $(echo "$BUNKER" | hide)" >&2; exit 1 ;; esac
echo "署名役が始まりました: $(echo "$BUNKER" | hide)"
lsof -nP -iTCP:4869 -sTCP:LISTEN | awk 'NR>1 {print "  待ち受け: " $9}'
lsof -nP -iTCP:4869 -sTCP:LISTEN | awk 'NR>1 {print $9}' | grep -qv '^127.0.0.1:4869$' && { echo "失敗: 127.0.0.1 以外で待っている" >&2; exit 1; }

CLIENT=$(openssl rand -hex 32)
sign() {
	NOSTR_CLIENT_KEY=$CLIENT nak event --sec "$1" -k "$2" -c "$3" 2>"$TMP/nak.err"
}
EV=$(sign "$BUNKER" 1 "hello from the simulator") || { echo "失敗: nak: $(hide <"$TMP/nak.err")" >&2; hide <"$STATE/app.log" | tail -10 >&2; exit 1; }
echo "$EV" | python3 -c '
import json, sys
ev = json.loads(sys.stdin.read()); assert ev["pubkey"] == sys.argv[1] and ev["kind"] == 1 and ev["sig"], ev
' "$OWNER_PUB" || { echo "失敗: 署名した鍵か中身が違う" >&2; exit 1; }
echo "$EV" | nak verify >/dev/null 2>&1 || { echo "失敗: 署名が正しくない" >&2; exit 1; }
echo "kind 1: 本人の鍵で署名されました（connect の許可は 1 回、決まりは「自動で署名」）"

# 同じ頼む側でもう一度（getupchat が使う kind 27333）。bunker の secret は 1 回限りだが、つないだ頼む側は secret なしで使える
SECONDARY=$(echo "$BUNKER" | sed -E 's/&secret=[0-9a-f]+//')
EV2=$(sign "$SECONDARY" 27333 "") || { echo "失敗: 2 回目: $(hide <"$TMP/nak.err")" >&2; exit 1; }
echo "$EV2" | nak verify >/dev/null 2>&1 || { echo "失敗: 2 回目の署名が正しくない" >&2; exit 1; }
N=$(grep -c "signer: approved" "$STATE/app.log" || true)
[ "$N" = 1 ] || { echo "失敗: 承認の画面を $N 回通った（connect の 1 回だけのはず）" >&2; grep signer "$STATE/app.log" | hide >&2; exit 1; }
echo "kind 27333: 承認なしで署名されました（アプリの承認は connect の 1 回だけ）"
echo "アプリのログ:"
grep -E "signer|owner" "$STATE/app.log" | cut -d' ' -f2- | hide | sed 's/^/  /'
echo "完了"
