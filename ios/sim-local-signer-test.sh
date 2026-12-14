#!/bin/sh
# iOS シミュレータで、この iPhone の中の NIP-46 の署名役（ws://127.0.0.1:4869 と wss://127.0.0.1:4870、DESIGN.md §19）を確かめる。
#
#   DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer ios/sim-local-signer-test.sh [シミュレータの名前か UDID]
#
# シミュレータでは Packet Tunnel の拡張は動かないので、Debug のアプリの中で同じ署名役を動かす（-nmeshLocalSigner 1）。
# 承認役は拡張と同じ SignerBridge、本人の鍵は拡張と同じ Keychain の項目（KeychainOwnerKey）。メッシュも参加もいらない。
# シミュレータの 127.0.0.1 は Mac と同じなので、Mac から bunker:// でつなぐ。
#
#   1. 使い捨ての本人の鍵を 2 つ作る。1 つ目は前の版の形（Keychain の項目は 1 つ、signer.json は sk と、もうつないだ頼む側 1 つ）で
#      置き（owner-legacy.txt）、2 つ目は owner-import.txt に置く。アプリが 1 つ目を今の形へ移し、2 つ目を取り込む
#   2. アプリが ws://127.0.0.1:4869 と wss://127.0.0.1:4870 で署名役を始め、鍵ごとの bunker:// を
#      local-bunker-<本人の公開鍵>.txt（ws://）と local-bunker-tls-<本人の公開鍵>.txt（wss://）に書く
#   3. 127.0.0.1:4870 の TLS の証明書を、アプリが作った local-ca.pem で検証する（openssl）
#   4. 1 つ目の鍵：bunker の公開鍵は前の版のまま。前の版の頼む側は、承認なしでそのまま get_public_key と署名ができる
#   5. Go の nip46 のクライアントが、1 つ目の鍵の ws:// の bunker で（証明書なし）、wss:// の bunker で（local-ca.pem を信頼して）、
#      2 つ目の鍵の ws:// の bunker で、それぞれ connect（アプリの「許可」を -nmeshSignerAutoApprove 1 で押す。決まりは
#      「自動で署名」）、get_public_key がその鍵、kind 1 と 27333 をその鍵で署名させる
#   6. 自動で署名なので、承認の画面は新しい connect の 3 回だけ（アプリのログ）
#
# 要るもの: nak（go install github.com/fiatjaf/nak@latest、鍵の公開鍵を出すだけ）、go、openssl。インターネットはいらない。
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
for P in 4869 4870; do
	if lsof -nP -iTCP:$P -sTCP:LISTEN >/dev/null 2>&1; then
		echo "127.0.0.1:$P をほかのものが使っています" >&2
		exit 1
	fi
done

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
OWNER2_SK=$(openssl rand -hex 32)
OWNER2_PUB=$(nak key public "$OWNER2_SK")
# 前の版の形：Keychain の項目 1 つ（アプリが置く）と、signer.json の sk・もうつないだ頼む側（決まりは「自動で署名」）
LEGACY_SK=$(openssl rand -hex 32)
LEGACY_PUB=$(nak key public "$LEGACY_SK")
OLDCLIENT_SK=$(openssl rand -hex 32)
OLDCLIENT_PUB=$(nak key public "$OLDCLIENT_SK")
printf '{"sk":"%s","clients":[{"client":"%s","device":"local","kind":"app","perms":["sign_event"],"added":1,"policy":"auto","count":1}],"secrets":[]}\n' \
	"$LEGACY_SK" "$OLDCLIENT_PUB" >"$STATE/signer.json"
: >"$STATE/owner-reset.txt" # シミュレータの Keychain は、アプリを消しても残る
printf '%s\n' "$OWNER_SK" >"$STATE/owner-legacy.txt"
printf '%s\n' "$OWNER2_SK" >"$STATE/owner-import.txt"
chmod 600 "$STATE/signer.json" "$STATE/owner-legacy.txt" "$STATE/owner-import.txt"

T0=$(date +%s)
xcrun simctl launch "$UDID" "$BUNDLE" -nmeshLocalSigner 1 -nmeshSignerAutoApprove 1 >/dev/null
while [ ! -s "$STATE/local-bunker.txt" ] || [ ! -s "$STATE/local-bunker-tls.txt" ]; do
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
grep -q "test: legacy owner key placed (1 key(s) after migration)" "$STATE/app.log" || { echo "失敗: 前の版の鍵の項目を移せなかった" >&2; grep -E "test:|owner" "$STATE/app.log" | hide >&2; exit 1; }
for F in "local-bunker-$OWNER_PUB.txt" "local-bunker-tls-$OWNER_PUB.txt" "local-bunker-$OWNER2_PUB.txt"; do
	[ -s "$STATE/$F" ] || { echo "失敗: 鍵ごとの bunker がない" >&2; ls "$STATE" | hide >&2; exit 1; }
done
BUNKER=$(cat "$STATE/local-bunker-$OWNER_PUB.txt")
BUNKER_TLS=$(cat "$STATE/local-bunker-tls-$OWNER_PUB.txt")
BUNKER2=$(cat "$STATE/local-bunker-$OWNER2_PUB.txt")
case "$BUNKER" in "bunker://$LEGACY_PUB?"*) ;; *) echo "失敗: 前の版の鍵の bunker の公開鍵が変わった" >&2; exit 1 ;; esac
case "$BUNKER2" in "bunker://$LEGACY_PUB?"*) echo "失敗: 2 つ目の鍵が同じ bunker の公開鍵" >&2; exit 1 ;; esac
echo "前の版の鍵を移しました（bunker の公開鍵はそのまま）。2 つ目の鍵の bunker は別の公開鍵"
case "$BUNKER" in bunker://*\?relay=ws://127.0.0.1:4869\&secret=*) ;; *) echo "失敗: bunker の形: $(echo "$BUNKER" | hide)" >&2; exit 1 ;; esac
case "$BUNKER_TLS" in bunker://*\?relay=wss://127.0.0.1:4870\&secret=*) ;; *) echo "失敗: bunker の形: $(echo "$BUNKER_TLS" | hide)" >&2; exit 1 ;; esac
echo "署名役が始まりました: $(echo "$BUNKER" | hide) と $(echo "$BUNKER_TLS" | hide)"
for P in 4869 4870; do
	lsof -nP -iTCP:$P -sTCP:LISTEN | awk 'NR>1 {print "  待ち受け: " $9}'
	lsof -nP -iTCP:$P -sTCP:LISTEN | awk 'NR>1 {print $9}' | grep -qv "^127.0.0.1:$P\$" && { echo "失敗: 127.0.0.1 以外で待っている" >&2; exit 1; }
done

# wss:// はこの iPhone だけの CA。Mac のシステムの信頼の設定は変えず、Go の nip46 のクライアントに
# アプリの状態ディレクトリの local-ca.pem だけを信頼させてつなぐ（core の TestLocalSignerExternal）。ws:// は証明書なし。
[ -s "$STATE/local-ca.pem" ] || { echo "失敗: local-ca.pem がない" >&2; exit 1; }
openssl s_client -connect 127.0.0.1:4870 -CAfile "$STATE/local-ca.pem" -verify_return_error -verify_ip 127.0.0.1 </dev/null >"$TMP/tls.txt" 2>&1 \
	|| { echo "失敗: TLS の検証: $(tail -3 "$TMP/tls.txt")" >&2; exit 1; }
echo "TLS: 127.0.0.1:4870 の証明書は、この iPhone だけの CA で検証できました"
# external <bunker> <本人の公開鍵> [頼む側の秘密鍵]
external() {
	(cd .. && NMESH_LOCAL_BUNKER=$1 NMESH_LOCAL_CA="$STATE/local-ca.pem" NMESH_LOCAL_OWNER=$2 NMESH_LOCAL_CLIENT_SK=${3:-} \
		go test ./core -run '^TestLocalSignerExternal$' -count=1 -v) >"$TMP/go.txt" 2>&1 \
		|| { echo "失敗: nip46 のクライアント:" >&2; hide <"$TMP/go.txt" | tail -15 >&2; hide <"$STATE/app.log" | tail -10 >&2; exit 1; }
	grep -q -- "--- PASS: TestLocalSignerExternal" "$TMP/go.txt" || { echo "失敗: テストが動かなかった" >&2; hide <"$TMP/go.txt" >&2; exit 1; }
}
external "$BUNKER" "$OWNER_PUB" "$OLDCLIENT_SK"
N=$(grep -c "signer: approved" "$STATE/app.log" || true)
[ "$N" = 0 ] || { echo "失敗: 前の版の頼む側で承認の画面を通った" >&2; exit 1; }
echo "前の版の頼む側：承認なしで、1 つ目の鍵で get_public_key と kind 1・27333 の署名ができました"
for B in "$BUNKER" "$BUNKER_TLS"; do
	external "$B" "$OWNER_PUB"
	echo "1 つ目の鍵：${B%%&secret=*} で、get_public_key と kind 1・27333 の署名がその鍵（決まりは「自動で署名」）" | hide
done
external "$BUNKER2" "$OWNER2_PUB"
echo "2 つ目の鍵：${BUNKER2%%&secret=*} で、get_public_key と kind 1・27333 の署名がその鍵" | hide
N=$(grep -c "signer: approved" "$STATE/app.log" || true)
[ "$N" = 3 ] || { echo "失敗: 承認の画面を $N 回通った（新しい connect の 3 回だけのはず）" >&2; grep signer "$STATE/app.log" | hide >&2; exit 1; }
echo "アプリの承認は新しい connect の 3 回だけでした"
echo "アプリのログ:"
grep -E "signer|owner" "$STATE/app.log" | cut -d' ' -f2- | hide | sed 's/^/  /'
echo "完了"
