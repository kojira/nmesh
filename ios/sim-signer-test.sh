#!/bin/sh
# iOS シミュレータで、NIP-46 の署名役（DESIGN.md §19.5 の 9）を端から端まで確かめる。
#
#   DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer ios/sim-signer-test.sh [シミュレータの名前か UDID]
#
# シミュレータでは Packet Tunnel の拡張は動かない（§16）。そこで Debug のアプリ内の実行（DebugRun.swift）で、
# core と署名役をアプリのプロセスの中で動かす。承認役は拡張と同じ SignerBridge（App Group の待ちのファイル、
# Darwin の通知、120 秒）、アプリの側も同じ SignerModel（承認 → Face ID → 本人の鍵の操作 → 答えを書く）。
# 違うのは「承認」のボタンを -nmeshSignerAutoApprove 1 で自動で押すことだけ。Face ID はシミュレータの登録と一致の合図。
#
# やること:
#   1. アプリを ad-hoc で署名して作る（SIM_ADHOC_SIGN=1。Keychain と App Group の entitlements が効く）
#   2. シミュレータの Face ID を登録する（notifyutil の enrollmentChanged）
#   3. Mac 側のテスト用メッシュ（userspace、CA つき）にアプリの端末を足し、招待とサーバー証明書を App Group へ置く
#   4. 試験の中で作った使い捨ての本人の鍵（hex）を owner-import.txt に置く。アプリが Face ID つきの Keychain に取り込む
#   5. アプリが join → Start → 署名役を始め、bunker:// を書く（-nmeshSignerBunker nmesh）
#   6. Mac の nmesh owner connect（connect の承認）→ owner adopt（kind 21780 の sign_event、承認 → Face ID の一致 → 署名）
#   7. adopt が署名を確かめ（signAdminSet）、名簿の owner が使い捨ての鍵の公開鍵になっていること
# 実際のリレー（config の既定）と STUN を使うので、インターネットにつながっている必要がある。
#
# 環境変数: NMESH_BUNDLE_ID、NMESH_SKIP_BUILD=1、WAIT=秒（既定 90）、KEEP=1（sim-test.sh と同じ）
#           NO_FACEID_MATCH=1  Face ID の一致を送らない（承認が 120 秒で時間切れになり、adopt が失敗することを確かめる）
set -eu
cd "$(dirname "$0")"
IOS=$(pwd)
ROOT=$(cd .. && pwd)
: "${DEVELOPER_DIR:=$(xcode-select -p)}"
export DEVELOPER_DIR
SIM=${1:-iPhone 17 Pro}
. ./xcconfig.sh
BUNDLE=$(xcconfig_value NMESH_BUNDLE_ID)
MAC_PORT=41950
APP_PORT=41960
WAIT=${WAIT:-90}

TMP=$(mktemp -d "${TMPDIR:-/tmp}/nmesh-sim-signer.XXXXXX")
MACPID=
BOOTED_HERE=
UDID=
MATCHPID=
cleanup() {
	[ -n "$MATCHPID" ] && kill "$MATCHPID" 2>/dev/null || true
	[ -n "${KEEP:-}" ] && { echo "KEEP=1: $TMP を残しました"; return; }
	[ -n "$UDID" ] && xcrun simctl terminate "$UDID" "$BUNDLE" 2>/dev/null || true
	[ -n "$MACPID" ] && kill "$MACPID" 2>/dev/null && wait "$MACPID" 2>/dev/null || true
	[ -n "$BOOTED_HERE" ] && xcrun simctl shutdown "$UDID" 2>/dev/null || true
	rm -rf "$TMP"
}
trap cleanup EXIT INT TERM
hide() { sed -E 's/npub1[a-z0-9]+/npub1…/g; s/nsec1[a-z0-9]+/nsec1…/g; s/[0-9a-f]{64}/<hex>/g'; }

# ---- シミュレータ ----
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
# Face ID を登録する（Simulator の Features › Face ID › Enrolled と同じ合図）
xcrun simctl spawn "$UDID" notifyutil -s com.apple.BiometricKit.enrollmentChanged 1
xcrun simctl spawn "$UDID" notifyutil -p com.apple.BiometricKit.enrollmentChanged

# ---- アプリ ----
if [ -z "${NMESH_SKIP_BUILD:-}" ]; then
	SIM_ADHOC_SIGN=1 CONFIGURATION=Debug ./build-app.sh
fi
APP="$IOS/DerivedData/Build/Products/Debug-iphonesimulator/NMesh.app"
xcrun simctl terminate "$UDID" "$BUNDLE" 2>/dev/null || true
xcrun simctl uninstall "$UDID" "$BUNDLE" 2>/dev/null || true
xcrun simctl install "$UDID" "$APP"
GROUP=$(xcrun simctl get_app_container "$UDID" "$BUNDLE" "group.$BUNDLE" 2>/dev/null || true)
[ -n "$GROUP" ] || { echo "App Group のコンテナがありません（ad-hoc の署名で entitlements が入っていない）" >&2; exit 1; }
STATE="$GROUP/Library/Application Support/nmesh"

xcrun simctl launch "$UDID" "$BUNDLE" -nmeshAuto 1 >/dev/null
for _ in $(seq 20); do [ -s "$STATE/npub.txt" ] && break; sleep 0.5; done
NPUB=$(cat "$STATE/npub.txt")
xcrun simctl terminate "$UDID" "$BUNDLE"
echo "アプリの端末の鍵を作りました"

# ---- Mac 側のテスト用メッシュ（CA つき）----
go build -C "$ROOT" -o "$TMP/nmesh" .
MAC="$TMP/mac"
N() { "$TMP/nmesh" --dir "$MAC" "$@"; }
N init >/dev/null
N admin create macnode >/dev/null
N ca init >/dev/null
python3 - "$MAC/config.json" "$MAC_PORT" <<'EOF'
import json, sys
p, port = sys.argv[1], int(sys.argv[2])
c = json.load(open(p))
c.update(listen_port=port, mode="userspace", socks="127.0.0.1:%d" % (port + 1), dns="")
json.dump(c, open(p, "w"), indent=2)
EOF
N admin add "$NPUB" sim1 | grep -o 'nmesh-invite:[A-Za-z0-9_-]*' >"$STATE/invite.txt"
N admin cert sim1 --out "$TMP/sim1-cert" >/dev/null
cp "$TMP/sim1-cert/tls-key.pem" "$TMP/sim1-cert/tls-cert.pem" "$STATE/"
chmod 600 "$STATE/tls-key.pem"
# 関数（N）を & で動かすと $! がサブシェルになり、止めるときに nmesh が残るので、直接起動する
"$TMP/nmesh" --dir "$MAC" up >"$TMP/mac.log" 2>&1 &
MACPID=$!

# ---- 使い捨ての本人の鍵（この試験の中だけ）----
OWNER_SK=$(openssl rand -hex 32)
printf '%s\n' "$OWNER_SK" >"$STATE/owner-import.txt"
chmod 600 "$STATE/owner-import.txt"

# ---- アプリ：本人の鍵を取り込み → join → Start → 署名役 → bunker ----
T0=$(date +%s)
xcrun simctl launch "$UDID" "$BUNDLE" -nmeshAuto 1 -nmeshPort "$APP_PORT" \
	-nmeshSignerBunker nmesh -nmeshSignerAutoApprove 1 >/dev/null
while [ ! -s "$STATE/bunker.txt" ]; do
	if [ $(($(date +%s) - T0)) -ge "$WAIT" ]; then
		echo "失敗: 署名役が始まりませんでした" >&2
		cat "$STATE/owner-import.result" 2>/dev/null >&2 || true
		hide <"$STATE/debug.log" | tail -20 >&2 || true
		exit 1
	fi
	sleep 1
done
OWNER_NPUB=$(sed -n 's/^ok //p' "$STATE/owner-import.result")
[ -n "$OWNER_NPUB" ] || { echo "失敗: 本人の鍵の取り込み: $(cat "$STATE/owner-import.result")" >&2; exit 1; }
echo "本人の鍵を取り込みました（Face ID つきの Keychain）"
[ ! -e "$STATE/owner-import.txt" ] || { echo "失敗: owner-import.txt が消えていない" >&2; exit 1; }
BUNKER=$(cat "$STATE/bunker.txt")
case "$BUNKER" in bunker://*relay=wss%3A%2F%2Fsim1.*%2Fnip46*) ;; *) echo "失敗: bunker の形: $(echo "$BUNKER" | hide)" >&2; exit 1 ;; esac
echo "署名役が始まりました（起動から $(($(date +%s) - T0)) 秒）"

# Face ID の一致の合図を送り続ける（承認のたびに Face ID が出る。出ていなければ何も起きない）
if [ -z "${NO_FACEID_MATCH:-}" ]; then
	(while :; do xcrun simctl spawn "$UDID" notifyutil -p com.apple.BiometricKit_Sim.pearl.match >/dev/null 2>&1; sleep 1; done) &
	MATCHPID=$!
fi

# ---- Mac：NIP-46 で connect → adopt（sign_event 21780 → 承認 → Face ID → 署名 → 確かめる）----
ok=
for _ in 1 2 3 4 5 6; do
	# WireGuard のハンドシェイクを待つ（最初は届かないことがある）。secret は 1 回限りなので、そのたびにアプリに出し直させる
	if N owner connect "$BUNKER" >"$TMP/connect.out" 2>&1; then ok=1; break; fi
	hide <"$TMP/connect.out" | tail -1
	sleep 3
	rm -f "$STATE/bunker.txt"
	xcrun simctl terminate "$UDID" "$BUNDLE"
	xcrun simctl launch "$UDID" "$BUNDLE" -nmeshAuto 1 -nmeshPort "$APP_PORT" -nmeshSignerBunker nmesh -nmeshSignerAutoApprove 1 >/dev/null
	for _ in $(seq 60); do [ -s "$STATE/bunker.txt" ] && break; sleep 1; done
	BUNKER=$(cat "$STATE/bunker.txt")
done
[ -n "$ok" ] || { echo "失敗: owner connect" >&2; hide <"$STATE/debug.log" | tail -30 >&2; exit 1; }
echo "owner connect: $(hide <"$TMP/connect.out" | tail -1)"

T1=$(date +%s)
if ! N owner adopt --yes >"$TMP/adopt.out" 2>&1; then
	echo "adopt: 失敗（$(($(date +%s) - T1)) 秒）: $(hide <"$TMP/adopt.out" | tail -2)"
	[ -n "${NO_FACEID_MATCH:-}" ] && { echo "NO_FACEID_MATCH=1: 期待どおり、Face ID なしでは署名されませんでした"; exit 0; }
	hide <"$STATE/debug.log" | tail -30 >&2
	hide <"$STATE/app.log" | tail -10 >&2
	exit 1
fi
[ -z "${NO_FACEID_MATCH:-}" ] || { echo "失敗: Face ID なしで署名された" >&2; exit 1; }
echo "owner adopt: 成功（承認・Face ID・署名で $(($(date +%s) - T1)) 秒）"
# 名簿の owner（hex）が、アプリに取り込んだ鍵の npub と同じか（bech32 で npub にして比べる）
python3 - "$MAC/admin-roster.json" "$OWNER_NPUB" <<'EOF'
import json, sys
CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
def polymod(values):
    gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (b >> i) & 1 else 0
    return chk
def npub(hexkey):
    data, acc, bits = [], 0, 0
    for b in bytes.fromhex(hexkey):
        acc = acc << 8 | b
        bits += 8
        while bits >= 5:
            bits -= 5
            data.append(acc >> bits & 31)
    if bits:
        data.append(acc << (5 - bits) & 31)
    hrp = "npub"
    exp = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    pm = polymod(exp + data + [0] * 6) ^ 1
    return hrp + "1" + "".join(CHARSET[d] for d in data + [pm >> 5 * (5 - i) & 31 for i in range(6)])
r = json.load(open(sys.argv[1]))
owner, ev = r.get("owner"), r.get("admin_set") or {}
assert owner and ev.get("pubkey") == owner and ev.get("kind") == 21780 and ev.get("sig"), "名簿に owner と admin_set がない"
assert npub(owner) == sys.argv[2], "名簿の owner が、アプリに取り込んだ使い捨ての鍵ではない"
print("名簿 v%d: owner（アプリに取り込んだ使い捨ての鍵）と admin_set（kind 21780、epoch %d、本人の署名）が入った"
      % (r["version"], json.loads(ev["content"])["epoch"]))
EOF
grep -q "$OWNER_NPUB" "$TMP/connect.out" || { echo "失敗: get_public_key が、取り込んだ鍵と違う" >&2; exit 1; }
echo "アプリのログ:"
grep -E "signer|owner" "$STATE/app.log" | cut -d' ' -f2- | hide | sed 's/^/  /'
echo "完了"
