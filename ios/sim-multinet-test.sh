#!/bin/sh
# iOS シミュレータで、アプリの中で動かした core が、2つのネットワークに同時に入れるかを確かめる（DESIGN §21.10 の 3.）。
# Packet Tunnel は使わない（Debug のアプリ内の実行。振り分け役と、ネットワークごとの Mesh は拡張と同じ）。
#
#   DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer ios/sim-multinet-test.sh [シミュレータの名前か UDID]
#
# やること:
#   1. Debug のアプリを作って入れ、鍵を作らせる（-nmeshAuto 1）
#   2. Mac に2つのテスト用ネットワーク A（alpha）と B（bravo）を作る（それぞれ別の状態ディレクトリと nmesh のプロセス、
#      userspace、範囲は乱数の /16、ドメイン a.test と b.test）
#   3. A に参加して起動。動いたまま、新しい参加の前の鍵（ctl-new-id）を B に足してもらい、止めずに B に参加する（ctl-join.txt）
#   4. alpha と bravo の両方へ ping が返る。それぞれの送り元は、そのネットワークでの自分の IP
#   5. A をオフにする（ctl-off.txt）。B の ping は続き、A は動いていない
#   6. ネットワークごとの端末の鍵が違うこと
# 最後に、アプリと Mac の nmesh を止め、一時ディレクトリを消す。
#
# 環境変数: NMESH_SKIP_BUILD=1（アプリを作り直さない）、WAIT=秒（既定 90）、KEEP=1（止めない・消さない）
# 実際のリレーと STUN を使うので、インターネットにつながっている必要がある。
set -eu
cd "$(dirname "$0")"
IOS=$(pwd)
ROOT=$(cd .. && pwd)
: "${DEVELOPER_DIR:=$(xcode-select -p)}"
export DEVELOPER_DIR
SIM=${1:-iPhone 17 Pro}
. ./xcconfig.sh
BUNDLE=$(xcconfig_value NMESH_BUNDLE_ID)
A_PORT=41970
B_PORT=41975
APP_PORT=41980 # アプリは 41980、41981（ネットワークごと）
WAIT=${WAIT:-90}

TMP=$(mktemp -d "${TMPDIR:-/tmp}/nmesh-simmn.XXXXXX")
APID=
BPID=
BOOTED_HERE=
UDID=
cleanup() {
	[ -n "${KEEP:-}" ] && { echo "KEEP=1: $TMP を残しました"; return; }
	[ -n "$UDID" ] && xcrun simctl terminate "$UDID" "$BUNDLE" 2>/dev/null || true
	for p in $APID $BPID; do kill "$p" 2>/dev/null && wait "$p" 2>/dev/null || true; done
	[ -n "$BOOTED_HERE" ] && xcrun simctl shutdown "$UDID" 2>/dev/null || true
	rm -rf "$TMP"
}
trap cleanup EXIT INT TERM
fail() {
	echo "失敗: $1" >&2
	[ -f "$STATE/debug-status.json" ] && python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(json.dumps(d.get("ping"),ensure_ascii=False)); [print(n.get("name"), n.get("running"), n.get("enabled"), (n.get("me") or {}).get("ip"), [(p["name"], p["state_code"]) for p in n.get("peers") or []]) for n in (d.get("core") or {}).get("networks") or []]' "$STATE/debug-status.json" >&2
	sed 's/npub1[a-z0-9]*/npub1…/; s/nmesh-invite:[A-Za-z0-9_-]*/nmesh-invite:…/' "$STATE/debug.log" 2>/dev/null | tail -30 >&2 || true
	exit 1
}

# ---- シミュレータとアプリ ----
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
if [ -z "${NMESH_SKIP_BUILD:-}" ]; then
	CONFIGURATION=Debug ./build-app.sh
fi
APP="$IOS/DerivedData/Build/Products/Debug-iphonesimulator/NMesh.app"
xcrun simctl terminate "$UDID" "$BUNDLE" 2>/dev/null || true
xcrun simctl uninstall "$UDID" "$BUNDLE" 2>/dev/null || true
xcrun simctl install "$UDID" "$APP"
DATA=$(xcrun simctl get_app_container "$UDID" "$BUNDLE" data)
STATE="$DATA/Library/Application Support/nmesh"
xcrun simctl launch "$UDID" "$BUNDLE" -nmeshAuto 1 >/dev/null
for _ in $(seq 20); do [ -s "$STATE/npub.txt" ] && break; sleep 0.5; done
NPUB_A=$(cat "$STATE/npub.txt")
xcrun simctl terminate "$UDID" "$BUNDLE"

# ---- Mac の2つのネットワーク ----
go build -C "$ROOT" -o "$TMP/nmesh" .
mknet() { # mknet <dir> <端末名> <ネットワーク名> <ドメイン> <ポート>
	"$TMP/nmesh" --dir "$1" init >/dev/null
	"$TMP/nmesh" --dir "$1" admin create "$2" --name "$3" --domain "$4" >/dev/null
	python3 - "$1" "$5" <<'EOF'
import json, os, sys
top, port = sys.argv[1], int(sys.argv[2])
net = os.listdir(top + "/networks")[0]
def upd(p, **kw):
    c = json.load(open(p)); c.update(kw); json.dump(c, open(p, "w"), indent=2)
upd(top + "/config.json", mode="userspace", socks="127.0.0.1:%d" % (port + 1), dns="")
upd(top + "/networks/" + net + "/config.json", listen_port=port)
EOF
}
memberip() { # memberip <dir> <端末名>
	python3 -c 'import json,os,sys; t=sys.argv[1]; n=os.listdir(t+"/networks")[0]; print([m["ip"] for m in json.load(open(t+"/networks/"+n+"/admin-roster.json"))["members"] if m["name"]==sys.argv[2]][0])' "$1" "$2"
}
mknet "$TMP/a" alpha alpha a.test "$A_PORT"
mknet "$TMP/b" bravo bravo b.test "$B_PORT"
NMESH_DEBUG_MEM=1 "$TMP/nmesh" --dir "$TMP/a" up >"$TMP/a.log" 2>&1 &
APID=$!
NMESH_DEBUG_MEM=1 "$TMP/nmesh" --dir "$TMP/b" up >"$TMP/b.log" 2>&1 &
BPID=$!
IP_A=$(memberip "$TMP/a" alpha)
IP_B=$(memberip "$TMP/b" bravo)
echo "Mac: alpha $IP_A（a.test、UDP $A_PORT）、bravo $IP_B（b.test、UDP $B_PORT）"
"$TMP/nmesh" --dir "$TMP/a" admin add "$NPUB_A" sim-a | grep -o 'nmesh-invite:[A-Za-z0-9_-]*' >"$STATE/invite.txt"

# ---- A に参加して起動、動いたまま B に参加 ----
T0=$(date +%s)
xcrun simctl launch "$UDID" "$BUNDLE" -nmeshAuto 1 -nmeshPort "$APP_PORT" -nmeshPing "$IP_A,$IP_B" >/dev/null
check() { # check <式>：debug-status.json について python の式が真か
	python3 - "$STATE/debug-status.json" "$IP_A" "$IP_B" "$1" <<'EOF' 2>/dev/null
import json, sys
d = json.load(open(sys.argv[1]))
ip_a, ip_b = sys.argv[2], sys.argv[3]
nets = {n.get("name"): n for n in (d.get("core") or {}).get("networks") or []}
rx = d["ping"].get("received_from") or {}
sys.exit(0 if eval(sys.argv[4]) else 1)
EOF
}
waitfor() { # waitfor <式> <説明>
	while ! check "$1"; do
		[ $(($(date +%s) - T0)) -ge "$WAIT" ] && fail "${WAIT}秒以内に $2"
		sleep 1
	done
	echo "OK: $2（$(($(date +%s) - T0)) 秒）"
}
waitfor 'rx.get(ip_a, 0) > 0' "A（alpha）から ping が返る"
rm -f "$STATE/npub-new.txt"
touch "$STATE/ctl-new-id"
for _ in $(seq 20); do [ -s "$STATE/npub-new.txt" ] && break; sleep 0.5; done
NPUB_B=$(cat "$STATE/npub-new.txt")
[ "$NPUB_A" != "$NPUB_B" ] || fail "B に出した ID が A と同じ"
"$TMP/nmesh" --dir "$TMP/b" admin add "$NPUB_B" sim-b | grep -o 'nmesh-invite:[A-Za-z0-9_-]*' >"$STATE/ctl-join.txt.tmp"
mv "$STATE/ctl-join.txt.tmp" "$STATE/ctl-join.txt"
T0=$(date +%s)
waitfor 'rx.get(ip_b, 0) > 0 and len(nets) == 2' "止めずに B（bravo）に参加して ping が返る"
A_BEFORE=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["ping"]["received_from"].get(sys.argv[2],0))' "$STATE/debug-status.json" "$IP_A")
sleep 4
check "rx.get(ip_a, 0) > $A_BEFORE" || fail "B に参加したあと、A の ping が止まった"
echo "OK: B に参加しても A の ping は続く"
python3 - "$STATE/debug-status.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
for n in d["core"]["networks"]:
    me = n.get("me") or {}
    print("  [%s] 自分 %s %s  %s  UDP %s  相手 %s" % (n.get("name"), me.get("name"), me.get("ip"), n.get("cidr"), n.get("listen_port"),
          ", ".join("%s %s" % (p["name"], p["state_code"]) for p in n.get("peers") or [])))
pg = d["ping"]
print("  ping 返り %s / 送り %s" % (pg.get("received_from"), pg.get("sent_to")))
print("  メモリ（シミュレータでの見積もり）: footprint %.1fMB  goroutines %s" % (d["footprint_bytes"] / 1048576, (d["core"].get("mem") or {}).get("goroutines")))
EOF

# ---- 端末の鍵はネットワークごと ----
KA=$(python3 -c 'import json,os,sys; t=sys.argv[1]; print(json.load(open(t+"/networks/"+sorted(os.listdir(t+"/networks"))[0]+"/admin-roster.json"))["members"][-1]["pubkey"])' "$TMP/a")
KB=$(python3 -c 'import json,os,sys; t=sys.argv[1]; print(json.load(open(t+"/networks/"+sorted(os.listdir(t+"/networks"))[0]+"/admin-roster.json"))["members"][-1]["pubkey"])' "$TMP/b")
[ "$KA" != "$KB" ] || fail "A と B で端末の鍵が同じ"
echo "OK: A と B で、この端末の鍵が違う"

# ---- A をオフ：B は続く ----
A_ID=$(python3 -c 'import json,sys; print([n["network"] for n in json.load(open(sys.argv[1]))["core"]["networks"] if n.get("name")=="alpha"][0])' "$STATE/debug-status.json")
echo "$A_ID" >"$STATE/ctl-off.txt"
T0=$(date +%s)
waitfor 'nets["alpha"].get("enabled") is False and not nets["alpha"].get("running")' "A をオフにする（止めずに）"
B_BEFORE=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["ping"]["received_from"].get(sys.argv[2],0))' "$STATE/debug-status.json" "$IP_B")
A_OFF=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["ping"]["received_from"].get(sys.argv[2],0))' "$STATE/debug-status.json" "$IP_A")
sleep 5
check "rx.get(ip_b, 0) > $B_BEFORE" || fail "A をオフにしたら、B の ping が止まった"
check "rx.get(ip_a, 0) <= $A_OFF + 1" || fail "A をオフにしても、A から ping が返る"
echo "OK: A をオフにしても B の ping は続き、A へは届かない"
grep -qE 'packet with the wrong source|送り元の違うパケット' "$STATE/debug.log" && fail "送り元の違うパケットがあった（アプリの ping は宛先のネットワークの IP から送る）"
echo "完了"
