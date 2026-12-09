#!/bin/sh
# core の xcframework を作り、XcodeGen でプロジェクトを作って、ビルドする。
#   ./build-app.sh              シミュレータ用（既定、署名なし）
#   ./build-app.sh device       実機用（generic/platform=iOS。署名しないので、入れて動かすことはできない）
#   ./build-app.sh device-signed 実機用、署名する（-allowProvisioningUpdates。DEVELOPMENT_TEAM が要る）
#   CONFIGURATION=Debug ./build-app.sh   Debug（アプリの中で core を動かす画面つき。sim-test.sh が使う）
#   NMESH_SKIP_CORE=1 ./build-app.sh     xcframework を作り直さない
#   SIM_ADHOC_SIGN=1 ./build-app.sh      シミュレータ用を ad-hoc で署名する（entitlements が効く：Keychain、App Group。
#                                        sim-local-signer-test.sh が使う。状態ディレクトリは App Group のコンテナになる）
# ID とチームは Config.xcconfig（既定）と Local.xcconfig（自分の値、git に入れない）から。
# 環境変数 NMESH_BUNDLE_ID・DEVELOPMENT_TEAM でも上書きできる。
# 出力: ios/DerivedData/Build/Products/（git には入れない）
set -eu
cd "$(dirname "$0")"
. ./xcconfig.sh
: "${DEVELOPER_DIR:=$(xcode-select -p)}"
export DEVELOPER_DIR
dest='generic/platform=iOS Simulator'
sign='CODE_SIGNING_ALLOWED=NO'
case "${1:-}" in
"") if [ -n "${SIM_ADHOC_SIGN:-}" ]; then sign='CODE_SIGN_IDENTITY=-'; fi ;;
device) dest='generic/platform=iOS' ;;
device-signed)
	dest='generic/platform=iOS'
	team=$(xcconfig_value DEVELOPMENT_TEAM)
	[ -n "$team" ] || { echo "DEVELOPMENT_TEAM が空です。Local.xcconfig.example を Local.xcconfig にコピーして、チーム ID を書いてください" >&2; exit 1; }
	sign="DEVELOPMENT_TEAM=$team"
	;;
*) echo "使い方: $0 [device|device-signed]" >&2; exit 2 ;;
esac
bundle=$(xcconfig_value NMESH_BUNDLE_ID)
[ -n "$bundle" ] || { echo "NMESH_BUNDLE_ID がありません（Config.xcconfig）" >&2; exit 1; }
: "${CONFIGURATION:=Release}"
[ -n "${NMESH_SKIP_CORE:-}" ] && [ -d build/NmeshCore.xcframework ] || ./build-core.sh
command -v xcodegen >/dev/null || { echo "xcodegen がありません: brew install xcodegen" >&2; exit 1; }
xcodegen generate --quiet
set -- -project NMesh.xcodeproj -scheme NMesh -configuration "$CONFIGURATION" \
  -destination "$dest" -derivedDataPath DerivedData NMESH_BUNDLE_ID="$bundle" "$sign"
case "$sign" in DEVELOPMENT_TEAM=*) set -- "$@" -allowProvisioningUpdates ;; esac
case "$sign" in CODE_SIGN_IDENTITY=-) set -- "$@" CODE_SIGN_STYLE=Manual DEVELOPMENT_TEAM= ;; esac
xcodebuild "$@" build | grep -E "error:|warning:|BUILD" || true
test -n "$(find DerivedData/Build/Products -path "*$CONFIGURATION-iphone*/NMesh.app/PlugIns/PacketTunnel.appex/PacketTunnel" -newer project.yml)"
