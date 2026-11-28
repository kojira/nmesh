#!/bin/sh
# core の xcframework を作り、XcodeGen でプロジェクトを作って、署名なしでビルドする。
#   ./build-app.sh              シミュレータ用（既定）
#   ./build-app.sh device       実機用（generic/platform=iOS。署名しないので、入れて動かすことはできない）
#   CONFIGURATION=Debug ./build-app.sh   Debug（アプリの中で core を動かす画面つき。sim-test.sh が使う）
#   NMESH_SKIP_CORE=1 ./build-app.sh     xcframework を作り直さない
# 出力: ios/DerivedData/Build/Products/（git には入れない）
set -eu
cd "$(dirname "$0")"
: "${DEVELOPER_DIR:=$(xcode-select -p)}"
export DEVELOPER_DIR
dest='generic/platform=iOS Simulator'
[ "${1:-}" = device ] && dest='generic/platform=iOS'
: "${CONFIGURATION:=Release}"
[ -n "${NMESH_SKIP_CORE:-}" ] && [ -d build/NmeshCore.xcframework ] || ./build-core.sh
command -v xcodegen >/dev/null || { echo "xcodegen がありません: brew install xcodegen" >&2; exit 1; }
xcodegen generate --quiet
xcodebuild -project NMesh.xcodeproj -scheme NMesh -configuration "$CONFIGURATION" \
  -destination "$dest" -derivedDataPath DerivedData \
  CODE_SIGNING_ALLOWED=NO build | grep -E "error:|warning:|BUILD" || true
test -n "$(find DerivedData/Build/Products -path "*$CONFIGURATION-iphone*/NMesh.app/PlugIns/PacketTunnel.appex/PacketTunnel" -newer project.yml)"
