#!/bin/sh
# core の xcframework を作り、XcodeGen でプロジェクトを作って、署名なしでビルドする。
#   ./build-app.sh              シミュレータ用（既定）
#   ./build-app.sh device       実機用（generic/platform=iOS。署名しないので、入れて動かすことはできない）
# 出力: ios/DerivedData/Build/Products/（git には入れない）
set -eu
cd "$(dirname "$0")"
: "${DEVELOPER_DIR:=$(xcode-select -p)}"
export DEVELOPER_DIR
dest='generic/platform=iOS Simulator'
[ "${1:-}" = device ] && dest='generic/platform=iOS'
./build-core.sh
command -v xcodegen >/dev/null || { echo "xcodegen がありません: brew install xcodegen" >&2; exit 1; }
xcodegen generate --quiet
xcodebuild -project NMesh.xcodeproj -scheme NMesh -configuration Release \
  -destination "$dest" -derivedDataPath DerivedData \
  CODE_SIGNING_ALLOWED=NO build | grep -E "error:|warning:|BUILD" || true
test -n "$(find DerivedData/Build/Products -path '*Release-iphone*/NMesh.app/PlugIns/PacketTunnel.appex/PacketTunnel' -newer project.yml)"
