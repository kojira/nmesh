#!/bin/sh
# Go の core を iOS 用の xcframework（ios-arm64 と ios-arm64-simulator）にする。
# 出力: ios/build/NmeshCore.xcframework（git には入れない）
#
# 必要なもの: Go、Xcode、gomobile と gobind（go install golang.org/x/mobile/cmd/gomobile@latest など）。
# Xcode の場所は DEVELOPER_DIR で選ぶ（xcode-select は変えない）。
set -eu
cd "$(dirname "$0")/.."
ROOT=$(pwd)
OUT="$ROOT/ios/build/NmeshCore.xcframework"
: "${DEVELOPER_DIR:=$(xcode-select -p)}"
export DEVELOPER_DIR
PATH="$(go env GOPATH)/bin:$PATH"
export PATH
command -v gomobile >/dev/null || { echo "gomobile がありません: go install golang.org/x/mobile/cmd/gomobile@latest golang.org/x/mobile/cmd/gobind@latest" >&2; exit 1; }
mkdir -p "$ROOT/ios/build"
rm -rf "$OUT"
cd "$ROOT/mobile"
# -ldflags=-w: DWARF を入れない（大きさを抑える）
gomobile bind -target ios/arm64,iossimulator/arm64 -iosversion 15.0 -ldflags=-w -o "$OUT" .
du -sh "$OUT" "$OUT"/*/
