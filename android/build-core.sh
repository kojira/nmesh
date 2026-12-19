#!/bin/sh
# Go の core（mobile パッケージ）を Android 用の .aar にする（DESIGN §27）。
# 出力: android/app/libs/nmesh-core.aar（git には入れない）
#
# 必要なもの: Go、Android SDK と NDK、gomobile と gobind（go install golang.org/x/mobile/cmd/gomobile@latest など）。
# SDK は ANDROID_HOME（なければ ~/Library/Android/sdk）、NDK は ANDROID_NDK_HOME（なければ SDK の ndk/ の一番新しいもの）。
# ABI は既定で arm64 と x86_64（実機とエミュレータ）。NMESH_ANDROID_TARGET で変えられる（例: android/arm64）。
set -eu
cd "$(dirname "$0")/.."
ROOT=$(pwd)
OUT="$ROOT/android/app/libs/nmesh-core.aar"
: "${ANDROID_HOME:=$HOME/Library/Android/sdk}"
export ANDROID_HOME
if [ -z "${ANDROID_NDK_HOME:-}" ]; then
  ANDROID_NDK_HOME=$(ls -d "$ANDROID_HOME"/ndk/* 2>/dev/null | sort -V | tail -1)
fi
[ -d "${ANDROID_NDK_HOME:-}" ] || { echo "NDK がありません（ANDROID_NDK_HOME）" >&2; exit 1; }
export ANDROID_NDK_HOME
PATH="$(go env GOPATH)/bin:$PATH"
export PATH
command -v gomobile >/dev/null || { echo "gomobile がありません: go install golang.org/x/mobile/cmd/gomobile@latest golang.org/x/mobile/cmd/gobind@latest" >&2; exit 1; }
TARGET=${NMESH_ANDROID_TARGET:-android/arm64,android/amd64}
mkdir -p "$(dirname "$OUT")"
rm -f "$OUT" "${OUT%.aar}-sources.jar"
cd "$ROOT/mobile"
# Java のパッケージは app.nmesh.core（クラスは app.nmesh.core.nmesh.Nmesh）。-ldflags=-w: DWARF を入れない
gomobile bind -target "$TARGET" -androidapi 26 -javapkg app.nmesh.core -ldflags=-w -o "$OUT" .
rm -f "${OUT%.aar}-sources.jar"
du -sh "$OUT"
