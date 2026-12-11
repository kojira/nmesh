#!/usr/bin/env bash
# Build release archives for nmesh (used by .github/workflows/release.yml and for local dry runs).
#
#   scripts/build-release.sh <version> <outdir> [os/arch ...]
#
# <version> is the tag (e.g. v0.1.0); it goes into main.version unchanged, so `nmesh version`
# prints it. Archive names drop the leading "v": nmesh_0.1.0_darwin_arm64.tar.gz.
# Without os/arch arguments every release target is built.
# NMESH_MACOS_SIGN=1 signs and notarizes darwin binaries with scripts/macos-sign.sh before archiving.
set -euo pipefail

if [ $# -lt 2 ]; then
  echo "usage: $0 <version> <outdir> [os/arch ...]" >&2
  exit 2
fi
version=$1
outdir=$2
shift 2
targets=("$@")
if [ ${#targets[@]} -eq 0 ]; then
  targets=(darwin/arm64 darwin/amd64 linux/amd64 linux/arm64 windows/amd64)
fi

root=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$outdir"
outdir=$(cd "$outdir" && pwd)
ver=${version#v}

extras=("$root/README.md")
if [ -f "$root/LICENSE" ]; then
  extras+=("$root/LICENSE")
fi

for t in "${targets[@]}"; do
  goos=${t%/*}
  goarch=${t#*/}
  name=nmesh_${ver}_${goos}_${goarch}
  stage=$outdir/stage/$name
  rm -rf "$stage"
  mkdir -p "$stage"
  bin=nmesh
  if [ "$goos" = windows ]; then
    bin=nmesh.exe
  fi
  echo "build $t"
  (cd "$root" && CGO_ENABLED=0 GOOS=$goos GOARCH=$goarch \
    go build -trimpath -ldflags "-s -w -X main.version=$version" -o "$stage/$bin" .)
  if [ "$goos" = darwin ] && [ "${NMESH_MACOS_SIGN:-}" = 1 ]; then
    "$root/scripts/macos-sign.sh" "$stage/$bin"
  fi
  cp "${extras[@]}" "$stage/"
  if [ "$goos" = windows ]; then
    rm -f "$outdir/$name.zip"
    (cd "$stage" && zip -q -X "$outdir/$name.zip" *)
  else
    (cd "$stage" && tar czf "$outdir/$name.tar.gz" *)
  fi
done
rm -rf "$outdir/stage"

(cd "$outdir" && rm -f SHA256SUMS && shasum -a 256 nmesh_* > SHA256SUMS)
echo "wrote $outdir"
