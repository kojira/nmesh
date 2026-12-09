#!/bin/sh
# 配る前に版を上げる：CURRENT_PROJECT_VERSION を +1、MARKETING_VERSION を 0.<その数> にする。
set -eu
cd "$(dirname "$0")"
n=$(sed -n 's/^CURRENT_PROJECT_VERSION = //p' Config.xcconfig)
n=$((n + 1))
sed -i '' -e "s/^CURRENT_PROJECT_VERSION = .*/CURRENT_PROJECT_VERSION = $n/" -e "s/^MARKETING_VERSION = .*/MARKETING_VERSION = 0.$n/" Config.xcconfig
echo "0.$n ($n)"
