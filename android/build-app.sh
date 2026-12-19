#!/bin/sh
# Android アプリ（デバッグ版の APK）をビルドする（DESIGN §27）。先に android/build-core.sh で core の .aar を作る。
# JAVA_HOME がなければ、Android Studio に入っている JDK を使う。ANDROID_HOME がなければ android/local.properties を書く。
set -eu
cd "$(dirname "$0")"
if [ ! -f app/libs/nmesh-core.aar ]; then
	echo "app/libs/nmesh-core.aar がありません。先に android/build-core.sh を実行してください" >&2
	exit 1
fi
if [ -z "${JAVA_HOME:-}" ] && [ -d "/Applications/Android Studio.app/Contents/jbr/Contents/Home" ]; then
	export JAVA_HOME="/Applications/Android Studio.app/Contents/jbr/Contents/Home"
fi
if [ ! -f local.properties ]; then
	sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}}"
	echo "sdk.dir=$sdk" > local.properties
fi
./gradlew assembleDebug "$@"
ls -lh app/build/outputs/apk/debug/app-debug.apk
