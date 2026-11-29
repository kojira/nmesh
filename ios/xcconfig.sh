# sh から読み込む（ios/ に cd してから . ./xcconfig.sh）。Local.xcconfig（なければ Config.xcconfig）の値を返す。
#   xcconfig_value NMESH_BUNDLE_ID
# 環境変数に同じ名前があれば、そちらを優先する（例: NMESH_BUNDLE_ID=com.example.x ./sim-test.sh）。
xcconfig_value() {
	_env=$(printenv "$1" || true)
	if [ -n "$_env" ]; then printf '%s\n' "$_env"; return; fi
	for _f in Local.xcconfig Config.xcconfig; do
		[ -f "$_f" ] || continue
		_line=$(grep -E "^[[:space:]]*$1[[:space:]]*=" "$_f" | tail -1)
		if [ -n "$_line" ]; then
			printf '%s\n' "$_line" | sed -E 's/^[^=]*=[[:space:]]*//; s/[[:space:]]*(\/\/.*)?$//'
			return
		fi
	done
}
