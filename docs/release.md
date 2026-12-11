# リリースの作り方

CLI／常駐の `nmesh` を GitHub Releases に出す。ワークフローは `.github/workflows/release.yml`、ビルドは `scripts/build-release.sh`（手元でも同じものを使う）。

## 出すもの

| 対象 | アーカイブ |
|---|---|
| macOS arm64 / amd64 | `nmesh_<版>_darwin_<arch>.tar.gz`（macOS のランナーでビルド。秘密があれば署名と公証） |
| Linux amd64 / arm64 | `nmesh_<版>_linux_<arch>.tar.gz` |
| Windows amd64（試験的） | `nmesh_<版>_windows_amd64.zip`（userspace/SOCKS のみ。tun は Windows で未検証） |

- `<版>` はタグから先頭の `v` を除いたもの（`v0.1.0` → `0.1.0`）。
- 中身はバイナリ、`README.md`、`LICENSE`（リポジトリにあるときだけ）。ほかに `SHA256SUMS`。
- すべて `CGO_ENABLED=0`、`-trimpath -ldflags "-s -w -X main.version=<タグ>"`。`nmesh version` はタグそのもの（`v0.1.0`）を出す。常駐の更新（DESIGN §18.5）は手元の鍵で署名するので、リリースのバイナリもそのまま `nmesh service update` に使える。

## リリースを切る

```sh
git switch main && git pull
git tag v0.1.0
git push origin v0.1.0
gh run watch            # release ワークフローを見る
gh release view v0.1.0
```

タグを push すると、全部をビルドし、`gh release create`（自動生成のノート＋先頭にインストールの注意）で公開する。

試しにだけ動かす（公開しない）：Actions の release を `workflow_dispatch` で走らせる。成果物は run の artifact（`release-dry-run`）に入る。

手元で同じビルド：

```sh
scripts/build-release.sh v0.1.0 /tmp/nmesh-dist                 # 全部
scripts/build-release.sh v0.1.0 /tmp/nmesh-dist darwin/arm64    # 一部だけ
```

## macOS の署名と公証を後から入れる

リポジトリの Settings → Secrets and variables → Actions に、次の5つを入れる（名前はこのとおり）。5つ全部があるときだけ署名・公証し、どれか欠けていれば署名なしで出して、リリースノートに隔離を外す手順（`xattr -d com.apple.quarantine nmesh`）を書く。

| 名前 | 中身 |
|---|---|
| `MACOS_CERT_P12_BASE64` | Developer ID Application 証明書（秘密鍵ごと書き出した .p12）を base64 にしたもの。`base64 -i cert.p12 \| pbcopy` |
| `MACOS_CERT_PASSWORD` | その .p12 を書き出したときのパスワード |
| `APPLE_ID` | Apple Developer のアカウントのメールアドレス |
| `APPLE_TEAM_ID` | チーム ID（10 文字） |
| `APPLE_APP_PASSWORD` | appleid.apple.com で作った App 用パスワード |

```sh
gh secret set MACOS_CERT_P12_BASE64 < <(base64 -i cert.p12)
gh secret set MACOS_CERT_PASSWORD
gh secret set APPLE_ID
gh secret set APPLE_TEAM_ID
gh secret set APPLE_APP_PASSWORD
```

ワークフローは一時的なキーチェーンに証明書を入れ、`codesign --options runtime --timestamp` で署名し、バイナリの zip を `xcrun notarytool submit --wait` で公証に出す（`scripts/macos-sign.sh`）。公証が通らなければ失敗する。終わったらキーチェーンは消す。

素のバイナリには公証の票を staple できない（staple は .app／.pkg／.dmg だけ）。初めて動かすとき Gatekeeper がオンラインで公証を確かめる。
