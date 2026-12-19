# nmesh

[English](README.md) | 日本語

Nostr で見つけ合い、WireGuard で直接つながるメッシュ VPN（試作）。

- 中央サーバーなし。名簿（管理者署名）と接続情報は、エフェメラルの Nostr イベントで、二重に暗号化して受け渡す。
  - 外側の鍵は1分ごとに一方向に進め、内側は使い捨ての鍵どうしで暗号化する。鍵が漏れても、過去のやりとりは読めない。
  - 普段は購読しているだけで、何も送らない。起動したとき、ネットワークが変わったとき、つながらなくなったときだけ問い合わせる。
- データは WireGuard（wireguard-go）で端末どうし直接。STUN とホールパンチで NAT を越える。中継サーバーはない（管理者が選んだメンバーの端末に中継させることはできる、§23）。
- `nmesh up` の既定は root 不要のユーザー空間モード（SOCKS5、ポート公開、手元のポートからの転送）。`--mode tun` で OS のインターフェースを作る（root が必要）。
- Mac では root の常駐（LaunchDaemon、tun モード、DNS を OS に登録）にでき、メッシュの認証局と `nmesh serve` で HTTPS を出せる。常駐の更新は sudo なし（DESIGN §18）。
- 端末ごとの届く先（reach、§20）、1台でいくつものネットワーク（§21）、メンバーを通して tailnet や LAN へ（経路、§22）。
- iOS アプリ（NetworkExtension）。メッシュの VPN と、同じ iPhone のアプリ・ブラウザ向けの NIP-46 署名（§19）。
- Android アプリ（VpnService）。招待で参加し、VPN のオン/オフ、端末の一覧、メッシュの名前と経路、出口、管理者のときは管理の画面（端末の追加と削除、届く先、中継、出口、管理者、経路）、Nostr の鍵（取り込むだけ、Android Keystore で守る）と、この端末のほかのアプリ向けの NIP-46 署名、ブラウザでネットワークの証明書を信頼する手順（§27）。

CLI とログは英語。`NMESH_LANG`、`LC_ALL`、`LC_MESSAGES`、`LANG` が `ja` で始まれば日本語（`LANG` のない常駐は、その `config.json` に `"lang": "ja"`）。

## インストール

[最新のリリース](https://github.com/kojira/nmesh/releases/latest)から OS に合うアーカイブを落とし、`SHA256SUMS` で確かめる。

| OS | アーカイブ |
|---|---|
| macOS（Apple シリコン） | nmesh_&lt;版&gt;_darwin_arm64.tar.gz |
| macOS（Intel） | nmesh_&lt;版&gt;_darwin_amd64.tar.gz |
| Linux（x86-64 / arm64） | nmesh_&lt;版&gt;_linux_amd64.tar.gz / nmesh_&lt;版&gt;_linux_arm64.tar.gz |
| Windows（x86-64、**試験的**） | nmesh_&lt;版&gt;_windows_amd64.zip |

```sh
shasum -a 256 -c SHA256SUMS --ignore-missing
tar xzf nmesh_<版>_<os>_<arch>.tar.gz
./nmesh version
sudo install -m 755 nmesh /usr/local/bin/nmesh   # 任意
```

- macOS：リリースのバイナリが署名なしのあいだ（リリースノートに書く）は、展開したあと隔離の印を外す：`xattr -d com.apple.quarantine nmesh`。
- Linux：`nmesh up`（userspace）は root 不要、`--mode tun` は root が必要。`nmesh service` は macOS だけなので、常駐させるなら systemd のユニットを手で書く。
- Windows：試験的。userspace/SOCKS モードだけ。tun は Windows で試していない。
- ソースから：`go build -ldflags "-X main.version=$(git describe --tags --always --dirty)" -o nmesh .`（Go の版は `go.mod`）。

## 使い方

```sh
# 管理者の端末
nmesh init
nmesh admin create mymac
# 参加する端末
nmesh init
nmesh id                      # 表示された npub を管理者へ
# 管理者が追加すると招待文字列が出る（Nostr を通さず、安全な方法で渡す）
nmesh admin add <npub> linux1
# ほかの人の端末を、決めた端末にだけ（DESIGN §20）。あとから変える: nmesh admin reach friend all
nmesh admin add <npub> friend --reach mymac
# 参加する端末で
nmesh join nmesh-invite:...
# 両方で
nmesh up
nmesh status
nmesh ping linux1
curl --socks5-hostname 127.0.0.1:1080 http://linux1.mesh/
# SOCKS なしで（userspace）：手元のポートからメッシュ内へ転送する（config.json の forward。再起動で反映）
nmesh forward add 127.0.0.1:18001 linux1:80
curl http://127.0.0.1:18001/
```

### Mac で常駐させ、メッシュの中で HTTPS を出す（DESIGN §18）

```sh
# 常駐（root の LaunchDaemon、tun モード、/etc/resolver に DNS を登録）。今の状態ディレクトリを取り込む場合:
sudo nmesh service install --import ~/.nmesh      # 取り込み元の nmesh は先に止める
nmesh status                                      # admin グループのユーザーは sudo なしで見られる
# 管理者の端末で、メッシュの認証局を作る（名簿に CA の証明書が載る。自分のサーバー証明書は自動で出る）
sudo nmesh ca init
# メッシュ IP の :443 で HTTPS を受け、手元のアプリへ転送する（送り主を Nmesh-* ヘッダーで渡す）
# 常駐が動いていれば、admin のユーザーは sudo なしで、再起動せずにすぐ反映される
nmesh serve add :443 http://127.0.0.1:8780
# CA の名前と指紋（iPhone の案内の画面の指紋と見比べる）
nmesh ca show
# iPhone は、アプリの「端末」の画面の「ブラウザで端末を開く」から CA を入れる。
# アプリを使わないときは、構成プロファイルを書き出して渡す（入れたあと「証明書信頼設定」でオンにする）
sudo nmesh ca export --format mobileconfig --out nmesh-ca.mobileconfig
# ほかのメンバーのサーバー証明書は自動で更新される（serve のあるメンバーがメッシュの中で管理者の端末に頼む）。手で出すときは：
sudo nmesh admin cert linux1
# やめる（状態は残す。--purge で鍵も消す）
sudo nmesh service uninstall
```

後ろのアプリへ渡すヘッダー（`Nmesh-Peer-Pubkey` など）の約束は DESIGN.md §18.3。

### いくつものネットワークに同時に入る（会社とプライベートなど、DESIGN §21）

1台の端末が、別々のネットワーク（管理者・名簿・鍵・CA・範囲・ドメインがそれぞれ別）に同時に入れる。切り替えはいらず、名前（`*.home`、`*.work`）と範囲で行き先が決まる。ネットワークどうしはつながない（両方に入った端末も中継しない）。端末の鍵はネットワークごとに別なので、片方の管理者に、もう片方での ID は分からない。

```sh
nmesh networks                         # 一覧（名前、ドメイン、範囲、オン・オフ、つながっている数）
# 2つ目に参加する：その参加のための新しい鍵を作り、npub を相手の管理者へ
nmesh id --new
nmesh join nmesh-invite:...            # 範囲やドメインがぶつかる招待は断る
# 2つ目を自分で作る（範囲は省くと、ぶつからない /16 を乱数で選ぶ）
nmesh admin create mymac --name work --domain work
# ネットワークが2つ以上なら、ネットワークを選ぶコマンドに --net（名前・ドメイン・ID の先頭）か NMESH_NET
nmesh --net work admin add <npub> server1
nmesh --net home serve add :443 http://127.0.0.1:8780
nmesh networks off work                # 止めずにオフ（ほかのネットワークは動き続ける）
nmesh --net work leave                 # 抜ける（そのネットワークの鍵も消す）
```

両方のネットワークに入った端末で、すべてのアドレスで待つサービス（ssh など）を動かすと、両方のメンバーから届く。片方だけに出したいものは `serve`（ネットワークごとのメッシュ IP で待つ）で出す。iOS では、ネットワークが2つ以上になるとホームがネットワークの一覧になり、それぞれオン・オフできる（1つの VPN の中で全部を動かす）。

### メンバーを通して、tailnet や家の LAN へ（DESIGN §22）

メンバーの1台（例：Tailscale も入った Mac）を「出入口」にして、ほかのメンバーが nmesh だけで外の範囲へ届く。出入口は、受けた通信を自分の中（ユーザー空間）で受けて、OS でつなぎ直す（カーネルの転送・NAT・sudo は使わない）。外の機械からは、出入口から来た通信に見える。

```sh
# tailnet 全部と MagicDNS の名前を、mac を通して（iPhone は Tailscale を切ったまま *.ts.net に届く）
nmesh admin route add mac 100.64.0.0/10 --dns ts.net
# 家の LAN
nmesh admin route add mac 192.168.1.0/24
# 使える端末を決める（省くと、reach が全員の端末だけ。reach を絞った人は、書いたときだけ使える）
nmesh admin route add mac 192.168.1.0/24 --users phone,tablet
nmesh admin route rm mac
nmesh admin show                       # 経路と使える端末
# この端末だけ経路を使わない（Tailscale も入った Mac など。もっと細かい OS の経路がある範囲は自動で入れない）
nmesh networks routes off home
```

経路はネットワークごと。使えない端末のパケットは出入口が捨て、名前の答えも返さない。

### 中継（任意、DESIGN §23）

2台のメンバーが直接つながらないとき（端末どうしを隔てるホテルの Wi-Fi の2台の iPhone など）、管理者が選んだメンバー（Mac・Linux）が、そのあいだを中継できる。既定はオフ。外の中継サーバーは使わない。直接も試し続け、つながればすぐ直接に戻る。

```sh
nmesh admin relay mac on     # やめるときは off。中継している相手は nmesh status に「中継（mac）」と出る
```

### 出口ノード（任意、DESIGN §25）

管理者がメンバー（Mac・Linux）を出口にすると、その端末とつながれる（reach、§20）メンバーが、インターネットへの通信（IPv4）を出口を通して出せる（外の Wi-Fi の iPhone から、家の回線で出るなど）。使うかは端末ごとに選び、既定は使わない。

```sh
nmesh admin exit server on      # やめるときは off。admin show と nmesh status に出る
nmesh exit use server           # userspace の端末：SOCKS と DNS が server を通して出る。やめるときは nmesh exit off
```

iPhone は、ネットワークの画面の「出口」で選ぶ。出口を通るのは IPv4 だけ。使っているあいだ IPv6 は止め、AAAA の答えは除き、メッシュの外の名前は出口を通して公開の DNS（1.1.1.1）に聞く。メッシュの名前と経路の名前の末尾は今までどおり。出口と直接つながっていなければ（中継、§23 は使わない）、外への通信は漏らさずに止める。tun モードの端末（Mac・Linux の常駐）は、まだ出口を使えない。

出口の LAN にも届く（Tailscale の出口と同じ）。出口のループバック、リンクローカル、メッシュのアドレスへはつながない。転送は userspace で、出口の経路やファイアウォールは変えない。

### VPN の接続が切れたら知らせる（DESIGN §26）

Mac・Linux の常駐（tun と userspace）は、接続が切れたら webhook（Discord・Slack の incoming webhook）に知らせられる。知らせるのは、つながっていた（直接か中継）相手が2分続けてつながらないとき、その相手がまたつながったとき（何分ぶりか）、この端末自身が2分以上ネットワークから切れていたとき（戻ってから送る）。起動してから一度もつながっていない相手、起動から2分のあいだ、名簿から外れた相手は知らせない。状態が変わるごとに1回だけ。

```sh
nmesh alert set https://discord.com/api/webhooks/…   # sudo 不要（ctl.sock で）。nmesh status に「通知: オン（ホスト）」
nmesh alert test                                    # 試しに今送る
nmesh alert off
```

URL はこの端末の秘密なので、名簿にも Nostr にも載せず、表示はホストだけ。この端末の一番上の `config.json`（権限 0600）の `"alert_webhook"` に書く。ファイルを直接書き換えてもよい：

| 動かし方 | ファイル |
|---|---|
| Mac の常駐 | `/Library/Application Support/nmesh/config.json`（root。`sudo` で） |
| Linux を root で | `/var/lib/nmesh/config.json` |
| ユーザーで `nmesh up`（userspace、systemd のユーザーのユニット） | `~/.nmesh/config.json`（または `--dir`・`NMESH_DIR`） |

```json
{ "mode": "tun", "alert_webhook": "https://hooks.slack.com/services/…" }
```

デーモンは5秒ほどでファイルの変化に気づく（再起動は要らない）。使える URL は `https://` だけ（テスト用の `http://127.0.0.1` を除く）。本文は `{"content": "...", "text": "..."}` で、デーモンの言語の短い文に、ネットワーク名と端末名が入る。1回の POST は 10 秒で打ち切り、3回まで送り直し、メッシュは止めない。iPhone からは送らない（Mac・Linux の端末から見守る）。

### 管理者を増やす（DESIGN §24）

ほかのメンバーの端末（iPhone など）を、同じ立場の管理者にできる。その端末からも、端末の追加・削除、届く先、経路、中継、招待ができる。どの管理者の変更も、ほかの管理者に届く。

```sh
nmesh admin promote iphone          # 管理者にする（iOS は、メンバーの画面の「管理者にする」）
nmesh admin add <npub> ipad --admin # 管理者として招待（iOS は「管理者として招待」）
nmesh admin demote iphone           # ふつうのメンバーに戻す（最後の管理者は戻せない）
```

メッシュの CA の鍵は、作った端末から動かない。証明書はその端末が出す。

常駐の nmesh は、sudo なしで新しい版に入れ替えられる（DESIGN §18.5）。まず管理者ユーザーで `nmesh service update-key init` を実行して署名の鍵（`~/.config/nmesh/update-key`）を作り、出た公開鍵を root で一度だけ信じさせる（`sudo nmesh service trust-update-key <公開鍵>`、または `sudo nmesh service install --update-key <公開鍵>`）。あとは `go build -ldflags "-X main.version=$(git describe --tags --always --dirty)" -o nmesh-new .` のあと `nmesh service update ./nmesh-new` で、署名した版を常駐が写し、確かめて入れ替え、起こし直す。90 秒のうちに全部のネットワークが動かない、または新しい版が起動の途中で落ちると、前の版（`/usr/local/bin/nmesh.prev`）に自動で戻す。結果は `nmesh service update-status`。

iOS アプリ（Go の core を NetworkExtension の中で動かす）は `ios/`。招待での参加・ネットワークを作る・端末の一覧と ping・管理（追加、reach）・CA の案内・切れたときの通知・いくつものネットワークの一覧・Nostr のNIP-46 署名。`ios/build-app.sh` でシミュレータ用にビルドできる。VPN として動かすには、有料の Apple Developer Program が必要。署名なしでも、`ios/sim-test.sh` で、シミュレータのアプリの中で core を動かし、Mac の nmesh とつなげて試せる。DESIGN.md §16、§19、§21.13 を参照。アプリの版は `ios/Config.xcconfig`（`MARKETING_VERSION`、`CURRENT_PROJECT_VERSION`）。配る前に `ios/bump-version.sh` で両方上げる。

自分の ID でビルドするとき（fork した場合も）：`cp ios/Local.xcconfig.example ios/Local.xcconfig` して、`NMESH_BUNDLE_ID`（アプリの bundle ID。ほかの ID の前半にもなる）と `DEVELOPMENT_TEAM` を書く（このファイルは git に入れない）。Apple Developer で App Group `group.<NMESH_BUNDLE_ID>` を登録し、アプリ（`<id>`）と拡張（`<id>.tunnel`）の両方の ID に付ける。署名してビルドするのは `ios/build-app.sh device-signed`。

Android アプリは `android/`（DESIGN.md §27）。Go、gomobile（`go install golang.org/x/mobile/cmd/gomobile@latest && gomobile init`）、Android SDK と NDK、JDK 17（Android Studio に入っているものでよい）が必要：

```sh
android/build-core.sh                 # Go の core → android/app/libs/nmesh-core.aar
android/build-app.sh                  # → android/app/build/outputs/apk/debug/app-debug.apk
adb install -r android/app/build/outputs/apk/debug/app-debug.apk
```

実機では、開発者向けオプション → USB デバッグをオンにしてつなぎ、`adb install` の行を実行する（または APK を端末に送って開き、そのアプリからのインストールを許可する）。あとは端末の ID を管理者に見せ（`nmesh admin add <npub> <名前>`）、招待を貼る（または `nmesh://invite/…` のリンクを開く）。メッシュの名前（`<端末>.<ドメイン>`）と経路の名前を引ける。ほかの名前は、つないでいるネットワークのふだんの DNS へ。ブラウザで `https://<端末>.<ドメイン>` を開くには「ブラウザで端末を開く」で証明書を保存し、設定 → セキュリティ → その他のセキュリティ設定 → 証明書のインストール → CA 証明書 で入れる。

### iPhone で NIP-46 署名（DESIGN §19）

iOS 版は、NIP-46 で署名を引き受ける。Nostr の鍵（`nsec` か `ncryptsec`）を nmesh に取り込むと（nmesh は鍵を作らない・書き出さない）、同じ iPhone のアプリやブラウザのウェブアプリが、ログインの画面に bunker を貼るだけで署名を頼める。アプリは `ws://127.0.0.1:4869`（証明書いらない）。
ブラウザ（Safari や Chrome など）のウェブアプリは `wss://127.0.0.1:4870` で、最初に 1 回、nmesh がこの iPhone で作った証明書（127.0.0.1 と localhost だけに使える）を入れる（つなぎ先の画面の案内）。VPN の拡張は後ろでも動き続けるので、nmesh を前に出さなくても答える。アプリ（web サイトは Origin）ごとに最初に 1 回だけ「許可」を押し、「自動で署名」か「毎回確認」を選ぶ。Face ID は使わない（端末の守りは OS の仕事）。メッシュへの参加はいらない。NIP-46 署名は 127.0.0.1 だけで、メッシュのほかの端末からは使えない。
大きな依頼（大きなフォローリストなど）も、NIP-44 の長い長さの前置きに対応したクライアントなら使える。
Nostr の鍵はいくつでも取り込める。bunker は接続先の画面で選んだ鍵のためのもので、それでつないだアプリはその鍵で署名する。

詳しくは [DESIGN.md](DESIGN.md)。状態：試作（Mac・Linux の CLI と Mac の常駐、iOS アプリは実機で使っている。形はまだ変わることがある）。

## リレーを使うときのマナー

- 既定のリレー（`wss://r.kojira.io`、`wss://x.kojira.io`、`wss://n.kojira.io`）は作者が nmesh と関連アプリのために動かしている。無料・ベストエフォートで、保証はない。重い使い方や本番では自分のリレーを立て、`config.json` の `relays` に書く（iOS アプリは 設定 → Relays で見るだけ）。
- 背景：[Nostr リレーへのエフェメラルイベント大量流入](https://gist.github.com/kojira/7580ca1d7b48979833a42eadf630e556)（Trystero のクライアントが数秒ごとに多くのリレーへ送り続けていた）。nmesh はこうならないようにする。
- nmesh が送るのは、暗号化したエフェメラルの kind 21777 だけ（リレーには名前も IP も鍵も読めない）。問い合わせるのは起動・ネットワーク変化・途絶・合図・鍵更新のときと、ほかのメンバーの問い合わせに答えるときだけ。ほかは購読しているだけ。
- つながったら送るのをやめる（5秒ごとに確かめる）。全員とつながっていれば何も送らず、残りの送り直しもやめる。
- 起動とネットワークの変化のあとは、つながらない相手がいるあいだ、きっかけから0秒・5秒・15秒・30秒・60秒、そのあとは10分たつまで60秒ごとに問い合わせる（最初の10分で最大14回、どの1分でも最大4回）。送り元のポートを書き換える NAT（たとえば手元のポート A が外からはポート B に見える）で1回目のパンチが通らなくても、何分も待たずにやり直せる。
- 合図・鍵更新・名簿の変化のあとは1回問い合わせ、5秒・15秒・60秒後に送り直す（約80秒で最大4回）。
- そのあとは、途絶えた相手がいるあいだだけ5分に1回（1時間に約12回）。1つのイベントは設定したリレーそれぞれに1回ずつ送る。
- 安全装置：ネットワークごとに1分に30件まで（まとめて30件まで）。超えたら送らず、ログは1分に1回。リレーが `OK false` で `rate-limited:` か `blocked:` と答えたか、時間内に答えなかったら、そのリレーへは5分送らない。つなげなかった（起動直後で名前が引けない・ネットワークが整っていないなど）だけなら控えない。
- つなぎ直しは 1 秒から 30 秒まで、ゆらぎつきで間をあける。AUTH（NIP-42）は使い捨ての鍵なので、リレーに端末の npub は知られない。
- 既定のリレーは作者自身のもので、了承のうえで使っている。ほかの人のリレーを、運用者に聞かずに既定や fork に足さない。動いていないリレーは設定から外す。
- リレーの運用者は、エフェメラルの総量を [strfry-ratelimit](https://github.com/kojira/strfry-ratelimit) で制限できる。
- やめてほしいこと：間隔を縮める、ループで何度も起動し直す、自分で運用していないリレーをたくさん足す、この通信を望まない公開リレーを使う（リレーごとの方針・NIP-11 を確かめる）。
- nmesh 向けにリレーを立てるなら：エフェメラルの kind 21777 を受け付け、保存しない。AUTH は任意。
- kind 24133（NIP-46）は 127.0.0.1 の署名用のリレーだけで、公開リレーには出さない。

## ライセンス

MIT。[LICENSE](LICENSE) を参照。
