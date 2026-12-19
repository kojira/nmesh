# nmesh 設計（v1 / 2026-10-24 の回答を反映）

> 日付の入った節は、その時点の記録。あとの節で変わったところには「→ §NN」を付けた。今の形は、主に §15（名簿と告知）、§18（Mac の常駐・CA・serve）、§19（iPhone の署名役）、§20（reach）、§21（いくつものネットワーク）、§22（経路）。

Nostrを「見つけ合い・鍵配布」に使い、中央サーバーなしで端末同士を直接つなぐ自作VPN。
仮称 `nostr-mesh`（コマンド名 `nmesh`）。

## 1. 目的と範囲

- 実務で毎日使える、Tailscale風の個人・小チーム用メッシュVPN。
- 初版の対象：macOS（Apple Silicon）と Linux（x86_64 / arm64）。
- 初版でやらないこと：
  - スマホ
  - 中継サーバー（直接つながらない組み合わせは「つながらない」と表示して終わり。メンバーの端末が中継する任意の機能は §23）
  - Windows
  - 出口ノード（全部の通信を他の端末経由にする機能。のちに任意の機能として §25 で足した）
- Tailscaleと同じ端末で同時に動かせること（後述 §8）。
- 参考実装：mmalmi/nostr-vpn（MIT、Rust）、luizosorio/nostmesh（Apache-2.0、Go）。コードは写さず、設計だけを参考にする。

## 2. 全体像

```
 [端末A] --(Nostrリレー: 暗号化した「今ここにいます」)--> [端末B]
    \______________ WireGuard（UDP 直接） ______________/
```

- **制御（Nostr）：** 次の3つだけを流す。
  - 名簿（だれが参加しているか）
  - 端末ごとの WireGuard 公開鍵
  - 今つながる住所（IPとポートの候補）
- **データ（WireGuard）：** 通信の中身は端末同士の直接UDPだけで運び、リレーは通らない。
- **リレー：** 複数を同時に使い、どれか1つが動いていれば動く。NIP-42 の AUTH に対応する。
  - リレーがエフェメラルを短い時間保持することがあるので、告知は「保存されない」とは考えず、暗号化と短い有効期限で守る。

## 3. 構成要素

単一のGoバイナリ `nmesh` にまとめる。

| 部品 | 内容 |
|---|---|
| デーモン | root権限で常駐。WireGuardのインターフェース、経路、DNSを管理する |
| WireGuard | wireguard-go（ユーザー空間）を組み込む。Macは utun、Linuxは TUN（カーネルWGは後で検討） |
| UDPソケット | WireGuardとSTUN・ホールパンチで、同じ1つのポートを共有する（独自の conn.Bind） |
| Nostr | 署名、NIP-44暗号化、複数リレーへの購読と配信 |
| CLI | `nmesh init / join / up / status / ping / networks / admin / ca / serve / service ...`（一覧は `nmesh help`） |
| DNS | メッシュ内の名前解決（§7） |
| Cloudflare連携 | 管理者の端末だけで動く（§9。作っていない。代わりにメッシュの認証局、§18.2） |

## 4. 鍵とID

- **Nostr鍵：** 各端末に1つ（secp256k1）。端末のIDで、署名と暗号化に使う。端末の外には出さない。
- **WireGuard鍵：** これとは別に作る（Curve25519）。Nostr鍵で署名した告知で、2つの鍵の対応を示す。
- **管理者鍵：** 管理者が持つNostr鍵（端末の鍵とは分けられる）。名簿に署名する。→ 今は管理者の端末の鍵（`admins`）が署名する。本人の鍵で分ける案（§17）は保留。
- **秘密鍵の置き場所：** Mac は `/Library/Application Support/nmesh/`、Linux は `/var/lib/nmesh/`。root だけが読める（0600）。→ ネットワークごとの鍵は `networks/<ID>/`（§21）。root でない `nmesh up` は `~/.nmesh`。

## 5. Nostrイベント（案）

| 種類 | kind（案） | 保存 | 内容 |
|---|---|---|---|
| 名簿 | 30xxx（パラメータ付き置換可能、d=ネットワークID） | 保存される | 管理者の署名で、次を載せる。暗号化はしない |
| 告知 | 2xxxx（エフェメラル） | 保存されない | 相手ごとに NIP-44 で暗号化する |
| 参加申請 | 2xxxx（エフェメラル） | 保存されない | 新しい端末から管理者宛て |

- **名簿に載せるもの：** ネットワークID、メンバーの npub・名前・割り当てIP、管理者の一覧、版番号。
- **告知に載せるもの：** WireGuard公開鍵、住所の候補（LAN、STUNで調べた外側の住所、IPv6）、時刻、乱数。
- **送る頻度：** 告知は30秒ごとと、ネットワークが変わったときに送る。古いもの（例：2分以上前）や重複は捨てる。
- **名簿を秘密にしたい場合：** 名簿を暗号化する（全員宛てに個別、または共有鍵で）。ただし初版は平文で、メンバーのnpubは見える。
- **リレーから見えるもの：** 「どのnpubが、いつ、だれに送ったか」は見える。気になるなら gift wrap（NIP-59）で包む。これは次の段階で行う。

## 6. 直接つながる仕組み（NAT越え）

1. 起動時とネットワーク変化時に、公開STUNサーバーへ問い合わせて「外から見えた自分の住所」を得る。これをWireGuardと同じUDPポートから行う。
2. 告知を交換したら、両側から同時に相手の候補すべてへUDPを送る（ホールパンチ）。
3. 通った住所を WireGuard の相手先に設定する。その後は WireGuard の keepalive（25秒）で通り道を維持する。
4. 同じLAN内なら、LANの住所を優先する。IPv6で直接届くなら、それを使う。
5. 失敗した場合（両側が厳しいNATのとき）は「直接接続不可」と表示する。中継のサーバーは置かない（範囲外）。管理者が決めたメンバーの端末が中継する任意の機能は §23。
   - 可能なら UPnP / NAT-PMP / PCP でポートを開けて再挑戦する（任意の機能）。

## 7. アドレスとDNS

- **メッシュ内のアドレス：** 名簿で管理者が割り当てる。既定の範囲は IPv4 `10.77.0.0/16` と IPv6 ULA `fd7c:…/48`（設定で変えられる）。
  - Tailscale の `100.64.0.0/10` と、nostr-vpn の `10.44.0.0/16` は避ける。
- **名前：** `<端末名>.<ネットワーク名>.mesh`（ドメインは設定で変えられる）。
  - デーモンが 127.0.0.1 上の小さなDNSで答える。
  - Mac は `/etc/resolver/<ドメイン>` に書く。Linux は systemd-resolved に、インターフェースごとのDNSとして登録する。
  - 対象のドメインだけを横取りするので、Tailscale の MagicDNS とは住み分けられる。

## 8. Tailscaleとの同時利用

- インターフェースは別（utun / TUN をそれぞれ持つ）。
- アドレス帯が重ならない（§7）。経路はメッシュの範囲だけを足し、既定経路には触らない。
- UDPポート：既定は 41820。Tailscale の 41641、WireGuard の 51820 は避け、使用中なら起動時にエラーで知らせる。
- DNSは自分のドメインだけを担当する。
- 確認は検証計画（§11）に入れる。

## 9. Cloudflare連携（管理者の端末だけ）

> → 作っていない。HTTPS は §9.1 のメッシュの認証局（§18.2）と `nmesh serve`（§18.3）にした。

「VPN利用者だけが、指定のサブドメインでアクセスできる」を実現する案。

**案A：プライベートIPを公開DNSに登録する＋本物のHTTPS証明書（初版の第一候補）**
- 管理者が「公開したい端末とポート」を名簿の設定に書く。例：`app.vpn.example.com → 端末X:8080`。
- 管理者のデーモンが Cloudflare API で `app.vpn.example.com` の A / AAAA レコードを作る。値はメッシュ内IP（10.77.x.x）。
- 名前は誰でも引けるが、行き先はメッシュ内IPなので、届くのはVPNの利用者だけ。
- 証明書：Let's Encrypt の DNS-01（Cloudflare API）で取り、各サービス端末へNostr経由で暗号化して配る。または各端末が自分で取る。ブラウザの警告なしでHTTPSが使える。
- Cloudflare のプロキシ（オレンジ雲）はオフにする（DNSのみ）。

**案B：Cloudflare Tunnel＋Access で、外からも入れるが、条件で絞る（将来）**
- Access の条件で「メッシュの利用者だけ」を通す。方法は、端末ごとに発行する mTLS クライアント証明書か、サービストークン。
- VPNにつながっていない時でも使えるが、仕組みが重い。

**APIトークン**
- 対象のゾーンの DNS編集権限だけを持つトークンにする。管理者の端末だけに置き、名簿やリレーには載せない。

### 9.1 メッシュの認証局（案C、2026-11-28 kojira 了承。設計だけ、作るのは iOS アプリのとき）

> → §18.2 で作った（メンバーの証明書は、メッシュの中で管理者の端末に頼んで自動で更新する、§18.2）。

Cloudflare もドメインも使わずに、メッシュ内のサービスを HTTPS で開くための案。中央サーバーを置かない方針に合う。

- **認証局**：管理者が、メッシュ専用の認証局（CA）の鍵と証明書を1つ作る。CA の秘密鍵は管理者の端末だけに置き、名簿やリレーには載せない。
- **発行**：管理者が、各端末の名前（例 `mac-a.mesh`）とメッシュ内 IP を入れたサーバー証明書を発行する。名前の制限（Name Constraints）で、この CA が出せるのを `.mesh` と 10.77.0.0/16 だけにする。CA の鍵が漏れても、ほかのサイトの偽の証明書は作れない。
- **配布**：端末の証明書と鍵は、名簿と同じように Nostr 経由で暗号化して、その端末にだけ届ける（エフェメラル、前方秘匿性あり）。CA の証明書（公開してよい部分）は名簿と一緒に配る。
- **使う側**：サービス（例：Mac Window Remote）は、届いた証明書で HTTPS を出す。
- **信頼の設定は、端末ごとに一度だけ本人が行う**。OS は、アプリが黙って証明書を信頼させることを許さない。
  - macOS：nmesh を入れるとき、管理者パスワードで CA をシステムのキーチェーンに入れる。
  - iOS：VPN アプリが構成プロファイルを用意する。ユーザーが「設定」でインストールし、「証明書信頼設定」をオンにする。
  - 例外：VPN アプリの中のブラウザ画面（WKWebView）で開く場合は、アプリが CA を直接確かめられるので、設定はいらない。その画面でマイクなどの機能が使えるかは未確認。
- **更新と取り消し**：証明書の期限は短め（例：90日）にして、管理者のデーモンが自動で発行し直す。名簿から外れた端末には、新しい証明書を出さない。

| | 案A（Cloudflare） | 案C（メッシュの認証局） |
|---|---|---|
| ドメイン・APIトークン | 必要 | いらない |
| 外部サービス | Cloudflare、Let's Encrypt | なし（Nostr だけ） |
| 端末ごとの手間 | なし | 一度だけ信頼の設定（アプリ内ブラウザなら不要） |
| 名前 | `app.vpn.example.com` | `mac-a.mesh` |

どちらを使うかは、iOS アプリを作るときに決める。両方あってもよい。

## 10. 安全のための決まり

- 名簿は管理者の署名があるときだけ受け入れる。版番号が古いもの、未来の時刻のものは捨てる。
- 名簿にない npub からの告知は無視する。名簿から外れた端末とは、すぐに WireGuard の接続を切る。
- 受け入れるのは「名簿の割り当てIP」が送り元の通信だけ（WireGuard の AllowedIPs で強制する）。
- 秘密鍵、Cloudflareトークン、STUNの結果はログに出さない。
- 中身の暗号は WireGuard そのまま。独自の暗号は作らない。

## 11. 検証計画

1. **単体テスト：** イベントの作成と検証、名簿の受け入れルール、IPの割り当て、DNSの応答。
2. **Linuxだけで：** netns 2つと疑似NATで、ホールパンチ成功、失敗の表示、名簿変更での切断。
3. **実機：** Mac と Linux 1台で行う（Tailscale と同時に動かす）。
   - 両側から ping と iperf3 が通る
   - Tailscale の 100.x の通信と MagicDNS が今までどおり動く
   - Wi-Fi を切り替えた後に自動で戻る
   - 名簿から外すと切れる
   - 再起動後に自動でつながる
4. **Cloudflare：** テスト用のサブドメインで行う。
   - メッシュ内からは HTTPS で開ける
   - メッシュ外からは届かない
   - 外したら DNS レコードが消える

## 12. 進め方（案）

1. **M1：** 2台が名簿＋告知でつながり、ping が通る（Mac と Linux、同じLAN）
2. **M2：** STUN＋ホールパンチで、別のネットワークからつながる。常駐化（launchd / systemd）
3. **M3：** DNS、参加申請の流れ、名簿の管理コマンド
4. **M4：** Cloudflare 連携（案A）

→ M1〜M3 はできた。M4 の代わりにメッシュの認証局（§18）。そのあと iOS（§16）、署名役（§19）、reach（§20）、いくつものネットワーク（§21）、経路（§22）。

## 13. 決まったこと（2026-10-24 kojira 回答）

- **名前：** `nmesh`。GitHub `kojira/nmesh` で公開してよい。
- **Cloudflare：** 案A でよい。→ 作らず、案C（メッシュの認証局、§9.1、§18.2）にした。
- **予備の公開リレー：** 初めは足さない。
- **AUTH：** nmesh は NIP-42 に自動で応じる。
- **コンテナ：** 使いたい。→ 動作形式を2つ用意する（§14）。
- **別ネットワークでの試験：** 別回線の Linux 上のコンテナで試す案を確認中。

## 14. 実装の現状（M1 試作）

> 2026-10-24 時点の記録。名簿と告知は §15 で作り直した。tun と常駐は §18、DNS の OS への登録は §18.1、コマンドの今の一覧は `nmesh help`（README）。

**動作形式**
- `userspace`（既定）：root も TUN も不要。WireGuard と TCP/IP をプロセス内（gVisor netstack）で動かす。
  - メッシュへ出る：SOCKS5（既定 127.0.0.1:1080）。行き先はメッシュ内の IP か名前だけ。外は拒否する。
  - メッシュから受ける：`expose`（例：メッシュの :80 → 127.0.0.1:18080）。
  - メッシュへ出る（SOCKS なし）：`forward`（例：127.0.0.1:18001 → `linux1:80`）。下の「手元のポートからの転送」を参照。
  - ping は `nmesh ping <名前>`。
  - コンテナ内でも特別な権限なしで動く（予定。未確認）。
- `tun`：OS にインターフェースを作る（root が必要）。Mac は utun、Linux は nmesh0。経路はメッシュ範囲だけを足す。コンテナでは `--cap-add NET_ADMIN --device /dev/net/tun` が必要。**未試験。** → Mac は §18 の常駐で使っている。

**イベント**
- 名簿 kind 31777（d=ネットワークID、管理者署名、平文）
- 告知 kind 21777（p=宛先、NIP-44、wg公開鍵＋住所候補＋時刻。受信したら1回だけ返信する）

**NAT越え**
- WireGuard と同じ UDP ソケットで、STUN と、HMAC 付きのパンチパケット（相手ごとの NIP-44 会話鍵から作る鍵）を送受信する。
- 確認できた住所のうち、同じLAN > プライベート > IPv6 > パブリック IPv4 の順で選ぶ。
- 告知の住所候補から、Tailscale（100.64/10、fd7a:115c:a1e0::/48）とメッシュ自身の住所は除く。

**コマンド**
- `init` / `id` / `admin create|add|remove|show` / `join` / `up` / `status` / `ping` / `forward add|rm|list`

**確認済み（2026-10-24、Mac 上で2つ起動、実リレー経由）**
- `go test`：名簿の受け入れ（別ネットワーク、同じ版、管理者以外の署名、改ざん、範囲外IP）、IP割り当て、STUN の解析
- 名簿の配信（AUTH を求めるリレーを含む）
- 起動から約1秒で接続し、ping 0.4〜1ms
- SOCKS 経由で `http://mini-b.mesh/` と `http://10.77.0.2/` を開けた。メッシュ外（example.com）は拒否
- 名簿から外すと、双方が切断し、ping も HTTP も届かなくなった
- Linux 用（amd64 / arm64）のビルドが通る

**別回線での確認（2026-10-24、Mac ⇔ 別回線の Linux arm64、どちらもユーザー空間モード・root なし）**
- 外側の IPv4 が違う2か所の間で、ホールパンチで直接つながった（中継なし）
- ping 約9ms、SOCKS 経由の HTTP が開けた、20MB を 1.37 秒で受信（約117Mbps、1回だけ）
- 直した不具合：①STUN の待ち方で、IPv6 の応答待ちが IPv4 の応答を取りこぼしていた ②IPv6 の一時アドレスを候補に全部載せていたため、返信の送り元が食い違って届かなかった → 外向きの送り元アドレスだけを載せる

**未確認**
- tun 形式、Tailscale との同時利用、コンテナ内での動作、常駐化

### 手元のポートからの転送（forward、2026-12-03、Issue #13）
SOCKS を使えないアプリや root のない端末から、`http://127.0.0.1:<ポート>` だけでメッシュ内のサービスへつなぐ。userspace モードだけ。

```json
"forward": [
  {"listen": "127.0.0.1:18001", "to": "linux1:80"},
  {"listen": "0.0.0.0:18002", "to": "10.77.0.3:8080", "allow_non_loopback": true}
]
```

- TCP だけ。`listen` で待ち受け、つながるたびに `to` へ netstack 経由でつなぎ、両方向に流す（片側を閉じたら相手にも書き込みの終わりを伝える）。
- `to` は `<端末名|端末名.ドメイン|メッシュIP>:<ポート>`。名前は**つながるたびに**名簿で引く（SOCKS と同じ resolve）。名簿で IP が変わっても次の接続から追える。メッシュの範囲の外と、名簿にない名前にはつながない。
- `listen` は既定でループバック（127.0.0.0/8、::1）だけ。ほかのアドレス（0.0.0.0 など）は、その項目に `"allow_non_loopback": true` があるときだけ受ける。`localhost` のような名前は受けない（IP で書く）。
- 起動のとき（`core.Start`）に形を確かめ、不正なら起動しない。待ち受けを開けなければ起動はエラーになる。止めると待ち受けを閉じる。
- 失敗（名簿にない、範囲外、相手につながらない）はログに1行出し、その接続を閉じる。
- tun モードでは使わない（OS からメッシュの IP や名前へ直接つながるため）。設定にあれば、そのことを1回ログに出す。packetflow（iOS）でも使わない。
- CLI：`nmesh forward add <listen> <to>` / `nmesh forward rm <listen>` / `nmesh forward list`。config.json の `forward` だけを書き換える（ほかの項目は残す）。CLI からはループバックだけ足せる。起動中のデーモンには**再起動で反映**する（reload では読み直さない）。
- テスト：形の確認（ループバックの強制）、CLI の編集、2台の userspace をループバックでつないだ転送（expose した HTTP サーバーへ、名前・名前.ドメイン・IP の3通り、8MB の GET と POST、範囲外と名簿にない名前は拒否）、名簿で IP が変わったときの引き直し、止めたときに待ち受けが閉じること。

## 15. 名簿と告知の作り直し（v2、2026-10-24 承認）

kojira の条件：
- 端末名などの中身は暗号化する。
- 鍵が1つ漏れても、過去の投稿は読めないようにする（前方秘匿性）。
- リレーの負荷を小さくする。普段は購読だけにし、問い合わせがあったときだけ答える。

**保存する投稿をなくす**
- 使うのはエフェメラル（kind 21777）だけ。リレーに保存される名簿イベントは配信しない。
- 名簿は、管理者が署名した Nostr イベントの形のまま、メッセージの中に入れて運ぶ。
- 試験で配信した平文の名簿（kind 31777）は、2026-10-24 に NIP-09 で削除した。使ったリレーすべてで 0 件になったことを確認した。

**外側（メンバー全員が開ける包み）**
- ネットワーク鍵 k は、世代 g ごとに作り直す。分ごとに一方向に進める：k(t+1) = SHA256("nmesh/chain" || k(t))（t は Unix 時刻 ÷ 60）。
- 手元に残すのは t-1 〜 t+1 の3つだけ。古い k は消す。ハッシュは逆算できないので、今の k が漏れても過去の包みは開かない。
- 目印のタグ：t = hex(SHA256("nmesh/tag" || k(t)))[:32]。購読は、この目印で t-1 〜 t+1 を指定する。毎分張り直す。
- 中身は NIP-44 で暗号化する。会話鍵は SHA256("nmesh/enc" || k(t))。
- 署名は、1通ごとに作る使い捨ての鍵でする。誰の投稿かは外から分からない。p タグは付けない。
- NIP-42 の AUTH にも使い捨ての鍵を使う。端末の npub をリレーに知らせないため。

**内側**
- 送り主は、自分の Nostr 鍵で署名する（本人である証明）。暗号化には、端末にずっと残る鍵を使わない。
- メッセージは次の4種類。
  - REQ（問い合わせ）：送り主が署名する。中身は使い捨ての公開鍵 E_r と時刻と乱数だけ。住所は入れない。
  - RESP（答え）：答える側が1回限りの鍵 e_s を作り、ECDH(e_s, E_r) で NIP-44 暗号化する。中身は、答える側が署名した {WireGuard 公開鍵、住所の候補、管理者が署名した名簿、（相手の世代が古ければ）新しいネットワーク鍵、折り返し用の使い捨ての公開鍵 E_s2}。
  - FIN（折り返し）：問い合わせた側が、1回限りの鍵で E_s2 宛てに暗号化する。中身は、署名した {WireGuard 公開鍵、住所の候補}。
  - POKE（名簿が変わった合図）：管理者が署名する。名簿の版と世代だけを入れる。受け取った端末は REQ を送る。
- 使い捨ての鍵は、やりとりが終わるか2分たったら消す。
- 2分より古いメッセージと、一度受け取ったものは捨てる。

**送るとき**
- 起動したとき、ネットワークが変わったとき、つながらなくなったとき（WireGuard の応答が3分以上ない）、POKE を受けたとき：REQ を送る。間隔は、起動とネットワーク変化のあとはきっかけから 0・5・15・30・60秒、そのあと10分まで60秒ごと、以後5分ごと。POKE・鍵更新・名簿の変化のあとは 5秒 → 15秒 → 60秒 → 以後5分ごと。全員とつながったらやめる（core/queryschedule.go）。
- REQ を受けたら：名簿に載っている送り主にだけ、0〜1.5秒置いてから RESP を返す。
- 普段：何も送らない。

**メンバーの出入り**
- 追加でも削除でも、ネットワーク鍵の世代を新しくする。
- 追加のときは、新しい端末に招待文字列を渡す。中身は、新しい世代の鍵、ネットワークID、管理者 npub、リレー。Nostr を通さず手で渡す。
- 削除のときは、外された端末は新しい鍵を受け取れない。
- 古い世代は7日間だけ聞き続ける。その間に、古い世代のまま戻ってきたメンバー（名簿にある人だけ）へ新しい鍵を渡す。古い世代の鍵も分ごとに進めるので、前方秘匿性は保たれる。

**守れないこと**
- 端末そのものの乗っ取り：その時点の名簿と、それ以降の通信。
- 招待文字列の漏れ：次に世代を新しくするまでの外側の包み。
- 名簿に載っているメンバーの悪意：たとえば偽の鍵を配って通信を妨げる。
- リレーから見えるもの：投稿した IP、時刻、件数、大きさ。
- SSD 上で消した鍵が、物理的に消えているかどうか。

### v2 実装の確認（2026-10-24）

**単体テスト**
- 鍵の鎖は前にしか進まず、古い鍵は残らない。
- 外側の包みに、本人の鍵も p タグも出ない。別の分の鍵では開けない。
- 1回限りの封は、相手の使い捨て鍵でだけ開く。送り主の長期鍵では開かない。
- 招待文字列が往復で変わらない。

**Mac 上で3台（実リレー経由）**
- 招待で参加した端末は、手元に名簿がなくても、問い合わせ1回で名簿と相手の住所を受け取り、つながった。
- 外す：合図を受けた側も外された側も切断し、ping が届かなくなった。
- もう一度入れる・3台目を足す：合図 → 問い合わせ → 新しい世代の鍵の受け取り、の順で自動で反映された。

**別回線の Linux**
- 招待で参加してから約6秒で、3台すべてとホールパンチでつながった。ping 約8ms、HTTP も開けた。
- 外したあと、外した端末に残った鍵は古い世代（5）だけで、新しい世代（6）は受け取っていなかった。

**部外者から見えたもの（鍵を持たずにリレーを購読）**
- 端末名、メッシュIP、ネットワークID、npub は、どれも出てこなかった。
- 署名鍵はイベントごとにすべて違った。
- 普段（全員がつながっている間）の新しい投稿は、1分間で0件だった。

**直したこと**
- ポートが決まる前に答えを返すと、住所の候補にポート0が入っていた。
- 外した端末へ新しい鍵を渡さないよう、名簿を先に適用してから鍵を読むようにした。答える直前に、相手が名簿にいるかも確かめるようにした。
- ホールパンチのパケットに npub を平文で載せていた。そのやりとり限りの鍵から作る ID に変えた。

**まだ残っていること**（→ DNS の登録・tun・常駐は §18 でできた。Cloudflare は作らない、§9）
- DNS：OS への登録（`dns_install`、Mac は /etc/resolver、Linux は resolvectl）。root が必要なため、まだ試していない
- tun モード
- Tailscale との同時利用の確認
- Cloudflare 連携
- 常駐化（kojira の指示で最後に回す）

### DNS（2026-10-24）
- `dns`（既定 127.0.0.1:53053）で、メッシュの名前だけに答える。UDP と TCP。名簿にない名前は NXDOMAIN、ドメイン外は REFUSED を返す。
- dig で確認した：mini-b.mesh → 10.77.0.2、大文字小文字の違いは無視、存在しない名前は NXDOMAIN、example.com は REFUSED、TCP でも引ける。
- 単体テストあり。

## 16. iOS（下準備、2026-11-28）

有料の Apple Developer Program がまだないので、実機では動かせない。署名なしでビルドできるところまで用意した（Issue #2）。→ のちに署名して実機で動かしている（`ios/build-app.sh device-signed`）。いくつものネットワークは §21.13、署名役は §19。

**作り**
- 公式の WireGuard アプリと同じく、NetworkExtension の Packet Tunnel Provider（拡張）の中で Go の core を動かす。gomobile bind で xcframework にする（Go 1.26 と今の依存で問題なく通った。c-archive は使わない）。
- iOS では tun が packetFlow になる。SOCKS は使わない。
- 経路は名簿の範囲（10.77.0.0/16）だけ。既定経路には触らない。
- DNS は matchDomains で `mesh` だけをトンネルの DNS に聞く。→ 今はオンのネットワークのドメイン全部、DNS は `198.18.0.53`（§21.13）。
- ネットワークの変化は NWPathMonitor で知らせる（5秒ごとの見回りもある）。つなぎ直しは下の「ネットワークが変わったとき」。
- 状態ディレクトリは App Group のコンテナに置く。
- ctl.sock の代わりに sendProviderMessage を使う。

**Go の分け方**
- `core`：メッシュ本体。`core.Start(dir, 設定JSON, ログ関数)` で `*Node` を返し、`Stop()` / `Status()`（status.json と同じ形の JSON）/ `NetworkChanged()` / `SetPacketWriter()` / `WritePacket()` を持つ。
  - core の中では os.Exit、シグナル、ctl.sock を使わない。止めると、リレー、WireGuard、DNS、expose の待ち受けを閉じる。
- `main`：CLI。シグナルと ctl.sock（ping・reload）を持ち、`nmesh up` は core.Start を呼ぶだけ。動作（userspace / tun）は前と同じ。
- `mobile`（別モジュール）：gomobile 向けの入口。golang.org/x/mobile を CLI の go.mod に入れないため、別のモジュールにした。

**iOS 向けの API**（Swift からは `NmeshStart` などの名前で見える）

| 関数 | 内容 |
|---|---|
| `Start(stateDir, configJSON) error` | config.json を configJSON で上書きして起動する。iOS では `{"mode":"packetflow","socks":"","dns":""}` を渡す |
| `Stop()` | 止まるまで待つ |
| `Status() string` | 状態の JSON。iOS の設定に使う `me.ip`、`cidr`、`domain`、`dns_ip` と、メモリの `mem` が入る |
| `SetPacketWriter(cb)` | メッシュから OS へのパケットの受け取り先。拡張では packetFlow.writePackets へ渡す |
| `WritePacket(bytes) error` | packetFlow.readPackets で受けたパケットをメッシュへ入れる |
| `NetworkChanged()` | NWPathMonitor の変化。5秒の見回りを待たずに住所を確かめ、STUN も問い合わせ直す |
| `SetLogger(cb)` | ログを1行ずつ受け取る |

**packetflow モード**
- `core.PacketTun` は、関数でパケットを受け渡す tun.Device。
  - wireguard-go の一括の読み書きに対応し、1回で最大8個を読む。
  - MTU（1280）を超えるパケットは捨てる。
  - OS から来て WireGuard がまだ読んでいないパケットは256個まで持つ。それを超えたら、ふつうの NIC と同じく捨てる。
- DNS：iOS では DNS サーバーのポートを選べない（53 固定）。そこで、範囲の最後のアドレス（10.77.0.0/16 なら 10.77.255.254）宛ての UDP 53 を、WireGuard に渡さず core がその場で答える。
  - 拡張はこのアドレスを NEDNSSettings に入れ、matchDomains を `["mesh"]` にする。
  - 対応は IPv4 の UDP だけ（TCP やフラグメントは扱わない）。
  - nextIP は .255 を飛ばすが、.254 は飛ばさない。/16 では 65,000 台目まで当たらないが、狭い範囲では当たりうる。
- 名簿に自分が載るまでは、WireGuard は起動せずパケットも流れない。拡張は Status の `me` と `dns_ip` が出るまで待ってから（最大60秒）、setTunnelNetworkSettings を呼ぶ。
- 単体テスト：
  - 一括の読み出し、MTU、あふれたときに捨てること、閉じたあとの動き。
  - 2つの WireGuard をメモリ上の UDP（wireguard-go の bindtest）と PacketTun でつなぎ、片方に入れた IP パケットがもう片方の書き出し先にそのまま届くこと。
  - トンネル内の DNS の答え（チェックサムを含む）。

**ビルド**
```sh
go install golang.org/x/mobile/cmd/gomobile@latest golang.org/x/mobile/cmd/gobind@latest
brew install xcodegen
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer ios/build-app.sh          # シミュレータ用
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer ios/build-app.sh device   # 実機用（署名なし）
```
**自分の ID でビルドする**（fork した人も同じ）
- ID とチームは、git に入れた `ios/Config.xcconfig`（既定 `NMESH_BUNDLE_ID = com.example.nmesh`、`DEVELOPMENT_TEAM` は空）と、git に入れない `ios/Local.xcconfig` から読む。
- `cp ios/Local.xcconfig.example ios/Local.xcconfig` し、`NMESH_BUNDLE_ID`（アプリの bundle ID。ほかの ID の前半にもなる）と `DEVELOPMENT_TEAM`（チーム ID）を書く。
- ほかの ID はすべてここから作る：アプリ `<id>`、拡張 `<id>.tunnel`、App Group `group.<id>`、Keychain のグループ `$(AppIdentifierPrefix)<id>.shared`。Swift は Info.plist の `NMeshAppGroup`・`NMeshTunnelBundleID`・`NMeshKeychainGroup` を読む（`StateDirectory`）。
- Apple Developer で App Group `group.<id>` を登録し、アプリと拡張の両方の ID に付ける。
- `ios/build-app.sh device-signed` で署名してビルドする（`-allowProvisioningUpdates`。`DEVELOPMENT_TEAM` が空なら止まる）。スクリプトは環境変数 `NMESH_BUNDLE_ID` でも上書きできる。

- `ios/build-core.sh` で `ios/build/NmeshCore.xcframework`（ios-arm64 と ios-arm64-simulator）を作る。
- `ios/project.yml`（XcodeGen）から `NMesh.xcodeproj` を作り、`CODE_SIGNING_ALLOWED=NO` でビルドする。
- 出力したもの（build/、DerivedData/、.xcodeproj）は git に入れない。
- 中身は、SwiftUI のアプリ（Start / Stop と状態の表示）と、Packet Tunnel の拡張。
  - 拡張の設定：メッシュ IP の /32、経路は名簿の CIDR、MTU 1280、DNS（`dns_ip`、matchDomains は名簿のドメイン）。
  - packetFlow と WritePacket / PacketWriter の間でパケットを受け渡す。
- 枠組みの名前は NmeshCore にした。アプリの名前 NMesh と、大文字小文字だけ違う Nmesh は、Mac のファイルシステムでぶつかるため。
- シミュレータ用は arm64 だけ（Apple Silicon の Mac 向け）。

**大きさ（Xcode 26.4.1、Go 1.26.3、-ldflags=-w）**
- xcframework：30MB。ios-arm64、ios-arm64-simulator とも 15MB（静的ライブラリ。gzip すると 5.4MB）。
- リンクしたあとの拡張の実行ファイル（Release、実機用）：13MB。アプリ全体でも 13MB。

**メモリ（2026-11-28、Mac 上で2台、既定の3リレーに接続）**

拡張の上限は約 50MB。数字は Mac の Physical footprint（iOS が上限と比べる値に近い）、カッコ内は RSS、heap は runtime.MemStats の HeapAlloc。

| 状況 | footprint | heap |
|---|---|---|
| つながって待っているとき（userspace、netstack あり） | 18MB（RSS 33MB） | 7〜11MB |
| つながって待っているとき（packetflow、netstack なし） | 16〜17MB（RSS 29MB） | 8〜9MB |
| packetflow、約 100Mbps で 60MB を送った直後 | 28MB（ピーク 30MB） | 11MB |
| 同上、GOMEMLIMIT=30MiB | 27MB（ピーク 28MB） | 13MB |
| packetflow、待たずに一気に 60MB を入れたとき | 212MB | 597MB に達した |
| userspace、SOCKS 経由で 20MB を3回受けた側 | 112MB | 121MB |
| 同上、GOMEMLIMIT=30MiB | 40MB（ピーク 83MB） | 17MB |

- 待っているときと、ふつうの速さで流しているときは、上限の半分ほどに収まる。
- 一気に流すと上限を大きく超える。Mac 用の wireguard-go は、送受信の待ち行列のバッファに上限がないため（`PreallocatedBuffersPerPool = 0`）。
  - iOS 用にビルドすると（GOOS=ios）、wireguard-go は待ち行列を 1024 個までに抑える（`queueconstants_ios.go`）。公式の WireGuard アプリもこれで 50MB に収めている。
  - そのうえで、拡張では `debug.SetMemoryLimit`（GOMEMLIMIT）を 30MB ほどにするのがよい。上の表では、これだけでピークが半分ほどになった。
- Mac で `-tags ios` を付けて同じ測り方をしようとしたが、起動の途中で止まり、測れなかった。原因は下の「`-tags ios` で止まった原因」。シミュレータでの見積もりは下の「シミュレータで動かす」。

### シミュレータで動かす（2026-11-28、Issue #4）

有料のアカウントがなくても確かめられるように、Packet Tunnel を使わず、アプリのプロセスの中で core を動かす道を足した。

**アプリの中のデバッグ用の実行**（`ios/App/DebugRun.swift`、Debug ビルドだけ）
- 画面の「Debug」タブ：init（鍵を作り npub を表示）、招待文字列の欄と Join、Start / Stop、状態（名簿のメンバー、接続、候補の数、rx/tx、Go のメモリ、footprint）。
- 状態ディレクトリは、アプリのコンテナの `Library/Application Support/nmesh`（App Group は使わない）。
- packetflow モードで動かす。設定は拡張と同じ（SOCKS と 127.0.0.1 の DNS はなし）。
  - 書き出し先（メッシュ → OS）は、OS へ渡さない。ICMP エコー応答だけ数え、ほかは捨てる。
  - ping は、IPv4 と ICMP のパケットを Swift で組み立て、`NmeshWritePacket` でメッシュへ入れる。
- 起動引数で、画面に触らずに動かせる。
  - `-nmeshAuto 1`：鍵がなければ init して `npub.txt` を書く。コンテナに `invite.txt` があれば join して、そのファイルを消す。そのあと Start する。
  - `-nmeshPing <IPv4>`：名簿を受け取ったら、その宛先へ ping を送り続ける。
  - `-nmeshPingSize`、`-nmeshPingBurst`、`-nmeshPingInterval`：流す量を変える。
  - `-nmeshPort`：WireGuard のポート（既定 41960）。
- 2秒ごとに `debug-status.json` を書く。中身は core の Status、ping の数と RTT、プロセスの phys_footprint。Go のログは `debug.log` に書く。
- Go の側には `Init` / `ID` / `Join` を足した（`nmesh init`・`id`・`join` と同じ処理。CLI の表示は変えていない）。
- Release ビルドのアプリは、core を参照しない（実行ファイル 160KB。Go の記号は入らない）。※アプリ v1 からは参照する（下の「アプリ v1」）。

**試験の手順**：`ios/sim-test.sh`
```sh
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer ios/sim-test.sh "iPhone 17 Pro"
LOAD=1 ios/sim-test.sh      # 最後に ping を多めに流してメモリも測る
```
1. Debug のアプリを作る。シミュレータを起動してアプリを入れる。
2. `-nmeshAuto 1` で起動して鍵を作らせ、終了させる。
3. 一時ディレクトリに、Mac 側のテスト用メッシュを作る。
   - `admin create`、userspace モード。
   - ポートは既定と違うもの（UDP 41950、SOCKS 41951、DNS なし）。シミュレータは Mac とポートの空間を共有するため。
   - アプリの npub を `admin add` し、招待を `simctl get_app_container` で得たコンテナへ置く。
4. アプリを起動し直す（join → Start）。Mac のメッシュ IP へ ping させる。
5. `debug-status.json` を見て、つながり、ping が返ったら結果を表示する。
6. core のテストを、シミュレータの SDK で GOOS=ios としてビルドし、`simctl spawn` でシミュレータの中で動かす。
7. 最後に、アプリと Mac の nmesh を止め、自分で起動したシミュレータを終了し、一時ディレクトリを消す。

**結果**（iPhone 17 Pro、iOS 26.4 のシミュレータ。Mac は userspace。リレーは既定の3つ）
- 名簿：起動して1秒以内に、POKE → 問い合わせ → 名簿の適用、まで進んだ（招待のあと、Mac が名簿を更新した合図を受けた）。
- 発見：実際のリレー経由で、Mac の住所の候補を9件受け取った。STUN で外から見えた住所も2件（IPv4 と IPv6）得た。
- WireGuard：ハンドシェイクができ、起動から2〜4秒で「接続中」になった（2回試した）。同じ Mac の上なので、直接の経路で届いた。
- 通信：ping（ICMP エコー）は、Mac の netstack が答えた。
  - 1秒ごと：31/31 が返った。RTT は平均 1.0〜1.1ms。
  - 1200バイト × 64個を 20ms ごと（約 3.5MB/秒）：約20秒で 57,536 個のうち 96〜99% が返った。rx/tx はそれぞれ約 70MB。
- core のテスト（GOOS=ios、シミュレータの中）：すべて通った。

**メモリ（シミュレータでの見積もり）**
- Mac の上のシミュレータの値で、実機とは違う。上限（拡張で約 50MB）と比べるのは実機で測ってから。
- footprint は、プロセスの phys_footprint（`footprint` コマンドと task_info で、ほぼ同じ値）。heap は HeapAlloc。
- アプリはデバッグ用の画面つきの Debug ビルドで、拡張ではない。そのため、SwiftUI などの分が上に乗る。

| 状況 | footprint | Go |
|---|---|---|
| アプリだけ（core を起動していない） | 24MB | - |
| つながって待っているとき（ping 1秒ごと、30秒） | 37〜39MB | heap 6〜9MB、sys 25〜30MB、goroutine 77 |
| ping 1200バイト × 64個 / 20ms を 20秒 | 35〜36MB（ピーク 41MB） | heap 3〜4MB、sys 22MB |

- core の分は、差し引きで約 13〜15MB（流しているときのピークで約 17MB）。Mac で測った packetflow の値（16〜17MB）と近い。
- GOOS=ios でビルドしているので、wireguard-go の待ち行列は 1024 個までに抑えられている。流している間も、Go の sys は 30MB を超えなかった。

**`-tags ios` で止まった原因**
- STUN の名前解決ではなかった。最初に WireGuard を作るところ（`device.NewDevice`）の前後で、GC が全体を止めたまま戻らなくなっていた。
  - 起動の直後でメモリを多く取るため、GC がそこで走りやすい。前に止まった場所は、たまたまそこだった。
  - 止まっている間、1つの goroutine が「running」のまま、ほかのスレッドは `preemptall` と待ちを繰り返していた。
  - `GODEBUG=asyncpreemptoff=1` を付けると止まらない。
- Mac で `go build -tags ios` すると、`runtime.GOOS` は "ios" になるが、ランタイムのアセンブリ（`sys_darwin_arm64.s` の `GOOS_ios`）は darwin のままになる。
  - Go の側は iOS だと思って、シグナル用のスタック（sigaltstack）を用意しない。
  - darwin の sigtramp は、自分でスタックを切り替えない。
  - そのため、非同期の割り込み（SIGURG）が効かない。関数を呼ばないループを GC が止められず、stop-the-world が終わらない。
- つまり、`-tags ios` を Mac の上で動かすこと自体が、正しくない組み合わせだった。nmesh の不具合ではない。
  - gomobile や、シミュレータの SDK を使った GOOS=ios のビルドでは、同じ処理が止まらない。シミュレータのアプリで何度も起動し、core のテストも通った。
  - 関数を呼ばない単純なループでも、Mac の `-tags ios` だけで同じように止まる。nmesh 以外でも起きる。
- nmesh の側は直していない（直すところがない）。代わりに次のようにした。
  - `core/preempt_test.go`：関数を呼ばないループが動いていても GC が終わること。子プロセスで動かし、15秒で止まらなければ失敗にする。
    - ふつうの `go test` と、シミュレータの中（GOOS=ios）で通る。
    - Mac で `-tags ios` を付けると、このテストが失敗する。
  - iOS 用のメモリなどを測るときは、Mac で `-tags ios` を付けず、シミュレータで動かす（`ios/sim-test.sh`）。
  - Mac の上で iOS 用の待ち行列の大きさを試したいときは、`device.QueueOutboundSize` などの var を書き換える。

**シミュレータでは確かめられないこと（実機が要る）**
- Packet Tunnel として動かすこと。packetFlow との受け渡し、経路、DNS の matchDomains、OS のパケットが本当に流れること。
- 拡張のメモリの上限（約 50MB）と jetsam。シミュレータは上限で止めないし、数字も Mac のもの。
- 別のネットワーク（モバイル回線など）からのホールパンチ。シミュレータは Mac と同じネットワークとポートの空間を使う。
- Wi-Fi とモバイル回線の切り替え、スリープ、バックグラウンドでの動き。
- Keychain と App Group（署名が要る）。

**有料のアカウントが要ること（まだできていない）**
- Network Extension（packet-tunnel-provider）と App Group の権限で署名すること。今の entitlements は、ファイルを置いてあるだけ。
- 実機に入れること、VPN として起動すること。`saveToPreferences` から先は、署名がないと動かない。
- 実機のメモリ（Xcode の Memory Report、jetsam の上限）。
- packetFlow の実際の速さ。
- NWPathMonitor で切り替えたあと、つながりが戻るか。

**未決（決めること）**
- **拡張からの通知**：つながった・切れた・名簿から外された、を知らせたい。
  - 拡張から UNUserNotificationCenter を使えるか、アプリを通すか。
  - アプリが閉じているときにどうするか。
- **鍵の置き場所**：
  - 今は App Group のコンテナにファイル（0600）で置く想定。
  - Keychain（App Group の共有アクセスグループ）に移すかどうか。
  - 移すなら、Go の core に鍵を外から渡す口を足す（keys.json を読まずに済むように）。
  - netkeys.json は1分ごとに書き換えるので、ファイルのままのほうが楽。
- **App Store の決まり**：VPN アプリは、個人ではなく組織のアカウントで出す必要がある（App Review Guidelines 5.4）。
  - 個人のアカウントで作れるのは、自分で使う TestFlight や開発用のビルドまで、になりそう。
  - どの形で配るかを決める。
- **コマンドの置き換え**：管理者のコマンド（admin add など）と join を、アプリの画面でどう出すか。招待文字列の受け取り方（QR コードなど）も決める。
- **packetflow のメモリの守り**：GOMEMLIMIT の値、wireguard-go の待ち行列の大きさ（iOS では var なので変えられる）。

### アプリ v1（2026-11-29、Issue #7）

docs/app-spec.html の「最初」の画面を SwiftUI で作った。日本語と英語（`ios/App/Localizable.xcstrings`、端末の言語に合わせる）。

**画面**
- タブ：端末・管理（管理者の端末のときだけ）・鍵・設定（Debug ビルドだけ、デバッグのタブも）。
- 初めての起動：端末の鍵を自動で作る（`Init`）。「招待で参加する」「新しいネットワークを作る」。
- 招待で参加：端末 ID の QR（CoreImage）とコピー。招待は QR（AVFoundation）、貼り付け、リンク（`nmesh://invite/<本体>`、URL スキームを登録）で読む。確認（ネットワーク、ドメイン、持ち主の npub、この端末の名前）は `ParseInvite` で出す。
- ホーム：VPN のスイッチ、端末の一覧（名前、IP、状態の色、最後の通信、ping）。引っぱって更新、出ている間は3秒ごと。
- 端末の詳細：名前・IP のコピー、Safari で開く（http/https とポート）、ping、保存した組み合わせ（UserDefaults）。
- 管理：ネットワークを作る（既定のドメインは §17.1）、端末を追加（招待の QR と共有）、外す、管理者の端末の一覧（見るだけ）。
- 鍵：本人の鍵（nsec を取り込む・新しく作る（→ 作らない、§19）。Keychain、`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`、共有のアクセスグループ。署名なしではアプリだけのグループ）。この端末の鍵。NIP-46 の署名役は「準備中」。→ §19 で置き換え（作らない、取り込むだけ。署名役はこの iPhone の中）。
- 設定：リレー（見るだけ）、ログ（見る・共有）、抜ける（`Leave`。端末の鍵は残す）。通知と証明書は「次の版」として出すだけ。→ 通知（切れたとき）と CA の案内（§18.2）は入った。

**Go の側**
- `core/admin.go`：`AdminCreate` / `AdminAdd`（招待を返す）/ `AdminRemove` / `AdminRoster`。CLI の `admin` はこれを呼ぶだけで、表示は前と同じ。
- `core/app.go`：`Info`（参加しているネットワークと手元の名簿）、`ParseInvite`、`Leave`、`GenerateOwnerKey`、`OwnerNpub`、`DefaultDomain`（§17.1）、`InviteLink` / `InviteFromLink`。
- 招待に、表示だけに使う `name`・`domain`・`device` を足した（省略可。前の招待もそのまま読める）。
- 状態の `peers[].state_code`（direct / no_direct / trying / waiting）。画面はこれを見る（`state` の文言は前と同じ）。
- packetflow の ping（`PacketTun.Ping`）。応答は OS へ渡さずに受け取る。拡張は `handleAppMessage` の `ping <宛先>` と `reload` で使う。
- `mobile`：上を JSON で返す入口（`Info`、`ParseInvite`、`Leave`、`AdminCreate` / `AdminAdd` / `AdminRemove` / `AdminShow`、`Reload`、`Ping` など）。

**決めたこと・まだのこと**
- 状態ディレクトリは `ios/Shared/StateDirectory.swift` の1か所だけ。今はプロセスごとのコンテナの Application Support。実機で拡張と共有するには、ここを App Group のコンテナに変える。→ App Group があればそのコンテナを使うようにした。
- §17 の証明書は core にまだないので（→ §17 は保留）、「ネットワークを作る」は今までの admin create に §17.1 のドメインを渡すだけ（本人の鍵は名前を決めるのにだけ使う）。
- アプリも core を参照するようになった（鍵・招待・管理の操作のため）。Release のアプリの実行ファイルは約 14MB（前は 160KB）。
- Debug だけ：`-nmeshDemo <画面>`（見本のデータで画面を開く。別のディレクトリに、Go の API で使い捨ての鍵から作る）、`-nmeshTab devices`、`-nmeshOpenURL <リンク>`。

### ネットワークが変わったとき（2026-11-29、Issue #9）

実機で Wi-Fi からモバイル回線へ切り替えると、つながらなくなった。
- リレーへの送信が3つとも時間切れになった。Wi-Fi のときの websocket が、すぐにはエラーにならずに残っていた。
- WireGuard が、Mac の家の IPv6 へ送り続けた（`no route to host` が約110回）。モバイル回線には IPv6 の経路がなかった。
- Mac は iPhone の古い住所のまま「接続中」と出し、新しい住所を知らなかった。

**直したこと**（`core/netchange.go`）
- 知らせ：`NetworkChanged()` は何度来てもよい。1.5秒待って1回にまとめる。5秒ごとの見回り（手元の住所と、IPv4・IPv6 の経路があるか）でも気づく。`NetworkChanged()` のときは、外から見えた住所（STUN）も確かめる。
- 本当に変わっていたら、つなぎ直す：
  - リレー：接続をすべて捨て、購読を張り直す。送信も新しい接続で行う。リレーごとに、つなぐところも含めて10秒で打ち切る。時間切れになった接続は捨てる。
  - UDP：`device.BindUpdate` でソケットを開き直す（同じポート。開けなければ空いているポート）。STUN とパンチは同じソケットなので、そのまま使える。
  - 相手：パンチで確かめた住所を忘れ、送り先を選び直す。前の LAN のプライベートアドレスや、今送れない種類（IPv4 / IPv6）の住所は使わない。送れる候補がなければ、送り先を外す（WireGuard が送り続けないように）。30秒パンチし直す。
  - すぐ問い合わせ（REQ）を送り、相手に新しい住所を知らせる。
- 受ける側（Mac など）：
  - 相手の候補が変わり、今の送り先がそこにないなら、「接続中」でも新しい候補へすぐ切り替える。
  - パンチが新しい住所から届いたら、そちらへ切り替える。返事が10秒以上ない住所は選ばない。
  - 名簿の適用などで WireGuard の設定を入れ直すときは、送り先を上書きしない。WireGuard が受信で移った住所を、古い住所に戻さないため。
- 「経路なし」（EHOSTUNREACH など）で送れなかった住所は、1分使わず、次の候補へ移る。パンチも送れない種類の候補には送らない。WireGuard の送信エラーのログは、10秒に1回にまとめる。
- 状態：ハンドシェイクが3分以内でも、受信が70秒ない（keepalive は25秒ごと）、またはつなぎ直したあとにまだ受信がないなら、「接続中」にしない。前はつながっていて今届かない相手は「つながらない」（`no_direct`）。

**テスト**
- 単体：UDP のソケットを閉じて同じポートで開き直し、STUN とパンチが届くこと。知らせをまとめること。新しい候補やパンチで送り先が切り替わること。「経路なし」と送れない種類を飛ばすこと。
- 1つのプロセスで2台（ループバック）：片方がソケットを開き直して住所が変わったあと、相手が新しい候補を知ると、ハンドシェイクがやり直されて通じること。
- 実リレーで2台（Mac の上、一時ディレクトリ）：片方を強制的につなぎ直し（ポートも変える）、0.5秒ほどで両方とも新しい住所で「接続中」に戻った。

**限界**
- 中継のサーバーはない（設計どおり。メンバーの端末による任意の中継は §23）。モバイル回線の NAT（キャリアグレード NAT、対称 NAT）と相手の NAT の組み合わせによっては、直接つながらない。そのときは「つながらない」と出る。
- 両方が同時にネットワークを変えると、新しい住所はリレー経由でしか伝わらない。リレーにつながるまで待つ。

**購読は自分で持つ（2026-12、Issue #15）**
- ネットワークが変わった直後に `panic: close of closed channel`（go-nostr v0.52.3 の `SimplePool.subMany`）で落ちた。`SubscribeMany` の購読中にリレーを閉じてプールから外すと、受信のチャネルを2回閉じることがある。
- 長く続く購読には `SubscribeMany` を使わない（`core/relaysub.go`）。
  - リレーごとに1つの goroutine が、つなぐ・AUTH（NIP-42）・購読・受信をする。切れたら 1秒から30秒まで倍に延ばしてつなぎ直す（ゆらぎあり）。
  - 受信は1つのチャネルに集める。このチャネルはこちらのもので、閉じない。同じイベントは ID で1回だけ渡す。
  - 全体を1つの ctx で止める。`reconnect` は、止めて goroutine が終わるのを待ち（最大3秒。つなぎかけで止まっても待ち続けない）、接続を閉じてから、新しく始める。
  - 分ごとの目印の変更は、同じ接続のまま購読を張り直す。
  - つないだ接続は `SimplePool.Relays` に置き、送信（`PublishMany`）も同じ接続を使う。
  - go-nostr の中で panic しても、そのリレーの goroutine で受け止め、ログに出してやり直す。
- テスト：手元の小さなリレー（websocket）で、受信しながら `reconnect` を50回、リレーの側からも切ったり止めたりする。最後のあとも届くこと、goroutine が残らないこと。
- 限界：go-nostr v0.52.3 の `Relay` は、接続を閉じるとき（こちらから閉じても、切られても）内側で `-race` に引っかかる（`Relay.close` と書き込みの goroutine の `Connection`、`ConnectionError`）。こちらのコードではないので、接続を切るテストは `-race` では動かさない。`-race` では、つながないリレーで止める・始めるを200回繰り返す。go-nostr を使わない小さな NIP-01 の実装に置き換えるのは、Issue #16 で。
- 実機の Wi-Fi ↔ モバイル回線の切り替えは、まだ実機で確かめていない。

## 17. 本人の鍵と名前（2026-11-28 kojira 決定、設計のみ。保留）

> **保留（2026-12-12）**：この節は設計だけで、作らない。名簿と招待は今の形（`admins`、招待 v1）のまま。§19 の作業で試した「持ち主つきの名簿（管理者の端末の一覧、kind 21780）、招待 v2、`nmesh owner …`、メッシュの中の署名役」は、使う場面がないので外した（PR #20 を閉じた）。必要になったら、ここから設計し直す。

### 17.1 名前（ドメイン）

- 既定のドメインは `<ネットワーク名>.<持ち主の npub の先頭8文字>.nostr`。
  - 例：持ち主 `npub1wg4g5a9a…`、ネットワーク名 `home` → 端末の名前は `mac-a.home.wg4g5a9a.nostr`。
  - 「先頭8文字」は `npub1` のあとの bech32 の8文字（40ビット）。ほかの人のネットワークと偶然ぶつかることは、まずない。
  - 1人で、家用・仕事用など、いくつもネットワークを作れる。
- `--domain` で、ほかの名前に変えられる（今と同じ）。
- `.nostr` は、`.internal` のような「使わない」と決まった名前ではない。将来、本物の TLD になったら、ぶつかる。そのときは `--domain` で変える。
- §9.1 の認証局は、このネットワークのドメインの中だけで証明書を出す（Name Constraints）。ほかのネットワークの名前になりすました証明書は作れない。
- 名前に持ち主の npub が入るので、メッシュの中の人には「だれのネットワークか」が分かる。リレーには、名前は暗号化されていて見えない（§15）。

### 17.2 本人の鍵と端末の鍵

- **本人の鍵**：持ち主の Nostr の鍵（NIP-46 で使う鍵）。ネットワークの持ち主を表す。名前（17.1）に使う。
- **端末の鍵**：端末ごとの鍵（今の keys.json の Nostr 鍵）。名簿のメンバーと、ふだんの署名に使う。
- 本人の鍵は、いつも手元にあるとは限らない（iPhone の中など）。そこで、本人の鍵は「どの端末を管理者にするか」を決めるときだけ使い、ふだんの署名は管理者の端末の鍵で続ける。

### 17.3 管理者の端末の証明書

本人の鍵で、管理者の端末に短い証明書を出す。

- 中身（Nostr イベント、kind は実装時に決める。本人の鍵で署名）：
  - `net`：ネットワークID
  - `admin`：管理者の端末の鍵（hex）
  - `exp`：有効期限（例：1年）
  - `created_at`：発行の時刻
- 名簿に、次を足す：
  - `owner`：持ち主の本人の鍵（hex）
  - `admin_certs`：管理者の端末の証明書（上のイベントそのもの）の一覧
- 署名は、ネットワークを作るときと、管理者の端末を足す・替えるときだけ必要。NIP-46 で、iPhone アプリなどの署名役に頼める。

### 17.4 確かめ方（今の「管理者の端末の鍵」を確かめている所を、全部置き換える）

今、管理者の端末の鍵（`Cfg.Admins`）で確かめているのは、次の3か所（2026-11-28 にコードで確認）。

1. **名簿の受け入れ**（`acceptRoster`）：名簿の署名者が管理者か。
2. **新しい世代の鍵の受け取り**（`handleResp` の NetKey）：送り主が管理者かメンバーか。
3. **名簿の更新の合図**（`handlePoke`）：送り主が管理者か。

これを、次のように変える。

- 端末が覚えておくのは、管理者の端末の鍵ではなく、**ネットワークID と持ち主の本人の鍵**だけにする。
- 「管理者の端末」は、名簿の `admin_certs` のうち、次をすべて満たすもの：
  - 持ち主の本人の鍵で正しく署名されている
  - `net` がこのネットワーク
  - 期限が切れていない
  - 取り消されていない（17.5）
- 1 は、名簿の署名者が「管理者の端末」であることを確かめる。名簿の `owner` が、覚えている持ち主と同じであることも確かめる。
- 2 と 3 は、受け入れ済みの名簿にある「管理者の端末」を使って確かめる。

### 17.5 管理者の端末を替える・取り消す

- **足す・替える**：本人の鍵で、新しい端末の証明書を出す。今の管理者の端末（またはその新しい端末）が、それを入れた新しい版の名簿を配る。
- **なくした・盗まれた**：本人の鍵で、取り消しの印（取り消す端末の鍵と時刻）に署名する。これを入れた名簿を、残っている管理者の端末が配る。
  - 管理者の端末が1台しかなく、その端末をなくした場合は、本人の鍵で新しい端末の証明書を出す。その新しい端末から、取り消しを入れた名簿を配る。メンバーは、名簿の版が新しく、持ち主の署名がある証明書を持つ端末からの名簿を受け入れる。
  - 盗まれた端末が先に名簿を配った場合への対策（版番号を大きくして先回りされる、など）は、実装の前に詰める。
- 名前（17.1）は持ち主の本人の鍵で決まるので、管理者の端末を替えても変わらない。

### 17.6 招待と、今のネットワークからの移り方

- 招待文字列の `admin`（管理者の端末の鍵）を、`owner`（持ち主の本人の鍵）に置き換える。招待の版（`v`）を 2 にする。
- 今の形のネットワーク（`owner` がない）は、そのまま動くようにしておく。持ち主を後から決める手順（本人の鍵で証明書を出し、名簿に `owner` を足す）を用意する。

### 17.7 決めていないこと

- 証明書と取り消しの kind 番号、有効期限の長さ。
- 盗まれた管理者の端末への対策の詳細（17.5）。
- 本人の鍵を、iPhone アプリ（NIP-46 の署名役）以外のどこに置けるようにするか（Mac のコマンドで nsec を直接使う、ほかの NIP-46 署名役、など）。

## 18. Mac の常駐、メッシュの認証局、`nmesh serve`（2026-12-01、Issue #11）

iPhone から Mac のサービス（例：Mac Window Remote）へ、Tailscale ではなく nmesh で入るための最初の段階。kojira の了承：Mac は tun モードの root の LaunchDaemon、認証局は §9.1、`nmesh serve` は送り主の端末を後ろのアプリへ渡すだけにする（どの端末を通すかは、アプリが決める）。

### 18.1 常駐（macOS の LaunchDaemon）

```sh
sudo nmesh service install [--import <状態ディレクトリ>] [--label nmesh] [--bin /usr/local/bin/nmesh]
sudo nmesh service uninstall [--purge]
nmesh service status
sudo nmesh service restart
nmesh service install --print      # plist を表示するだけ（何も変えない）
```

- **install**（root）：
  1. 今の実行ファイルを `/usr/local/bin/nmesh` に写す（`--bin` で変えられる。同じ場所なら写さない）。
  2. 状態ディレクトリ `/Library/Application Support/nmesh` を作る。持ち主は root、グループは admin、権限は 0710（admin のユーザーは中へ入れるが、一覧は見られない）。
  3. `--import <dir>` があれば、その中身を写す：keys.json、netkeys.json、config.json、roster-event.json、admin-roster.json、ca-key.pem、ca.pem、tls-cert.pem、tls-key.pem。
     - 鍵は 0600（root）。ca.pem と tls-cert.pem は 0644。
     - ctl.sock、lock、status.json は写さない。
     - 写し先に keys.json があれば止まる（上書きしない）。写し元の nmesh が動いていても止まる（同じ鍵で2つ動かすとぶつかるため）。
     - `--import` がなく鍵もなければ、`nmesh init` と同じく鍵を作る。参加していなければ、plist は書かずに止まる（`sudo nmesh join …` のあと、もう一度 install する）。
  4. config.json を常駐用に直す：`mode` を `tun`、`dns_install` を `true`、`socks` を `""` にする。`dns` が空なら `127.0.0.1:53053`。ほかの項目（listen_port、serve など）はそのまま残す。
  5. `/Library/LaunchDaemons/<label>.plist` を書き、`launchctl bootstrap system` する。
     - 動かすのは `/usr/local/bin/nmesh --dir "/Library/Application Support/nmesh" up --mode tun`。
     - RunAtLoad、KeepAlive（落ちたら10秒あけて起こし直す）、ExitTimeOut 20秒。
     - ログ（標準出力と標準エラー）は `/Library/Logs/nmesh.log`。
- **ラベル**：既定は `nmesh`（個人のドメインを逆さにした名前は使わない）。`--label` で変えられる。
- **uninstall**（root）：`launchctl bootout`、plist を消す。止まるときに nmesh が経路と `/etc/resolver/<ドメイン>` を片付けるが、落ちていた場合に備えて、nmesh が書いた resolver のファイル（`# nmesh` の行があるもの）も消す。状態ディレクトリは残す。`--purge` のときは、状態ディレクトリ（鍵を含む）と `/usr/local/bin/nmesh` も消す。
- **止まるとき**：launchd は SIGTERM を送る。`nmesh up` は SIGINT と SIGTERM で core を止め、core は WireGuard を閉じ（utun が消えると、utun に付けたメッシュの経路も消える）、`/etc/resolver/<ドメイン>` を消し、serve と DNS の待ち受けを閉じてから、終了コード 0 で終わる。
- **CLI からデーモンを見つける**：
  - root で `--dir` を省くと、`/Library/Application Support/nmesh`（今までどおり）。管理のコマンド（`sudo nmesh admin add …`、`sudo nmesh ca init`）は、これで常駐の状態を書き換える。名簿を変えるコマンドは、ctl.sock で常駐の nmesh へ知らせる（今までどおり）。
  - root でないユーザーが `--dir`（と `NMESH_DIR`）を省いて `status`・`ping`・`serve`（のちに `admin`・`networks` も、§18.3・§21.6）を実行し、`~/.nmesh/keys.json` がなく、`/Library/Application Support/nmesh` に status.json か ctl.sock があれば、そちらを見る。
  - 常駐（root）の ctl.sock は root:admin の 0660。status.json は 0644。だから admin グループのユーザーは、sudo なしで `nmesh status`、`nmesh ping`、`nmesh serve add|rm|list`（§18.3）を使える。鍵は読めない。root でない `nmesh up` の ctl.sock は、今までどおり 0600。
- **Linux**：`nmesh service` は macOS だけ。Linux では、同じコマンド（`nmesh --dir /var/lib/nmesh up --mode tun`）を systemd のユニットで動かす（`Restart=always`、`KillSignal=SIGTERM`）。

### 18.2 メッシュの認証局（§9.1 を作った）

```sh
sudo nmesh ca init                     # 管理者の端末で1回
nmesh ca show                          # 名簿の CA の要約と PEM
nmesh ca export [--format pem|mobileconfig] [--out ファイル]
sudo nmesh admin cert <端末名> [--out ディレクトリ]
```

- **CA**：ECDSA P-256、自己署名、10年。
  - Name Constraints（critical）：DNS 名は名簿の `domain` の中だけ（`PermittedDNSDomains=[domain]`）、IP は名簿の `cidr` の中だけ（`PermittedIPRanges`）。
  - `MaxPathLen 0`：中間 CA は作れない。
  - 秘密鍵は管理者の状態ディレクトリの `ca-key.pem`（0600）だけに置く。名簿にもリレーにも載せない。証明書は `ca.pem`。
- **名簿の `ca`**：CA の証明書（PEM）を、名簿の新しい項目 `ca`（省略可）に入れる。
  - `ca init` は名簿の版を上げて署名し直すが、ネットワーク鍵の世代は変えない（メンバーは変わらないため）。起動中なら、メンバーへ更新の合図を送る。
  - 前の版の端末は、知らない項目として読み飛ばす。署名は本文の文字列にかかるので、そのまま通る。`ca` のない名簿も今までどおり受け入れる（JSON に `ca` は出ない）。
  - 名簿の検査（`validate`）で、`ca` があれば、PEM の CA 証明書として読めることを確かめる。
- **サーバー証明書**：ECDSA P-256、90日。SAN は `<端末名>.<ドメイン>`（小文字）とメッシュ IP。ExtKeyUsage は serverAuth。
  - 出したあと、CA で確かめてから保存する（名前と IP の両方）。
  - 置き場所は状態ディレクトリの `tls-cert.pem`（0644）と `tls-key.pem`（0600）。
  - **管理者の端末（v1）**：CA の鍵を持つ端末の nmesh が、自分の証明書を自動で出す。起動したとき、名簿が変わったとき、1時間ごとに見て、ないとき・名前や IP や CA が変わったとき・残りが30日未満のときに出し直す。
  - **ほかのメンバー**：管理者が `nmesh admin cert <端末名>` で、`tls-cert.pem` と `tls-key.pem` を書き出す（既定 `./<端末名>-cert/`）。手で使うとき（自動の更新が使えないときなど）は、それをその端末の状態ディレクトリへ写す（安全な方法で。鍵は 0600 のまま）。
  - **ほかのメンバーの自動の更新**（2026-12-13、`certreq.go`）：serve があり、CA の鍵を持たないメンバーは、証明書がない・名前や IP が合わない・残りが30日未満のとき、自分で鍵（ECDSA P-256）を作り（鍵は端末の外へ出さない）、CSR を名簿の管理者の端末へ `POST http://<管理者のメッシュ IP>:41819/cert` で送る（WireGuard の中なので HTTP のまま。userspace は netstack から、tun は OS から）。
    - 管理者の端末（CA の鍵を持つ nmesh、tun でも userspace でも）は、メッシュ IP の 41819 だけで受ける。送り元のメッシュ IP から今の名簿のメンバーを引き（reach が許さない端末は名簿にないのと同じ、§20）、そのメンバーの名前と IP だけの証明書を出す。CSR の名前は見ない（署名と鍵の種類だけ確かめる）。同じメンバーへは10分に1回まで（429）。
    - メンバーは、受けた証明書が名簿の CA から出た、自分の名前と IP の、自分の鍵のものか確かめてから書き、「サーバー証明書を更新しました（<名前>）」を1回出す。失敗したら1分から倍にして待ち、1時間ごとまで。iOS（packetflow）は頼まない。
    - 新しい信頼の仕組みはない：認証は WireGuard の送り元（名簿の鍵）だけ。
  - serve はファイルが変わると、次の TLS の接続から新しい証明書を使う（再起動はいらない）。
- **確かめる側**：名簿の `ca` を持つ端末なら、どこでも確かめられる（`verifyServerCert`）。
- **iOS の構成プロファイル**：`nmesh ca export --format mobileconfig` で作る。
  - `com.apple.security.root` のペイロード1つ。識別子は `nmesh.<ネットワークID>`（ペイロードは `nmesh.<ネットワークID>.ca`）。UUID は CA の指紋から決めるので、同じ CA なら同じプロファイルになる。
  - iPhone で入れたあと、「設定 › 一般 › 情報 › 証明書信頼設定」で、その CA をオンにする（OS がアプリに黙ってさせないため、§9.1）。
- **iPhone の案内**（2026-12-11）：名簿に CA があり、この iPhone がまだ信頼していなければ、「端末」の画面にカード「Safari で開けるようにする（最初に1回）」を出す。設定からも開ける。
  - 何か：「この証明書は、このネットワークの管理者の端末（<端末名>）が、このネットワークのために作ったものです。アプリに最初から入っているものではありません。」
  - 何ができるか：CA の証明書の Name Constraints から「<ドメイン> の名前（と <CIDR>）にしか使えません。ほかのサイトの証明書は作れません。」
  - 名前、指紋（短い形。押すと全部）、作った日、作った端末。「管理者の端末の画面の指紋と同じか確かめてください」。
  - 1. プロファイルを入れる：アプリが `http://127.0.0.1:<空いたポート>/ca.mobileconfig` で2分だけ出し（`application/x-apple-aspen-config`、127.0.0.1 だけで待つ）、Safari で開く。Safari が「構成プロファイルをダウンロードしようとしています」を出し、「許可」で「プロファイルがダウンロードされました」になる（シミュレータで確かめた）。出ないときのために、「ファイル」に保存する道も残す。
  - 2. 設定 › 一般 › VPN とデバイス管理 › <CA の名前> › インストール（「設定を開く」のボタン）。
  - 3. 設定 › 一般 › 情報 › 証明書信頼設定 › <CA の名前> をオンにする。
  - 4. 確かめる：CA の証明書だけで、システムの信頼の設定に照らす（`SecTrustEvaluateWithError`、SSL の決まり、ネットワークは使わない）。信頼していれば、CA を作った管理者の端末（自分でなければ）の `https://<端末>.<ドメイン>/` へ HEAD でつないでみる。答えがあれば「準備できました」、なければ VPN と serve を見るように出す。
  - 署名役（§19）は、このネットワークの CA ではなく、この iPhone だけの CA（127.0.0.1 と localhost だけ）を使う。案内の流れは同じ（つなぎ先の画面のカードから）。
- **テスト**：制限の中の名前と IP は通り、ドメインの外（`www.example.com`、接尾辞だけ同じ `evilhome.mesh`）と範囲の外の IP は、CA の鍵で署名できても検証で落ちる。発行と出し直し（31日残りでは出さず、29日なら出す。名前が変わったら出す）。`ca` つきの名簿の往復と、前の版の形での読み込み。

### 18.3 `nmesh serve`

```sh
nmesh serve add :443 http://127.0.0.1:8780   # 常駐が動いていれば、admin のユーザーは sudo なしで、すぐ反映
nmesh serve list
nmesh serve rm :443
```

- **起動中の nmesh への反映**：`serve add|rm|list` は、まず ctl.sock（§18.1 と同じ見つけ方。常駐なら root:admin の 0660）の `POST /serve/add`（`{"listen","to"}`）、`POST /serve/rm`（`{"listen"}`）、`GET /serve/list` を使う。デーモンが今までと同じ検査をして config.json に保存し、その待ち受けだけを始める・閉じる（メッシュは止めない。閉じるときは開いている接続も閉じる）。始められなければ（ポートが使用中など）、config.json を元に戻してエラーを返す。つながらなければ、今までどおり config.json を直接書く（次の起動で反映）。

config.json の形：
```json
"serve": [{"listen": ":443", "to": "http://127.0.0.1:8780"}]
```

- **待ち受け**：メッシュ IP だけ。`listen` はポート（`:443` か `443`）か `<自分のメッシュIP>:443`。ほかのアドレス（`0.0.0.0` など）は受け付けない。
  - tun モード：OS の utun に付いたメッシュ IP で待ち受ける（ほかのインターフェースには出さない）。
  - userspace モード：netstack の中のメッシュ IP で待ち受ける（expose と同じ道）。
  - packetflow（iOS）では使えない。
- **TLS**：§18.2 のサーバー証明書。TLS 1.2 以上。HTTP/1.1 だけを出す（HTTP/2 の WebSocket は ReverseProxy で転送できないため）。証明書がまだなければ、TLS の接続が失敗する（ログに出す）。
- **転送**：`httputil.ReverseProxy`（Rewrite）。WebSocket などの `Upgrade` は、Go 1.20 以降の ReverseProxy がそのまま中継する（テストで確かめた）。`to` に書けるのは `http://` か `https://`（スキームがなければ `http://`）。
- **送り主の判定**：TCP の送り元の IP を、今の名簿のメンバーの IP と比べる。WireGuard の AllowedIPs が「その IP から来たパケットはその端末の鍵のもの」を保証する（§10）。
  - メンバーでなければ `403`（本文 `nmesh: not a member of this network`）。
  - 名簿は毎回のリクエストで引くので、外したメンバーは次のリクエストから 403 になる。
  - 名簿を適用したとき、外れたメンバー（またはその IP が別の端末になったもの）の、開いている接続（WebSocket を含む）を閉じる。
- 設定の誤りで serve を始められないときは、ログに出し、メッシュは止めない（常駐の起こし直しを繰り返さないため）。

**ヘッダーの約束**（Mac Window Remote などが頼る。変えるときは、ここも変える）

後ろのアプリへ渡すリクエストで、nmesh は次のようにする。

1. 送り主が付けた、名前が `Nmesh-` で始まるヘッダー（大文字小文字は問わない）を、すべて消す。
2. 送り主が付けた `Forwarded`、`X-Forwarded-For`、`X-Forwarded-Host`、`X-Forwarded-Proto` を消す。
3. `Connection` ヘッダーで、下のヘッダーを消させることはできない（hop-by-hop の処理のあとに付ける）。
4. 次を1つずつ付ける。

| ヘッダー | 値 | 例 |
|---|---|---|
| `Nmesh-Peer-Pubkey` | 送り主の端末の Nostr 公開鍵。hex、小文字、64文字 | `3bf0c63f…`（64文字） |
| `Nmesh-Peer-Npub` | 同じ鍵の npub（NIP-19 の bech32） | `npub1…` |
| `Nmesh-Peer-Name` | 名簿の端末名（UTF-8）を、RFC 3986 の unreserved（`A-Z a-z 0-9 - . _ ~`）以外のバイトをすべて `%XX`（16進は大文字）にしたもの。読むときはパーセントデコードする（`+` は空白にしない） | `iphone-air`、`my%20mac` |
| `Nmesh-Peer-Ip` | 送り主のメッシュ IP（IPv4、10進のドット区切り） | `10.77.0.3` |
| `Nmesh-Network` | ネットワーク ID（名簿の `network`、hex 16文字） | `0123456789abcdef` |
| `X-Forwarded-For` | 送り主のメッシュ IP（1つだけ） | `10.77.0.3` |
| `X-Forwarded-Proto` | `https` | |
| `X-Forwarded-Host` | 送り主が送った Host | `mac.mesh` |

- `Host` は、送り主が送ったもの（例 `mac.mesh`）をそのまま渡す。
- アプリが端末を見分けるのは `Nmesh-Peer-Pubkey`（変わらない）。名前は管理者が変えられるので、表示だけに使う。
- **アプリの側の約束**：アプリは `127.0.0.1` だけで待ち受ける。そうでないと、ほかの経路から来たリクエストが `Nmesh-*` を偽れる。同じ Mac の上のほかのプロセスは、127.0.0.1 へ直接つないで偽れる（Mac の中は信頼する前提）。

### 18.4 限界とまだのこと

- メンバーの証明書の自動の更新は、管理者の端末とメッシュの中でつながる（reach が許す）ときだけ。管理者とつながらないメンバーは `admin cert` を手で写す。
- 取り消しの仕組み（CRL など）はない。外した端末は serve の 403 で締め出すが、その端末が持っている証明書（他人のなりすましには使えない。その端末の名前と IP だけ）は期限まで有効。
- CA の鍵をなくしたら、`ca init` をやり直せない（名簿に `ca` がある）。作り直す手順はまだない。
- 名前の制限は、Apple の OS と Go が確かめる。ほかのクライアントが Name Constraints を守るかは、それぞれによる。
- Linux の `service` のコマンドはない（systemd のユニットを手で書く）。
- 実機（2026-12-09）で確かめた：iPhone の Safari から、アプリの案内で CA を信頼したあと `https://<mac>.<ドメイン>/` で Mac の serve（後ろはリモートデスクトップの web アプリ、WebSocket の映像と操作）が、今までと同じように使えた。WKWebView はまだ。
- Mac の常駐は実機の Mac に入れて動かしている（入れ替えは §18.5）。テストは plist の生成と、設定と取り込みの処理だけ。

### 18.5 sudo なしの入れ替え（自分で更新し、だめなら戻す）

起動の途中で止まる版を入れてしまい、戻すのに sudo が要ったことから。管理者ユーザーが sudo なしで常駐を入れ替えられ、だめなら自動で前の版に戻す。

```sh
nmesh service update-key init                 # 管理者ユーザーで（sudo なし）。鍵を作り、公開鍵を出す
sudo nmesh service trust-update-key <公開鍵>  # root で一度だけ（install --update-key <公開鍵> でもよい）
nmesh service update <新しい実行ファイル>      # sudo なし
nmesh service update-status                   # 最後の結果
nmesh version                                 # この nmesh の版（-ldflags "-X main.version=…"。なければ Go のビルド情報）
```

- **信頼**：ed25519 の鍵。秘密鍵は `~/.config/nmesh/update-key`（0600、seed の hex）。常駐は `/Library/Application Support/nmesh/update-keys`（root のもの。1行に1つ、公開鍵の hex）に載った鍵だけを信じる。ここへ書けるのは root だけなので、最初の1回だけ sudo が要る。
- **署名**：`"nmesh-update-v1\0" ‖ sha256(実行ファイル) ‖ 版の文字列` に ed25519。版も署名に入れるので、版の文字列だけを書き換えられない。
- **CLI**：実行ファイルが、この CPU の Mach-O か、`<それ> version` が動くかを確かめ、ハッシュを取って署名し、ctl.sock（root:admin 0660、§18.1）の `POST /service/update`（`{"path","sig","version"}`）へ送る。そのあと結果が出るまで待つ（`--no-wait` で待たない）。
- **常駐（root）**：
  1. 入れ替えの確認の途中（印がある）なら断る。
  2. ユーザーのパスを、root だけの置き場（状態ディレクトリ/update、0700）へ写す。普通のファイルだけ、512MB まで。
  3. 確かめるのは写しのほう（ハッシュと署名、この CPU の Mach-O、`<写し> version` を10秒の時間切れつきで動かし、署名の版と同じか）。写したあとにユーザーがファイルを差し替えても関係ない（TOCTOU を避ける）。
  4. 今の版を `/usr/local/bin/nmesh.prev` に残し、印 `update-pending.json`（新旧の版、期限＝今＋90秒、起動の回数、今動いているネットワーク）を書き、写しを `/usr/local/bin/nmesh` へ rename で一度に入れ替える。
  5. 応答を返してから、止まる（core を片付けて exit）。launchd（KeepAlive）が新しい版で起こし直す。
- **起動したときの見張り**（root の `up` の最初、状態ディレクトリの移り方と core.Start より前）：印があれば、起動の回数を1つ増やして書き戻し、
  - 2回目以上の起動（新しい版が健康になる前に落ちた）か、期限を過ぎていれば、すぐ戻す。
  - そうでなければ、別のゴルーチンのタイマー（60秒か期限までの残りの短いほう）で見張る。メインや core が止まって（デッドロックして）いても、このタイマーは動く。
  - 健康：ctl.sock の `/networks` が答え、入れ替えの前に動いていたネットワーク（今もオンのもの）が全部 running（WireGuard が起動し、serve を始めたところまで）。前に何も動いていなければ、ctl.sock が答えれば健康。健康なら `update-result.json` に ok を書き、印を消す（.prev は手で戻すときのために残す）。
  - 戻す：今の版を `nmesh.failed` に残し、`nmesh.prev` を `nmesh` へ rename、結果（rolled_back と理由）を書いて印を消し、ログに理由を出して exit。launchd が前の版で起こし直す。.prev がなければ戻せない（failed と書き、印を消す）。
- **限界**：前の版の中身は確かめない（入っていたもの）。印を読むのは新しい版の `up` の最初（状態ディレクトリの移り方と core.Start より前）なので、それより前（Go のランタイムの初期化など）で落ち続ける版は戻せない。そのときは今までどおり sudo で `nmesh.prev` を戻す。
- **テスト**：署名（正しい、壊れた、別の鍵）、写しを確かめること（写したあとの差し替え）、印と回数、戻すかどうか（偽の時計と一時ディレクトリ）。launchctl は呼ばない。

## 19. この iPhone の中の Nostr の署名役（2026-12-08〜12、Issue #18）

**ひとことで**：nmesh は iPhone の上の Nostr の署名役。本人の Nostr の鍵は nmesh に、頼む側は同じ iPhone のアプリや Safari の web アプリ（例：`bunker://` を貼れる web のチャット）。VPN の拡張（Packet Tunnel）は後ろでも動き続けるので、拡張の中に NIP-46 の小さなリレーを置き、口は 2 つ、署名役は 1 つ（頼む側・secret・Origin の決まり・policy は同じ、どちらも 127.0.0.1 だけ）：`ws://127.0.0.1:4869/` はネイティブのアプリ向けで証明書はいらない。`wss://127.0.0.1:4870/` は Safari の web アプリ向け（https のページは ws:// を mixed content で止める）で、証明書はこの iPhone の上で nmesh が作る（下の「TLS」、最初に 1 回信頼する）。頼む側は `bunker://<署名役の公開鍵>?relay=ws://127.0.0.1:4869&secret=…`（または `wss://127.0.0.1:4870`）を貼るだけ。つなぎ先の画面で「アプリで使う（ws://、証明書いらない）」と「Safari のウェブアプリで使う（wss://）」を選ぶ。secret はどちらの口でも 1 回だけ使える。メッシュへの参加はいらない。

kojira の決定：
- **鍵は作らない・書き出さない**：持っている Nostr の鍵（`nsec` か `ncryptsec`）を取り込むだけ。控えも作らない。
- **Face ID はどこにも使わない**。端末の守りは OS の仕事（ロックを解いた iPhone を持つ人は持ち主。盗まれた端末は、端末のロックと遠隔での消去）。鍵の取り込み・消す、頼む側の許可、決まりの変更は、ふつうのタップと確認だけ。
- **許可は頼む側ごとに 1 回**。connect が来たら、アプリが頼む側と頼んだ perms を見せ、「許可」と決まりを選ぶ：**自動で署名**（既定。許した範囲なら、拡張が通知も確認もなしに署名・暗号化・復号する）か **毎回確認**（依頼のたびにアプリでタップ）。
- **頼む側の目印は HTTP の Origin**（ブラウザが付け、ページは偽れない）。同じ Origin をもう許していれば、新しい頼む側の公開鍵（ログインし直し）でも同じ許可と決まりを使う。ちがう Origin は新しく許す。Origin のないもの（ネイティブのアプリ）は、名前は自己申告なので鍵の先頭で見せる。
- **ws:// はアプリ、wss:// は Safari**。wss:// の証明書は、この iPhone だけの CA（127.0.0.1 と localhost だけ）から出す。
- **メッシュの中の署名役と、持ち主つきの名簿（§17）は作らない**（保留。§17 の始め）。

**決まり**
- 待つのは `127.0.0.1` だけ（`0.0.0.0` ではない）。送り元が loopback でなければ 403。パスは `/` だけ。
- Origin が `null`・http(s) でない・パスやクエリつきなら、WebSocket にする前に 403。
- bunker の secret は 10 分・1 回限り、種類は「ほかのアプリ」だけ。nmesh の kind（21777〜21779）は、どの頼む側にも署名しない。
- perms を頼まなかった頼む側の既定：`sign_event`（nmesh の kind を除くどの kind も）と `nip04_*`・`nip44_*`。頼んだら、その（狭い）範囲。つなぎ先の画面で kind ごとに絞れる。
- 回数の制限：頼む側ごとに 1 分 600 件（DM を開くと復号がまとめて来る）。承認の依頼は今までどおり 1 時間 30 件。
- つなぎ先の画面：bunker（コピーと QR）、許したアプリ（Origin ごと）、決まり、最後に使った時刻と回数、外す、kind の制限。
- **大きな依頼（2026-12-14）**：NIP-46 の NIP-44 は `core/nip44x`（go-nostr の nip44 は平文 65535 バイトまで）。平文が 65536 バイト以上なら長さの前置きは `[0x00,0x00][u32 BE]` の 6 バイト（nostr-protocol/nips PR #1907。65535 までは go-nostr と同じバイト列）。平文は 1MiB まで、base64 の長さで先に断る。依頼の答え・`nip44_encrypt`・`nip44_decrypt` も同じ。WebSocket の 1 メッセージは 1.5MiB まで、64KB を超えるメッセージは全体で 2 つまで同時に扱い、取っておく答えは全体で 4MiB まで（接続 16 でもメモリは数 MiB に収まる。拡張の上限 約50MB）。nosnya の約 80KB の kind 3 の sign_event が通る。メッシュの中のリレーは NIP-46 を運ばない（署名役は 127.0.0.1 だけ）。

**TLS（2026-12-12、実機で確かめたことから）**
- 実機（iOS 26 の Safari、https のページ）では、`ws://127.0.0.1:4869` は mixed content として止められ（nmesh まで届かない）、`wss://127.0.0.1:4869` は TCP は届くが平文なので TLS で落ちた。ネイティブのアプリは ws:// でつながった。
- そこで署名役は口を 2 つにする：Safari 向けに **TLS** の `wss://127.0.0.1:4870`、ネイティブのアプリ向けに今までどおり平文の `ws://127.0.0.1:4869`（証明書いらない）。
- 証明書は、nmesh がこの iPhone で初めて使うときに作る**この iPhone だけの CA**から出す（`core/signer_local_tls.go`）：
  - CA：ECDSA P-256、10 年、CN「nmesh signer CA (this iPhone)」（前の版で作ったものは「nmesh この iPhone の署名役 CA」のまま）。Name Constraints（critical）で IP `127.0.0.1/32` と DNS `localhost` だけ。中間 CA は作れない。
  - CA の鍵は App Group の状態ディレクトリの `local-ca-key.pem`（0600）。書き出さない。CA の証明書は `local-ca.pem`。
  - サーバー証明書：IP `127.0.0.1` と DNS `localhost`、1 年（`local-tls-cert.pem`・`local-tls-key.pem`）。残りが 30 日を切ったら、待ち受けたまま出し直す。
- 案内（つなぎ先の画面）：この CA をまだ信頼していなければ、カード「Safari のウェブアプリから使う（最初に1回）／Safari のウェブアプリから使うには、最初に1回この証明書を入れます」。中身は §18.2 の iPhone の案内と同じ流れ（127.0.0.1 で 2 分だけ出すプロファイル、設定、証明書信頼設定、確かめる）。「この証明書は nmesh がこの iPhone の上で作ったもの、127.0.0.1 と localhost にだけ使える」と指紋を出す。「確かめる」は `SecTrustEvaluateWithError` と、アプリから `wss://127.0.0.1:4870/` へシステムの信頼の設定で WebSocket（ping）。手順 1 は Safari がプロファイルを受け取ったら ✓（`ServeProfileOnce` が知らせる）。2（インストール）と 3（信頼）は iOS の公開 API では見分けられないので、まとめて「信頼されています ✓」か「まだです（インストールと信頼設定の両方が必要）」を、開いたとき・アプリに戻ったときに自動で出す。設定アプリへは手で行く道を文で書く（`openSettingsURLString` は nmesh 自身の設定を開くだけ、非公開の URL は使わない）。
- ネイティブのアプリも、iOS ではシステムの信頼の設定を使う（URLSession、Network.framework）ので、プロファイルを信頼したあとは `wss://127.0.0.1:4870` にもつながる（ふつうは証明書のいらない `ws://127.0.0.1:4869` を使う）。自前の CA の束を持つクライアント（Go の既定の束を埋め込んだものなど）は、その束に CA を入れる必要がある。go-nostr の nip46 のクライアントは、CA を信頼した TLS の設定でつながることをテストで確かめた。nostr-tools（ブラウザの WebSocket）は Safari の信頼の設定に従う。

**鍵の置き場所**
- 本人の鍵：Keychain の**共有のアクセスグループ**（アプリと拡張）、`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`、同期しない、生体認証の制御なし。拡張は「自動で署名」の頼む側に、この鍵を承認なしで使う（1 回の操作の間だけ読む）。書き出さない、ログに出さない。
- 本人の鍵は作らない・書き出さない。取り込むのは持っている `nsec` か `ncryptsec`（NIP-49、パスフレーズはその場で使うだけ）。消すのは画面で確かめてから。
- 署名役の鍵（やりとりの NIP-44 に使う。本人の鍵ではない）と頼む側の記録は、App Group の状態ディレクトリの `signer.json`（0600）。この iPhone だけの CA は `local-ca.pem`・`local-ca-key.pem`（0600）。

**動き**
- 拡張：トンネルが上がったら、本人の鍵があれば `StartLocalSigner`。ネットワークに参加していなければ、経路も DNS もない VPN で署名役だけを動かす（アプリの「Nostr の署名役としてだけ使う」）。メッシュに参加していても、署名役は 127.0.0.1 だけ（メッシュの中からは届かない）。
- connect と「毎回確認」の依頼は、App Group の待ちのファイル（`signer-pending/`、0600、120 秒）→ 前に出ているアプリへは Darwin の通知、出ていなければローカル通知（中身は出さない、Origin だけ）→ アプリの画面。connect の答えには決まり（`auto`・`ask`）を入れる（`SignerApproveConnect`）。「毎回確認」の「承認」は、拡張が Keychain の本人の鍵で行う。
- core：`core/signer.go`（NIP-46 の method、secret、perms、回数の制限、承認の待ち）、`core/signer_relay.go`（127.0.0.1 の小さなリレー）、`core/signer_local.go`（`StartLocalSigner`、`LocalSignerBunker`、`SignerSetPolicy`、`SignerSetPerms`）、`core/signer_local_tls.go`（この iPhone だけの CA）、`core/owner_key.go`（本人の鍵の取り込みと 1 回の操作、頼む側の一覧）。頼む側の記録（signer.json）は `origin`・`policy`・`last_used`・`count` つき。
- 扱う method：`connect`、`ping`、`get_public_key`、`sign_event`、`nip04_encrypt`・`nip04_decrypt`、`nip44_encrypt`・`nip44_decrypt`、`switch_relays`（変えない）、`logout`。`get_relays`・`create_account` などは unknown method。依頼の id とイベントの id は 10 分覚え、同じものには答えない。依頼の created_at は今の 120 秒前〜60 秒後だけ。

**テスト**
- Go（`core/signer_local_tls_test.go`）：この iPhone だけの CA の Name Constraints（127.0.0.1/32 と localhost、critical）、制限の外の証明書は検証で落ちる、CA の鍵は 0600、サーバー証明書の SAN と 1 年、30 日前の出し直し（CA は同じ）、構成プロファイル。
- Go（`core/signer_test.go`、`core/owner_key_test.go`）：すべての method、perms と nmesh の kind、本人の鍵が答えを変えたら使わない、secret（1 回限り、10 分、まちがい 5 回で 1 時間）、同じ依頼・時刻の外、回数の制限と時間切れ、nsec・ncryptsec の取り込み。
- Go（`core/signer_local_norace_test.go`）：go-nostr の nip46 のクライアントが `ws://127.0.0.1` に、また CA を信頼して `wss://127.0.0.1` に bunker でつなぎ、`get_public_key`・`sign_event`（kind 27333・9734・1）・`nip44_encrypt`。「自動で署名」なら connect のあと承認役は呼ばれない。「毎回確認」は sign_event のたびに呼ばれ、決まりを変えると呼ばれない。kind の制限。同じ Origin の 2 つ目の頼む側は承認なしで同じ決まり、ちがう Origin は新しく承認。Origin の `null` などは 403。どちらの口も 127.0.0.1 だけで待つ。wss:// の口に平文の ws:// と、CA を信頼していないクライアントはつながらない。1 つの secret はどちらの口でも 1 回だけ。loopback でない送り元は（どちらの口でも）403。
- シミュレータ（`ios/sim-local-signer-test.sh`）：拡張は動かないので、Debug のアプリの中で同じ署名役を動かす。アプリが作った `local-ca.pem` で 127.0.0.1:4870 の証明書を検証し（openssl）、Go の nip46 のクライアントが ws:// の bunker で、またその CA だけを信頼して wss:// の bunker でつなぎ（シミュレータの 127.0.0.1 は Mac と同じ。Mac の信頼の設定は変えない）、kind 1 と 27333 に署名させる。アプリの承認は connect の 2 回だけ。

**複数の鍵（2026-12-15）**
- 本人の鍵はいくつでも取り込める（取り込むだけ、作らない・書き出さないは同じ）。Keychain は鍵ごとに 1 つの項目（service `nmesh.owner-key`、account は本人の公開鍵の hex、同じ共有のアクセスグループと `AfterFirstUnlockThisDeviceOnly`）。名前（`kSecAttrLabel`）はこの iPhone の中だけ、なければ短い npub を見せる。ネットワークからは何も取りに行かない。
- **署名役の鍵（bunker の公開鍵）は本人の鍵ごとに 1 つ**にした。1 つにすると、同じアプリ（同じ頼む側の公開鍵のまま bunker を貼り直すもの）が 2 つのアカウントを見分けられず、依頼がどの鍵のものか決まらない。宛先（p タグ）の署名役の鍵で、依頼の本人の鍵が決まる。signer.json は `owners`（本人の公開鍵・署名役の鍵）、頼む側と secret は `owner` つき。頼む側の記録・待ち・回数の制限・同じ依頼の目印は（本人の鍵、頼む側の公開鍵）ごと。
- bunker は選んだ鍵のために出す（`LocalSignerBunker(dir, owner, …)`）。secret もその鍵のものだけ使える。`get_public_key`・`sign_event`・`nip04/44_*` と「自動で署名」は、その頼む側の鍵。承認の依頼には `owner` が入り、承認の画面に「アカウント」（名前と短い npub）を出す。拡張は `OwnerKeyring`（本人の公開鍵で Keychain の項目を選ぶ）で、その依頼の鍵だけを使う。
- 「同じ Origin をもう許していれば聞かない」も、決まりと kind の変更も、同じ本人の鍵の中だけ。ほかの鍵では新しく許す。
- 前の版から：Keychain の前の項目（account `owner`）を、アプリか拡張が最初に読むときに本人の公開鍵の項目へ写し、signer.json の前の署名役の鍵・頼む側・secret をその鍵に結んでから（`SignerAdoptLegacy`）、前の項目を消す。bunker の公開鍵は変わらないので、許したアプリは決まりのまま、取り込み直しも許し直しもいらない。
- 鍵を消すと、その Keychain の項目と、その鍵の署名役の鍵・頼む側・secret を消す（画面で確かめてから）。
- 画面：鍵のタブは鍵の一覧（名前と短い npub）、追加、詳細で名前の変更と消す。接続先の画面は、鍵が 2 つ以上なら QR の上で「アカウント」を選ぶ（1 つなら今までどおり）。許したアプリの行に、どの鍵のものかを出す。
- テスト：Go（`core/signer_multi_test.go`、`TestLocalSignerTwoOwners`）で 2 つの鍵・2 つの頼む側がそれぞれの鍵で答える、同じ頼む側の公開鍵で 2 つの鍵、前の版の signer.json の移し、消すと結ばれた頼む側も消える、Origin の決まりは鍵ごと。シミュレータ（`ios/sim-local-signer-test.sh`）で、前の版の形の Keychain の項目と signer.json を置いて移させ（前の頼む側は承認なしで署名できる）、2 つ目の鍵を取り込み、それぞれの bunker でその鍵の署名。

**守れないこと・確かめること**
- **Safari の mixed content**：Safari の https のページからは ws:// は使えない（上の「TLS」）。wss:// には、この iPhone だけの CA を 1 回信頼することが要る。
- 実機（2026-12-12）で確かめた：拡張が `127.0.0.1` の 2 つの口で待ち、ほかのアプリ（ws://）と、CA を信頼したあとの Safari の web アプリ（wss://）が、後ろからでも署名を頼めた。
- **VPN がオフ**なら署名役もいない（オンデマンドで上げるのは次の版）。ほかの VPN を使っている間は、nmesh の VPN は動かない（iOS は VPN を 1 つだけ動かす）。
- 同じ iPhone の上のほかのアプリも `127.0.0.1:4869`・`4870` に届く。つなぐには secret（10 分・1 回限り）が要り、Origin（web サイト）は偽れないが、ネイティブのアプリは Origin を好きに付けられる。許すときに見せる Origin は、Safari からのときだけ確か。
- 「自動で署名」を許したアプリは、許した範囲でいつでも署名・復号できる。止めるのは、つなぎ先の画面の「外す」か決まりの変更。

## 20. 端末ごとの届く先（reach、2026-12-10、Issue #24）

**ひとことで**：ほかの人を、決めた端末にだけ招く（例：友だちは `mac` にだけ）。Tailscale の ACL の代わり。

- **名簿**：メンバーに `reach`（端末の名前の並び）を足す。省略か空なら「全員」（今までと同じ。今のネットワークは何も変わらない）。あれば、その端末はそこに書いた端末とだけ話せる。
- **決まり（対称）**：A と B がつながるのは、「A の reach が空か B を含む」かつ「B の reach が空か A を含む」ときだけ。名前は大文字小文字を区別しない。管理者も特別扱いしない。
  - 例：friend の reach が `[mac]` なら、friend↔mac はつながる（mac は空）。phone（空）は friend を許すが、friend が phone を許さないので、friend↔phone はつながらない。
- **守るのは、どの端末も自分で**（改造した friend の端末でも、ほかの端末が相手にしないので届かない）：
  - WireGuard の相手は、つながってよいメンバーだけに入れる（`applyRoster`）。
  - WireGuard が復号したパケットのうち、送り元がつながってよい相手のメッシュ IP でないものは捨てる（`reachTun`、念のための二重の守り）。
  - DNS は、つながってよい名前（と自分）にだけ答える。ほかは NXDOMAIN。
  - `nmesh serve` は、つながってよくない端末を、メンバーでないのと同じく 403 にし、名簿が変わったら開いている接続も閉じる。
  - 問い合わせ（REQ）への答え（RESP）に、つながってよくない相手には住所と WireGuard の鍵を入れない。名簿やネットワーク鍵を渡す必要がなければ、答えない。RESP を受けた側も、つながってよくない相手の住所は使わず、折り返し（FIN）も送らない。
- **止めずに反映**：名簿を受け取ると（今までと同じ `applyRoster`）、許されなくなった相手を WireGuard から外し、新しく許された相手がいれば問い合わせを送ってつなぐ。
- **管理**：
  - `nmesh admin add <npub|hex> <端末名> [--reach mac,server]`、`nmesh admin reach <端末名> <端末名,…|all>`。名簿にない名前は受け付けない。`admin show` に届く先を出す。
  - reach を変えると、名簿の版を上げて署名し直し、メンバーへ合図を送る（ほかの管理の操作と同じ）。メンバーは変わらないので、ネットワーク鍵の世代は変えない。
  - `admin add|reach|remove|show` は、起動中の nmesh があれば ctl.sock の `POST /admin`（`{"args":[…]}`）で頼む（§18.3 の serve と同じ。常駐なら root:admin の 0660）。なければ今までどおり状態ディレクトリを直接書く。`create` と `cert` は今までどおり（sudo）。
  - **注意**：常駐が動いている間は、admin グループのユーザーが sudo なしでネットワークを管理できる（端末を足し、招待を出せる）。
  - iOS の管理の画面：端末を足すときに「届いてよい端末」（既定は「すべての端末」、外すと名簿の端末から選ぶ）。メンバーを開くと変えられる。
  - 招待（QR・リンク）には何も足さない。reach は名簿にだけある。
- **端末を外したとき**：ほかのメンバーの reach に残ったその名前は消さない（消して空になると「全員」に変わってしまうため）。あとで同じ名前の端末を足すと、その端末にも届く。
- **限界**：reach を絞った端末にも、名簿とネットワーク鍵は今までどおり届く。名簿から、ほかの端末の名前とメッシュ IP は分かる。ただし、ほかの端末が相手にしないので、つながれない。
- **テスト**：決まりの単体テスト、admin add/reach（名前の検査、all、版、鍵の世代）、`reachTun`、DNS と serve、ctl.sock の `/admin`。userspace の3台（mac・phone は全員、friend は `[mac]`）：friend↔mac と phone↔mac は ping が通り、friend↔phone は通らず、phone に friend の WireGuard の相手がない。friend が自分で phone を相手に入れても届かない。friend を全員にすると止めずに friend↔phone が通り、戻すと切れる。

## 21. 1台で、いくつものネットワークに同時に入る（2026-12-13、Issue #26。Go の core・CLI・Mac の常駐・iOS は実装済み、§21.12、§21.13）

**ひとことで**：会社のネットワークと自分のネットワークに、同じ端末から同時に入る。切り替えはしない。行き先の IP（範囲）と名前（ドメイン）で、どのネットワークへ送るかが決まる。両方に入っている端末は、両方から届く。ただし、ネットワークどうしをつなぐことはしない。TestFlight の前に作る。

### 21.1 形：1台に、独立した参加が N 個

- 1つの参加（以下「ネットワーク」）は、今の1台分の状態をそのまま持つ：端末の鍵（Nostr と WireGuard）、ネットワーク鍵（netkeys）、名簿、設定、CA、serve、forward、expose。ネットワークどうしで共有する状態はない。
- **端末の鍵はネットワークごとに別**（決定）。
  - 理由：同じ鍵だと、会社の管理者に自分の npub が分かり、ほかのネットワーク（家）の名簿やリレーの記録と結びつけられる。別の鍵なら、鍵からは結びつかない。
  - 単純さの点でも損は小さい：今の Mesh は1つの鍵を前提に書かれているので、ネットワークごとに今の Mesh を1つずつ動かせば、中身はほとんど変えなくてよい。
  - 鍵で結びつかなくても、住所の候補（同じ LAN の IP、同じ外の IP）からは、両方のネットワークにいる人（や、手を組んだ両方の管理者）には同じ端末だと分かる。そこまでは隠さない。リレーからは、今までどおり IP と時刻しか見えない。
- **WireGuard の鍵もネットワークごとに別**（同じ理由。今の keys.json の `wg_sk` がネットワークごとにある）。
- **UDP のポートもネットワークごとに1つ**（決定）。
  - 1つのポートを分けて使う形（相手の鍵で振り分ける）は、WireGuard の鍵がネットワークごとに違うので、ハンドシェイクの mac1 で宛先の鍵を見分け、データのパケットは受け手の index で振り分ける、という自前の Bind が要る。STUN とパンチも振り分けが要る。作れるが、今の作りを大きく変える。
  - ポートを分ければ、wireguard-go の Device、STUN、パンチ、ネットワークの変化の処理（§16）が、ネットワークごとに今のまま動く。iOS の拡張（NEPacketTunnelProvider は1つ）の中でも、Go がソケットを何個開いても問題ない（今も Go が開いている）。
  - 代わりに、NAT の対応づけ、STUN、keepalive がネットワークの数だけ増える。数個なら問題ない。
  - ポートは参加のときに決めて、そのネットワークの config.json の `listen_port` に書く。最初のネットワークは今の値（既定 41820）。次からは 41821、41822…のうち、ほかのネットワークが使っておらず、実際に開けるもの。`0`（空いているポート）も今までどおり書ける。
- **線の上の決まり（ワイヤープロトコル）は、ネットワークごとに今と同じ**。名簿、告知（kind 21777）、REQ/RESP/FIN/POKE、パンチ、WireGuard、どれも変えない。だから、前の版の nmesh（1つのネットワークだけの端末）は、新しい版の端末と、同じネットワークの中でそのまま話せる。招待には、表示と確かめにだけ使う `cidr` を足す（省略可。前の版は知らない項目として読み飛ばす。§21.2）。
- **署名役（§19）は端末に1つ**。どのネットワークにも属さない。本人の鍵、signer.json、この iPhone だけの CA は、状態ディレクトリの一番上に置く。

### 21.2 アドレスと経路

**範囲（CIDR）とドメインは、ネットワークごとに1つ**（名簿の `cidr`、`domain`。今と同じ）。

**ぶつかりの検査**（`core/overlap.go`）：
- 範囲：この端末のほかのネットワークの範囲と、1アドレスでも重なれば受け付けない（片方がもう片方を含む場合も）。
- ドメイン：ほかのネットワークのドメインと同じか、片方がもう片方の末尾（ラベルの区切りで。例 `mesh` と `home.mesh`）なら受け付けない。名前の問い合わせをどちらへ回すかが決まらないため。大文字小文字は区別しない。
- LAN：この端末のインターフェースのアドレス（nmesh 自身が作ったものを除く。ほかの VPN、別の nmesh のプロセスの utun を含む）が範囲に入っていれば受け付けない。Tailscale の範囲（100.64.0.0/10）と、iOS のトンネルの DNS に使う 198.18.0.0/15（§21.3）と重なる範囲も受け付けない。
- 検査する時：
  1. `admin create`（作るとき）。
  2. `join`（招待を読んだとき）。招待に `cidr`・`domain` があれば、その場で調べる。
  3. 最初の名簿を受け取ったとき（前の版の招待で `cidr` がなかったとき）。ぶつかっていれば、そのネットワークは動かさない（WireGuard も経路も作らない）。状態に `conflict`（理由つき）を出す。
- エラーの文（例）：「このネットワークの範囲 10.77.0.0/16 は、この端末の別のネットワーク『home』（10.77.0.0/16）と重なります。管理者に、ほかの範囲（例 10.91.0.0/16）でネットワークを作り直してもらってください。」LAN のときは「この端末の LAN（en0、10.77.1.0/24）と重なります」。ドメインのときは「名前 mesh は、別のネットワーク『home』と同じです」。
- 範囲は作ったあとで変えられない（今と同じ）。だから「作り直す」になる。
- **新しく作るときの既定の範囲を変える**：今はどのネットワークも 10.77.0.0/16 なので、2つ目で必ずぶつかる。`--cidr` を省いたら、10.64.0.0〜10.191.0.0 の /16 から乱数で選び、この端末のほかのネットワークと LAN と重ならないものにする。今あるネットワークは 10.77.0.0/16 のまま（変えない）。ドメインの既定（CLI は `mesh`、iOS は §17.1）は変えない。ぶつかれば `--domain` を出すように言う。
- 動いている間に LAN の方が変わって重なったら（たとえば 10.77.1.0/24 の Wi-Fi に入った）、止めずにログと状態に警告を出す（より細かい LAN の経路が勝つので、そのアドレスへは届かない）。

**経路**
- Mac・Linux の tun モード：**ネットワークごとに utun（Linux は nmesh0、nmesh1…）を1つ**。今の `tunMode` がネットワークごとに動き、そのネットワークの範囲だけを自分の utun へ向ける。OS の経路表が行き先の範囲で振り分ける。送り元のアドレスも OS がその utun のアドレスを選ぶ。Linux の名前はネットワークの config.json の `tun_name` に、参加のとき空いている名前を書く。
- iOS の packetflow：packetFlow は1つしかないので、Go に**振り分け役**（`core/router.go`）を置く。
  - OS → メッシュ：パケットの宛先がどのネットワークの範囲かで、そのネットワークの PacketTun へ渡す。どこにも入らなければ捨てる。
  - メッシュ → OS：各ネットワークの WireGuard が復号したパケットを、1つの書き出し先（packetFlow.writePackets）へまとめる。
  - iOS の設定：アドレスは各ネットワークの自分の IP（/32）を全部、includedRoutes は各ネットワークの範囲を全部。
- userspace モード：ネットワークごとに netstack が1つ。SOCKS は端末に1つで、名前（`端末名.ドメイン` ならドメインで、IP なら範囲で）からネットワークを選ぶ。ドメインのない端末名が2つのネットワークにあれば、あいまいなので断る（ログに出す）。expose と forward はネットワークごとの設定（そのネットワークの netstack で待つ・つなぐ）。

**つながない（bridging しない）**：両方に入っている端末は、ネットワークの間でパケットを中継しない。設定に頼らず、各ネットワークの出入口で確かめる（`reachTun` に足す。前の版の相手も WireGuard の AllowedIPs で送り元を確かめるので、二重になる）：
- 入るとき（ネットワーク A の WireGuard → OS）：送り元が A のつながってよい相手（§20、今と同じ）で、**宛先が A での自分の IP** のものだけを通す。これがないと、A のメンバーが、宛先を B での自分の IP にしたパケットを A のトンネルで送り、OS（宛先が自分のアドレスなら、どのインターフェースから来ても受ける）が、B の IP で待っているサービスへ届けてしまう。
- 出るとき（OS → A の WireGuard）：送り元が **A での自分の IP** のものだけを通す。Mac で IP の転送（`net.inet.ip.forwarding`）がオンになっていても、B から来たパケットが A へ出ていかない。
- 名前の問い合わせ（DNS）は、この端末の OS からのものにだけ答える（Mac は 127.0.0.1、iOS はトンネルの中の DNS のアドレス）。メッシュの IP では DNS を待たない（今と同じ）。

### 21.3 名前（DNS）

- 端末に1つの DNS の答え役が、すべてのネットワークのドメインに答える。問い合わせの名前の末尾で、そのネットワークの名簿を引く（今の `dnsAnswer` をネットワークごとに呼ぶ）。どのドメインでもなければ REFUSED（今と同じ）。
- Mac：待ち受けは今と同じ1つ（`127.0.0.1:53053`）。`/etc/resolver/<ドメイン>` をネットワークごとに書く（中身は同じ待ち受け）。ネットワークを抜けた・止めたら、そのファイルだけを消す。Linux は、そのネットワークの tun に `resolvectl domain` で付ける（今と同じ）。
- iOS：NEDNSSettings は1つだけなので、DNS のアドレスを**ネットワークによらない決まったアドレス `198.18.0.53`** にする（198.18.0.0/15 は試験用の予約で、ふつうのネットワークでは使われない。署名役だけのときのアドレス 198.18.0.1 と同じ範囲）。includedRoutes に `198.18.0.53/32` を足す。振り分け役が、このアドレスの UDP 53 を WireGuard に渡さずその場で答える（今の `answerTunnelDNS` と同じ処理を、範囲の最後のアドレスではなくこのアドレスで）。matchDomains は、オンのネットワークのドメインを全部。
  - 今の「範囲の最後のアドレス」は使わなくなる。狭い範囲で端末の IP と当たる問題（§16）もなくなる。

### 21.4 届く先（reach、§20）

- ネットワークごとに今のまま。名簿の `reach` はそのネットワークの中の名前だけを指す。A の reach で B の端末を許すことはできない（名前が A の名簿にないので受け付けない）。

### 21.5 serve

- ネットワークごとの設定（そのネットワークの config.json の `serve`）。待ち受けは、そのネットワークでの自分の IP だけ。TLS の証明書はそのネットワークの CA から出たもの（`networks/<id>/tls-cert.pem`）。送り主の判定は、そのネットワークの名簿と reach（今と同じ）。
- 同じポート（例 :443）を、A と B の両方で別々に serve できる（IP が違う）。
- 後ろのアプリへの `Nmesh-Network` は、そのネットワークの ID（今と同じヘッダー）。端末の鍵はネットワークごとに違うので、`Nmesh-Peer-Pubkey` で端末を見分けるアプリは、`Nmesh-Network` と組で見る。
- CLI：`nmesh --net <名前> serve add :443 http://127.0.0.1:8780`。ネットワークが1つだけなら `--net` は要らない。

### 21.6 CLI とデーモン

**1つのプロセスで、すべてのネットワーク**：`nmesh up`（と常駐）は1つ。core の `Node` が、オンのネットワークごとに今の `Mesh` を1つずつ動かし、端末に1つのもの（DNS の答え役、SOCKS、ctl.sock、status.json、iOS の振り分け役）を持つ。1つのネットワークが止まっても（名簿の検査の失敗、ぶつかり）、ほかは動き続ける。

**状態ディレクトリ**
```
<dir>/                     （例 ~/.nmesh、/Library/Application Support/nmesh、iOS は App Group）
  config.json              端末に1つ：mode、socks、dns、dns_install、mtu
  status.json              全部のネットワークの状態（{"networks":[…]}）
  ctl.sock、lock
  signer.json、local-ca*.pem、local-tls-*.pem   署名役（§19、iOS）
  pending/<npub の先頭16文字>/keys.json        参加の前の端末の鍵（下の「参加」）
  networks/<ネットワークID>/
    keys.json              このネットワークでの端末の鍵（Nostr と WireGuard）
    config.json            network、admins、relays、stun、listen_port、tun_name、expose、forward、serve、enabled
    netkeys.json、roster-event.json、admin-roster.json
    ca.pem、ca-key.pem、tls-cert.pem、tls-key.pem
```
- ネットワークを抜けるときは `networks/<id>/` を丸ごと消す（鍵も）。ほかのネットワークには触らない。
- `enabled`（既定 true）は、そのネットワークを動かすかどうか（§21.7 のオン・オフ）。

**参加（鍵がネットワークごとなので、流れが少し変わる）**
- 管理者は、参加する端末の npub を `admin add` に渡す（今と同じ）。その npub は、そのネットワークのための新しい鍵のもの。
- `nmesh id --new`（iOS は「招待で参加する」の画面を開いたとき）：新しい鍵を `pending/` に作って npub を出す。`nmesh init` は、一番上の config.json と、最初の1つを作る（表示は今と同じ）。`nmesh id` は、各ネットワークでの npub と、`pending/` の npub を出す。
- `nmesh join <招待>`：招待の `for` と同じ鍵を `pending/` から探し、`networks/<ネットワークID>/` へ移す。§21.2 の検査、ポートと tun の名前の割り当てをしてから。
  - `for` に合う鍵がなければ断る（「この招待は、この端末のどの ID 宛てでもありません」）。
  - `for` が空の招待（だれでも使える）なら、新しい鍵を作って使う（`pending/` は使わない）。
  - 同じネットワーク ID にもう入っていれば断る。
  - 使った鍵は `pending/` から消えるので、2つのネットワークで同じ鍵を使うことはない。
- `admin create`：新しい鍵を作って（`pending/` は使わない）、新しいネットワークを作る。

**選び方**
- `nmesh --net <名前|ドメイン|ID（先頭の一部でよい）> <コマンド>`。環境変数 `NMESH_NET` でもよい。名前は名簿の `name`。
- ネットワークが1つだけなら、省いてよい（今と同じ使い方になる）。2つ以上で、ネットワークが要るコマンドに省くと、一覧を出してエラーにする。
- 行き先から決まるものは、`--net` なしで決める：`nmesh ping <端末名.ドメイン|IP>`。ドメインなしの端末名は、1つのネットワークにだけあればそれ、2つ以上にあればエラー。
- `--net` が要るもの：`admin …`、`serve …`、`forward …`、`expose`、`leave`、`ca …`、`id`（1つだけ見るとき）。
- `nmesh networks`：一覧（名前、ID、ドメイン、範囲、この端末の名前と IP、オン・オフ、つながっている数、ぶつかりの警告）。`nmesh networks on|off <net>` でオン・オフ（起動中なら止めずに反映）。
- `nmesh status`：すべてのネットワークを、ネットワークごとに見出しをつけて出す。`--net` で1つに絞る。
- `nmesh leave --net <net>`：そのネットワークだけ抜ける。

**ctl.sock**
- 今の口（`/ping`、`/reload`、`/serve/*`、`/admin`）に `net`（クエリ `?net=` か JSON の `"net"`）を足す。CLI の選び方と同じく、省いてネットワークが1つならそれ、2つ以上なら 400（一覧つき）。`/ping` は宛先から決まれば省いてよい。
- 足す口：`GET /networks`、`POST /networks/enable`（`{"net","on"}`）、`POST /networks/reload`（join・leave・create のあと、デーモンにネットワークを足す・外すのを知らせる）。
- 権限は今と同じ（常駐なら root:admin の 0660）。

**今の状態ディレクトリからの移り方（自動で1回、決定）**
- 一番上に `keys.json` があって `networks/` がなければ、ロックを取って次をする（`core/migrate.go`、どのコマンドでも、起動のときでも）：
  1. config.json の `network` が空でなければ、`networks/<その ID>/` を作り、keys.json、netkeys.json、roster-event.json、admin-roster.json、ca.pem、ca-key.pem、tls-cert.pem、tls-key.pem を移す（rename、権限はそのまま）。
  2. config.json を2つに分ける：端末の項目（mode、socks、dns、dns_install、mtu）は一番上に残し、ほかはネットワークの config.json へ。
  3. 参加していなければ（鍵だけ）、keys.json を `pending/` へ移す。
  4. status.json は消す（次の起動で新しい形で書く）。
- **鍵はそのまま移すので、ほかの端末からは何も変わらない**（同じ npub、同じ WireGuard の鍵、同じ IP、同じポート）。作り直しも参加し直しもいらない。
- 移ったことはログに1行出す。前の版の nmesh でこのディレクトリを使うと「鍵がありません」で止まる（戻すときは、手でファイルを一番上へ戻す）。
- 常駐の `service install --import <dir>` は、写したあとに同じ移り方をする（写し元が前の形でも、新しい形でもよい）。
- 判断の理由：処理はファイルの移動と config.json の分け方だけで、失敗しても元のファイルは消さない（rename は1つずつ、最後に一番上の config.json を書き換える。途中で止まったら、次に続きからやり直せる順にする）。

**今動いているものを壊さない**
- Mac の常駐（Mac↔iPhone のネットワーク）：新しい版の nmesh を入れて起こし直すと、上の移り方で `networks/<id>/` へ移る。鍵、IP、ポート、utun の経路、`/etc/resolver/<ドメイン>` は今と同じ。iPhone のアプリが前の版でも、同じネットワークの中なので話せる（線の上の決まりは同じ）。アプリと常駐を上げる順番は問わない。
- 別の状態ディレクトリで動く、前の版の nmesh（サーバーのネットワーク）：新しい版はそのディレクトリに触らない（`--dir` で別のところを見ている限り）。サーバーを新しい版に上げたら、そのときに同じ移り方をする。前の版のサーバーと新しい版の端末は、同じネットワークの中でそのまま話せる。
- 同じ Mac で2つの nmesh のプロセスが動く場合：ポート（§21.1 の割り当ては実際に開けるかを確かめる）、`/etc/resolver/<ドメイン>`（nmesh 以外、または別のプロセスのファイルがあれば、今と同じく触らない）、範囲（ほかのプロセスの utun のアドレスは LAN の検査で見つかる）でぶつからないようにする。
- 確かめる手順（実装のあと）：手元の一時ディレクトリに前の版（main の今のコミット）のビルドで作ったネットワークを、新しい版で移して動かし、前の版の端末と ping と serve が通ること。常駐とサーバーで試すのは、その後で kojira が行う。

### 21.7 iOS

**トンネルは1つ**：オンのネットワークを全部、1つの Packet Tunnel に乗せる（iOS は VPN を1つしか動かさない）。署名役（§19）も同じトンネル。

**ネットワークごとのオン・オフ**
- オフ：そのネットワークの Mesh を止め（リレー、WireGuard、ソケットを閉じる。ほかの端末からは「つながらない」に見える）、そのネットワークの範囲、アドレス、ドメインを外した設定で `setTunnelNetworkSettings` をやり直す。トンネルは止めない。ほかのネットワークと署名役は動き続ける。
- オン：Mesh を起こし、名簿に自分が載るのを待ってから、設定に足す（今の `waitForRoster` をネットワークごとに）。
- 全部オフでも、署名役のためにトンネルは残る（今の「署名役だけ」の設定）。
- 設定をやり直すとき、ほかのネットワークの経路とアドレスは同じなので、開いている接続はそのまま続く見込み。実機で確かめる（§21.10）。
- アプリ → 拡張：`sendProviderMessage` に `networks`、`net-enable <id> on|off`、`net-added <id>`、`net-removed <id>` を足す。今の `status`、`ping`、`reload` は `net` を取る。

**画面**
- ホーム：ネットワークの一覧（名前、ドメイン、オン・オフのスイッチ、つながっている数、ぶつかりの警告）と、VPN 全体のスイッチ。「＋」から「招待で参加する」「新しいネットワークを作る」。
- ネットワークの詳細：今のホームと同じ中身（端末の一覧、端末の詳細、ping、Safari で開く）、管理（そのネットワークの管理者のときだけ。端末を足す、外す、reach）、CA の案内、この端末の名前と ID、抜ける。
- ネットワークが1つだけなら、今の画面に近い形（一覧を飛ばして詳細を出す）。
- 鍵：本人の鍵（署名役、端末に1つ）。端末の鍵は、ネットワークの詳細に移す。
- 招待で参加：画面を開くと新しい鍵（`pending/`）を作り、その ID（QR）を出す。招待を読んだら、§21.2 の検査の結果を確認の画面に出す（ぶつかれば参加させない）。使われなかった `pending/` の鍵は、30日たったら消す。

**通知**：つながった・切れた・外された、にネットワークの名前を入れる（例「home：mac とつながりました」）。通知の id もネットワークごとに分ける。

**CA の案内**：ネットワークごと。構成プロファイルは今でもネットワーク ID ごとに別（識別子 `nmesh.<ネットワークID>`）なので、そのまま並べて入れられる。どのネットワークの CA かを、名前・ドメイン・指紋で出す（§18.2 と同じ）。

**拡張のメモリ（上限 約50MB）の見積もり**
- 今の1つのネットワーク：core の分は約13〜17MB（§16）。
- 1つ増えるごとの分（見積もり）：待っているとき +3〜5MB（WireGuard の Device とその goroutine、リレー3つの websocket と購読、netkeys、名簿）。流しているとき、iOS 用の wireguard-go は Device ごとに待ち行列のバッファを最大 1024 個 × 約1.7KB を3つの置き場で持つので、最悪 +5MB ほど上乗せ。
- 3つで、待っているとき約 25〜30MB、流しているときのピークで約 35〜40MB。上限の内に収まる見込み。そのため、拡張で `debug.SetMemoryLimit` を 30MB にする（§16 の勧め）。
- 1台で同時にオンにできる数は、ひとまず iOS では 4 までにする（5つ目をオンにしようとすると止める）。実機で3つのときを測ってから、変えるかを決める。Mac と Linux には制限を設けない。

### 21.8 署名役（§19）

- 端末に1つ。どのネットワークにも属さない。本人の鍵、signer.json、この iPhone だけの CA は、状態ディレクトリの一番上に置く（今と同じ場所なので、移り方では動かさない）。
- ネットワークを抜けても、全部オフにしても、署名役は動き続ける。

### 21.9 安全のための決まり

- **ネットワークどうしは見えない**：ネットワークごとに、鍵、ネットワーク鍵、リレーへの接続、名簿が別。A のメンバーは、B の名簿、B のメンバー、B での自分の鍵を知らない。
- **共有の端末は、両方から届く。ただし、それぞれ自分の IP でだけ**：
  - A での IP（serve、expose）には A のメンバーだけ、B での IP には B のメンバーだけが届く（serve はネットワークごとの IP で待ち、§21.2 の「入るとき」の検査が、A のトンネルから B の IP へ来たパケットを捨てる）。
  - 注意：Mac で、すべてのアドレス（0.0.0.0）で待つサービス（ssh など）は、今でもメッシュのメンバーから届く。2つのネットワークに入ると、**両方のネットワークのメンバーから届く**。片方だけにしたいサービスは、`nmesh serve` で出すか、そのネットワークでの IP だけで待つようにする。reach（§20）は、ネットワークごとに相手を絞れる。
- **中継しない**：§21.2 の「出るとき」「入るとき」の検査で、OS の転送の設定によらず、A から B へパケットは渡らない。
- **抜ける・外されるは、そのネットワークだけ**：A で外されると、A のネットワーク鍵の世代が変わり、A の接続が切れる。B の鍵、名簿、接続には触らない。A を抜けると `networks/<A>/` だけを消す。
- **管理者の権限もネットワークごと**：A の管理者の鍵は A の名簿にしか署名できない。ctl.sock の `/admin` は `net` で選んだネットワークの状態ディレクトリだけを使う。
- リレーから見えるもの：今と同じ（IP、時刻、件数、大きさ）。ネットワークが増えると、同じ IP からの接続が増える。リレーが同じ端末だと推し量ることはできる。

### 21.10 進め方とテスト

**1. Go の core（複数のネットワーク）**
- `core/networks.go`：状態ディレクトリの形、ネットワークの一覧、`--net` の選び方、`pending/` の鍵、join（`for` で鍵を選ぶ、同じネットワークを断る、ポートと tun の名前の割り当て）、leave、enabled。
- `core/migrate.go`：§21.6 の移り方。
- `core/overlap.go`：範囲、ドメイン、LAN、予約の範囲の検査。既定の範囲を乱数で選ぶこと。
- `Node` が `map[ネットワークID]*Mesh` を持つ。端末に1つの DNS の答え役（ドメインで振り分け）、SOCKS（名前と IP で振り分け）、status.json（`networks`）。1つの Mesh が失敗しても、ほかは止めない。
- `reachTun` に、宛先（入るとき）と送り元（出るとき）の検査を足す。
- `core/router.go`：packetflow の振り分け役と `198.18.0.53` の DNS。
- 単体テスト：
  - 移り方：前の形のディレクトリ（参加済み、管理者、鍵だけ）→ 新しい形。鍵が同じ、config.json の分け方、2回目は何もしない、途中で止めたあとの続き。
  - 選び方：名前、ドメイン、ID の先頭、あいまい、1つだけなら省ける。
  - ぶつかり：範囲の重なり（同じ、含む、含まれる）、ドメイン（同じ、末尾、大文字小文字）、LAN、100.64/10、198.18/15。招待に `cidr` がないときの、最初の名簿での検査（動かさず `conflict` を出す）。
  - 参加：`for` に合う `pending/` の鍵が使われ、消えること。合わない招待、同じネットワークへの2回目は断る。ポートの割り当て。
  - 振り分け役：宛先の範囲で正しい PacketTun へ。どこでもない宛先は捨てる。DNS をドメインで振り分ける。
  - 検査：A のトンネルから来た、宛先が B での自分の IP のパケットを捨てる。送り元が A での自分の IP でないパケットを A へ出さない。
- **userspace の e2e（ループバック、1つのプロセス、リレーなしのテスト用の道）**：ネットワーク A（`alpha` と共有の `shared`）と B（`bravo` と `shared`）。
  - `alpha`↔`shared`（A）と `bravo`↔`shared`（B）で ping と HTTP（serve を含む。A と B の両方で :443、別の後ろ）が通る。
  - `shared` の A での npub と B での npub が違う。WireGuard の鍵も違う。
  - 中継しない：`alpha` から B の範囲へは届かない（SOCKS が断る）。`alpha` が自分の WireGuard で、宛先を `shared` の B での IP にしたパケットを送っても、`shared` は捨てる（B の serve に届かない）。`bravo` から `shared` の A での serve へも届かない。
  - 独立：A から `shared` を外す → B の ping は途切れない。`shared` が A を抜ける → B は続く。A をオフ → B は続き、オンに戻すと A がつながる。
  - `shared` の DNS：`alpha.<A のドメイン>` と `bravo.<B のドメイン>` が引ける。ドメインの外は REFUSED。
  - ぶつかり：A と同じ範囲の C への参加は断られる。
  - 前の版との組み合わせ：`alpha` は1つのネットワークだけの今の形（移り方の前の状態ディレクトリから起動）でも、`shared` とつながる。
- 実リレーでの確認（手元の一時ディレクトリ）：前の版（main の今のコミット）のビルドで作った2台のネットワークに、新しい版の1台を参加させる。新しい版の2つ目のネットワークも作り、両方で ping と serve を確かめる。

**2. CLI とデーモン**
- `--net`、`NMESH_NET`、`nmesh networks [on|off]`、`id --new`、`join`、`leave`、`status`（全部）、`ping` の宛先からの選び方。
- ctl.sock の `net`、`/networks`、`/networks/enable`、`/networks/reload`。join・create・leave のあと、起動中のデーモンへ知らせて、止めずに足す・外す。
- tun モードでネットワークごとの utun、`/etc/resolver/<ドメイン>` をネットワークごと、Linux の tun の名前の割り当て。
- `service install --import` のあとの移り方。
- テスト：CLI の引数（選べない・あいまいのエラー文）、ctl.sock の口（`net` あり・なし・1つだけ・あいまい）、resolver のファイルの作り方と片付け（一時ディレクトリで）、plist は変わらないこと。
- tun モードの2つのネットワークは root が要るので、自動のテストにはしない。手で確かめる手順を書く（常駐には触らない）。

**3. iOS**
- 最初に実機で確かめる：1つの packetFlow に、アドレスを2つ（/32 を2つ）と範囲を2つ入れたとき、OS が範囲 B への接続の送り元に B のアドレスを選ぶか。
  - 選ばない場合は、振り分け役で、B へ出るパケットの送り元が B の自分の IP でないとき、B の IP に書き換え、戻りのパケットの宛先を元に戻す（5つ組で覚える小さな表。数の上限と、使わなくなったら消す時間を決める）。この場合だけ作る。
- 振り分け役と DNS（`198.18.0.53`）、ネットワークごとのオン・オフ、設定のやり直し、通知、画面（一覧と詳細）、参加の流れ（`pending/` の鍵）、CA の案内、`SetMemoryLimit`。
- `mobile` の入口に `net` を足す（`Info` は一覧、`Leave`、`Admin*`、`Ping`、`Status`）。
- シミュレータ（`ios/sim-test.sh` を2つのネットワークに）：Mac の上の2つのテスト用ネットワークに Debug のアプリを両方参加させ、両方へ ping。片方をオフにしても、もう片方の ping が続くこと。
- 実機：2つのネットワーク（家と会社の見立て）で、Safari で両方の serve を開く。片方をオフにして、もう片方の接続が切れないこと。3つのネットワークで拡張のメモリ（待っているとき、流しているとき）を測り、§21.7 の上限を決める。

### 21.11 決めたことのまとめ

- 端末の鍵（Nostr と WireGuard）、UDP のポート、utun（Mac・Linux）は、ネットワークごとに別。線の上の決まりは変えない。
- 範囲とドメインのぶつかり、LAN との重なりは、作るとき・参加のとき・最初の名簿で断る。新しく作るネットワークの既定の範囲は乱数の /16。
- iOS は1つのトンネルに全部。Go の振り分け役が行き先の範囲で分ける。DNS は 198.18.0.53 で全部のドメインに答える。ネットワークごとにオン・オフ。同時に 4 つまで（測ってから見直す）。
- 1つのデーモン、`networks/<ID>/`、`--net`、今の状態は自動で1回だけ移す（鍵は変えない）。
- 共有の端末は、ネットワークごとの IP でだけ、そのネットワークのメンバーに届く。中継はしない（出入口で宛先と送り元を確かめる）。
- 署名役は端末に1つ。

### 21.12 実装（Go の core、CLI、Mac の常駐）と、設計に書いていなかったところの決め方

実装したもの：`core/networks.go`（形、一覧、選び方、`pending/`、join・create・leave・オン・オフ）、`core/migrate.go`、`core/overlap.go`、`core/router.go`、`core/node.go`（`Node` がネットワークごとに `Mesh` を動かす）、`reachTun` の出入口の検査、`net_ctl.go`（ctl.sock の `/networks*` と `net`、`nmesh networks`、`nmesh status`）。iOS は §21.13。

設計に書いていなかったところは、いちばん単純な形にした：
- **ネットワークを扱う関数の dir**：`AdminAdd` などは、ネットワークの状態ディレクトリ（`networks/<ID>/`）を受ける。一番上を渡したときは、ネットワークが1つだけならそれを使う（前の使い方と iOS のアプリがそのまま動く）。2つ以上なら一覧つきのエラー。
- **端末の項目**：ネットワークの `State.Cfg` には、一番上の config.json の端末の項目（mode、socks、dns、dns_install、mtu）を重ねて読む。書くときは、ネットワークの config.json に端末の項目を書かない。
- **`nmesh init`**：一番上の config.json と、`pending/` の鍵を1つ作る（どちらかの鍵がもうあれば断る）。`nmesh id` は、ネットワークが1つならその npub だけ（今と同じ表示）、2つ以上か `pending/` があれば一覧。
- **`admin create` は、いつも新しい鍵で**（`pending/` も前の鍵も使わない、§21.6 のとおり）。そのため、前の版の `init` → `admin create` の流れでは、`init` の鍵は `pending/` に残る（次の参加に使える）。
- **ネットワークの config.json に `cidr`・`domain`**：招待の `cidr`・`domain`（あれば）と、作ったときの値を書く。名簿で初めて分かったときも書く。
- **最初の名簿でのぶつかり**：比べるのは、先に参加したネットワーク（`keys.json` の時刻）だけ。後から入った方だけが止まり、起動の順によらない。止めたネットワークは `conflict` を状態に出し、DNS にも答えない。Mesh はリレーの購読を続ける（オフにするか抜けるまで）。
- **LAN と予約の範囲を起動のときに確かめるのは、範囲を名簿で初めて知ったときだけ**。範囲が分かっていたネットワーク（作った、招待に `cidr` があった、前に名簿を受け取った、前の形から移った）は、起動のときの LAN では止めない。動いている間の重なりは、5秒ごとの状態で警告にする（§21.2 の最後）。今の常駐（10.77.0.0/16）が、自分の utun のアドレスで止まらないように、各ネットワークでの自分の IP は LAN の検査から除く。
- **`pending/` の鍵の名前**：npub の先頭16文字（`npub1` を含む）。
- **ポートの割り当て**：41820 から 100 個のうち、ほかのネットワークが使っておらず、今 UDP で開けるもの。見つからなければ `0`（空いているポート）。Linux の tun の名前は `nmesh0`、`nmesh1`…のうち、ほかのネットワークもインターフェースも使っていないもの。
- **status.json**：`{"updated","mode","dns_ip","networks":[…]}`。各要素は今の1つのネットワークの形に `name`、`enabled`、`running`、`conflict`、`warning`、`error` を足したもの。`nmesh status` は前の版の常駐が書いた形も読む。
- **ctl.sock**：`/ping`、`/reload` は `?net=`、`/serve/*` と `/admin` は JSON の `"net"`（`/serve/list` はクエリ）。`/reload` で `net` を省くと、動いている全部を読み直す。
- **`/etc/resolver`**：今の処理（Mesh の起動のときに書き、止めたときに消す）を、ネットワークごとにそのまま使う。待ち受け（`127.0.0.1:53053`）は Node が1つ持つ。
- **iOS**：§21.13。前の入口（`mobile.Status()` は最初のネットワーク、`Leave`・`Join`・`AdminCreate` は一番上の状態ディレクトリ）は、そのまま残す。
- **`service install --import`**：写し元は前の形でも新しい形でもよい。写したあと、同じ移り方をする。`service uninstall` は、全部のネットワークの `/etc/resolver/<ドメイン>` を片付ける。

テスト：`core/multinet_test.go`（ぶつかり、乱数の範囲、作る・参加・選び方、振り分け役、DNS の振り分け、出入口の検査、resolver）、`core/roster_format_test.go`（移り方：参加済み・管理者・鍵だけ、2回目、途中からの続き）、`core/multinet_e2e_test.go`（userspace の2つのネットワークと共有の端末、§21.10 の e2e。前の形の状態ディレクトリから起動する端末を含む。最初の名簿でのぶつかり）、`core/interop_test.go`（main のビルドと新しい版を同じネットワークで。`NMESH_OLD_BIN`・`NMESH_NEW_BIN` を設定したときだけ）、`net_ctl_test.go`（ctl.sock と CLI の選び方）。

手で確かめる手順（tun モードの2つのネットワーク。root が要るので自動にしない。常駐には触らない）：
1. `sudo nmesh --dir /tmp/nm2 init`、`sudo nmesh --dir /tmp/nm2 admin create a --name x --domain x.test`、同じく `--name y --domain y.test`（範囲は乱数で別になる）。
2. `/tmp/nm2/config.json` の `dns` を空いているポート（例 `127.0.0.1:53153`）、`dns_install` を true に。`sudo nmesh --dir /tmp/nm2 up --mode tun`。
3. `ifconfig` に utun が2つ、`netstat -rn` にそれぞれの範囲、`/etc/resolver/x.test` と `/etc/resolver/y.test` があること。`nmesh --dir /tmp/nm2 networks off y` で y の utun と resolver だけが消え、x は続くこと。止めると両方とも片付くこと。

### 21.13 iOS の実装

- **mobile の入口**（`mobile/mobile.go`）：`Networks`（一覧、`core.NetEntry` の JSON 配列。起動中なら動いているか・つながっている数・ぶつかりも）、`NodeStatus`（全部のネットワークの状態）、`NetDir`（ネットワークの状態ディレクトリ。`Info`・`Admin*`・`CA*` に渡すとそのネットワークを扱う）、`SetNetworkEnabled`、`NewJoinID`、`JoinNetwork`、`CreateNetwork`、`LeaveNetwork`、`ReloadNetworks`、`ReloadNetwork`、`SetMemoryLimit`、`Running`。起動中なら、参加・作る・抜ける・オン・オフは core を止めずに反映する（`Node.ReloadNetworks`・`Node.SetEnabled`）。
- **同時にオンにできる数**：`mobile.MaxEnabledNetworks`（4）。オンにして超えるならエラー。参加・作るで超えるなら、オフで足して結果の `disabled` で知らせる（画面に「足しましたが、オフにしてあります」）。数えるのは mobile だけ（Mac と Linux には制限なし）。
- **拡張**（`PacketTunnelProvider`）：起動のとき、オンのネットワークの名簿を 30 秒まで待ち、準備のできたもので設定する（来なかったものは後で足す）。`TunnelPlan`（`ios/Shared/NetworkModel.swift`）が `NodeStatus` から、アドレス（各ネットワークでの自分の IP /32）、経路（各範囲と `198.18.0.53/32`）、matchDomains（オンのドメイン全部）を作る。5 秒ごとと、アプリからの操作のあと（10 秒の間に数回）に作り直し、変わっていれば `setTunnelNetworkSettings` をやり直す（トンネルも署名役も止めない）。準備のできたネットワークがなければ、署名役だけの設定（`198.18.0.1`、経路なし）。ネットワークのない状態で起動したトンネルに、あとから参加したときは、そこで core を起こす。`debug.SetMemoryLimit` は 30MB。
- **アプリ → 拡張**：`status`（`NodeStatus`）、`ping <宛先>`（宛先からネットワークを選ぶ）、`reload [<id>]`、`net-enable <id> on|off`、`net-added <id>`、`net-leave <id>`。VPN がオフのときは、アプリが状態ディレクトリを直接変える。
- **参加の画面**：どこにも入っていなければ、最初の鍵のまま（前と同じ）。1つ以上に入っていれば、画面を開くたびに新しい鍵（`NewJoinID`、30日より古い `pending/` は消す）。確認の画面に、範囲と、ぶつかり（`InviteSummary.conflict`：もう入っている、範囲・ドメイン・LAN）を出し、ぶつかれば参加させない。
- **作る画面**：範囲は乱数の /16（core）。ドメインがこの iPhone のほかのネットワークとぶつかれば、その場で出して作らせない（範囲と LAN のぶつかりは core のエラー文）。
- **画面の形**：ネットワークが1つ（かまだない）なら今までの画面（一覧を飛ばす。管理のタブ、設定のリレー・CA・抜けるも今までどおり）。2つ以上なら、ホームはネットワークの一覧（名前、ドメイン、オン・オフのスイッチ、「N 台中 M 台とつながっています」、ぶつかり・止まった理由）と、まだ信頼していない CA のカード（ネットワークの名前つき）。行を開くと、ネットワークの詳細（オン・オフ、CA のカード、端末の一覧、管理、CA の案内、リレー、この端末の名前・鍵・範囲、抜ける）。管理のタブは出さない（詳細から）。鍵のタブ（本人の鍵と署名役）は端末に1つのまま。右上の「＋」から「ネットワークに参加」「新しいネットワークを作る」。
- **通知**：拡張がネットワークごとに `ConnectionWatch` を持つ。文は「home：mac と切れました」、id は `nmesh.conn.<ネットワークID>:<公開鍵…>`、threadIdentifier もネットワークごと。
- **送り元のアドレス（§21.10 の確かめ）**：書き換えの表は作っていない。振り分け役が、宛先のネットワークでの自分の IP でない送り元のパケットを数え、最初の1つと、その後は1分に1回までログに出す（「packetflow: 送り元の違うパケット（§21.10 の確かめ）：<送り元> → <宛先>…」）。そのパケットは出口の `reachTun` が捨てる。実機で2つのネットワークを入れて Safari で両方を開き、`tunnel.log` にこの行が出なければ、OS が宛先で送り元を選んでいる。出るなら、§21.10 の書き換えを作る。
- **見つけて直したもの**：`Migrate` にネットワークの状態ディレクトリ（`networks/<ID>/`、ここにも keys.json がある）を渡すと、前の形と見て、鍵を `networks/<ID>/networks/<ID>/` へ移していた（CLI の `--dir <一番上> admin add` が、ネットワークのディレクトリで `Migrate` を呼ぶ）。ネットワークの状態ディレクトリは移さない。
- **テスト**：`ios/Tests/NetworkModelTests.swift`（状態の読み取り、`TunnelPlan`、一覧の行、オンにできる数、ドメインのぶつかり）、`ConnectionWatchTests`（ネットワークごとの id）、`mobile/mobile_test.go`（一覧、5つ目、作る・抜ける）、`core/multinet_test.go`（`NewJoinID`、招待のぶつかり、送り元の違うパケット）、`core/roster_format_test.go`（ネットワークの状態ディレクトリを移さない）。シミュレータ：`ios/sim-multinet-test.sh`（Debug のアプリ内の core で、Mac の2つのネットワークに参加し、止めずに2つ目に参加、両方へ ping、ネットワークごとに鍵が違う、A をオフにしても B は続く）、`ios/sim-migrate-test.sh`（前の版で作った前の形の状態を App Group に置き、新しい版のアプリが移して、参加し直さずに前の版の管理者の端末へ ping が返る。鍵・npub・IP は同じ）、`sim-test.sh`（新しい形に合わせた）、`sim-local-signer-test.sh`。
- **実機で確かめること**：上の送り元のアドレス。オン・オフ・参加・抜けるで設定をやり直したとき、ほかのネットワークの開いている接続が切れないこと。3つのネットワークで拡張のメモリ（待っているとき、流しているとき）。

## 22. 端末を通して、外のネットワークへ（経路、2026-12-15、Issue #28。実装済み、§22.6）

**ひとことで**：iPhone は nmesh だけを入れ、Mac は nmesh と Tailscale の両方に入っている。iPhone から、Mac を通して tailnet の端末（100.64.0.0/10、`*.ts.net`、MagicDNS）や家の LAN へ届く。VPN の切り替えはいらない。

### 22.1 名簿

- ネットワークごとの名簿に `routes` を足す：`[{via: 端末名, cidrs: [...], dns: [末尾...], users: [端末名...]（省略可）}]`。前の版の端末は知らない項目として読み飛ばす。
- 1つの via に1つの項目（足すと置き換える）。
- **使ってよい端末**：
  - `users` があれば、そこに書いた端末だけ。なければ、reach（§20）が空の（どこへでも届く）メンバー全員。
  - そのうえで、§20 の reach で via とつながってよい端末だけ。via 自身は使わない。
- **管理**：`nmesh admin route add <via> <cidr,...> [--dns ts.net,...] [--users a,b]`、`nmesh admin route rm <via>`、`admin show` に出す。ほかの admin と同じく、起動中なら ctl.sock で（sudo なし）。iOS は、管理の画面に「経路」の一覧と、足す・直す画面。
- **足すときの検査**（はっきりしたエラーで断る）：
  - via が名簿にあること。範囲は IPv4。
  - 範囲が、このネットワークの範囲、ほかの via の範囲、予約の範囲（0/8、127/8、198.18/15、224/4 以上）と重ならないこと。0.0.0.0/0 は扱わない（出口は §25 の別の決まり）。
  - 100.64.0.0/10 は、ネットワークの範囲としては断るが（§21.2）、経路の範囲としては使える。
  - `dns` の末尾は、ネットワークのドメインやほかの via の末尾とぶつからないこと。
  - `users` は名簿にある名前で、reach で via とつながれること。

### 22.2 使う側（ほかのメンバー）

- 使ってよい経路の範囲を、via の WireGuard の相手の AllowedIPs に足す（このネットワークだけ）。
- OS の経路：Mac・Linux の tun はそのネットワークの utun へ `route add`。iOS は includedRoutes に足し、振り分け役（§21.2）がそのネットワークへ渡す。userspace は SOCKS が範囲の IP と `dns` の名前を受け付ける。
- 名前：`dns` の末尾を、iOS は matchDomains、Mac は `/etc/resolver/<末尾>` にする（`dns_install` のとき）。問い合わせは、トンネルを通して via のメッシュ IP の UDP 53 へ送る。via は自分の OS の名前解決で引くので、MagicDNS がそのまま使える。答えは A だけ（AAAA は空、IPv4 だけのため）。
- **入れない経路**（理由を状態とログに出す。ほかの経路は使う）：
  - 範囲が、この端末のどれかの nmesh のネットワークの範囲、LAN、198.18/15 と重なる。
  - この端末の OS に、同じかもっと細かい経路がもう別のインターフェースにある（例：Tailscale の入った Mac の 100.64/10）。tun モードだけで見る。
  - `nmesh networks routes off <ネットワーク>` でこの端末が使わないことにした（ネットワークの config.json の `no_routes`）。
  - 範囲を1つも入れなかった経路は、`dns` も使わない（Tailscale の MagicDNS を横取りしない）。
- via から返ってくるパケット（送り元が経路の範囲の IP）は、WireGuard が via の相手からだけ受け取る（AllowedIPs）。`reachTun` も、送り元が使っている経路の範囲なら通す。

### 22.3 via の端末

- WireGuard が復号したパケットのうち、宛先が自分の経路の範囲のもの（と、経路に `dns` があるときの、自分のメッシュ IP の UDP 53）は、OS へ渡さず、別のユーザー空間の netstack（gVisor）で受ける。
  - TCP は受けてから、OS の `net.Dial` で同じ宛先へつなぎ、中身をつなぐ。UDP は流れごとに OS のソケットを1つ作り、60秒使わなければ閉じる。ICMP（ping）は扱わない（捨てる）。
  - OS は Tailscale や LAN の経路で送る。カーネルの転送、pf、NAT、sudo はいらない。相手から見える送り元は、via の OS のアドレス（tailnet なら via の Tailscale の IP）。
- パケットごとと、流れの始めごとに、送り元が使ってよい端末（`users`・reach）の IP かを確かめる。違えば何も返さずに捨てる（名前の答えも返さない）。名簿が変われば次のパケットから効く。
- 名前は、経路の `dns` の末尾のものだけに答える（それ以外は REFUSED。だれにでも答える問い合わせ先にはしない）。
- via は自分の経路を OS に入れない（via の OS の tailnet への通信は、今までどおり Tailscale を通る）。
- 送り先が、この端末のどれかの nmesh のネットワークの範囲か、この端末が使う側として入れた経路の範囲なら、つながない（ネットワークどうしをつながない、§21.9）。
- tun と userspace のモードで動く。iOS（packetflow）は via にならない（使う側だけ）。
- 名簿の経路はネットワークごと。別のネットワークの端末は、同じ via を通っても使えない（そのネットワークの名簿に経路がないので捨てる）。

### 22.4 テスト

- 単体：名簿の経路の検査、使ってよい端末の決まり、ぶつかりの検査、`netstat` の経路の読み方、DNS の転送。
- userspace の e2e：ネットワーク A に V（via）・C（使える）・D（reach を V に絞り、users にない）、ネットワーク B に V と E。V にだけ届く「外」の HTTP（テストでは V のつなぎ先を差し替える）と、偽の名前解決。C は経路の IP と名前で届く。D と E は、自分で WireGuard の AllowedIPs を足しても届かず、名前の答えももらえない。
- iOS：`TunnelPlan` が経路と `dns` を入れること、管理の画面のシミュレータでのビルド。

### 22.5 実機で確かめること

- Mac（via、tun、常駐）を新しい版にして、`nmesh admin route add mac 100.64.0.0/10 --dns ts.net`。
- iPhone で Tailscale を切り、nmesh だけで、tailnet の端末を MagicDNS の名前（`<端末>.<tailnet>.ts.net`）で Safari から開く。

### 22.6 実装

- `core/route.go`（名簿の `routes`、検査、使ってよい端末の決まり、`admin route add|rm`）、`core/routes_mesh.go`（名簿から、通す経路と使う側の経路を決める `computeRoutes`、via の名前の答え、名前の転送）、`core/routetun.go`（via：WireGuard と OS の間に入り、経路のパケットを gVisor の netstack で受けて OS でつなぐ）、`core/osroutes.go`（OS の経路表を読み、同じかもっと細かい経路がほかのインターフェースにあれば入れない）。
- 使う側：tun は utun へ `route add` と `/etc/resolver/<末尾>`（差だけを直し、止めるときに戻す）。iOS は状態の `routes`（`role: client`）から `TunnelPlan` が includedRoutes と matchDomains を作り、振り分け役がそのネットワークへ渡す。経路の名前は、packetFlow の読み取りを止めないよう別に答える。userspace は SOCKS が経路の IP と名前を受ける。
- 使う側の経路は、名簿を受けたとき、起動のとき、30秒ごと（OS の経路が変わったか）に決め直す。`nmesh status` に入れた経路と、入れなかった理由を出す。`nmesh networks routes on|off <ネットワーク>` はネットワークの config.json の `no_routes` を書き、起動中なら読み直させる。
- via は、つなぐ先が、この端末のどれかの nmesh のネットワークの範囲か、使う側として入れた経路の範囲なら、つながない。
- 端末を外すと、その端末を通す経路も名簿から消す。`users` に残った名前は消さない（§20 の reach と同じ理由）。
- 実機（2026-12-11）で確かめた：Mac（via、tun）を通して、Tailscale を切った iPhone の Safari から、tailnet の端末へ MagicDNS の名前で TCP が通った。まだ：iPhone が複数のネットワークに入っているとき、経路の範囲への送り元にそのネットワークの自分の IP を選ぶか（違えば `tunnel.log` に §21.13 の「送り元の違うパケット」が出る）。

## 23. メンバーの端末による中継（任意、2026-12-18）

**ひとことで**：同じホテルの Wi-Fi（端末どうしを隔てる）や厳しい NAT の下の2台の iPhone は、どちらも `mac` や `server` とは直接つながるのに、互いには「つながらない」。管理者が決めたメンバー（Mac・Linux）に、そのあいだを中継させる。既定はオフで、今のネットワークは何も変わらない。外の中継サーバーは置かない（§1）。

### 23.1 名簿と管理

- メンバーに `relay: true`（省略なら false）。前の版の端末は知らない項目として読み飛ばす（中継を使わず、今までどおり）。
- `nmesh admin relay <端末名> on|off`。ほかの admin と同じく、起動中なら ctl.sock の `POST /admin` で（sudo なし）。名簿の版を上げて署名し直し、合図を送る。メンバーは変わらないので、ネットワーク鍵の世代は変えない。名簿にない名前は断る。
- `admin show` に「中継: する」、`nmesh status` の自分に「（中継役）」、相手の状態に「中継（mac）」を出す。
- 中継を使う A・B・R は、どれもこの版以降であること（前の版の端末は、知らせを送らないので中継役に選ばれず、包んだパケットも受けない）。
- 中継するのは tun と userspace の端末（Mac・Linux）だけ。iOS（packetflow）の端末にも付けられるが、その端末は中継しない（付けても害がなく、端末を替えたときに外し忘れても困らないので、断らない）。
- iOS の管理の画面：メンバーを開くと「ほかの端末を中継する」の切り替え（届く先と同じ画面）。

### 23.2 しくみ

- **包み方**：A は、B 宛てのパケットを IP-in-IP（プロトコル 4、外側 A→R、内側 A→B）で包み、R へ送る。WireGuard の AllowedIPs は変えない（外側の宛先が R のメッシュ IP なので、WireGuard は R との暗号の通り道で送る）。
- **R（中継役）**：外側を外し、外側を R→B に書き換えて、自分の WireGuard で B へ送る。R は復号して暗号化し直すので、中身（内側のパケット）が見える。
- **B**：外側の送り元が名簿の中継役で、内側の宛先が自分のときだけ、外側を外して内側を渡す。その後ろの `reachTun`（§20）が、内側の送り元を、つながってよい相手かもう一度確かめる。
- **中継できる相手の知らせ**：R は5秒ごとに、直接つながっている相手それぞれへ、その相手とつながってよく、R と直接つながっている相手のメッシュ IP の一覧を、WireGuard の中のプロトコル 253 のパケットで送る。20秒で古いとみなす。Nostr のリレーには何も足さない（§「リレーを使うときのマナー」は変わらない）。
- 入れる場所：WireGuard のすぐ内側（`relayTun`、`core/relay.go`）。名簿に中継役が1人もいなければ、何もせずそのまま通す。OS（アプリ）から来たプロトコル 4・253 のパケットは WireGuard へ渡さない（なりすましを入れない）。
- 外側の 20 バイトの分だけ、中継のパケットは大きくなる（MTU 1280 のパケットなら 1300。WireGuard の UDP にしても 1400 バイトほどで、ふつうの回線の 1500 に収まる）。メッシュの中の MTU は変えない。

### 23.3 使うとき

- A と B が、名簿のメンバーで、reach（§20、対称）でつながってよく、直接のつながり（§6 のハンドシェイクと受信）がないとき。
- ふつうのホールパンチの期限（`punchUntil`）が過ぎ、起動・つなぎ直しから 20 秒（まず直接を試す時間）が過ぎてから、中継へ切り替える。
- **中継役の選び方**：名簿で relay、A と直接つながっている、B と直接つながっていると知らせてきた、reach で A とも B ともつながってよい、A でも B でもない。そのうち名前の順（大文字小文字を区別しない）で最初。決まった順なので、両側で同じ R を選びやすい（違っても動く：行きと帰りが別の R を通るだけ）。
- **直接へ戻る**：ホールパンチは今までどおりの予定で続ける。直接つながったら（次の見直し、2秒ごと）中継をやめる。
- 状態：`state_code` が `relayed`、`via` に中継役の名前。iOS の端末の一覧は「中継（mac）」を緑で、ping の時間も出す。`networks` の「つながっている」と通知（§21）でも、中継はつながっているとして数える。

### 23.4 R が守ること

- 外側の送り元と内側の送り元が同じ（A が別の端末になりすまして送れない）。
- 内側の送り元も宛先も名簿のメンバーで、reach で、A↔B、R↔A、R↔B がつながってよい。
- 宛先が R 自身でない（ループにしない）、中身がまた中継のパケットでない（中継の中継はしない）、R が B と直接つながっている。
- 名簿で自分が relay で、tun か userspace のとき。違えば何も返さずに捨てる。名簿が変われば、次の見直しから効く。

### 23.5 安全

- **中継役は、中継するパケットの中身を見られる**（WireGuard を R でいったん外すため）。管理者が自分の端末を選ぶ前提なので、それでよいとする。大事なものは TLS（`nmesh serve`、§18）で。メッシュの CA と TLS は端から端までで、変わらない。
- 中継役になれるのは、名簿に載ったメンバーだけ。名簿にない端末、reach が許さない組み合わせは中継しない（R が捨て、B も受けない）。

### 23.6 テスト

- 単体（`core/relay_test.go`）：中継役の選び方（名前の順、つながり、知らせ、reach、自分と宛先を除く）、R の決まり（なりすまし、名簿にない、reach、ループ、つながっていない宛先、iOS）、包む・書き換える・外す、中継の中継をしない、アプリからの IP-in-IP を捨てる、切り替えと戻り（パンチの最中は切り替えない、パンチが続いても中継を続ける、直接で戻る、古い知らせを使わない、relay を外すと何もしない）、`admin relay`。
- userspace の e2e（`core/relay_e2e_test.go`）：r（relay）、a、b。a↔b は届かない住所だけを教えて直接を塞ぐ。a→b の ping と HTTP が r を通って届き、状態が `relayed`（via r）。正しい住所を教えると直接に戻り、そのあとは r が送り直さない。

### 23.7 有効にする

- 既定はオフ。管理者が `nmesh admin relay mac on`（と `nmesh admin relay server on`）。やめるときは `off`。

## 24. 管理者を増やす（同じ立場の管理者、2026-12-19）

**ひとことで**：管理者は、ほかのメンバーの端末（たとえば iPhone）を、自分と同じ立場の管理者にできる。その端末からも、端末の追加・削除、届く先、経路、中継、招待、管理者の追加と解除ができる。仕組みは今の名簿の `admins` の並びだけを使う（§17 の本人の鍵と管理者の証明書は保留のまま。ここでは作らない）。

### 24.1 操作

- `nmesh admin promote <端末名>`：名簿のメンバーを管理者にする。`nmesh admin demote <端末名>`：ふつうのメンバーに戻す。ほかの admin と同じく、起動中なら ctl.sock の `POST /admin` で（sudo なし）。
- `nmesh admin add <npub> <端末名> --admin`：メンバーに足すのと同じ名簿の版で、管理者にもする（管理者として招待）。
- 名簿の版を上げて署名し直し、合図を送る。promote・demote はメンバーが変わらないので、ネットワーク鍵の世代は変えない。
- iOS の管理の画面：メンバー（と管理者）を開くと「管理者にする」の切り替え。端末を追加する画面に「管理者として招待」の切り替え。
- `admin show` の「管理者」は、全員の端末の名前を出す。

### 24.2 決まり

- 最後の管理者は戻せない（自分でも、ほかの管理者からでも）。最後でなければ、自分を戻すこともできる。
- 管理者をメンバーから外すと、管理者からも外れる（同じ版）。
- CA の鍵を持つ端末（24.4）は、メンバーから外せない（外すと証明書を更新できなくなる）。管理者から戻すことはできる（CA の鍵は残り、証明書は出し続ける）。
- 戻された端末の署名は、戻した版の名簿を受け取った端末から、すぐ受け付けられなくなる。その端末は自分の `admin-roster.json` を消し、管理の操作もできなくなる。

### 24.3 名簿を受け付ける管理者（だれの署名を信じるか）

- どの端末も、**今受け付けている名簿の `admins` のだれか**の署名で、版が今より新しい名簿を受け付ける（版は署名した時刻のミリ秒。同じものが2つあれば版の大きい方。最後に書いた方が勝つ）。受け付けたら、次からはその名簿の `admins` を信じる（config.json の `admins` にも書く。起動し直しても同じ）。
- 版は、時刻と「今の版 + 1」の大きい方にする。時計の遅れた管理者の変更も、古い版として捨てられない。
- **管理者が変わった名簿をたどる**：B を管理者にした名簿（A の署名）をまだ受けていない端末は、B の署名の名簿をそのままでは受け付けない。そこで、各端末は管理者が変わった名簿を `admin-chain.json` に残し（新しい8つまで）、相手の版が古いときの答え（RESP）に、相手の版より新しいものを古い順に付ける（`chain`、4つ・16KB まで）。受けた側は、順にたどってから今の名簿を受け付ける。どれも、その時点で信じている管理者の署名を確かめる。前の版の端末は、この項目を読み飛ばす（そのときは、A か、まだ A の名簿を持つ端末から受け取る）。
- 合図（POKE）も、今の名簿の管理者からのものだけを聞く。
- 管理者どうしでも同じ：A は B の署名の名簿を受け付けると、自分の `admin-roster.json` をその名簿にする。管理の操作は、`admin-roster.json` と、受け取った名簿（`roster-event.json`、検査済み）の新しい方を元にする（起動中の nmesh が写す前でも、iPhone のアプリとトンネルが別のプロセスでも、ほかの管理者の変更の上に足す）。だから、iPhone での変更が Mac に、Mac での変更が iPhone に出る。
- 同じ時刻に2人が別々に変えると、版の大きい方だけが残る（もう片方の変更は消える）。管理者は少なく、手で操作するので、それでよいとする。

### 24.4 新しい管理者に渡すもの

- **名簿**：管理に要るもの（メンバーの pubkey・名前・IP・届く先・中継・経路・CA の証明書）は、すべて署名された名簿の中にある。名簿は今までどおり、RESP の中で問い合わせた端末の使い捨て鍵宛てに NIP-44 で暗号化して届く（§15）。平文で Nostr に出ることはない。
- **ネットワーク鍵 k**：メンバーは全員、今の世代の k を持っている（招待か、RESP の中で使い捨て鍵宛てに届く）。管理者が要るのは、招待に入れる今の k と、世代を新しくすること（追加・削除）だけなので、新しい管理者に別に渡すものはない。
- **世代を新しくしたとき**：どの管理者が作った新しい世代も、今までどおり、名簿の合図 → 問い合わせ → RESP（相手の使い捨て鍵宛て）で、名簿に残るメンバー全員（ほかの管理者も）へ届く。2人の管理者が別々に同じ番号の世代を作らないよう、新しい世代の番号は Unix 秒（と今の世代 + 1 の大きい方）にする。
- **招待**：招待に、そのときの管理者の全員（`admins`）を入れる。参加した端末は、その全員の署名を受け付ける（前の版の招待は、作った管理者だけ）。
- **CA の秘密鍵は渡さない**（Mac では root だけが読める）。名簿に `ca_holder`（CA の鍵を持つ端末の pubkey）を書く。`ca init` で書き、前の名簿では、2人目の管理者を足す前に、CA の鍵を持つ端末が自分を書く（CA の鍵のない端末で、だれが持つか分からなければ、管理者を足さない）。`ca_holder` のない前の名簿は、管理者が1人ならその端末とみなす（今までの `r.Admins[0]` の決め打ちはやめた）。
- 証明書の自動の更新（certreq）は、`ca_holder` の端末にだけ頼む。`admin cert` は CA の鍵のある端末でだけ。ほかの管理者の CA の画面には「証明書の鍵は mac にだけあります。証明書はそこで出します。」とだけ出す。

### 24.5 守れないこと

- 管理者の端末が乗っ取られると、戻すまでの間、名簿を書き換えられる（ほかの管理者がその端末を戻せば止まる。ただし、乗っ取った側が先にほかの管理者を全員戻すと、取り返せない）。管理者は自分の端末だけにする。
- 2人が同じ時刻に変えたときは、片方の変更が消える（24.3）。

### 24.6 テスト

- 単体（`core/coadmin_test.go`）：どちらの管理者の署名も受け付ける、版の順、戻した版からの署名を断る、版は前の版より大きい、promote・demote（世代を変えない、ca_holder を書く）、最後の管理者は戻せない、CA の鍵の端末は外せない、管理者を外すと戻る、管理者として招待（招待の admins、参加した端末の admins）、ca_holder が分からないときは管理者を足さない、世代の番号、管理者の変わった名簿をたどる・外されたら admin-roster.json を消す。`DescribeCA` は ca_holder を使う（`core/ca_test.go`）。
- userspace の e2e（`core/coadmin_e2e_norace_test.go`、手元のテスト用リレー）：A（作った端末、CA）が B を promote → B が C の reach を変える → A と C が受け取る。A が D を管理者として招待 → D が名簿を変える → A と B が受け取る。A が B を demote → B は管理の操作ができず、B が署名した名簿は A・C・D のだれも受け付けない。

### 24.7 有効にする

- Mac で `nmesh admin promote iphone-16pro` のように実行する（その iPhone はネットワークのメンバーであること）。iPhone は次の名簿を受け取ると、管理の画面が出る。

## 25. 出口ノード（任意、2026-12-15）

**ひとことで**：管理者が決めたメンバー（Mac・Linux）を「出口」にすると、その端末とつながれるメンバーが、インターネットへの IPv4 の通信を出口を通して出せる（外出先の iPhone から、家の回線で出る）。どの出口を使うかは端末ごとに選び、既定は使わない。今のネットワークは何も変わらない。

### 25.1 名簿と管理

- メンバーに `exit: true`（省略なら false）。前の版の端末は読み飛ばす（出口にならず、出口も使わない）。
- `nmesh admin exit <端末名> on|off`。ほかの admin と同じく、起動中なら ctl.sock で（sudo なし）。名簿の版を上げて署名し直し、合図を送る。鍵の世代は変えない。名簿にない名前は断る。
- `admin show` に「出口: する」、`nmesh status` の自分に「（出口）」。
- 出口になるのは tun と userspace の端末（Mac・Linux）だけ。iOS（packetflow）の端末にも付けられるが、出口にはならない（§23 の relay と同じ）。iOS の管理の画面は、メンバーの画面に「出口にする」の切り替え（この iPhone 自身には出さない。名簿には端末の種類がないので、ほかの iPhone には出る）。
- **使ってよい端末**：§20 の reach で出口とつながれるメンバー（出口自身は除く）。端末ごとに絞る `--users` は作らない（reach で絞る）。

### 25.2 使う側（端末ごとの選択）

- 名簿には書かない。端末の、そのネットワークの `config.json` の `exit`（出口の端末名）。1台で使う出口は1つ（ほかのネットワークの選択は消す）。
- CLI：`nmesh exit use <端末名>`、`nmesh exit off`（ctl.sock の `POST /exit`、sudo なし。止めずに反映）。`nmesh status` に「使える出口」と「出口: server（IPv4 を通しています）」、使えない理由、直接つながっていなければ「直接つながっていません」。
- iOS：ネットワークの画面の「出口」で、なし か 出口の端末を選ぶ（使える出口がなければ出さない）。VPN の行に「出口：server」。端末の一覧の出口の端末に「出口」の印。
- 使えるか（名簿の exit、reach、モード）は、選ぶときと、名簿を受け取るたびに確かめる。名簿で出口でなくなったら、止めずに使うのをやめる（選択は残し、また出口になれば使う）。
- **tun モード（Mac・Linux の常駐）では使わない**（「tun モードでは出口を使えません」で断る）。OS の既定の経路を、WireGuard・Nostr・STUN の通信を除いて付け替える必要があり、ここで確かめられず、つながらなくなる危うさが大きいため。

### 25.3 しくみ

- **使う側の WireGuard**：出口の相手の AllowedIPs に `0.0.0.0/0` を足す（メッシュの相手の /32 と経路の範囲は、より長い一致で今までどおり）。出口から来るメッシュの外の送り元のパケットは、`reachTun`（§20）が、出口を使っているあいだだけ受ける。
- **iOS（packetflow）**：トンネルの設定に、IPv4 の既定の経路（0.0.0.0/0）を入れる。振り分け役（Router）は、どのネットワークの範囲にも経路にも入らない IPv4 を、出口を使うネットワークへ渡す。拡張の WireGuard・Nostr・STUN の通信は拡張自身のものなので、トンネルを通らない。
- **userspace**：SOCKS（§21.3 の 1080）が、メッシュと経路の外の宛先（IP と名前）を、出口を使うネットワークの netstack から出す。名前は出口を通して引く。
- **出口の端末**：§22.3 の `routeTun`（WireGuard のすぐ内側の netstack）が、使ってよい端末からの、メッシュの外の宛先の TCP・UDP を受け、自分の OS でつなぐ。カーネルの転送、pf、NAT、OS の経路は変えない。ICMP は扱わない（捨てる）。

### 25.4 漏れを防ぐ（IPv6、DNS）

- **IPv4 だけ**。iOS は出口を使うあいだ、IPv6 の既定の経路もトンネルに入れ、core が捨てる（IPv6 で出口を通らずに出ない）。DNS の答えから AAAA を除き、AAAA の問い合わせには空の答えを返す（アプリが IPv4 を使う）。
- **DNS**：iOS は出口を使うあいだ、全部の名前をトンネルの DNS（198.18.0.53）へ（matchDomains を空に）。メッシュのドメインと経路の名前の末尾（§22.2）は今までどおり答え、ほかの名前は出口を通して公開の DNS（1.1.1.1）へ聞く。userspace の DNS（127.0.0.1:53053）も同じ。
- **出口とつながっていないとき**：外へのパケットは捨てる（漏らさず、つながらない）。§23 の中継は通さない（v1。中継のパケットは中継役のメッシュ IP 宛てで、外の宛先を包めず、中継の中継もしないため）。状態に「直接つながっていません」と出す。

### 25.5 出口が守ること

- 送り元が、名簿のメンバーで、reach で出口とつながれ、名簿で自分が出口で、自分が tun か userspace のとき。違えば何も返さずに捨てる。名簿が変われば、次の見直しから効く。
- 宛先：IPv4。127/8、0/8、169.254/16、198.18/15、224/3（マルチキャストと予約）、このネットワークの範囲、出口の端末が入っているほかのネットワークの範囲と、使っている経路の範囲は断る。自分の経路（§22）の範囲は、経路の `users` の決まりで扱う。
- **出口の LAN（192.168/16 など）へは届く**（Tailscale の出口と同じ）。家の LAN の機器も出口を通して見えるので、出口にする端末は管理者が選ぶ。
- **出口の端末は、どこへつないだか（宛先、TLS でない通信の中身）を見られる**。WireGuard は出口で外れる。

### 25.6 テスト

- 単体（`core/exit_test.go`）：`exitUser`（exit、自分、reach）、宛先の決まり（ループバック、リンクローカル、198.18、マルチキャスト、IPv6）、出口の `viaTable`（使ってよい端末、メッシュの範囲、経路の範囲は経路の users、名簿にない送り元、exit を外す、iOS は出口にならない）、使う側（使える出口の一覧、選ぶ・やめる、exit を外すと止めずにやめる、reach、tun は断る、`reachTun` の受け入れ）、振り分け役の出口（外の IPv4 だけ、IPv6 は捨てる、外したネットワーク）、AAAA は空、`SetExit`、`admin exit`。
- userspace の e2e（`core/exit_e2e_test.go`）：出口の OS のつなぎ先をテストが差し替え、外の IP と 1.1.1.1:53 を手元のサーバーへ向ける（出口はループバックへつながないため）。出口を使う前は外へ出られない、使うと外の IP と名前（出口を通して引く）へ HTTP が届く、メッシュの名前は今までどおり、AAAA は空、ループバックへは出ない、出口でないネットワークの端末が AllowedIPs を足しても出口は外へつながない、exit を外すと使えない、やめる。
- iOS の単体（`ios/Tests/NetworkModelTests.swift`）：出口を使うときだけトンネルの設定を変える。

### 25.7 有効にする

- 管理者が `nmesh admin exit server on`（と `nmesh admin exit mac on`）。使う端末で、iPhone は「出口」で選び、userspace の端末は `nmesh exit use server`。やめるときは「なし」か `nmesh exit off`。

## 26. VPN の接続が切れたときの通知（webhook）

- **どこで**：Mac・Linux の常駐（tun と userspace）の `Node` が5秒ごとに見る（`core/alert.go`）。**iOS では送らない**（iPhone は、Mac や Linux の端末の側から見守る）。
- **設定は端末ごと**：webhook の URL は秘密なので、名簿にも Nostr にも出さない。端末の一番上の `config.json`（0600）の `alert_webhook`。`nmesh alert set <URL>`・`alert off`・`alert test` は ctl.sock で（sudo 不要）。ファイルを直接書き換えてもよく、デーモンは更新時刻の変化を5秒ごとに見て読み直す（再起動は要らない）。置き場所は Mac の常駐が `/Library/Application Support/nmesh/config.json`、Linux の root が `/var/lib/nmesh/config.json`、ユーザーの `nmesh up` が `~/.nmesh/config.json`。`nmesh status` には「通知: オン（ホスト）」だけを出し、URL の全部は出さない（status.json も同じ）。
- **URL**：`https://` だけ。テスト用に `http://127.0.0.1` を許す。
- **知らせるとき**（どれも 2 分、定数）：
  - つながっていた（直接か中継、§23）相手が、2分続けてつながらない（つなぎ直しでの切れ目は知らせない）。
  - 知らせた相手が、またつながった（何分ぶりか）。
  - この端末がネットワークから2分以上切れていた（どのリレーとも、どの相手ともつながらない）。切れているあいだは送れないので、戻ったときに1回。切れているあいだは相手の分は知らせず、戻ってから数え直す。
  - 知らせない：起動してから一度もつながっていない相手、起動から2分のあいだ、名簿から外れた相手（オフにしたネットワークも）。同じ状態のあいだは1回だけ。
- **本文**：`{"content": "…", "text": "…"}`（Discord と Slack の incoming webhook にそのまま）。デーモンの言語で短く、ネットワーク名と自分の端末名を入れる（例「nmesh: iphone-air とつながらなくなりました（2分） [ネットワーク home、端末 mac]」「nmesh: iphone-air とまたつながりました（5分ぶり） …」）。
- **送り方**：別のゴルーチンの待ち行列（あふれたら捨てる）。1回 10 秒で打ち切り、5xx と送れないときは 2・5・15 秒あけて3回まで送り直す（4xx は送り直さない）。メッシュは止めない。ログとエラーに URL はホストしか出さない。
- **テスト**：`core/alert_test.go`（偽の時計で、2分のしきい値、戻ったとき、短い切れ目、一度もつながっていない相手、起動の猶予、1回だけ、名簿から外れた相手、自分が切れたとき。httptest のサーバーで本文と送り直し、4xx、時間切れ、待たないこと。config.json の読み書きと手で書き換えたとき）、`alert_ctl_test.go`（ctl.sock の口）。

## 27. Android アプリ（2026-12-19〜）

- **範囲**：招待で参加する・VPN のオン/オフ・この端末と、ほかの端末の一覧（つながり方つき）・ネットワークから抜ける。ネットワークは1つだけ表示する（いくつもあるときは最初のもの）。
- **作り**：`android/`（Kotlin、Jetpack Compose、Material 3、minSdk 26、targetSdk 35、パッケージ `app.nmesh.android`）。Go の core は `android/build-core.sh`（gomobile bind、arm64 と x86_64）で `android/app/libs/nmesh-core.aar` に（git には入れない）。core は iOS と同じ packetflow モード（§16）で、設定は MTU 1280、SOCKS と DNS なし。
- **VpnService**：
  - 経路はメッシュの範囲と、名簿の `routes`（§22）だけ。既定の経路（/0）は入れない（出口ノードは次の段階）。iOS と同じく、範囲はホスト部を落としてから入れる（`TunnelPlan`）。名簿や状態が変わって経路が変われば、tun を作り直す。
  - tun の fd は `detachFd()` で Go に渡す（`mobile.StartTunFd`、`mobile/tunfd.go`）。Go が読み書きし、閉じる。読んだパケットは `WritePacket` へ、core が出すパケットは fd へ。iOS のビルドには入らない（`!ios`）。
  - ループしないように、ソケットごとの `protect()` ではなく、`addDisallowedApplication(自分)` で nmesh 自身の通信（WireGuard の UDP、Nostr のリレー、STUN）を VPN の外に出す。core に Android 用の口を足さずに済む。
  - DNS（第2段階）：VpnService はドメインごとの DNS ができない（入れると全部の名前解決がトンネルに来る）。そこで VPN の DNS を core のトンネルの DNS（198.18.0.53、§21.3、経路は /32）だけにする。core はメッシュのドメインの名前に答え、経路の名前の末尾（§22.2、例 ts.net）は via に聞き、ほかの名前は外へ出るネットワークの DNS サーバーへ渡す（`core.SetUpstreamDNS`、`core/upstreamdns.go`。アプリはネットワークが変わるたびに `mobile.SetUpstreamDNS` で渡す。リンクローカルは除く）。外への問い合わせはアプリ自身の通信なので VPN を通らない（`addDisallowedApplication`）。答えは問い合わせの EDNS の大きさ（なければ 512）と MTU 1280 に収め、はみ出せば TC を立てる（アプリは TCP で聞き直すが、TCP の DNS は扱わないので、そのときは引けない）。答えない DNS は飛ばして次へ、全部だめなら SERVFAIL。iOS と CLI は渡す先を決めない（今までどおり、ほかの名前は REFUSED）。出口を使っているときは、ほかの名前は出口へ（§25.4）。
  - フォアグラウンドサービス（種類 `specialUse`、サブタイプ `vpn`）と、通知（「オフにする」ボタン）。0.5 秒（起動直後）・5 秒ごとに状態を見る。
- **Android で core に足したもの**：Android 11 からはアプリが netlink を使えず（SELinux）、Go の `net.Interfaces()` が失敗する。そのままだと手元の住所の候補（LAN の直接の候補）・LAN の重なりの検査・ネットワークの変化の検出が効かない。そこで `core.SetLocalInterfaces`（`core/ifaddrs.go`）でアプリからアドレスを渡せるようにした（nil なら今までどおり OS に聞く。ほかの OS は呼ばない）。アプリは VPN でないインターネットのネットワークの `LinkProperties` を見て、変わるたびに `mobile.SetInterfaceAddrs` と `NetworkChanged` を呼ぶ（Wi-Fi とモバイルの切り替えで、つなぎ直す）。
- **文言**：英語と日本語（iOS の `Localizable.xcstrings` に合わせる）。つながり方は「直接・中継（端末名）・直接つながりません・接続中…・オフライン」。中身の言葉（WireGuard など）は出さない。
- **経路（§22）と携帯の回線**：携帯の回線（rmnet など）は CGNAT のアドレス（100.64/10）を /30 などの範囲で持つことがある。core は LAN と重なる経路を入れないので、100.64.0.0/10 の経路（tailnet）が「この端末の LAN と重なります」で外れ、Android からは tailnet へ届かなかった（iOS は /32 で来るので外れない）。100.64/10 の中のアドレスは LAN とみなさないようにした（`routeConflict`）。
- **ブラウザで https を開く（ネットワークの CA）**：ホームに「ブラウザで端末を開く」のカード（名簿に CA があるとき。まだです / 信頼されています）。案内の画面で、CA の名前と指紋を見せ、1. 証明書（.crt、PEM）をファイルに保存（`CreateDocument`）、2. 設定で入れる（設定 → セキュリティ → その他のセキュリティ設定 → 証明書のインストール → CA 証明書 → 保存したファイル）。Android 11 からアプリは CA を入れる画面（`android.credentials.INSTALL`）を開けても「設定で入れて」と断られるので、「設定を開く」はセキュリティの設定を開くだけ。入れたかは `AndroidCAStore` の `user:` に同じ証明書があるかで見て、戻るたびに確かめる。Chrome はユーザーが入れた CA を信頼する。
- **出口（§25、第3段階）**：ホームの「出口」のカード（使える出口があるか、選んでいるときだけ）から1つ選ぶ（なし ＝ 使わない。`mobile.SetExit`）。使っているあいだ（status の exit が active）は、VpnService に IPv4 の既定の経路（0.0.0.0/0）と、IPv6 のアドレス fd00:6e6d:6573:6800::1/128 と既定の経路（::/0）も入れる（iOS と同じ）。core は IPv4 を出口へ送り、IPv6 は捨てる。名前は、メッシュと経路の名前のほかは出口を通して 1.1.1.1 へ（AAAA は空）。出口と直接つながっていなければ、外への通信は止まる（閉じて失敗する。リレーでは通さない）。このアプリ自身の通信（WireGuard・Nostr・STUN、外の DNS）は VPN の外のまま。経路の見直しは `TunnelPlan`（Model.kt）で、テストは `ModelTest.tunnelPlanWithExit`。確かめ（エミュレータ）：出口を選ぶと tun に IPv4/IPv6 の既定の経路が入り、ブラウザの通信は出口を通る（出口側の rx/tx が増える）。出口を止める（SIGSTOP）と IPv4・IPv6・名前の解決が止まり、戻すと通る。「なし」で元の経路に戻る。
- **管理（§20・§22〜§25、第4段階）**：この端末が管理者のとき（`NetEntry.is_admin`）、ホームに「管理」のカード。iOS の AdminViews と同じ項目：ネットワークとドメイン、端末の追加（相手の ID・名前・届いてよい端末・管理者として招待 → 招待のリンクをコピーか共有）、経路（足す・直す・外す。通す端末、範囲、名前の末尾、使える端末）、ネットワークの証明書の名前と指紋（鍵を持つ端末）、管理者の端末、メンバー（外す）。メンバーの画面で、届いてよい端末・中継・出口・管理者（最後の管理者は戻せない）を変える。名簿を変えるのは mobile の Admin…（core）で、そのあと `ReloadNetwork` で動いている core に読み直させ、メンバーへ合図を送る（`AppState.adminChange`）。新しいネットワークを作る画面と本人の鍵はない（iOS か CLI で作る）。画面は `Admin.kt`、テストは `ModelTest`（名簿の読み方、`ReachSelection`、`RouteForm`）。画面の向き・言語・ダークモードで作り直されても、開いていた画面に戻る。確かめ（エミュレータ）：端末の追加と招待、届いてよい端末・中継・出口・管理者にする/戻す・外す・経路の範囲の追加が、管理者（mac）の名簿に入り、この端末の VPN の経路も変わる。
- **本人の鍵と NIP-46 署名（§19、第5段階）**：ホームと参加の画面に「Nostr の鍵 · NIP-46 署名」。iOS の KeysView・ConnectionsView・SignerApprovalView と同じ項目。本人の鍵は nsec か ncryptsec（パスフレーズ）を取り込むだけで、作らない・書き出さない。いくつでも持て、名前はこの端末の中だけ、消すとその鍵でつないだアプリも外れる。秘密鍵（hex）は Android Keystore の AES-GCM の鍵（端末の外へ出せない）で暗号化し、アプリの filesDir の `owner-keys.json` に置く（`OwnerKeyStore`）。1 回の操作にだけ復号して core（`OwnerSignEvent` など）に渡す。後ろでの自動の署名のため、画面のロックの解除は求めない。署名の役は core の LocalSigner をアプリのプロセスで動かす（`Signer`、ws://127.0.0.1:4869）。本人の鍵があれば、アプリを開いたときと VPN を入れたときに始める。VPN がオンなら、画面を閉じても署名できる。接続先の画面で、鍵を選んで bunker://（10 分・1 回限り）を出してコピーし、許したアプリ（決まり・最後に使った時刻と回数）を見る。アプリごとに、決まり（自動で署名・毎回確認）、許す種類（外す、kind を足す）、外すを変える。connect と、毎回確認のアプリの依頼は、どの画面の上にも承認の画面を出し、通知も出す（120 秒で切れる）。web アプリ向けの wss://127.0.0.1:4870 と、その証明書の案内は Android ではまだない。テストは `SignerModelTest`（依頼と接続先の読み方、まとめ方、perms、鍵の記録）。確かめ（エミュレータ、使い捨ての鍵）：Mac の go-nostr の nip46 のクライアントが `adb forward` で bunker につなぎ、connect の承認、毎回確認での sign_event の承認、自動で署名、拒否、2 つ目の鍵での署名、鍵を消すとその鍵のアプリが外れる、アプリを外す、画面を閉じて VPN だけのときの自動の署名、が通る。
- **アイコン**：iOS と同じ絵（`docs/icon.svg`）をベクターのアダプティブアイコンに（背景 #1E4FD8、テーマのアイコン用の単色の層も同じ絵）。通知の小さいアイコンも同じ絵の白だけ。
- **鍵**：`filesDir/nmesh`（アプリだけが読める）。バックアップと端末の引っ越しから外す（`backup_rules.xml`、`data_extraction_rules.xml`）。
- **テスト**：`mobile/tunfd_test.go`（socketpair で fd の読み書き、入れ替え、止める。`SetInterfaceAddrs`・`SetUpstreamDNS` の行の読み方）、`core/ifaddrs_test.go`、`core/upstreamdns_test.go`（メッシュの名前・経路の名前・外の名前・出口・切り詰め）、`core/route_test.go`（携帯の回線の 100.64/10 は LAN でない）、`android/app/src/test`（状態の JSON、経路の計画、一覧、招待の見分け）。`./gradlew assembleDebug lint testDebugUnitTest` は警告なし（lint は警告もエラー）。エミュレータで、使い捨てのネットワーク（Mac の userspace の nmesh）に参加し、直接つながる・ping・メッシュの IP への HTTP・Wi-Fi を切って戻したときのつなぎ直し・抜ける、を確かめた。
- **第2段階の確かめ**（エミュレータ、使い捨てのネットワーク）：mac.<ドメイン> を引ける、ふつうのサイト（example.com）も引ける、経路（192.168.x/24）の先へ HTTP が届く、100.64.0.0/10 の経路が VPN の経路に入る、証明書を設定で入れると Chrome で https://mac.<ドメイン>/ が警告なしで開く。
- **次の段階**：中継の役、いくつものネットワークの一覧、web アプリ向けの NIP-46 署名（wss:// とその証明書）、Play ストア（署名の鍵と配布）。
