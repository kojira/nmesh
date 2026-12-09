# nmesh 設計（v1 / 2026-10-24 の回答を反映）

Nostrを「見つけ合い・鍵配布」に使い、中央サーバーなしで端末同士を直接つなぐ自作VPN。
仮称 `nostr-mesh`（コマンド名 `nmesh`）。

## 1. 目的と範囲

- 実務で毎日使える、Tailscale風の個人・小チーム用メッシュVPN。
- 初版の対象：macOS（Apple Silicon）と Linux（x86_64 / arm64）。
- 初版でやらないこと：
  - スマホ
  - 中継サーバー（直接つながらない組み合わせは「つながらない」と表示して終わり）
  - Windows
  - 出口ノード（全部の通信を他の端末経由にする機能）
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
| CLI | `nmesh init / join / status / peers / admin ...` |
| DNS | メッシュ内の名前解決（§7） |
| Cloudflare連携 | 管理者の端末だけで動く（§9） |

## 4. 鍵とID

- **Nostr鍵：** 各端末に1つ（secp256k1）。端末のIDで、署名と暗号化に使う。端末の外には出さない。
- **WireGuard鍵：** これとは別に作る（Curve25519）。Nostr鍵で署名した告知で、2つの鍵の対応を示す。
- **管理者鍵：** 管理者が持つNostr鍵（端末の鍵とは分けられる）。名簿に署名する。
- **秘密鍵の置き場所：** Mac は `/Library/Application Support/nmesh/`、Linux は `/var/lib/nmesh/`。root だけが読める（0600）。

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
5. 失敗した場合（両側が厳しいNATのとき）は「直接接続不可」と表示する。中継はしない（範囲外）。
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

## 13. 決まったこと（2026-10-24 kojira 回答）

- **名前：** `nmesh`。GitHub `kojira/nmesh` で公開してよい。
- **Cloudflare：** 案A でよい。
- **予備の公開リレー：** 初めは足さない。
- **AUTH：** nmesh は NIP-42 に自動で応じる。
- **コンテナ：** 使いたい。→ 動作形式を2つ用意する（§14）。
- **別ネットワークでの試験：** 別回線の Linux 上のコンテナで試す案を確認中。

## 14. 実装の現状（M1 試作）

**動作形式**
- `userspace`（既定）：root も TUN も不要。WireGuard と TCP/IP をプロセス内（gVisor netstack）で動かす。
  - メッシュへ出る：SOCKS5（既定 127.0.0.1:1080）。行き先はメッシュ内の IP か名前だけ。外は拒否する。
  - メッシュから受ける：`expose`（例：メッシュの :80 → 127.0.0.1:18080）。
  - メッシュへ出る（SOCKS なし）：`forward`（例：127.0.0.1:18001 → `linux1:80`）。下の「手元のポートからの転送」を参照。
  - ping は `nmesh ping <名前>`。
  - コンテナ内でも特別な権限なしで動く（予定。未確認）。
- `tun`：OS にインターフェースを作る（root が必要）。Mac は utun、Linux は nmesh0。経路はメッシュ範囲だけを足す。コンテナでは `--cap-add NET_ADMIN --device /dev/net/tun` が必要。**未試験。**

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
- 起動したとき、ネットワークが変わったとき、つながらなくなったとき（WireGuard の応答が3分以上ない）、POKE を受けたとき：REQ を送る。間隔は 5秒 → 15秒 → 60秒 → 以後5分ごと。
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

**まだ残っていること**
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

有料の Apple Developer Program がまだないので、実機では動かせない。署名なしでビルドできるところまで用意した（Issue #2）。

**作り**
- 公式の WireGuard アプリと同じく、NetworkExtension の Packet Tunnel Provider（拡張）の中で Go の core を動かす。gomobile bind で xcframework にする（Go 1.26 と今の依存で問題なく通った。c-archive は使わない）。
- iOS では tun が packetFlow になる。SOCKS は使わない。
- 経路は名簿の範囲（10.77.0.0/16）だけ。既定経路には触らない。
- DNS は matchDomains で `mesh` だけをトンネルの DNS に聞く。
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
- 鍵：本人の鍵（nsec を取り込む・新しく作る。Keychain、`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`、共有のアクセスグループ。署名なしではアプリだけのグループ）。この端末の鍵。NIP-46 の署名役は「準備中」。
- 設定：リレー（見るだけ）、ログ（見る・共有）、抜ける（`Leave`。端末の鍵は残す）。通知と証明書は「次の版」として出すだけ。

**Go の側**
- `core/admin.go`：`AdminCreate` / `AdminAdd`（招待を返す）/ `AdminRemove` / `AdminRoster`。CLI の `admin` はこれを呼ぶだけで、表示は前と同じ。
- `core/app.go`：`Info`（参加しているネットワークと手元の名簿）、`ParseInvite`、`Leave`、`GenerateOwnerKey`、`OwnerNpub`、`DefaultDomain`（§17.1）、`InviteLink` / `InviteFromLink`。
- 招待に、表示だけに使う `name`・`domain`・`device` を足した（省略可。前の招待もそのまま読める）。
- 状態の `peers[].state_code`（direct / no_direct / trying / waiting）。画面はこれを見る（`state` の文言は前と同じ）。
- packetflow の ping（`PacketTun.Ping`）。応答は OS へ渡さずに受け取る。拡張は `handleAppMessage` の `ping <宛先>` と `reload` で使う。
- `mobile`：上を JSON で返す入口（`Info`、`ParseInvite`、`Leave`、`AdminCreate` / `AdminAdd` / `AdminRemove` / `AdminShow`、`Reload`、`Ping` など）。

**決めたこと・まだのこと**
- 状態ディレクトリは `ios/Shared/StateDirectory.swift` の1か所だけ。今はプロセスごとのコンテナの Application Support。実機で拡張と共有するには、ここを App Group のコンテナに変える。
- §17 の証明書は core にまだないので、「ネットワークを作る」は今までの admin create に §17.1 のドメインを渡すだけ（本人の鍵は名前を決めるのにだけ使う）。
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
- 中継のサーバーはない（設計どおり）。モバイル回線の NAT（キャリアグレード NAT、対称 NAT）と相手の NAT の組み合わせによっては、直接つながらない。そのときは「つながらない」と出る。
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

## 17. 本人の鍵と名前（2026-11-28 kojira 決定、設計のみ）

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
- **外す**：本人の鍵で、その端末を抜いた一覧に署名する（§19.3）。残っている管理者の端末が、それを入れた名簿を配る。
  - 管理者の端末が1台しかなく、その端末をなくした場合は、本人の鍵で新しい端末を一覧に入れる。その新しい端末から名簿を配る。
- 盗まれた・ロックの外れた端末は、OS の仕事（端末のロック、遠隔での消去）。nmesh は特別な対策をしない（2026-12-10 kojira の決定、§19.6）。
- 名前（17.1）は持ち主の本人の鍵で決まるので、管理者の端末を替えても変わらない。

### 17.6 招待と、今のネットワークからの移り方

- 招待文字列の `admin`（管理者の端末の鍵）を、`owner`（持ち主の本人の鍵）に置き換える。招待の版（`v`）を 2 にする。
- 今の形のネットワーク（`owner` がない）は、そのまま動くようにしておく。持ち主を後から決める手順（本人の鍵で証明書を出し、名簿に `owner` を足す）を用意する。

### 17.7 決めていないこと

- 証明書と取り消しの kind 番号、有効期限の長さ。
- ~~盗まれた管理者の端末への対策の詳細（17.5）~~ → OS の仕事（§19.6）。
- 本人の鍵を、iPhone アプリ（NIP-46 の署名役）以外のどこに置けるようにするか（Mac のコマンドで nsec を直接使う、ほかの NIP-46 署名役、など）。

→ 2026-12-08 の §19 で案を出した（kind、期限、一覧の差し替え、招待 v2、移り方）。本人の鍵の置き場所は、kojira の決定で iPhone アプリだけ（外の署名アプリは使わない）。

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
  - root で `--dir` を省くと、`/Library/Application Support/nmesh`（今までどおり）。管理のコマンド（`sudo nmesh admin add …`、`sudo nmesh ca init`、`sudo nmesh serve add …`）は、これで常駐の状態を書き換える。名簿を変えるコマンドは、ctl.sock で常駐の nmesh へ知らせる（今までどおり）。
  - root でないユーザーが `--dir`（と `NMESH_DIR`）を省いて `status` か `ping` を実行し、`~/.nmesh/keys.json` がなく、`/Library/Application Support/nmesh` に status.json か ctl.sock があれば、そちらを見る。
  - 常駐（root）の ctl.sock は root:admin の 0660。status.json は 0644。だから admin グループのユーザーは、sudo なしで `nmesh status` と `nmesh ping` を使える。鍵は読めない。root でない `nmesh up` の ctl.sock は、今までどおり 0600。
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
  - **ほかのメンバー**：管理者が `nmesh admin cert <端末名>` で、`tls-cert.pem` と `tls-key.pem` を書き出す（既定 `./<端末名>-cert/`）。それを、その端末の状態ディレクトリへ手で写す（安全な方法で。鍵は 0600 のまま）。90日で切れるので、それまでに出し直して写す。Nostr で自動で届けるのは、次の段階。
  - serve はファイルが変わると、次の TLS の接続から新しい証明書を使う（再起動はいらない）。
- **確かめる側**：名簿の `ca` を持つ端末なら、どこでも確かめられる（`verifyServerCert`）。
- **CA の名前**：`nmesh <ネットワーク名> CA (<ドメイン>)`（名前のないネットワークは `nmesh CA (<ドメイン>)`）。作った管理者の端末の名前を OU に `admin-device=<端末名>` で残す。構成プロファイルの名前も同じなので、iPhone の「VPN とデバイス管理」と「証明書信頼設定」に同じ名前が出る。この名前にする前に作った CA は、そのまま使う（作り直さない）。端末の名前がない CA は、名簿の管理者の端末（1つだけのとき）の名前を出す。
- **指紋**：CA の証明書（DER）の SHA-256。大文字の16進を4桁ずつ区切る。短い形は先頭16バイト（4桁×8組）。`nmesh ca show`（と `admin show` の最後の行）、iPhone の案内、iPhone の「管理」タブが同じ形で出す。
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
  - 署名役（§19.8）は、このネットワークの CA ではなく、この iPhone だけの CA（127.0.0.1 と localhost だけ）を使う。案内の流れは同じ（つなぎ先の画面のカードから）。
- **テスト**：制限の中の名前と IP は通り、ドメインの外（`www.example.com`、接尾辞だけ同じ `evilhome.mesh`）と範囲の外の IP は、CA の鍵で署名できても検証で落ちる。発行と出し直し（31日残りでは出さず、29日なら出す。名前が変わったら出す）。`ca` つきの名簿の往復と、前の版の形での読み込み。

### 18.3 `nmesh serve`

```sh
sudo nmesh serve add :443 http://127.0.0.1:8780
sudo nmesh serve list
sudo nmesh serve rm :443
sudo nmesh service restart            # serve の変更は再起動で反映
```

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

- 証明書の自動の配布（Nostr で、その端末にだけ）はまだ。管理者以外は `admin cert` を手で写す。90日で切れる。
- 取り消しの仕組み（CRL など）はない。外した端末は serve の 403 で締め出すが、その端末が持っている証明書（他人のなりすましには使えない。その端末の名前と IP だけ）は期限まで有効。
- CA の鍵をなくしたら、`ca init` をやり直せない（名簿に `ca` がある）。作り直す手順はまだない。
- 名前の制限は、Apple の OS と Go が確かめる。ほかのクライアントが Name Constraints を守るかは、それぞれによる。
- iOS の端末から Mac の serve へ実際につなぐこと（プロファイルの信頼、Safari / WKWebView、WebSocket）は、まだ実機で確かめていない。
- serve の待ち受けの変更は、再起動が必要。
- Linux の `service` のコマンドはない（systemd のユニットを手で書く）。
- Mac の常駐は、install・uninstall を実機ではまだ試していない（root が要るため。テストは plist の生成と、設定と取り込みの処理だけ）。

## 19. 本人の鍵を iPhone アプリに置き、メッシュの中だけで署名する（2026-12-08、Issue #18、設計のみ）

kojira の決定：
- nmesh は、ほかのネットワークのサービスに頼らないためのもの。
- 本人の鍵（§17.2）は、iPhone の nmesh アプリが自分で持つ。Keychain に置く（2026-12-11 に変更：生体認証なし、頼む側ごとに 1 回許す。19.8）。外の署名アプリ（Amber、nsec.app など）は使わない。
- アプリは NIP-46 の署名役になる。届くのはメッシュの中（WireGuard）からだけ。署名の依頼は、公開のリレーも、私たちのリレーも通らない。リレーは今までどおり「見つけ合い」だけに使う。
- 頼む側（クライアント）：
  - (a) Mac の nmesh コマンド（§17 の、持ち主つきのネットワークを作る、管理者の端末の証明書、取り消し、今のネットワークに持ち主を足す）
  - (b) メッシュの端末の上のほかのアプリ（例：web アプリの Nostr ログイン。NIP-46 の `bunker://` に対応しているもの）。同じ iPhone の上のアプリ（Safari など）も含む（19.1）。

2026-12-09 の kojira の答え（19.7 の前の問い）：
- **鍵は作らない・書き出さない**：nmesh は本人の鍵を作らない。持っている Nostr の鍵を取り込むだけ（`nsec` か `ncryptsec`）。書き出し（控え）もしない。
- **予備の持ち主の鍵は作らない**（別の npub になるため）。
- ~~生体認証だけ~~ → 2026-12-11 に変更：生体認証は使わない。端末の守りは OS の仕事（19.8）。
- **一覧の期限は更新できるようにする**（19.3）。
- **同じ iPhone の上のログインは、別の機能にしない**。ふつうの NIP-46 の署名役として、どの NIP-46 のクライアントからも使えるようにする（できる範囲と限界は 19.1）。
- **NIP-46 の method はすべて扱う**。頼む側ごとに許可（method と kind）。nmesh の kind は nmesh のコマンドの許可だけ。
- **adopt は、前の版の端末が残っていてもしてよい**（19.3 のとおり）。

この節は設計だけ。例の名前・鍵・IP はすべて見本（`iphone`、`home.xxxxxxxx.nostr`、`10.77.0.3` など）。
§18（常駐、メッシュの認証局、serve）は、まだ main に入っていない（PR #12）。この節はそれが入った前提で書く。

### 19.1 メッシュの中での運び方

**決めたこと：iPhone アプリの中に、NIP-46 専用の小さなリレーを置く。Mac のコマンドも web アプリも、同じ NIP-46 で頼む。**

- 頼む側に渡す文字列：
  ```
  bunker://<署名役の公開鍵>?relay=wss://iphone.home.xxxxxxxx.nostr/nip46&secret=<1回限りの秘密>
  ```
  - relay は必ず名前で書く（IP では書かない）。同じ iPhone の上から使うとき、名前の引き方を変えるため（下）。
- `<署名役の公開鍵>` は、本人の鍵ではなく、アプリが作る別の鍵（署名役の鍵）。
  - 今の NIP-46 は、`remote-signer-pubkey`（やりとりの暗号化に使う鍵）と `user-pubkey`（署名する鍵）を分けている。頼む側は `connect` のあと `get_public_key` で本人の公開鍵を知る。
  - やりとりの暗号化（NIP-44）は依頼が来るたびに要る。これを本人の鍵でやると、Face ID なしで本人の鍵を使うことになる。そこで、本人の鍵は、本人の鍵が要る method（`sign_event`、`nip04_*`、`nip44_*`）のときだけ、Face ID のあとで使う。
  - 署名役の鍵は Face ID なしで使える Keychain の項目に置く（拡張が読む、19.2）。漏れても、できるのは「依頼を読む・偽の答えを返す」まで。本人の署名は作れない。
- リレーの場所：iPhone のメッシュ IP の TCP 443。`/nip46` の WebSocket だけを受ける。
- TLS：§9.1・§18.2 のメッシュの認証局が出した、iPhone の名前と IP の証明書。Mac のブラウザは CA を信頼済み（§18.2）なので、web アプリが `wss://` でつなげる。
  - Mac のコマンドは、名簿の `ca` で証明書を確かめる（OS の信頼の設定は使わない）。
- **リレーの決まり**（ふつうのリレーではない）：
  - kind 24133（NIP-46）の EVENT と REQ だけを受ける。ほかの kind は `OK false`。
  - ディスクには何も保存しない。届いた依頼は、同じプロセスの署名役へ直接渡す。答えは、その依頼を出した接続にだけ返す（同じ頼む側の公開鍵で購読していても、ほかの接続には流さない）。
  - その接続が、答えの前に切れていたら：答えをメモリに 120 秒（更新の依頼は 24 時間、19.3）だけ取っておく。同じ端末から、同じ頼む側の公開鍵で購読し直した接続に 1 回だけ渡す。承認のあいだに iPhone の Safari が裏に回り、WebSocket が切れることがあるため。
  - 1 つの接続が使える「頼む側の公開鍵」は 1 つ。最初の EVENT で決まる。
  - NIP-42 の AUTH は使わない（だれかは WireGuard と secret で分かる）。

**Mac のコマンドも NIP-46 にする理由**（メッシュの中の独自の RPC にしない）
- 署名の依頼の入口が 1 つになる。許可の画面、Face ID、回数の制限、記録が 1 か所で済み、抜け道ができない。
- 独自の RPC にしても、守るものは同じ（だれが・何を・どの鍵で）。2 つ作ると、片方だけ甘くなりやすい。
- Go 側は go-nostr の `nip46` のクライアントがそのまま使える。テスト用の署名役（19.5）も同じ形で作れる。
- 重さ：WebSocket と NIP-44 の分だけ。署名は年に数回なので、問題にならない。
- 損：WireGuard と TLS と NIP-44 で三重に包むことになる。害はない。

**だれがつなげるか**
- WireGuard から来た TCP だけ（リレーは OS のネットワークではなく core の中にある、下）。送り元の IP は名簿のメンバーのもの（WireGuard の AllowedIPs、§10）。メンバーでなければ、つなぐ前に切る（§18.3 の serve と同じ判定）。
- そのうえで、`connect` の secret を知っている頼む側だけ。
- 頼む側は「端末（名簿の端末の鍵）＋ 頼む側の公開鍵」の組で覚える。同じ頼む側の鍵が別の端末から来たら断る。bunker の文字列が漏れても、ほかの端末からは使えない。
- 名簿から外れた端末の頼む側は、使えなくなる（つないでいる接続も切る）。
- 選べる端末の制限：つなぐ（`connect`）ときは、アプリの画面で「この端末からの頼みを受けるか」を必ず確かめる（Face ID はいらない。本人の署名をしないため）。

**connect の secret**
- アプリの「つなぎ先を足す」で作る。128 ビットの乱数。10 分で切れる。1 回使ったら消える。
- そのとき、頼む側の種類も選ぶ：「nmesh（このネットワークの管理）」か「ほかのアプリ（ログインなど）」。種類で、許せる中身が決まる（下）。
- 渡し方：QR（Mac のカメラで読む web アプリ向け）、コピー（ユニバーサルクリップボード、AirDrop。同じ iPhone ならそのまま貼る）。
- secret を 5 回まちがえた端末は、1 時間 `connect` を断る。
- `nostrconnect://`（頼む側が先に文字列を出す形）：アプリで QR かリンクを読む。ただし `relay` が自分のリレー（上の `wss://<この iPhone の名前>/nip46`）のときだけ受ける。ほかのリレーが書いてあれば断る（外のリレーを通さない、という決まりのため）。多くの web アプリは自分のリレーを書くので、ふだんは `bunker://` を使うことになる。

**頼める中身（今の NIP-46 の method をすべて）**

| method | 本人の鍵 | Face ID | 許可 |
| --- | --- | --- | --- |
| `connect` | 使わない | いらない（画面で確かめる） | secret |
| `ping` | 使わない | いらない | つないだら使える |
| `get_public_key` | 使わない（公開鍵は別に覚えておく） | いらない | つないだら使える |
| `sign_event` | 使う | 毎回 | `sign_event:<kind>` |
| `nip04_encrypt` / `nip04_decrypt` | 使う | 毎回 | method ごと |
| `nip44_encrypt` / `nip44_decrypt` | 使う | 毎回 | method ごと |
| `switch_relays` | 使わない | いらない | つないだら使える。`null`（変えない）を返す |
| `logout` | 使わない | いらない | つないだら使える。`ack` を返し、その頼む側を消す |

- 今の仕様にないもの（古い `get_relays`、`create_account` など）は、知らない method として `error` を返す。`create_account` は「鍵を作らない」（上）にも合わない。
- 仕様に method が増えたら、そのとき足す（知らないものは断る）。

**頼む側ごとの許可**
- 形は NIP-46 の `perms` のとおり：`method[:params]` をカンマでつなぐ。例：`sign_event:22242,nip44_encrypt,nip44_decrypt`。params は今は `sign_event` の kind だけ。
- `connect` の 3 つ目（`optional_requested_perms`）か、`nostrconnect://` の `perms` で頼まれたものを、つなぐときの画面に一覧で出す。本人は 1 つずつ外せる。頼まれていないものは、足せない（あとでアプリの「つなぎ先」の画面で足せる）。
- `perms` がないときは、「ほかのアプリ」の既定（`sign_event:22242`、`sign_event:27235`）を出す。
- 許していない method・kind の依頼は、画面を出さずに断る（`error`）。
- **nmesh の kind（21777〜21780）**：
  - 許せるのは、種類が「nmesh」の頼む側だけ。「ほかのアプリ」の頼む側は、`perms` に入っていても許せない（画面に「nmesh の管理の kind は、このつなぎ先には許せません」と出して外す）。悪い web アプリが、自分の鍵を管理者にする一覧を頼めないように。
  - 「nmesh」の頼む側に許すときも、つなぐときの画面に赤い注意を出す：「このつなぎ先は、ネットワークの管理者の端末を変えられます。nmesh のコマンドのとき以外は許さないでください」。
  - 21780 の署名の画面にも、毎回同じ注意を出す（19.4）。
- 2026-12-11 に変更：頼む側ごとに「自動で署名」か「毎回確認」を選ぶ（Amber と同じ。19.8）。

**どこで動かすか（core の中の小さな TCP）**
- iOS の拡張は packetflow で、受けたパケットは OS へ渡している（§16）。拡張の中で OS のソケットをメッシュ IP で待ち受けられるかは、確かではない。
- そこで、トンネル内の DNS（§16 の 10.77.255.254）と同じく、core が「自分のメッシュ IP の TCP 443」宛てのパケットを OS へ渡さずに取り、core の中の小さな TCP（wireguard-go の netstack、gVisor。userspace モードで使っているもの）へ入れる。リレーはその上で動く。
  - Mac のテストは userspace モード（もともと netstack を使う）で同じ道を通す。
  - メモリ：userspace と packetflow の差は 1〜2MB だった（§16）。拡張の上限（約 50MB）に入る見込み。実機で測る。

**同じ iPhone の上のアプリから**（Safari の web アプリ、ほかの Nostr アプリ）
- 別の機能にはしない。上と同じ `bunker://` で、ふつうの NIP-46 のクライアントとしてつなぐ。
- 問題：iPhone が自分のメッシュ IP（例 `10.77.0.3`）につなぐと、OS は自分のアドレスとして中で折り返す（ループバック）。トンネル（packetflow）に出てこないので、core の netstack に届かない。OS のソケットで待っている人もいないので、つながらない見込み（実機で確かめる）。
- そこで、**iPhone の中だけで、自分の名前を別のアドレスに向ける**：
  - 署名役用のアドレスを 1 つ決める。トンネル内の DNS（範囲の最後のアドレス）の 1 つ手前（例 `10.77.255.253`）。どの端末にも割り当てない。
  - iPhone のトンネル内の DNS（§16）は、**自分の名前**（例 `iphone.home.xxxxxxxx.nostr`）だけ、このアドレスで答える。ほかの端末の DNS は、今までどおりメッシュ IP で答える。
  - このアドレスは自分のものではないので、OS はメッシュの経路（トンネル）へ出す。core はこれを WireGuard に渡さず、netstack の同じリレーに入れる（DNS の 10.77.255.254 と同じ取り方）。答えは packetflow から OS に戻る。
  - 送り元は iPhone 自身のメッシュ IP。「端末」は、この iPhone 自身（名簿の自分の端末の鍵）として扱う。
- だから bunker の `relay` は名前で書く（IP だと、iPhone の中では折り返してしまう）。
- 限界（正直に）：
  - iPhone が、メッシュの CA を信頼している必要がある（構成プロファイルを入れ、「証明書信頼設定」で全面的に信頼する）。§18.2 は Mac の手順だけなので、iPhone の手順を足す（19.7）。信頼していないと、Safari の `wss://` は失敗する。
  - Safari が、トンネルの DNS を使わずに名前を引くとき（iCloud プライベートリレー、ほかの VPN、web アプリが自分で DoH を使う、など）は届かない。実機で確かめる。
  - 承認のときは nmesh アプリが前に出るので、Safari は裏に回る。WebSocket が切れることがある。答えは取っておく（上のリレーの決まり）。頼む側が購読し直さないクライアントでは、時間切れになる。
  - 同じ iPhone の上の、ほかのアプリのプロセスからの接続も、同じ道で届く。だれかは secret と許可で分ける（WireGuard の「どの端末か」は、この iPhone 自身になる）。
  - VPN がオフのときは届かない（ほかの端末と同じ）。

### 19.2 iOS で守ること

**分け方**
- 拡張（Packet Tunnel）：VPN がオンの間、ずっと動く。リレーと、署名役のうち「鍵の要らない部分」をここで動かす。
  - 接続、secret の確認、許可の確認、回数の制限、依頼の検査、待ちの依頼の記録。
  - 署名役の鍵（NIP-44 のやりとり）を使う。
- アプリ：承認の画面と、本人の鍵の取り込み（2026-12-11 から、本人の鍵の操作は拡張でも行う。19.8）。

**鍵の置き場所**（2026-12-11 に 19.8 で置き換え：生体認証なし、拡張も読む。以下は前の設計）
- 本人の鍵：Keychain の共有のアクセスグループ（今と同じ `$(AppIdentifierPrefix)<id>.shared`）。
  - `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` と、アクセス制御 `biometryCurrentSet`。
  - 読むたびに Face ID（`LAContext` の再利用の時間は 0）。パスコードでの代わりはさせない（kojira の決定）。顔の登録を変えると読めなくなる（パスコードを知った人が顔を足して使う、を防ぐ）。そのときは、本人が持っている元の `nsec`・`ncryptsec` を取り込み直す（19.4）。
  - 本人の公開鍵は、Face ID なしで読める別の項目にも置く（`get_public_key` と画面の表示のため）。
  - 共有のグループに置くが、拡張は読まない。Face ID は前に出ている画面が要り、Packet Tunnel の拡張には画面がないので出せない（読もうとしても、確認を出せずに失敗する。どのエラーになるかは実機で確かめる）。
  - 今の `OwnerKeyStore`（§16 アプリ v1、`AfterFirstUnlockThisDeviceOnly`、制御なし）は、Face ID つきの項目へ移す（最初に Face ID で開くとき）。
  - アプリ v1 の「新しく作る」（`GenerateOwnerKey`）は消す。nmesh は本人の鍵を作らない（kojira の決定）。取り込みは `nsec` と `ncryptsec`（NIP-49、パスフレーズを聞いて、その場で解く）。
- 署名役の鍵：同じグループ、`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`、制御なし。拡張が読む。
- 頼む側の一覧と許可：App Group の `signer-clients.json`（0600）。アプリが書き、拡張が読む。変えたらアプリが拡張に `reload` を送る（§16 の sendProviderMessage）。
- secp256k1 は Secure Enclave が扱えない。署名は、Keychain から出した nsec でアプリの中の Go（`mobile` の `SignEvent`）がする。使ったら上書きして消す。ログにも、エラーにも出さない。

**依頼が来てから**
1. 拡張が依頼を検査する（許可、kind、時刻、回数）。だめなら、すぐ断りを返す。
2. 拡張が、待ちの依頼を App Group の `signer-pending/<id>.json` に書く（期限 120 秒。一覧の更新（19.3）だけは 24 時間）。
3. アプリが前に出ていれば：拡張が Darwin の通知（`CFNotificationCenterGetDarwinNotifyCenter`）を送り、アプリはすぐ承認の画面を出す。
4. 出ていなければ：拡張がローカル通知（`UNUserNotificationCenter`）を出す。「署名の依頼：<端末名> から」。
   - ロック画面には中身を出さない（kind や URL は出さない）。
   - 押すとアプリが開き、承認の画面を出す。
   - 拡張からローカル通知を出せるかは、実機で確かめる。だめなら、アプリを開くまで待つだけになる（頼む側は時間切れ）。
5. 承認 → Face ID → 署名。アプリが拡張に、署名したイベントを送る（`sendProviderMessage`）。拡張が NIP-46 の答えを返す。
6. 拒否・120 秒の時間切れ・アプリを閉じた：拡張が `error` を返す。

**Apple の制限**
- iOS は、アプリを勝手に前へ出せない。通知を押す（またはアプリを開く）のは人。
- アプリが裏にいる・止められているときに、裏で動いて Face ID を出す方法はない。Face ID は前に出ている画面でだけ出る。
- 拡張のメモリの上限は約 50MB。超えると OS に止められ、VPN ごと切れる（オンデマンドで戻る）。リレーと待ちの依頼は小さく保つ（19.4 の制限）。
- VPN がオフのとき、署名役には届かない。それでよい（メッシュの中だけ）。
- 頼む側の待ち時間：Mac のコマンドは 3 分待つ。web アプリは、それぞれの時間切れによる。

### 19.3 §17 の決めていないこと（§17.7）

**kind**
- `21780`：**管理者の端末の一覧**（本人の鍵で署名）。NIP の一覧（2026-12 に確認）で使われていない。
  - 今の nmesh の kind（21777〜21779）と並べる。エフェメラルの範囲なので、もしリレーに出てしまっても保存されない。本人の npub と、ネットワークID・端末の鍵の結び付きが残らない。
  - この kind はリレーに出さない。名簿の中に入れて運ぶだけ。
- §17.3 の「端末ごとの証明書」と §17.5 の「取り消しの印」は、**1 つの「一覧」にまとめる**。取り消しは「その端末を抜いた新しい一覧」で表す。取り消しの kind は作らない。
  - 理由：変えるたびの署名（Face ID）が 1 回で済む。取り消しの一覧が増え続けない。「どちらが新しいか」を 1 つの番号（epoch）で決められる（下の一覧の差し替え）。
- 中身（content の JSON）：
  ```json
  {"v":1,"type":"admins","net":"0123456789abcdef","epoch":2,
   "admins":[{"pubkey":"<端末の鍵 hex>","name":"mac-a"}],
   "exp":1796000000}
  ```
  - `name` は表示だけ。`created_at` は署名した時刻。
- 名簿（§15 の kind 21779）に足すもの：`owner`（本人の公開鍵 hex）、`admin_set`（上のイベントそのもの）。今の `admins` も残す（前の版の端末のため、下）。

**期限と更新**
- 一覧の `exp` は、既定 1 年。最大 2 年。
- **更新**は、同じ一覧（同じ `epoch`、同じ `admins`）を、新しい `created_at` と新しい `exp` で署名し直すこと。端末を足す・抜くのではないので、epoch は上げない。
  - 署名役は、21780 の依頼が「今の一覧と epoch が同じ」なら、`admins` も同じであることを確かめる。違えば断る（同じ epoch で中身を変えさせない）。
  - メンバーは、epoch が同じ一覧どうしでは、`admins` が同じことを確かめ、`created_at` の新しいほう（期限の長いほう）を使う。
- **だれが、いつ頼むか**：
  - 管理者の端末の nmesh（常駐、§18）が、期限の **30 日前**から、自分で iPhone の署名役に更新を頼む（Mac の `owner connect` でつないだ「nmesh」の頼む側を使う）。手で `nmesh owner renew` を実行してもよい。
  - 頼むのは 1 日 1 回（管理者の端末の時刻で 10〜21 時のあいだ）。30・14・7・3・1 日前には、アプリも自分でローカル通知を出す（「管理者の端末の一覧の期限まで N 日」）。管理のタブにも残りの日数を出す。
  - 更新の依頼は、ふつうの依頼（120 秒）より長く、24 時間待つ。iPhone には通知が出て、本人が開いたときに承認の画面（Face ID）を出す。管理者の端末は、その間つなぎ直しながら答えを待つ（答えはリレーに取っておく、19.1）。
  - 承認されたら、管理者の端末がその一覧を入れた名簿（版を 1 上げる）を配る。
  - 管理者の端末が何台かあるときは、名簿の一覧で先頭の端末だけが頼む（何台も同じ通知を出さない）。先頭の端末が 3 日続けて頼めていなければ、次の端末が頼む。
- **切れたとき**（更新しないまま期限が過ぎた）：
  - **メッシュは止まらない**。手元の名簿はそのまま使う（起動し直しても読む。手元の名簿は「その名簿の `created_at` のときに、一覧が有効だったか」で確かめる）。通信、ネットワーク鍵の世代、名前はそのまま。
  - 名簿は変えられなくなる。切れた一覧の管理者の端末が出す新しい名簿は、受け入れない（端末を足す・外すができない）。
  - **切れたあとでも更新できる**。上と同じく、本人が同じ一覧を新しい `exp` で署名すれば、管理者の端末がその一覧を入れた名簿を配り、メンバーは受け入れる（新しい名簿は「今」で確かめるので、新しい一覧なら通る）。管理者の端末は、切れたあとも 1 日 1 回頼み続ける。

**確かめ方**（§17.4 を具体的にする）
- 端末が覚えるのは `network` と `owner`（config.json に `owner` を足す）。
- 一覧が正しい：kind 21780、`owner` の署名、`net` がこのネットワーク、`created_at` が未来すぎない、期限内（新しい名簿のときは今、手元の名簿のときはその名簿の時刻で）。
- 名簿を受け入れる：名簿の `owner` が覚えているものと同じ、`admin_set` が正しい、名簿の署名者が一覧の中にいる。
- 新しいかどうかは、**(一覧の epoch, 名簿の版) の組**で比べる。epoch が大きいほうが勝つ。epoch が同じなら、版が大きいほうが勝つ。
- 手元の一覧より小さい epoch の一覧を持つ名簿は、版がどれだけ大きくても捨てる。
- 新しい世代の鍵（handleResp）と、更新の合図（handlePoke）は、受け入れ済みの名簿の一覧の端末からだけ受ける。
- `owner` を覚えた端末は、`owner` のない名簿を二度と受け入れない（戻させない）。

**管理者の端末の一覧の差し替え**（2026-12-10 kojira の決定）
- admin から外す＝格下げ（鍵はそのまま）。端末をネットワークから外す＝従来の remove（鍵を回す）。
  - 格下げ：本人が、その端末を抜いた一覧（epoch +1）に署名し、残っている管理者の端末が配る（`OwnerSetAdmins`）。端末はメンバーのまま。ネットワーク鍵の世代は変えない（その端末も新しい鍵を受け取るので、回しても意味がない）。
  - 外す：`nmesh admin remove`。今までどおり鍵を新しい世代にする。外す端末が一覧にあれば、同じ変更で、その端末を抜いた一覧（epoch +1）も本人に署名してもらう（`OwnerSigner`）。
- メンバーは、epoch の大きいほうを取る。外された管理者の端末が古い一覧で大きな版の名簿を出しても、epoch で負ける（ふつうの差し替えで、前の名簿が後から届いたときと同じ）。
- 盗まれた・ロックの外れた端末は OS の仕事（§19.6）。そのための特別な仕組みは作らない。

**招待 v2**
```json
{"v":2,"net":"0123456789abcdef","owner":"<本人の公開鍵 hex>","for":"<新しい端末の鍵 hex>",
 "relays":["wss://relay.example.com"],"gen":5,"t":29000000,"k":"<ネットワーク鍵>",
 "name":"home","domain":"home.xxxxxxxx.nostr","device":"iphone"}
```
- 形は今の `nmesh-invite:` ＋ base64url のまま。`admin` が `owner` になり、`v` が 2。
- v2 で参加した端末は、名簿が届くまで、だれの名簿も信じない。最初の名簿も、上の確かめ方で受け入れる。
- 新しい nmesh は v1 も v2 も読む。前の nmesh は v2 を読めない（「招待文字列が壊れています」）。v2 では「新しい nmesh が要ります」と出すように、エラーの文言を直す。

**今のネットワークからの移り方**
- **何もしなければ、何も変わらない**。今動いているネットワークは、持ち主が自分で `nmesh owner adopt` を実行するまで、今の形（`admins`、招待 v1）のまま動く。新しい nmesh に入れ替えても同じ。リレーに出すものも変わらない。
- 持ち主を足す（`sudo nmesh owner adopt`、管理者の Mac で）：
  1. iPhone の署名役に、一覧（epoch 1、今の管理者の端末の鍵）を頼む。Face ID。
  2. 名簿に `owner` と `admin_set` を足し、版を 1 上げて、**今の管理者の端末の鍵で**署名して配る。`admins` はそのまま。
  3. 新しい nmesh のメンバーは、「今信じている管理者（config の `admins`）が署名した名簿に `owner` がある」ことで持ち主を覚える。そこからは 19.3 の確かめ方に変わる。
  4. 前の nmesh のメンバーは、`owner` などを知らない項目として読み飛ばし、今までどおり `admins` で確かめる（署名は本文の文字列にかかるので通る、§18.2 の `ca` と同じ）。
- 全員が新しい nmesh になるまでは、**名簿に署名するのは今の管理者の端末だけ**にする。別の端末を管理者に足すと、前の nmesh のメンバーはその名簿を受け入れない。コマンドは、足すときにこれを注意として出す。
- ドメインは変えない（今の名前のまま）。§17.1 の形にしたければ、別に `--domain` で変える（端末の名前が変わる）。
- adopt のあと、`nmesh admin add` は招待 v2 を出す。
- 前の版の端末が残っていても adopt してよい（kojira の答え）。前の版の端末は、新しい nmesh に入れ替えるまで、上の 4 のとおり今までどおり動く。コマンドは、名簿の中で版の分からない端末の数を出すだけで、止めない。
- 戻す手順は作らない（`owner` を覚えた端末は戻らない）。nmesh は本人の鍵の控えを持たないので、adopt の前にコマンドが「本人の鍵（元の nsec など）を、nmesh の外で持っていますか。なくすと管理者の端末の一覧を変えられなくなります」と出し、`yes` を打たせる。

### 19.4 安全

**鍵は作らない・外に出さない**
- nmesh は本人の鍵を作らない。本人がもう持っている Nostr の鍵を取り込むだけ（`nsec` か `ncryptsec`）。
- 本人の鍵は、iPhone の外に出さない。書き出し（`nsec`、`ncryptsec`、QR、コピー）は作らない。iCloud のバックアップにも入らない（`ThisDeviceOnly`）。
- 控えは、本人が nmesh の外で持っている元の鍵だけ。nmesh はそれを預からない。
- 予備の持ち主の鍵（2 つ目の本人の鍵）は作らない。別の npub になるため（kojira の答え）。
- 取り込んだ文字列は、取り込んだらすぐメモリから消す。貼り付けのあと、クリップボードも消す（中身が `nsec1`・`ncryptsec1` で始まるときだけ）。

**同じ依頼を2回使わせない**
- 頼む側から来る依頼（kind 24133）は、`created_at` が今から 120 秒より前、60 秒より先なら捨てる。依頼の id とイベントの id は 10 分覚えて、同じものは捨てる。
- 署名する中身の `created_at` も、依頼が届いた時刻から ±10 分の外なら断る（古い時刻の一覧を作らせない）。
- secret は 1 回限り。
- 一覧は epoch が増えるだけなので、古い一覧を後から出されても通らない。

**承認の画面に出すもの**
- 頼んだ端末：名簿の端末名と、端末の鍵の短い形（WireGuard で確かめたもの）。
- 頼む側の名前・URL（`connect` のメタデータ）：「自己申告」と書いて小さく出す。判断には使わない（NIP-46 のとおり）。
- 何に署名するか：
  - nmesh の一覧（21780）：ネットワークの名前・ID・ドメイン、epoch、期限、**今の一覧からの差**（足す端末・抜く端末を、名前と短い鍵で。抜くのは赤）。手元に今の一覧がなければ、全部を「足す」として出す。更新（差がない）のときは「期限の更新：<前の期限> → <新しい期限>」と出す。いつも上に赤い注意（「ネットワークの管理者の端末を決める署名です」）。
  - ログイン（例：22242、27235）：行き先の URL（`relay` タグや `u` タグ）と方法。
  - そのほか：kind の番号と名前、本文の先頭、タグ。
  - 暗号化（`nip04_encrypt`・`nip44_encrypt`）：相手の公開鍵（短い形）と、本文の先頭。
  - 復号（`nip04_decrypt`・`nip44_decrypt`）：相手の公開鍵と、「復号した中身は、頼む側に渡ります」。中身は、復号するまで分からない。
- 押せるのは「拒否」と「承認」だけ（connect は決まりも選ぶ、19.8）。

**回数の制限**
- 頼む側ごとに、待ちの依頼は 1 つ。2 つ目は、すぐ「busy」で断る（一覧の更新の待ちは、この数に入れない）。
- 頼む側ごとに 1 分 10 件。通知は全体で 1 時間 30 件まで。
- 接続は端末ごとに 4、全体で 16。1 つのメッセージは 64KB まで。
- 記録：アプリの「署名の記録」に、時刻・端末・頼む側・kind・結果を残す（本文は残さない）。

**iPhone をなくしたとき**
- 盗まれた・ロックの外れた iPhone は OS の仕事（端末のロック、遠隔での消去）。nmesh は守らない（19.6、19.8）。
- メッシュはそのまま動く（本人の鍵は、ふだんの通信に使わない、§17.2）。
- 本人が元の鍵（`nsec`・`ncryptsec`）を持っていれば：新しい iPhone でそれを取り込み、署名役の鍵は作り直す（頼む側はつなぎ直す）。なくした iPhone がメンバーなら、管理者がメンバーから外す。
- 元の鍵もなければ：管理者の端末の一覧は変えられない。更新もできない。
  - 期限（既定 1 年）までは、今の管理者の端末で名簿を変えられる。
  - 期限のあとは名簿を変えられない（メッシュはその名簿のまま動く）。
  - 持ち主を替える方法はない（持ち主の鍵がネットワークの根。名前にも入っている、§17.1）。新しい本人の鍵で、新しいネットワークを作り直すことになる。

### 19.5 作る順番とテスト

Go（core と CLI）を先に作り、Mac だけで端から端まで確かめてから iOS に移る。

1. **名簿 v2 と確かめ方**（core/roster.go ほか）
   - 一覧（21780）の型、作る・確かめる関数。`Roster` に `owner`・`admin_set`。config に `owner`。
   - `acceptRoster` を、`admins` か `owner` かで分ける。(epoch, 版) の比べ方。手元の名簿は、その時刻で確かめる。
   - `isAdmin` を受け入れ済みの名簿の一覧から引く（handleResp、handlePoke）。
   - テスト（表で）：期限切れ、ほかのネットワーク、本人でない署名、epoch が小さい（版が大きくても負ける）、抜かれた端末の古い一覧の名簿、`owner` のない名簿へ戻す、再起動のあと期限切れの一覧の手元の名簿を読む、前の形の名簿をそのまま読む。
2. **招待 v2 と adopt**
   - 招待 v2 の往復、v1 も読めること。v2 での join。
   - 1 つのプロセスで 3 台（今の node_test の形）：前の形のネットワークで動かし → adopt → 名簿が届いて `owner` を覚える → 一覧の差し替えで、抜いた端末の名簿が通らなくなる。
   - 前の版の端末の代わりに「`owner` を読まない検査」で、adopt 後の名簿を受け入れること。
3. **署名役（Go、iOS の拡張でも使う）**（core/signer*.go）
   - NIP-46 専用のリレー（coder/websocket）、`connect` と secret、許可、回数の制限、待ちの依頼。Face ID と署名は外から渡す口（`Approver`）にする。
   - core の「自分のメッシュ IP の TCP 443 を netstack へ」。packetflow でも tun でも同じ。
   - method はすべて（19.1 の表）。`perms` を読む・許可を method と kind で引く。
   - core の「署名役用のアドレス」（19.1）を netstack へ。トンネル内の DNS が、自分の名前だけそのアドレスで答える。
   - 答えを取っておき、購読し直した接続に渡す。
   - テスト：テスト用の承認役（自動で承認・拒否・時間切れ）で、go-nostr の `nip46` のクライアントからつなぐ。method ごと（`sign_event`、`nip04_*`、`nip44_*` は相手の鍵で復号・暗号化して中身を確かめる、`ping`、`get_public_key`、`switch_relays`、`logout` のあとは断る、知らない method）、`perms` の一部だけ許す、secret のまちがい、別の端末から同じ頼む側の鍵、許可のない method・kind、nmesh の kind をほかのアプリが頼む（`perms` に入れても）、同じ依頼をもう一度、時刻の外、回数の制限、メンバーでない IP、名簿から外れたら切れる、承認の前に接続を切って購読し直す、同じ epoch で `admins` を変えた一覧を断る。packetflow の 2 台をメモリでつなぎ、WebSocket が通ること。自分の名前を署名役用のアドレスで引き、packetflow から入れたパケットが netstack のリレーに届くこと。
4. **Mac のコマンド**
   - `nmesh owner connect '<bunker URL>'`（`owner-signer.json`、0600 に保存）、`nmesh owner status`。
   - `nmesh admin create --owner`、`nmesh owner adopt`、`nmesh owner admins add|rm <端末名>`、`nmesh owner renew`。
   - 署名役が答えるまで 3 分待つ。待っている間「iPhone で承認してください」と出す。
   - 常駐（§18）の自動の更新（19.3）：30 日前から 1 日 1 回、24 時間待つ。テストは時計を差し替えて、30 日前・切れたあとの更新・先頭の管理者の端末が止まっているとき。
   - テスト用の署名役（`tools/testsigner`。ファイルの nsec で、自動で承認。CLI には入れない、配らない）で、Mac の上の一時ディレクトリの 3 台（userspace）で 1〜2 を端から端まで。
5. **メンバーの証明書を自動で出す**（§18.4 の次の段階）
   - iPhone の wss には、iPhone の名前の証明書が要る。端末が鍵を作り、CSR を管理者の端末へメッシュの中で送り、管理者の nmesh が名簿の名前と IP で出す（送り主の判定は serve と同じ）。手で写すのは iPhone では無理なので、これを先に作る。
   - CA の作り直し（CA の鍵をなくしたとき、§18.4）もここで。
6. **iOS：鍵**
   - 本人の鍵を Face ID つきの項目へ移す。「新しく作る」を消す。`SignEvent` と、`nip04_*`・`nip44_*`（mobile）。`nsec` と `ncryptsec` の取り込み（書き出しは作らない）。署名役の鍵。
   - 期限の 30・14・7・3・1 日前のローカル通知。
   - アプリの中の管理（ネットワークを作る、管理者の端末の一覧を変える）は、NIP-46 を通さず、アプリの中で同じ承認の画面を通す。
7. **iOS：拡張の署名役**
   - 拡張でリレーと署名役を動かす。待ちの依頼（App Group）、Darwin の通知、ローカル通知、`sendProviderMessage` で答えを戻す。
8. **iOS：画面**
   - つなぎ先（一覧、足す：種類を選び、bunker の文字列と QR、外す。`perms` の一覧と、nmesh の kind の赤い注意）、`nostrconnect://` を読む、承認の画面（method ごと）、署名の記録。日本語と英語。
   - iPhone でメッシュの CA を信頼する手順の画面（19.1、19.7）。
9. **シミュレータで**（`ios/sim-test.sh` を広げる）
   - シミュレータには拡張がないので、デバッグ用の実行（§16）でリレーと署名役をアプリのプロセスの中で動かす。
   - Face ID は、シミュレータの「Face ID の登録」と、一致の合図（`notifyutil -p com.apple.BiometricKit_Sim.pearl.match` を simctl spawn で送る。使えるか試す）で進める。だめなら Debug だけの自動承認（`-nmeshSignerAutoApprove`）。
   - Mac の nmesh が `owner connect` → `owner adopt` し、3 台目まで `owner` つきの名簿が届くこと。
10. **実機で**（有料のアカウントが要る）
    - 拡張からのローカル通知、通知からアプリを開いて Face ID、拡張のメモリ、裏にいるとき・ロック中の動き。
    - Mac の Safari・Chrome から、web アプリのログイン（`bunker://`）。Chrome が `/etc/resolver` の名前を引けるか（安全な DNS の設定）も見る。
    - **同じ iPhone の Safari から**：自分のメッシュ IP にはつながらないこと（折り返し）、自分の名前が署名役用のアドレスになり、`wss://` でつながること。承認で Safari が裏に回ったあと、答えが届くか。iCloud プライベートリレーがオンのとき。

### 19.5 の 1・2 の実装（2026-12-10、Issue #18、PR #12 の上）

- **名簿 v2**（core/owner.go、core/roster.go）：`Roster` に `owner`・`admin_set`（kind 21780 のイベント）。config に `owner`。
  - `acceptRoster(ev, rosterTrust, cur, now, cached)`：持ち主を覚えていなければ今までどおり config の `admins`。覚えていれば名簿の一覧（`owner` の署名、`net`、時刻、期限（最大 2 年）、署名者が一覧にいる）。`owner` のない名簿は二度と受け入れない。
  - 比べ方は (epoch, 版)。同じ epoch で端末が違う一覧、同じ epoch の古い一覧（`created_at` が前）は断る。
  - 手元の名簿（`roster-event.json`）は、名簿の `created_at` の時刻で一覧の期限を確かめる。運ばれてきた名簿は今の時刻。
  - `isAdmin`（handleResp の NetKey、handlePoke）は、持ち主を覚えたら受け入れ済みの名簿の一覧から引く。
  - REQ と POKE に `ae`（手元の一覧の epoch、省略可）を足した。答える側は (epoch, 版) で新しければ名簿を渡す（一覧を差し替えたあと、古い一覧で版の大きい名簿を持つ端末にも、epoch の大きい名簿が届く）。前の版の端末は `ae` を送らないので、版だけで比べる（今までどおり）。
  - 持ち主を覚えたら `config.json` の `owner` だけを書き換える（ほかの項目はファイルのまま）。
  - 管理者の端末は、一覧が切れている・自分が一覧にいないとき、名簿に署名しない（メンバーが受け入れないため）。
- **招待 v2**：`v:2`、`owner`（`admin` なし）。v1 も読む。v3 以上は「新しい nmesh が要ります」。v2 で参加した端末は `admins` を持たず、`owner` で確かめる。
- **`nmesh owner adopt`**：今はテスト用の道だけ（`--test-owner-nsec-file <ファイル>` か `NMESH_TEST_OWNER_NSEC`。`yes` の確認つき）。署名は `OwnerSigner`（go-nostr の `nostr.Signer` と同じ形）を通すので、NIP-46 のクライアント（`nip46.BunkerClient`）をそのまま差し込める。署名役の答えは、公開鍵・中身・署名を確かめてから使う。
- 一覧の差し替え（`OwnerSetAdmins`、epoch +1）と更新（`OwnerRenew`、同じ epoch）の関数はあるが、CLI（`owner admins add|rm`、`owner renew`）は §19.5 の 4 で作る。
- テスト：規則ごとの表（core/owner_test.go）。テスト用のリレーで 3 台（core/owner_e2e_norace_test.go）：前の形で作る → adopt → v1 の端末が持ち主を覚え、v2 の端末は始めから持ち主で確かめる → epoch 2 で 2 台目を管理者に足し、その名簿が通る → epoch 3 で抜くと、抜いた端末の名簿（古い一覧で大きな版、新しい一覧を貼ったもの）は通らない → 起動し直しても同じ。
- 署名役用のアドレス（19.7 の 2）は、§19.5 の 3 で `nextIP` が避けるようにした（下）。

### 19.5 の 3 の実装（2026-12-10、Issue #18）

2026-12-10 の kojira の決定：
- 盗まれた・ロックの外れた端末は OS の仕事（§19.6）。adopt の前の古い管理者の端末も同じ。
- admin から外す＝格下げ（鍵はそのまま）。端末をネットワークから外す＝従来の remove（鍵を回す）。`nmesh admin remove` は、外す端末が一覧にあれば、同じ変更で一覧からも抜く（epoch +1、`OwnerSigner` で署名。署名役がなければ断る）。

- **署名役**（core/signer.go）：iOS の拡張とデスクトップの常駐で同じもの。署名役の鍵と、つないだ頼む側・許可・まだ使っていない secret は `signer.json`（0600）。
  - method：`connect`（bunker の secret。128 ビット、10 分、1 回限り。端末ごとに 5 回まちがえたら 1 時間断る）、`ping`、`get_public_key`、`sign_event`、`nip04_*`、`nip44_*`、`switch_relays`（`null`）、`logout`（`ack`、頼む側を消す）。`get_relays`・`create_account`・知らないものは `unknown method`。
  - 許可：`perms` の `method[:kind]`。本人の鍵を使う 5 つだけを覚える。nmesh の kind（21777〜21780）は「nmesh」の頼む側だけ（「ほかのアプリ」の `perms` からは外す）。許していない依頼は、承認を頼まずに断る。
  - 21780：このネットワーク宛てで、今の一覧と同じ epoch なら端末も同じであること。
  - 同じ依頼：依頼の時刻は今の −120 秒〜+60 秒。イベントの id と（頼む側＋依頼の id）は 10 分覚えて、2 回目には答えない。署名する中身の時刻は ±10 分。
  - 回数：頼む側ごとに 1 分 10 件、待ちは 1 つ（2 つ目は `busy`）、承認の依頼は全体で 1 時間 30 件。
  - 承認：本人の鍵の要る依頼と `connect` は、`Approver.RequestApproval(id, 中身の JSON)` で知らせ、`Signer.Approve(id, OwnerKey)`・`Deny(id)` を待つ（120 秒で時間切れ）。`OwnerKey`（`SignEvent`・`Encrypt`・`Decrypt`、文字列だけ）は、その 1 つの依頼にだけ使う。core は本人の鍵を持たない。本人の鍵の答え（公開鍵・中身・id・署名）は確かめてから返す。
  - gomobile：`mobile` に `Approver`・`OwnerKey`（Swift で実装する）、`StartSigner`、`SignerApprove`、`SignerDeny`、`SignerBunker`。iOS のつなぎ込み（Face ID、App Group の待ち、通知）はまだ（§19.5 の 6〜8）。
- **リレー**（core/signer_relay.go）：メッシュ IP の TCP 443 の `/nip46` だけ。TLS は §18.2 のサーバー証明書。送り元の IP が名簿のメンバーでなければ 403（WebSocket にする前）、名簿から外れたら接続を切る（serve と同じ）。kind 24133 の REQ・EVENT・CLOSE だけ。保存しない。答えは依頼を出した接続へ。切れていたら 120 秒取っておき、同じ端末・同じ頼む側の購読し直しに 1 回だけ渡す。1 つの接続に頼む側は 1 つ。接続は端末ごとに 4、全体で 16、メッセージは 64KB まで。
  - userspace・tun：`listenMesh(443)`（serve と同じ）。
  - packetflow（core/signertun.go）：署名役を始めたときだけ netstack を作る。WireGuard から来た「自分のメッシュ IP の TCP 443」と、OS から来た「署名役用のアドレス（範囲の最後から 2 つ目）の TCP 443」を netstack へ入れる。同じ iPhone からの接続は、送り元をトンネル内の DNS のアドレスに書き換えて入れ（netstack は自分のメッシュ IP を持つので、そのままでは捨てられる）、この端末自身として扱う。署名役用のアドレスのほかのポートは捨てる。トンネル内の DNS は、署名役を始めたら自分の名前だけ署名役用のアドレスで答える。
- **`nextIP`**：範囲の最後の 2 つ（トンネル内の DNS と署名役用のアドレス）を割り当てない。
- **クライアント**（core/signer_client.go、`BunkerSigner`、`OwnerSigner` の形）：relay は `wss://` で、名簿のメンバーの名前（`名前.ドメイン`）か IP だけ。ほかのホストは、つなぐ前に断る。宛先は名簿の IP に固定し、userspace は起動中の nmesh の SOCKS5、tun は OS の経路でつなぐ。TLS は名簿の `ca` で確かめる。答えが来る前に切れたら、つなぎ直して購読し直す（3 分まで）。
- **CLI**：
  - `nmesh signer bunker [--kind nmesh|app]`：この端末の署名役の `bunker://`（デスクトップのテスト用）。
  - `nmesh signer nostrconnect '<nostrconnect://…>'`：この端末の署名役のリレーだけが書いてあるときに受ける。
  - `nmesh owner connect '<bunker://…>'`（`owner-signer.json`、0600）、`nmesh owner adopt`、`nmesh owner set-admins <端末名>…`、`nmesh admin remove` は、この署名役で署名する。テスト用の `--test-owner-nsec-file`・`NMESH_TEST_OWNER_NSEC` も残す。
  - テスト用だけ：`NMESH_TEST_ONLY_SIGNER_AUTO_APPROVE=1 NMESH_TEST_OWNER_NSEC=… nmesh up` で、手元の nsec を本人の鍵にして、すべてを自動で承認する署名役を動かす。
- テスト：署名役の規則（core/signer_test.go：method ごと、許可、secret、同じ依頼、時刻、回数、nostrconnect のリレー、本人の鍵の答えの検査、`nextIP`、メッシュの外のリレー）。リレー（go-nostr の `nip46` のクライアントでつなぐ、403、kind、1 つの接続に 1 つの頼む側、取っておいた答え）。packetflow の道（メッシュから、同じ iPhone から、DNS）。userspace の 3 台（core/signer_e2e_norace_test.go：a が署名役、b が NIP-46 で owner connect・adopt・set-admins、c は名簿から外すと届かない、外のリレーの bunker と nostrconnect は断る）。
- まだ：iOS（§19.5 の 6〜8）、`owner renew` と常駐の自動の更新（§19.5 の 4）、メンバーの証明書の自動の配布（§19.5 の 5。今は `admin cert` を手で写す）、実機。

### 19.5 の 6〜9 の iOS の実装（2026-12-10、Issue #18）

（2026-12-11：本人の鍵の生体認証と、アプリの中だけでの署名は 19.8 で外した。以下はその前の実装の記録。）

- **本人の鍵**（ios/App/OwnerKeyStore.swift）：取り込むだけ（`nsec`、`ncryptsec` とパスフレーズ。core の `ParseOwnerSecret`、NIP-49）。作る・書き出すはない（mobile の `GenerateOwnerKey` も外した）。取り込みの画面で npub を出し、確かめてから保存。貼った中身が鍵ならクリップボードも消す。
  - 秘密鍵（hex）：`kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`＋`biometryCurrentSet`。**アプリだけのアクセスグループ**（`$(AppIdentifierPrefix)$(NMESH_BUNDLE_ID)`）。拡張は本人の鍵を読まないので、共有のグループ（§19.2）には置かない。
  - 読むときは、先に `LAContext` で Face ID（生体だけ、パスコードの代わりなし）、その context で Keychain を読む。シミュレータの Keychain はアクセス制御を確かめないので、この先の Face ID がないと試験で Face ID を通らない（下の 9 で確かめた）。
  - 公開鍵は Face ID なしの別の項目（取り込んだときの顔の登録 `evaluatedPolicyDomainState` も）。顔の登録が変わった・秘密鍵の項目が消えたら「取り込み直す」を出す。拡張には App Group の `signer-owner.json` で公開鍵だけを渡す。
  - 消すときも Face ID。アプリ v1 の項目（nsec、Face ID なし）は、最初の起動で新しい項目へ移して消す。
  - 本人の鍵の操作（`OwnerSignEvent`・`OwnerEncrypt`・`OwnerDecrypt`）は mobile の関数で、アプリのプロセスの中だけ。
- **拡張の署名役**（ios/Shared/SignerBridge.swift）：トンネルが上がったら、本人の公開鍵があれば `StartSigner`（取り込んだあとはアプリが `signer-start` を送る）。`Approver` は：待ちを App Group の `signer-pending/<id>.json`（0600）に書く → Darwin の通知（前にいるアプリ向け）とローカル通知（「署名の依頼：<端末名> から」、中身は出さない）→ `signer-responses/<id>.json` を 120 秒待つ。承認なら、アプリが作った結果をそのまま返すだけの `OwnerKey`（`ForwardedOwnerKey`）で `SignerApprove`。core が中身・id・署名を確かめてから返す。拒否・時間切れは `SignerDeny`。
  - 承認の依頼の中身に、暗号化・復号の本文（`input`）と、21780 の今の一覧からの差（`admin_set`）を足した。本文は待ちのファイルにだけ入り、答えたら・時間切れで消える。
  - §19.2 では答えを `sendProviderMessage` で戻すと書いたが、App Group のファイルにした（拡張がファイルを見る。アプリが前に出ていなくても、あとで開いて答えられる。単体テストできる）。
- **アプリの画面**：承認（開いたとき・通知を押したとき・Darwin の通知で出す。頼んだ端末と鍵、頼む側の鍵と種類、method・kind、ログイン（22242・27235）の行き先、暗号化の相手と本文の先頭、復号の注意、21780 は赤い注意と一覧の差（足す緑・抜く赤・期限の更新）。押せるのは「拒否」「承認（Face ID）」だけ。connect は Face ID なし）。つなぎ先（種類を選んで `bunker://` の QR とコピー、10 分の残り、つないだ頼む側と許可、外す）。メッシュの CA のプロファイルを「ファイル」に保存して信頼するまでの手順（§19.7 の 1）。日本語と英語。
  - まだ：`nostrconnect://` を読む画面、署名の記録、期限の通知（30・14・7・3・1 日前）、アプリの中の管理を同じ承認の画面に通すこと。
- **テスト**：
  - 単体（ios/Tests、`NMeshTests`）：待ちと答えの往復、0600、期限の切れた待ちには答えられない、hex でない id、待ちの時間切れ（待ちを消す）。
  - シミュレータ（ios/sim-signer-test.sh）：シミュレータでは Packet Tunnel は動かないので、Debug のアプリ内の実行で core と署名役を動かす。承認役は拡張と同じ `SignerBridge`、アプリの側も同じ `SignerModel`。違うのは Debug だけの `-nmeshSignerAutoApprove 1`（「承認」のボタンを自動で押す）だけ。アプリは ad-hoc で署名する（entitlements が効く：Keychain のグループ、App Group）。Face ID はシミュレータで登録し（`notifyutil` の `com.apple.BiometricKit.enrollmentChanged`）、一致は `com.apple.BiometricKit_Sim.pearl.match`。試験の中で作った使い捨ての鍵を取り込み → Mac の `nmesh owner connect`（connect の承認）→ `owner adopt`（21780 の sign_event → 承認 → Face ID → アプリで署名 → 拡張と同じ道で core へ → adopt が確かめる）→ 名簿の `owner` が取り込んだ鍵。`NO_FACEID_MATCH=1` では 120 秒で時間切れになり、署名されない。
- 実機で確かめること（§19.5 の 10）：拡張からのローカル通知、通知から開いて Face ID、拡張のメモリ、ロック中（待ちのファイルは最初のロック解除のあとなら読み書きできる）、顔の登録を変えたときの「取り込み直す」、署名した Keychain の権限（アプリだけのグループ）。

### 19.6 守れないこと

- 承認の画面を見ずに承認した署名。
- ロックを解いた iPhone を持つ人（持ち主と同じことができる。19.8）。
- 盗まれた・ロックの外れた端末は OS の仕事（端末のロック、遠隔での消去）で、nmesh は守らない（管理者の端末も、adopt の前の古い管理者の端末も同じ。2026-12-10 kojira の決定）。
- メッシュのメンバーが、署名役の場所（iPhone のメッシュ IP）と、署名役の公開鍵を知ること（つなぐには secret が要る）。
- 許した頼む側が、許した範囲で悪いことをすること（例：`nip44_decrypt` を許した web アプリが、本人あての DM を読む）。承認の画面で 1 回ずつ確かめるだけ。
- 本人が元の鍵（nmesh の外の控え）をなくし、iPhone もなくしたとき（19.4）。
- 同じ iPhone の上で、トンネルの DNS を通らないアプリ・設定からの接続（19.1）。
- 署名役のリレーはメッシュ IP の TCP 443 を使う。同じ端末で `nmesh serve :443` と一緒には使えない（後から始めたほうが待ち受けに失敗する）。iPhone は serve を使わないので問題ない。デスクトップで両方要るときは、serve を別のポートにする。

### 19.7 kojira に決めてほしいこと

2026-12-09 の答えで、前の 1〜7（控え、予備の持ち主、Face ID だけか、期限、iPhone の上のログイン、`nip44_*`、adopt の前の確認）は決まった（19 の始め）。

2026-12-10 の答え（残りの 1〜4、すべて「おすすめで」）：

1. **iPhone でメッシュの CA を信頼する手順**：アプリから構成プロファイルを渡し、「証明書信頼設定」で信頼するまでを画面で案内する（19.1、19.5 の 8）。CA はメッシュのドメインの中だけで証明書を出す（Name Constraints、§17.1）。
2. **署名役用のアドレス**：範囲の最後から 2 つ目のアドレス（例 `10.77.255.253`）を署名役用に取っておき、どの端末にも割り当てない（19.1）。
3. **`nostrconnect://`**：自分のリレー以外が書いてある `nostrconnect://` は断る。外のリレーは通さない。web アプリはふつう `bunker://` で使う（19.1）。
4. **一覧の期限**：既定 1 年、最大 2 年。期限なしは作らない（19.3）。

今、kojira に決めてほしいことは残っていない。

### 19.8 この iPhone の中の署名役（Amber のように、2026-12-11、Issue #18）

**ひとことで**：nmesh は iPhone の上の Amber。本人の Nostr の鍵は nmesh に、頼む側は同じ iPhone のアプリや Safari の web アプリ（例：`bunker://` を貼れる web のチャット）。VPN の拡張（Packet Tunnel）は後ろでも動き続けるので、拡張の中に NIP-46 の小さなリレーを置き、口は 2 つ、署名役は 1 つ（頼む側・secret・Origin の決まり・policy は同じ、どちらも 127.0.0.1 だけ）：`ws://127.0.0.1:4869/` はネイティブのアプリ向けで証明書はいらない。`wss://127.0.0.1:4870/` は Safari の web アプリ向け（https のページは ws:// を mixed content で止める）で、証明書はこの iPhone の上で nmesh が作る（下の「TLS」、最初に 1 回信頼する）。頼む側は `bunker://<署名役の公開鍵>?relay=ws://127.0.0.1:4869&secret=…`（または `wss://127.0.0.1:4870`）を貼るだけ。つなぎ先の画面で「アプリで使う（ws://、証明書いらない）」と「Safari のウェブアプリで使う（wss://）」を選ぶ。secret はどちらの口でも 1 回だけ使える。

kojira の決定（2026-12-11）：
- **Face ID はどこにも使わない**。端末の守りは OS の仕事（ロックを解いた iPhone を持つ人は持ち主。§19.6 と同じ考え）。鍵の取り込み・消す、頼む側の許可、決まりの変更は、ふつうのタップと確認だけ。§19.2・§19.5 の Face ID の決まりは、これで置き換える。
- **許可は頼む側ごとに 1 回**（Amber と同じ）。connect が来たら、アプリが頼む側と頼んだ perms を見せ、「許可」と決まりを選ぶ：**自動で署名**（既定。許した範囲なら、拡張が通知も確認もなしに署名・暗号化・復号する）か **毎回確認**（依頼のたびにアプリでタップ）。
- **頼む側の目印は HTTP の Origin**（ブラウザが付け、ページは偽れない）。同じ Origin をもう許していれば、新しい頼む側の公開鍵（ログインし直し）でも同じ許可と決まりを使う。ちがう Origin は新しく許す。Origin のないもの（ネイティブのアプリ）は、名前は自己申告なので鍵の先頭で見せる。

**決まり**
- 待つのは `127.0.0.1` だけ（`0.0.0.0` ではない）。送り元が loopback でなければ 403。パスは `/` だけ。
- Origin が `null`・http(s) でない・パスやクエリつきなら、WebSocket にする前に 403。
- bunker の secret は 10 分・1 回限り、種類は「ほかのアプリ」だけ。nmesh の kind（21777〜21780）は、この署名役ではどの頼む側にも署名しない。
- perms を頼まなかった頼む側の既定：`sign_event`（nmesh の kind を除くどの kind も）と `nip04_*`・`nip44_*`。頼んだら、その（狭い）範囲。つなぎ先の画面で kind ごとに絞れる。
- 回数の制限：頼む側ごとに 1 分 600 件（DM を開くと復号がまとめて来る）。承認の依頼は今までどおり 1 時間 30 件。
- つなぎ先の画面：bunker（コピーと QR）、許したアプリ（Origin ごと）、決まり、最後に使った時刻と回数、外す、kind の制限。

**TLS（2026-12-12、実機で確かめたことから）**
- 実機（iOS 26 の Safari、https のページ）では、`ws://127.0.0.1:4869` は mixed content として止められ（nmesh まで届かない）、`wss://127.0.0.1:4869` は TCP は届くが平文なので TLS で落ちた。メッシュの名前（`wss://<自分>.<ドメイン>/nip46`）は自分の証明書がなく、自分のメッシュ IP は OS の中で回って届かない。ネイティブのアプリは ws:// でつながった。
- そこで署名役は口を 2 つにする：Safari 向けに **TLS** の `wss://127.0.0.1:4870`、ネイティブのアプリ向けに今までどおり平文の `ws://127.0.0.1:4869`（証明書いらない）。
- 証明書は、nmesh がこの iPhone で初めて使うときに作る**この iPhone だけの CA**から出す（`core/signer_local_tls.go`）：
  - CA：ECDSA P-256、10 年、CN「nmesh この iPhone の署名役 CA」。Name Constraints（critical）で IP `127.0.0.1/32` と DNS `localhost` だけ。中間 CA は作れない。
  - CA の鍵は App Group の状態ディレクトリの `local-ca-key.pem`（0600）。書き出さない。CA の証明書は `local-ca.pem`。
  - サーバー証明書：IP `127.0.0.1` と DNS `localhost`、1 年（`local-tls-cert.pem`・`local-tls-key.pem`）。残りが 30 日を切ったら、待ち受けたまま出し直す。
- 案内（つなぎ先の画面）：この CA をまだ信頼していなければ、カード「Safari のウェブアプリから使う（最初に1回）／Safari のウェブアプリから使うには、最初に1回この証明書を入れます」。中身は §18.2 の案内と同じ流れ（127.0.0.1 で 2 分だけ出すプロファイル、設定、証明書信頼設定、確かめる）。「この証明書は nmesh がこの iPhone の上で作ったもの、127.0.0.1 と localhost にだけ使える」と指紋を出す。「確かめる」は `SecTrustEvaluateWithError` と、アプリから `wss://127.0.0.1:4870/` へシステムの信頼の設定で WebSocket（ping）。手順 1 は Safari がプロファイルを受け取ったら ✓（`ServeProfileOnce` が知らせる）。2（インストール）と 3（信頼）は iOS の公開 API では見分けられないので、まとめて「信頼されています ✓」か「まだです（インストールと信頼設定の両方が必要）」を、開いたとき・アプリに戻ったときに自動で出す。設定アプリへは手で行く道を文で書く（`openSettingsURLString` は nmesh 自身の設定を開くだけ、非公開の URL は使わない）。
- ネイティブのアプリも、iOS ではシステムの信頼の設定を使う（URLSession、Network.framework）ので、プロファイルを信頼したあとは `wss://127.0.0.1:4870` にもつながる（ふつうは証明書のいらない `ws://127.0.0.1:4869` を使う）。自前の CA の束を持つクライアント（Go の既定の束を埋め込んだものなど）は、その束に CA を入れる必要がある。go-nostr の nip46 のクライアントは、CA を信頼した TLS の設定でつながることをテストで確かめた。nostr-tools（ブラウザの WebSocket）は Safari の信頼の設定に従う。

**鍵の置き場所**（§19.2 を置き換える）
- 本人の鍵：Keychain の**共有のアクセスグループ**（アプリと拡張）、`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`、同期しない、生体認証の制御なし。拡張は「自動で署名」の頼む側に、この鍵を承認なしで使う（1 回の操作の間だけ読む）。書き出さない、ログに出さない。
- 前の版の生体認証つきの項目は読まない（Face ID を出さない）。公開鍵だけ読めるので「取り込み直す」を出す。§16 アプリ v1 の項目（生体認証なし）は、そのまま新しい項目へ移す。

**動き**
- 拡張：トンネルが上がったら、本人の鍵があれば `StartLocalSigner`。ネットワークに参加していなければ、経路も DNS もない VPN で署名役だけを動かす（アプリの「Nostr の署名役としてだけ使う」）。メッシュに参加していれば、メッシュの署名役（§19.1）も今までどおり動く。
- connect と「毎回確認」の依頼は、今までどおり App Group の待ちのファイル → 通知 → アプリの画面。connect の答えには決まり（`auto`・`ask`）を入れる（`SignerApproveConnect`）。「毎回確認」の「承認」は、拡張が Keychain の本人の鍵で行う。
- core：`core/signer_local.go`（`StartLocalSigner`、`LocalSignerBunker`、`SignerSetPolicy`、`SignerSetPerms`）。頼む側の記録（signer.json）に `origin`・`policy`・`last_used`・`count` を足した。

**テスト**
- Go（`core/signer_local_tls_test.go`）：この iPhone だけの CA の Name Constraints（127.0.0.1/32 と localhost、critical）、制限の外の証明書は検証で落ちる、CA の鍵は 0600、サーバー証明書の SAN と 1 年、30 日前の出し直し（CA は同じ）、構成プロファイル。
- Go（`core/signer_local_norace_test.go`）：go-nostr の nip46 のクライアントが `ws://127.0.0.1` に、また CA を信頼して `wss://127.0.0.1` に bunker でつなぎ、`get_public_key`・`sign_event`（kind 27333・9734・1）・`nip44_encrypt`。「自動で署名」なら connect のあと承認役は呼ばれない。「毎回確認」は sign_event のたびに呼ばれ、決まりを変えると呼ばれない。kind の制限。同じ Origin の 2 つ目の頼む側は承認なしで同じ決まり、ちがう Origin は新しく承認。Origin の `null` などは 403。どちらの口も 127.0.0.1 だけで待つ。wss:// の口に平文の ws:// と、CA を信頼していないクライアントはつながらない。1 つの secret はどちらの口でも 1 回だけ。loopback でない送り元は（どちらの口でも）403。
- シミュレータ（`ios/sim-local-signer-test.sh`）：拡張は動かないので、Debug のアプリの中で同じ署名役を動かす。アプリが作った `local-ca.pem` で 127.0.0.1:4870 の証明書を検証し（openssl）、Go の nip46 のクライアントが ws:// の bunker で、またその CA だけを信頼して wss:// の bunker でつなぎ（シミュレータの 127.0.0.1 は Mac と同じ。Mac の信頼の設定は変えない）、kind 1 と 27333 に署名させる。アプリの承認は connect の 2 回だけ。

**守れないこと・確かめること**
- **Safari の mixed content**：実機で `ws://127.0.0.1` は止められた（上の「TLS」）。wss:// とこの iPhone だけの CA で、プロファイルを信頼したあと Safari から使えるかは、実機で確かめる。
- **拡張が待てるか**：Packet Tunnel の拡張で `127.0.0.1` の TCP を待つこと、ほかのアプリからそこへ届くことは、実機でまだ確かめていない。だめなら、アプリが前に出ている間だけアプリの中で待つ形に戻す（そのときは後ろでは答えられない）。
- **VPN がオフ**なら署名役もいない（オンデマンドで上げるのは次の版）。ほかの VPN を使っている間は、nmesh の VPN は動かない（iOS は VPN を 1 つだけ動かす）。
- 同じ iPhone の上のほかのアプリも `127.0.0.1:4869`・`4870` に届く。つなぐには secret（10 分・1 回限り）が要り、Origin（web サイト）は偽れないが、ネイティブのアプリは Origin を好きに付けられる。許すときに見せる Origin は、Safari からのときだけ確か。
- 「自動で署名」を許したアプリは、許した範囲でいつでも署名・復号できる（Amber と同じ）。止めるのは、つなぎ先の画面の「外す」か決まりの変更。

