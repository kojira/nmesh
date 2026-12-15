import Foundation
import NmeshCore

// Go の core（mobile パッケージ）の入口を、Swift の型で包む。JSON の形は core の json タグ。

struct Member: Codable, Hashable, Identifiable {
    let pubkey: String
    let name: String
    let ip: String
    /// 話してよい端末の名前（DESIGN §20）。nil か空なら全員。
    let reach: [String]?
    /// 管理者が中継を任せたか（DESIGN §23）。Mac・Linux だけが中継する。
    var relay: Bool? = nil
    /// 管理者が出口にしたか（DESIGN §25）。Mac・Linux だけが出口になる。
    var exit: Bool? = nil
    var id: String { pubkey }
}

struct Roster: Codable, Hashable {
    let network: String
    let name: String
    let version: Int64
    let cidr: String
    let domain: String
    let admins: [String]
    let members: [Member]?
    /// メッシュの認証局の証明書（PEM、§18.2）。管理者が nmesh ca init をしていなければ nil。
    let ca: String?
    /// 経路（§22）。
    let routes: [RosterRoute]?
    /// CA の鍵を持つ端末の pubkey（§24）。前の名簿にはない。
    var ca_holder: String? = nil

    var memberList: [Member] { members ?? [] }
    /// CA の鍵を持つ端末の名前（§24）。ca_holder がない前の名簿は、管理者が1人ならその端末。
    var caHolderName: String? {
        let h = ca_holder ?? (admins.count == 1 ? admins.first : nil)
        return memberList.first { $0.pubkey == h }?.name
    }
    var routeList: [RosterRoute] { routes ?? [] }
    func fqdn(_ name: String) -> String { domain.isEmpty ? name : "\(name).\(domain)" }
}

/// core.NetworkInfo：参加しているネットワークの要約（起動していなくても読める）。
struct NetworkInfo: Codable {
    let device_npub: String
    let joined: Bool
    let network: String?
    let admins_npub: [String]?
    let relays: [String]?
    let is_admin: Bool
    let roster: Roster?
    let me: Member?
}

/// core.CAInfo：名簿の CA の要約（nmesh ca show と同じ指紋）。
struct CAInfo: Codable, Hashable {
    let name: String
    let fingerprint_short: String
    let fingerprint: String
    let created: Int64
    let expires: Int64
    let dns: [String]?
    let ip_ranges: [String]?
    let admin_device: String?
    /// CA の証明書（DER、JSON では base64）。
    let der: Data

    var createdDate: Date { Date(timeIntervalSince1970: TimeInterval(created)) }
}

/// core.InviteSummary：参加の確認の画面に出す招待の中身（鍵は入らない）。
struct InviteSummary: Codable {
    let network: String
    let name: String
    let domain: String
    let device: String
    let admin_npub: String
    let for_npub: String
    let relays: [String]?
    let for_this_device: Bool
    var cidr: String? = nil
    /// この端末で参加できない理由（もう入っている、範囲・名前・LAN とぶつかる、§21.2）。
    var conflict: String? = nil
}

/// core.AdminResult
struct AdminResult: Codable {
    let roster: Roster
    let gen: Int
    let invite: String?
}

/// core.Status（status.json と同じ形）。
struct CoreStatus: Codable {
    struct Peer: Codable, Hashable {
        let name: String
        let ip: String
        let pubkey: String
        let state: String
        let state_code: String?
        /// relayed のとき、中継役の端末の名前（§23）
        var via: String? = nil
        let endpoint: String?
        let last_handshake: String?
        let rx_bytes: Int64
        let tx_bytes: Int64
    }
    let network: String?
    let roster_version: Int64?
    let me: Member?
    let external: [String]?
    let peers: [Peer]?
    let cidr: String?
    let domain: String?
    let dns_ip: String?
    /// 1台でいくつものネットワーク（§21）：名前、オン・オフ、動いているか、ぶつかり・止まった理由。
    var name: String? = nil
    var enabled: Bool? = nil
    var running: Bool? = nil
    var conflict: String? = nil
    var warning: String? = nil
    var error: String? = nil
    /// この iPhone が選んだ出口と、使える出口（§25）
    var exit: NodeStatusSnapshot.Exit? = nil
    var exits: [String]? = nil
}

/// core.NodeStatus：すべてのネットワークの状態（拡張の "status"、mobile.NodeStatus）。
struct CoreNodeStatus: Codable {
    let dns_ip: String?
    let networks: [CoreStatus]?
}

/// mobile.JoinNetwork・CreateNetwork の結果。
struct JoinResult: Codable {
    let network: String
    /// オンのネットワークが多すぎる（§21.7 の 4 つ）ので、オフで足した。
    let disabled: Bool?
    let admin: AdminResult?
}

/// core.SignerClient：つないだ頼む側。
struct SignerClient: Codable, Hashable, Identifiable {
    /// 結ばれた本人の公開鍵（hex）。
    let owner: String
    let client: String
    let device: String
    let kind: String
    let perms: [String]?
    let added: Int64
    /// つないだときの HTTP の Origin（Safari の web アプリ。ページは偽れない）。ネイティブのアプリでは nil。
    let origin: String?
    /// "auto"（自動で署名）か "ask"（毎回確認）。
    let policy: String?
    let last_used: Int64?
    let count: Int64?
    var id: String { owner + "/" + client }
}

/// core.SignerApprovalRequest：承認の画面に出す中身（App Group の待ちのファイルの request）。
struct SignerApprovalRequest: Codable, Hashable {
    let id: String
    let method: String
    let device_pubkey: String
    let client_pubkey: String
    let client_kind: String
    /// この頼む側が結ばれた本人の公開鍵（hex）。承認すると、この鍵で行う。
    let owner: String?
    let perms: [String]?
    let event_kind: Int?
    let event: SignerEvent?
    let peer: String?
    let preview: String?
    let input: String?
    /// この iPhone の中のリレーへのつなぎの Origin（Safari の web アプリ）。
    let origin: String?
}

/// 署名する中身（NIP-01 のイベント、id と sig はまだない）。
struct SignerEvent: Codable, Hashable {
    let kind: Int
    let content: String
    let tags: [[String]]
    let created_at: Int64
    let pubkey: String?

    /// 最初の name タグの値。
    func tag(_ name: String) -> String? { tags.first { $0.first == name && $0.count > 1 }?[1] }
}

/// core の呼び出しで返ったエラー。Go の文言（アプリの言語、CoreLanguage）は detail に入れ、画面では補足として出す。
struct CoreError: LocalizedError {
    let detail: String
    var errorDescription: String? { detail }
}

enum Core {
    #if DEBUG
    /// 見本の画面（Demo.swift）が、別の端末の状態を作るときだけ使う。
    static var dirOverride: String?
    static var dir: String { dirOverride ?? StateDirectory.path }
    #else
    static var dir: String { StateDirectory.path }
    #endif

    private static func call(_ f: (AutoreleasingUnsafeMutablePointer<NSError?>) -> String) throws -> String {
        var err: NSError?
        let s = f(&err)
        if let err { throw CoreError(detail: err.localizedDescription) }
        return s
    }

    private static func decode<T: Decodable>(_ type: T.Type, _ s: String) throws -> T {
        try JSONDecoder().decode(T.self, from: Data(s.utf8))
    }

    /// ネットワーク net の状態ディレクトリ。nil なら一番上（ネットワークが1つだけなら、core がそれを選ぶ）。
    static func dir(_ net: String?) -> String {
        guard let net, !net.isEmpty else { return dir }
        return NmeshNetDir(dir, net)
    }

    private static func run(_ f: (NSErrorPointer) -> Void) throws {
        var err: NSError?
        f(&err)
        if let err { throw CoreError(detail: err.localizedDescription) }
    }

    // ---- ネットワークの一覧、オン・オフ、参加・作る・抜ける（§21.7）----

    /// この端末のネットワーク（core.NetEntry）。
    static func networks() throws -> [NetEntry] { try decode([NetEntry].self, call { NmeshNetworks(dir, $0) }) }

    /// 招待で参加する画面を開いたとき：新しい参加の前の鍵の npub（30日より古いものは消す）。
    static func newJoinID() throws -> String { try call { NmeshNewJoinID(dir, $0) } }

    static func joinNetwork(_ invite: String) throws -> JoinResult {
        try decode(JoinResult.self, call { NmeshJoinNetwork(dir, invite, $0) })
    }

    /// 新しいネットワーク（範囲は乱数の /16）。
    static func createNetwork(deviceName: String, networkName: String, domain: String) throws -> JoinResult {
        try decode(JoinResult.self, call { NmeshCreateNetwork(dir, deviceName, networkName, domain, $0) })
    }

    static func setNetworkEnabled(_ net: String, on: Bool) throws { try run { NmeshSetNetworkEnabled(dir, net, on, $0) } }

    static func leaveNetwork(_ net: String) throws { try run { NmeshLeaveNetwork(dir, net, $0) } }

    static var maxEnabledNetworks: Int { Int(NmeshMaxEnabledNetworks) }

    /// この端末の鍵の npub。鍵がなければ作る（初めての起動）。
    /// ネットワークが2つ以上なら、端末の鍵はネットワークごと（§21.1）なので空を返す（各ネットワークの画面に出す）。
    static func ensureDeviceKey() throws -> String {
        var err: NSError?
        let id = NmeshID(dir, &err)
        if err == nil { return id }
        if let nets = try? networks(), !nets.isEmpty { return "" }
        return try call { NmeshInit(dir, $0) }
    }

    static func info(net: String? = nil) throws -> NetworkInfo { try decode(NetworkInfo.self, call { NmeshInfo(dir(net), $0) }) }

    static func parseInvite(_ s: String) throws -> InviteSummary {
        try decode(InviteSummary.self, call { NmeshParseInvite(dir, s, $0) })
    }

    /// reach は話してよい端末の名前をカンマで区切ったもの（空なら全員、§20）。
    static func adminAdd(pubkey: String, name: String, reach: String = "", asAdmin: Bool = false, net: String? = nil) throws -> AdminResult {
        if asAdmin {
            return try decode(AdminResult.self, call { NmeshAdminAddAsAdmin(dir(net), pubkey, name, reach, $0) })
        }
        return try decode(AdminResult.self, call { NmeshAdminAdd(dir(net), pubkey, name, reach, $0) })
    }

    /// 端末を管理者にする・ふつうのメンバーに戻す（§24）。
    static func adminSetAdmin(name: String, on: Bool, net: String? = nil) throws -> AdminResult {
        if on {
            return try decode(AdminResult.self, call { NmeshAdminPromote(dir(net), name, $0) })
        }
        return try decode(AdminResult.self, call { NmeshAdminDemote(dir(net), name, $0) })
    }

    static func adminReach(name: String, reach: String, net: String? = nil) throws -> AdminResult {
        try decode(AdminResult.self, call { NmeshAdminReach(dir(net), name, reach, $0) })
    }

    /// 端末に中継を任せるか（§23）。
    /// 端末を出口にするか（§25）。
    static func adminExit(name: String, on: Bool, net: String? = nil) throws -> AdminResult {
        try decode(AdminResult.self, call { NmeshAdminExit(dir(net), name, on, $0) })
    }

    /// この iPhone が使う出口（VPN がオフのとき。name が空ならやめる、§25）。
    static func setExit(_ net: String, name: String) throws { try run { NmeshSetExit(dir, net, name, $0) } }

    static func adminRelay(name: String, on: Bool, net: String? = nil) throws -> AdminResult {
        try decode(AdminResult.self, call { NmeshAdminRelay(dir(net), name, on, $0) })
    }

    /// 経路を足す・置き換える（§22）。cidrs・dns・users はカンマ区切り。users が空なら reach が全員の端末。
    static func adminRouteAdd(via: String, cidrs: String, dns: String, users: String, net: String? = nil) throws -> AdminResult {
        try decode(AdminResult.self, call { NmeshAdminRouteAdd(dir(net), via, cidrs, dns, users, $0) })
    }

    static func adminRouteRemove(via: String, net: String? = nil) throws -> AdminResult {
        try decode(AdminResult.self, call { NmeshAdminRouteRemove(dir(net), via, $0) })
    }

    static func adminRemove(name: String, net: String? = nil) throws -> AdminResult {
        try decode(AdminResult.self, call { NmeshAdminRemove(dir(net), name, $0) })
    }

    static func adminShow(net: String? = nil) throws -> AdminResult { try decode(AdminResult.self, call { NmeshAdminShow(dir(net), $0) }) }

    static func inviteLink(_ invite: String) -> String? {
        var err: NSError?
        let s = NmeshInviteLink(invite, &err)
        return err == nil ? s : nil
    }

    static func npub(hex: String) -> String { NmeshNpub(hex) }

    static func ownerNpub(nsec: String) throws -> String { try call { NmeshOwnerNpub(nsec, $0) } }

    // ---- 本人の鍵（DESIGN.md §19。nmesh は作らない・書き出さない）----

    /// nsec か ncryptsec（passphrase で解く）を読み、(hex の秘密鍵, hex の公開鍵)。
    static func parseOwnerSecret(_ secret: String, passphrase: String) throws -> (sk: String, pubkey: String) {
        let sk = try call { NmeshParseOwnerSecret(secret, passphrase, $0) }
        return (sk, try call { NmeshOwnerPubkey(sk, $0) })
    }

    static func ownerSignEvent(sk: String, eventJSON: String) throws -> String {
        try call { NmeshOwnerSignEvent(sk, eventJSON, $0) }
    }

    static func ownerEncrypt(sk: String, scheme: String, peer: String, text: String) throws -> String {
        try call { NmeshOwnerEncrypt(sk, scheme, peer, text, $0) }
    }

    static func ownerDecrypt(sk: String, scheme: String, peer: String, text: String) throws -> String {
        try call { NmeshOwnerDecrypt(sk, scheme, peer, text, $0) }
    }

    // ---- NIP-46 の署名役（つなぎ先）----

    /// この iPhone の中の署名役につなぐ bunker://（10 分、1 回限り）。tls なら wss://127.0.0.1:4870（Safari の web アプリ、
    /// この iPhone だけの CA）、でなければ ws://127.0.0.1:4869（アプリ、証明書はいらない）。
    /// owner は、つないだアプリを結ぶ本人の公開鍵（hex）。
    static func localSignerBunker(owner: String, tls: Bool) throws -> String { try call { NmeshLocalSignerBunker(dir, owner, tls, $0) } }

    static var localSignerPort: Int { Int(NmeshLocalSignerPort) }
    static var localSignerTLSPort: Int { Int(NmeshLocalSignerTLSPort) }

    static func stopLocalSigner() { NmeshStopLocalSigner() }

    /// 頼む側の決まり（"auto" か "ask"）。同じ Origin の頼む側もまとめて変わる。
    static func signerSetPolicy(_ c: SignerClient, policy: String) throws {
        var err: NSError?
        NmeshSignerSetPolicy(dir, c.owner, c.client, policy, &err)
        if let err { throw CoreError(detail: err.localizedDescription) }
    }

    /// 頼む側の許す perms（"sign_event:1,nip44_encrypt" の形）。
    static func signerSetPerms(_ c: SignerClient, perms: String) throws {
        var err: NSError?
        NmeshSignerSetPerms(dir, c.owner, c.client, perms, &err)
        if let err { throw CoreError(detail: err.localizedDescription) }
    }

    static func signerClients() throws -> [SignerClient] {
        try decode([SignerClient].self, call { NmeshSignerClients(dir, $0) })
    }

    static func signerRevoke(_ c: SignerClient) throws {
        var err: NSError?
        NmeshSignerRevoke(dir, c.owner, c.client, &err)
        if let err { throw CoreError(detail: err.localizedDescription) }
    }

    /// 本人の鍵 owner（hex）を消したとき：その鍵に結ばれたアプリを外す。
    static func signerRemoveOwner(_ owner: String) throws {
        var err: NSError?
        NmeshSignerRemoveOwner(dir, owner, &err)
        if let err { throw CoreError(detail: err.localizedDescription) }
    }

    /// 名簿の CA の構成プロファイル（.mobileconfig）。
    static func caProfile(net: String? = nil) throws -> Data {
        var err: NSError?
        let d = NmeshCAProfile(dir(net), &err)
        if let err { throw CoreError(detail: err.localizedDescription) }
        return d ?? Data()
    }

    /// 名簿の CA の要約。名簿に CA がなければエラー。
    static func caInfo(net: String? = nil) throws -> CAInfo { try decode(CAInfo.self, call { NmeshCAInfo(dir(net), $0) }) }

    /// 構成プロファイルを http://127.0.0.1:<port>/ca.mobileconfig で seconds 秒だけ出し、その URL を返す。
    static func serveCAProfile(seconds: Int, net: String? = nil) throws -> URL {
        let s = try call { NmeshServeCAProfile(dir(net), seconds, $0) }
        guard let url = URL(string: s) else { throw CoreError(detail: s) }
        return url
    }

    /// この iPhone だけの CA（署名役の wss://127.0.0.1 の証明書を出す）の要約。なければ作る。
    static func localCAInfo() throws -> CAInfo { try decode(CAInfo.self, call { NmeshLocalCAInfo(dir, $0) }) }

    /// この iPhone だけの CA の構成プロファイル（.mobileconfig）。
    static func localCAProfile() throws -> Data {
        var err: NSError?
        let d = NmeshLocalCAProfile(dir, &err)
        if let err { throw CoreError(detail: err.localizedDescription) }
        return d ?? Data()
    }

    /// この iPhone だけの CA の構成プロファイルを http://127.0.0.1:<port>/local-ca.mobileconfig で seconds 秒だけ出す。
    static func serveLocalCAProfile(seconds: Int) throws -> URL {
        let s = try call { NmeshServeLocalCAProfile(dir, seconds, $0) }
        guard let url = URL(string: s) else { throw CoreError(detail: s) }
        return url
    }

    /// serveCAProfile・serveLocalCAProfile の url のプロファイルを、Safari がもう受け取ったか（案内の「1.」の ✓）。
    static func profileServed(_ url: URL) -> Bool { NmeshProfileServed(url.absoluteString) }

    /// 管理者の端末で CA を作る（nmesh ca init）。見本の画面だけが使う。
    static func caInit(net: String? = nil) throws {
        var err: NSError?
        NmeshCAInit(dir(net), &err)
        if let err { throw CoreError(detail: err.localizedDescription) }
    }
    static func defaultDomain(network: String, ownerNpub: String) throws -> String {
        try call { NmeshDefaultDomain(network, ownerNpub, $0) }
    }

    // ---- アプリの中で core を動かしているとき（Debug のアプリ内の実行）----

    /// このプロセスの core の状態（すべてのネットワーク）。動いていなければ nil。
    static func inProcessNodeStatus() -> Data? {
        let s = NmeshNodeStatus()
        return s == "{}" ? nil : Data(s.utf8)
    }

    static func inProcessPing(_ to: String) throws -> Double {
        var ms: Double = 0
        var err: NSError?
        NmeshPing(to, &ms, &err)
        if let err { throw CoreError(detail: err.localizedDescription) }
        return ms
    }

    static func inProcessReload(net: String? = nil) { NmeshReloadNetwork(net ?? "") }
}

/// npub を短く見せる（npub1q8…x7k2）。
func shortKey(_ s: String) -> String {
    guard s.count > 16 else { return s }
    return "\(s.prefix(9))…\(s.suffix(4))"
}
