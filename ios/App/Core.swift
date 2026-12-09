import Foundation
import NmeshCore

// Go の core（mobile パッケージ）の入口を、Swift の型で包む。JSON の形は core の json タグ。

struct Member: Codable, Hashable, Identifiable {
    let pubkey: String
    let name: String
    let ip: String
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

    var memberList: [Member] { members ?? [] }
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
}

/// core.SignerClient：つないだ頼む側。
struct SignerClient: Codable, Hashable, Identifiable {
    let client: String
    let device: String
    let device_name: String?
    let kind: String
    let perms: [String]?
    let added: Int64
    /// つないだときの HTTP の Origin（Safari の web アプリ。ページは偽れない）。ネイティブのアプリでは nil。
    let origin: String?
    /// "auto"（自動で署名）か "ask"（毎回確認）。
    let policy: String?
    let last_used: Int64?
    let count: Int64?
    var id: String { client }
    var isLocal: Bool { device == "local" }
}

/// core.SignerApprovalRequest：承認の画面に出す中身（App Group の待ちのファイルの request）。
struct SignerApprovalRequest: Codable, Hashable {
    struct AdminEntry: Codable, Hashable {
        let pubkey: String
        let name: String
    }
    struct AdminSetDiff: Codable, Hashable {
        let network: String
        let epoch: Int64
        let exp: Int64
        let added: [AdminEntry]
        let removed: [AdminEntry]
        let renew: Bool
        let prev_exp: Int64?
        let no_prev: Bool?
    }
    let id: String
    let method: String
    let device_name: String
    let device_pubkey: String
    let client_pubkey: String
    let client_kind: String
    let perms: [String]?
    let event_kind: Int?
    let event: SignerEvent?
    let peer: String?
    let preview: String?
    let input: String?
    let admin_set: AdminSetDiff?
    /// この iPhone の中のリレーへのつなぎの Origin（Safari の web アプリ）。
    let origin: String?

    /// nmesh の kind（21777〜21780）か。
    var isNmeshKind: Bool { (21777...21780).contains(event_kind ?? 0) }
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

/// core の呼び出しで返ったエラー。Go の文言（日本語）は detail に入れ、画面では補足として出す。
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

    /// この端末の鍵の npub。鍵がなければ作る（初めての起動）。
    static func ensureDeviceKey() throws -> String {
        var err: NSError?
        let id = NmeshID(dir, &err)
        if err == nil { return id }
        return try call { NmeshInit(dir, $0) }
    }

    static func info() throws -> NetworkInfo { try decode(NetworkInfo.self, call { NmeshInfo(dir, $0) }) }

    static func parseInvite(_ s: String) throws -> InviteSummary {
        try decode(InviteSummary.self, call { NmeshParseInvite(dir, s, $0) })
    }

    static func join(_ invite: String) throws {
        var err: NSError?
        NmeshJoin(dir, NmeshInviteFromLink(invite), &err)
        if let err { throw CoreError(detail: err.localizedDescription) }
    }

    static func leave() throws {
        var err: NSError?
        NmeshLeave(dir, &err)
        if let err { throw CoreError(detail: err.localizedDescription) }
    }

    static func adminCreate(deviceName: String, networkName: String, domain: String) throws -> AdminResult {
        try decode(AdminResult.self, call { NmeshAdminCreate(dir, deviceName, networkName, domain, $0) })
    }

    static func adminAdd(pubkey: String, name: String) throws -> AdminResult {
        try decode(AdminResult.self, call { NmeshAdminAdd(dir, pubkey, name, $0) })
    }

    static func adminRemove(name: String) throws -> AdminResult {
        try decode(AdminResult.self, call { NmeshAdminRemove(dir, name, $0) })
    }

    static func adminShow() throws -> AdminResult { try decode(AdminResult.self, call { NmeshAdminShow(dir, $0) }) }

    static func inviteLink(_ invite: String) -> String? {
        var err: NSError?
        let s = NmeshInviteLink(invite, &err)
        return err == nil ? s : nil
    }

    static func npub(hex: String) -> String { NmeshNpub(hex) }

    static func ownerNpub(nsec: String) throws -> String { try call { NmeshOwnerNpub(nsec, $0) } }

    // ---- 本人の鍵（§19.2・§19.4。nmesh は作らない・書き出さない）----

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

    /// bunker://（kind は "nmesh" か "app"。10 分、1 回限り）。
    static func signerBunker(kind: String) throws -> String { try call { NmeshSignerBunker(dir, kind, $0) } }

    /// この iPhone の中の署名役につなぐ bunker://（10 分、1 回限り）。tls なら wss://127.0.0.1:4870（Safari の web アプリ、
    /// この iPhone だけの CA）、でなければ ws://127.0.0.1:4869（アプリ、証明書はいらない）。
    static func localSignerBunker(tls: Bool) throws -> String { try call { NmeshLocalSignerBunker(dir, tls, $0) } }

    static var localSignerPort: Int { Int(NmeshLocalSignerPort) }
    static var localSignerTLSPort: Int { Int(NmeshLocalSignerTLSPort) }

    static func stopLocalSigner() { NmeshStopLocalSigner() }

    /// 頼む側の決まり（"auto" か "ask"）。同じ Origin の頼む側もまとめて変わる。
    static func signerSetPolicy(_ client: String, policy: String) throws {
        var err: NSError?
        NmeshSignerSetPolicy(dir, client, policy, &err)
        if let err { throw CoreError(detail: err.localizedDescription) }
    }

    /// 頼む側の許す perms（"sign_event:1,nip44_encrypt" の形）。
    static func signerSetPerms(_ client: String, perms: String) throws {
        var err: NSError?
        NmeshSignerSetPerms(dir, client, perms, &err)
        if let err { throw CoreError(detail: err.localizedDescription) }
    }

    static func signerClients() throws -> [SignerClient] {
        try decode([SignerClient].self, call { NmeshSignerClients(dir, $0) })
    }

    static func signerRevoke(_ client: String) throws {
        var err: NSError?
        NmeshSignerRevoke(dir, client, &err)
        if let err { throw CoreError(detail: err.localizedDescription) }
    }

    /// 名簿の CA の構成プロファイル（.mobileconfig）。
    static func caProfile() throws -> Data {
        var err: NSError?
        let d = NmeshCAProfile(dir, &err)
        if let err { throw CoreError(detail: err.localizedDescription) }
        return d ?? Data()
    }

    /// 名簿の CA の要約。名簿に CA がなければエラー。
    static func caInfo() throws -> CAInfo { try decode(CAInfo.self, call { NmeshCAInfo(dir, $0) }) }

    /// 構成プロファイルを http://127.0.0.1:<port>/ca.mobileconfig で seconds 秒だけ出し、その URL を返す。
    static func serveCAProfile(seconds: Int) throws -> URL {
        let s = try call { NmeshServeCAProfile(dir, seconds, $0) }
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
    static func caInit() throws {
        var err: NSError?
        NmeshCAInit(dir, &err)
        if let err { throw CoreError(detail: err.localizedDescription) }
    }
    static func defaultDomain(network: String, ownerNpub: String) throws -> String {
        try call { NmeshDefaultDomain(network, ownerNpub, $0) }
    }

    // ---- アプリの中で core を動かしているとき（Debug のアプリ内の実行）----

    /// このプロセスの core の状態。動いていなければ nil。
    static func inProcessStatus() -> CoreStatus? {
        let s = NmeshStatus()
        guard s != "{}" else { return nil }
        return try? decode(CoreStatus.self, s)
    }

    static func inProcessPing(_ to: String) throws -> Double {
        var ms: Double = 0
        var err: NSError?
        NmeshPing(to, &ms, &err)
        if let err { throw CoreError(detail: err.localizedDescription) }
        return ms
    }

    static func inProcessReload() { NmeshReload() }
}

/// npub を短く見せる（npub1q8…x7k2）。
func shortKey(_ s: String) -> String {
    guard s.count > 16 else { return s }
    return "\(s.prefix(9))…\(s.suffix(4))"
}
