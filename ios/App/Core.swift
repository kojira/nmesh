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

    static func generateOwnerKey() throws -> String { try call { NmeshGenerateOwnerKey($0) } }
    static func ownerNpub(nsec: String) throws -> String { try call { NmeshOwnerNpub(nsec, $0) } }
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
