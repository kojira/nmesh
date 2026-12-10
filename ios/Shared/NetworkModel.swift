import Foundation

// 1台で、いくつものネットワーク（DESIGN §21.7）。アプリと拡張が使う、NmeshCore に頼らない部分（単体テストする）。

/// core.NodeStatus（mobile.NodeStatus の JSON）：すべてのネットワークの状態。
struct NodeStatusSnapshot: Codable, Equatable {
    struct Member: Codable, Equatable {
        let pubkey: String
        let name: String
        let ip: String
    }

    struct Peer: Codable, Equatable {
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

    /// core.Status：1つのネットワーク。
    struct Network: Codable, Equatable {
        let network: String
        let name: String?
        let roster_version: Int64?
        let me: Member?
        let external: [String]?
        let peers: [Peer]?
        let cidr: String?
        let domain: String?
        let enabled: Bool?
        let running: Bool?
        let conflict: String?
        let warning: String?
        let error: String?

        var displayName: String { (name?.isEmpty == false ? name : nil) ?? network }
        /// トンネルの設定に入れてよい（名簿に自分が載り、WireGuard まで起動し、ぶつかっていない）。
        var ready: Bool {
            running == true && me != nil && !(cidr ?? "").isEmpty && (conflict ?? "").isEmpty
        }
    }

    let dns_ip: String?
    let networks: [Network]?

    var networkList: [Network] { networks ?? [] }

    static func decode(_ s: String) -> NodeStatusSnapshot? {
        try? JSONDecoder().decode(NodeStatusSnapshot.self, from: Data(s.utf8))
    }
}

/// core.NetEntry（mobile.Networks の JSON 配列の1つ）：この端末の1つのネットワーク。起動していなくても読める。
struct NetEntry: Codable, Equatable, Identifiable {
    let id: String
    let name: String?
    let domain: String?
    let cidr: String?
    let enabled: Bool
    let device_npub: String
    let me: NodeStatusSnapshot.Member?
    let members: Int?
    let is_admin: Bool
    let conflict: String?
    let peers_connected: Int?
    let running: Bool?

    var displayName: String { (name?.isEmpty == false ? name : nil) ?? id }
}

/// トンネルの設定（NEPacketTunnelNetworkSettings）にするもの。オンで準備のできたネットワークを全部入れる（§21.2、§21.3）。
/// 同じなら設定をやり直さない（Equatable で比べる）。
struct TunnelPlan: Equatable {
    struct Route: Equatable {
        let address: String
        let mask: String
    }

    /// 各ネットワークでの自分の IP（/32）。
    var addresses: [String] = []
    /// 各ネットワークの範囲と、DNS のアドレス（/32）。
    var routes: [Route] = []
    /// オンのネットワークのドメイン。
    var matchDomains: [String] = []
    /// トンネルの中の DNS（198.18.0.53）。ネットワークがなければ nil。
    var dnsIP: String?
    /// 入れたネットワークの ID（ログに出す）。
    var networks: [String] = []

    /// ネットワークが1つもない：署名役だけ（経路も DNS もない）。
    var signerOnly: Bool { addresses.isEmpty }

    /// 署名役だけのときのアドレス（使われない予約の範囲、§19）。
    static let signerOnlyAddress = "198.18.0.1"

    init(_ st: NodeStatusSnapshot?) {
        guard let st, let dns = st.dns_ip, !dns.isEmpty else { return }
        for n in st.networkList where n.ready && n.enabled != false {
            guard let me = n.me, let cidr = n.cidr else { continue }
            let (net, mask) = Self.split(cidr: cidr)
            addresses.append(me.ip)
            routes.append(Route(address: net, mask: mask))
            if let d = n.domain, !d.isEmpty, !matchDomains.contains(d) { matchDomains.append(d) }
            networks.append(n.network)
        }
        if !addresses.isEmpty {
            routes.append(Route(address: dns, mask: "255.255.255.255"))
            dnsIP = dns
        }
    }

    /// "10.77.0.0/16" → ("10.77.0.0", "255.255.0.0")。
    static func split(cidr: String) -> (String, String) {
        let parts = cidr.split(separator: "/")
        let bits = min(32, max(0, parts.count == 2 ? Int(parts[1]) ?? 32 : 32))
        let m: UInt32 = bits == 0 ? 0 : ~UInt32(0) << UInt32(32 - bits)
        let mask = [24, 16, 8, 0].map { String((m >> UInt32($0)) & 0xff) }.joined(separator: ".")
        return (String(parts.first ?? ""), mask)
    }
}

/// 一覧の1行（名前、ドメイン、オン・オフ、つながっている数、ぶつかり）。
struct NetworkRow: Equatable, Identifiable {
    let id: String
    let name: String
    let domain: String
    let enabled: Bool
    let running: Bool
    /// ほかの端末の数（名簿から自分を除く）。
    let devices: Int
    /// 直接つながっている数。
    let online: Int
    let isAdmin: Bool
    /// ぶつかり・止まった理由（あれば出す）。
    let problem: String?

    /// 一覧（ディスクの状態）と、動いている状態を合わせる。状態にないネットワークは、名簿の数だけ出す。
    static func rows(entries: [NetEntry], status: NodeStatusSnapshot?) -> [NetworkRow] {
        let byID = Dictionary((status?.networkList ?? []).map { ($0.network, $0) }, uniquingKeysWith: { a, _ in a })
        return entries.map { e in
            let st = byID[e.id]
            let peers = st?.peers ?? []
            let devices = peers.isEmpty ? max(0, (e.members ?? 0) - 1) : peers.count
            let online = peers.filter { $0.state_code == "direct" }.count
            let problem = [st?.conflict, e.conflict, st?.error, st?.warning].compactMap { $0 }.first { !$0.isEmpty }
            return NetworkRow(id: e.id, name: st?.displayName ?? e.displayName, domain: e.domain ?? st?.domain ?? "",
                              enabled: e.enabled, running: st?.running ?? e.running ?? false, devices: devices, online: online,
                              isAdmin: e.is_admin, problem: problem)
        }
    }
}

enum NetworkLimits {
    /// iOS で同時にオンにできるネットワークの数（§21.7、mobile.MaxEnabledNetworks と同じ）。
    static let maxEnabled = 4

    /// あと1つオンにできるか（id はオンにしたいネットワーク）。
    static func canEnable(_ id: String, entries: [NetEntry]) -> Bool {
        entries.filter { $0.enabled && $0.id != id }.count < maxEnabled
    }

    /// 新しく作るネットワークのドメインが、この端末のほかのネットワークのドメインとぶつかるか（同じか、片方がもう片方の末尾、
    /// 大文字小文字は区別しない。core の domainsClash と同じ）。ぶつかる相手を返す。
    static func domainClash(_ domain: String, entries: [NetEntry]) -> NetEntry? {
        let a = normalize(domain)
        guard !a.isEmpty else { return nil }
        return entries.first { e in
            let b = normalize(e.domain ?? "")
            return !b.isEmpty && (a == b || a.hasSuffix("." + b) || b.hasSuffix("." + a))
        }
    }

    private static func normalize(_ d: String) -> String {
        var s = d.trimmingCharacters(in: .whitespaces).lowercased()
        if s.hasSuffix(".") { s.removeLast() }
        return s
    }
}
