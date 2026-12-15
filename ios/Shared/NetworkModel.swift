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
        /// relayed のとき、中継役の端末の名前（§23）
        var via: String? = nil
        let endpoint: String?
        let last_handshake: String?
        let rx_bytes: Int64
        let tx_bytes: Int64
    }

    /// core.RouteStatus：経路（§22）。使う側（client）は、この iPhone が入れた範囲と名前の末尾。
    struct Route: Codable, Equatable {
        let via: String
        let cidrs: [String]?
        let dns: [String]?
        let role: String
        let skipped: [String]?
    }

    /// core.ExitStatus：この iPhone が選んだ出口（§25）。
    struct Exit: Codable, Equatable {
        let name: String
        let active: Bool
        let connected: Bool
        var problem: String? = nil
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
        let routes: [Route]?
        /// この iPhone が選んだ出口と、使える出口（§25）
        var exit: Exit? = nil
        var exits: [String]? = nil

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
    /// 出口を使う（§25）：IPv4 の既定の経路（0.0.0.0/0）をトンネルへ、IPv6 は既定の経路をトンネルへ入れて捨てる、
    /// DNS は全部の名前を 198.18.0.53 へ（メッシュと経路の名前は今までどおり、ほかは出口を通して）。
    var exit: String?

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
            // 経路（§22.2）：この iPhone が入れた範囲を includedRoutes に、名前の末尾を matchDomains に。
            // 答えは 198.18.0.53 で core が via に問い合わせる
            for r in n.routes ?? [] where r.role == "client" {
                let cidrs = r.cidrs ?? []
                guard !cidrs.isEmpty else { continue }
                for c in cidrs {
                    let (a, m) = Self.split(cidr: c)
                    let route = Route(address: a, mask: m)
                    if !routes.contains(route) { routes.append(route) }
                }
                for d in r.dns ?? [] where !d.isEmpty && !matchDomains.contains(d) { matchDomains.append(d) }
            }
            networks.append(n.network)
            if let e = n.exit, e.active, exit == nil { exit = e.name }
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
            let online = peers.filter { $0.state_code == "direct" || $0.state_code == "relayed" }.count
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

/// 名簿の経路（core.Route、DESIGN §22）：via を通して外のネットワークへ。
struct RosterRoute: Codable, Hashable, Identifiable {
    let via: String
    let cidrs: [String]
    let dns: [String]?
    let users: [String]?

    var id: String { via.lowercased() }
}

/// 管理の画面の、経路を足す・直すフォーム。
struct RouteForm: Equatable {
    var via: String
    var cidrs: String
    var dns: String
    /// 使ってよい端末。空なら reach が全員の端末。
    var users: [String]

    init(via: String, cidrs: String, dns: String, users: [String]) {
        self.via = via
        self.cidrs = cidrs
        self.dns = dns
        self.users = users
    }

    init(route: RosterRoute) {
        self.init(via: route.via, cidrs: route.cidrs.joined(separator: ", "), dns: (route.dns ?? []).joined(separator: ", "), users: route.users ?? [])
    }

    /// "a, b ," → ["a", "b"]。
    static func split(_ s: String) -> [String] {
        s.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }

    var isValid: Bool { !via.isEmpty && !Self.split(cidrs).isEmpty }
    var coreCIDRs: String { Self.split(cidrs).joined(separator: ",") }
    var coreDNS: String { Self.split(dns).joined(separator: ",") }
    var coreUsers: String { users.joined(separator: ",") }
}
