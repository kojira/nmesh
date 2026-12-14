#if DEBUG
import SwiftUI

/// Debug ビルドだけ：見本のデータで画面を開く（スクリーンショット用）。
///
///   xcrun simctl launch booted <NMESH_BUNDLE_ID> -nmeshDemo home -AppleLanguages "(ja)"
///
/// 画面：welcome join confirm create home detail admin add keys connections settings logs caguide
/// 見本の状態は別のディレクトリ（Application Support/nmesh-demo、StateDirectory）に、毎回作り直す。
/// 名簿・招待・鍵は Go の API で本当に作る（鍵はその場で作る使い捨て）。接続の状態と ping だけ見本の値。
/// 本人の鍵は Keychain に入れない。
@MainActor
enum Demo {
    enum Screen: String {
        case welcome, join, confirm, create, home, detail, admin, add, keys, connections, settings, logs, caguide

        var tab: AppModel.Tab? {
            switch self {
            case .home, .detail, .caguide: return .devices
            case .admin, .add: return .admin
            case .keys, .connections: return .keys
            case .settings, .logs: return .settings
            case .welcome, .join, .confirm, .create: return nil
            }
        }
    }

    /// 見本の端末（名前と状態）。自分（iphone）のほかに。
    private static let peers: [(String, String, Int?)] = [
        ("mac-a", "direct", 12), ("linux-box", "direct", 38), ("ipad", "no_direct", nil), ("old-mac", "waiting", nil),
    ]

    static func prepare(_ name: String, model: AppModel) {
        let screen = Screen(rawValue: name) ?? .home
        let fm = FileManager.default
        for f in (try? fm.contentsOfDirectory(at: StateDirectory.url, includingPropertiesForKeys: nil)) ?? [] {
            try? fm.removeItem(at: f)
        }
        do {
            let device = try Core.ensureDeviceKey()
            let owner = try Demo.randomNpub()
            let domain = try Core.defaultDomain(network: "home", ownerNpub: owner)
            var status: CoreStatus?
            var ping: [String: Double] = [:]
            var ownerShown: String? = owner
            switch screen {
            case .welcome, .join:
                ownerShown = nil
            case .create:
                break
            case .confirm:
                // 別の「管理者の端末」を作り、この端末向けの招待を出してもらう
                let admin = StateDirectory.url.appendingPathComponent("demo-admin").path
                try fm.createDirectory(atPath: admin, withIntermediateDirectories: true)
                inviteForConfirm = try makeInvite(adminDir: admin, device: device, domain: domain)
                ownerShown = nil
            default:
                _ = try Core.createNetwork(deviceName: "iphone", networkName: "home", domain: domain)
                try Core.caInit()
                var peerStatus: [CoreStatus.Peer] = []
                let now = ISO8601DateFormatter().string(from: Date())
                let old = ISO8601DateFormatter().string(from: Date().addingTimeInterval(-3 * 86400))
                for (name, code, ms) in peers {
                    let r = try Core.adminAdd(pubkey: Demo.randomNpub(), name: name)
                    guard let m = r.roster.memberList.last else { continue }
                    peerStatus.append(CoreStatus.Peer(name: m.name, ip: m.ip, pubkey: m.pubkey, state: code, state_code: code,
                                                      endpoint: nil, last_handshake: code == "direct" ? now : (name == "old-mac" ? old : nil),
                                                      rx_bytes: code == "direct" ? 12_900_000 : 0, tx_bytes: code == "direct" ? 1_150_000 : 0))
                    if let ms { ping[m.pubkey] = Double(ms) }
                }
                let info = try Core.info()
                status = CoreStatus(network: info.network, roster_version: info.roster?.version, me: info.me, external: ["192.0.2.10:41820"],
                                    peers: peerStatus, cidr: info.roster?.cidr, domain: info.roster?.domain, dns_ip: "198.18.0.53")
                model.tunnel.setDemoOn()
                if screen == .add { addDeviceID = try Demo.randomNpub() }
                if screen == .logs {
                    let log = LogFile(StateDirectory.logFile("tunnel.log"))
                    let lines = CoreLanguage.current == "ja"
                        ? ["起動: packetflow", "名簿 v12 を適用（メンバー 5）", "mac-a: ハンドシェイク", "linux-box: ハンドシェイク"]
                        : ["start: packetflow", "Applied member list v12 (5 members)", "mac-a: handshake", "linux-box: handshake"]
                    for l in lines { log.append(l) }
                }
            }
            model.setDemo(device: device, status: status, owner: ownerShown, ping: ping)
            if screen == .keys || screen == .connections { try demoOwnerKeys(model: model) }
            if let t = screen.tab { model.tab = t }
            model.demoScreen = screen
        } catch {
            model.bootError = error.localizedDescription
        }
    }

    /// 見本の端末の鍵（その場の乱数。本物の鍵ではない）。nmesh は本人の鍵を作らないので、見本の中だけで使う。
    static func randomNpub() throws -> String {
        let hex = (0..<32).map { _ in String(format: "%02x", UInt8.random(in: 0...255)) }.joined()
        return Core.npub(hex: try Core.parseOwnerSecret(hex, passphrase: "").pubkey)
    }

    /// 見本の本人の鍵 2 つ（その場の乱数。Keychain には入れない）と、それぞれの鍵でつないだ見本のアプリ（signer.json）。
    private static func demoOwnerKeys(model: AppModel) throws {
        let ja = CoreLanguage.current == "ja"
        let pubs = try (0..<2).map { _ in try Core.parseOwnerSecret(randomHex(), passphrase: "").pubkey }
        model.signer.setDemoKeys([
            OwnerKeyStore.Key(pubkey: pubs[0], label: ja ? "メイン" : "Main", added: Date(timeIntervalSinceNow: -86400 * 30)),
            OwnerKeyStore.Key(pubkey: pubs[1], label: nil, added: Date()),
        ])
        let now = Int(Date().timeIntervalSince1970)
        func client(_ owner: String, _ origin: String?, _ policy: String, _ used: Int, _ count: Int) -> [String: Any] {
            var c: [String: Any] = ["owner": owner, "client": (try? Core.parseOwnerSecret(randomHex(), passphrase: "").pubkey) ?? "",
                                    "device": "local", "kind": "app", "perms": ["sign_event", "nip44_encrypt", "nip44_decrypt"],
                                    "added": now - 86400, "policy": policy, "last_used": now - used, "count": count]
            if let origin { c["origin"] = origin }
            return c
        }
        let clients = [client(pubs[0], "https://chat.example.com", "auto", 300, 128),
                       client(pubs[1], "https://chat.example.com", "ask", 3600, 4),
                       client(pubs[0], nil, "auto", 86400, 37)]
        let data = try JSONSerialization.data(withJSONObject: ["clients": clients, "secrets": [Any]()])
        try data.write(to: StateDirectory.url.appendingPathComponent("signer.json"))
    }

    private static func randomHex() -> String {
        (0..<32).map { _ in String(format: "%02x", UInt8.random(in: 0...255)) }.joined()
    }

    private static var inviteForConfirm = ""
    private static var addDeviceID = ""

    private static func makeInvite(adminDir: String, device: String, domain: String) throws -> String {
        // 管理者の側の状態は、別のディレクトリで同じ API を呼んで作る
        let saved = Core.dirOverride
        Core.dirOverride = adminDir
        defer { Core.dirOverride = saved }
        _ = try Core.ensureDeviceKey()
        _ = try Core.createNetwork(deviceName: "mac-a", networkName: "home", domain: domain)
        return try Core.adminAdd(pubkey: device, name: "iphone").invite ?? ""
    }

    /// その画面の中身。nil なら、ふつうの画面のまま（ホーム、管理、鍵、設定、ようこそ）。
    static func view(for screen: Screen) -> AnyView? {
        switch screen {
        case .join: return AnyView(NavigationView { JoinView() }.navigationViewStyle(.stack))
        case .confirm: return AnyView(NavigationView { JoinConfirmView(invite: inviteForConfirm) }.navigationViewStyle(.stack))
        case .create: return AnyView(NavigationView { CreateNetworkView() }.navigationViewStyle(.stack))
        case .detail: return AnyView(DemoDetail())
        case .add:
            return AnyView(NavigationView { AddDeviceView(deviceID: addDeviceID, name: "tablet", addOnAppear: true) }.navigationViewStyle(.stack))
        case .logs: return AnyView(NavigationView { LogsView() }.navigationViewStyle(.stack))
        case .caguide: return AnyView(NavigationView { CAGuideView() }.navigationViewStyle(.stack))
        case .connections: return AnyView(NavigationView { ConnectionsView() }.navigationViewStyle(.stack))
        default: return nil
        }
    }

    private struct DemoDetail: View {
        @EnvironmentObject var model: AppModel
        var body: some View {
            NavigationView {
                if let row = model.deviceRows.first { DeviceDetailView(row: row) }
            }
            .navigationViewStyle(.stack)
        }
    }
}
#endif
