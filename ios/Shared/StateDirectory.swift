import Foundation

/// nmesh の状態ディレクトリ（keys.json・config.json・netkeys.json・名簿）。アプリと拡張の両方がここだけを使う。
///
/// 今は、そのプロセスのコンテナの Library/Application Support/nmesh（DebugRun と sim-test.sh と同じ）。
/// App Group は有料の開発者アカウントで署名したときだけ使えるため。
/// 実機で拡張とアプリが同じ状態を読むには、ここを App Group のコンテナ
/// （FileManager.containerURL(forSecurityApplicationGroupIdentifier: appGroup)）に変える。変えるのはここだけ。
enum StateDirectory {
    /// ID は Info.plist から読む（ビルド設定 NMESH_BUNDLE_ID から作られる。ios/Config.xcconfig）。ここ以外で ID を書かない。
    private static func infoString(_ key: String) -> String {
        Bundle.main.object(forInfoDictionaryKey: key) as? String ?? ""
    }

    /// App Group（group.$(NMESH_BUNDLE_ID)）。
    static let appGroup = infoString("NMeshAppGroup")
    /// 拡張の bundle ID（$(NMESH_BUNDLE_ID).tunnel）。
    static let tunnelBundleIdentifier = infoString("NMeshTunnelBundleID")
    /// Keychain の共有のアクセスグループ（$(AppIdentifierPrefix)$(NMESH_BUNDLE_ID).shared）。なければ nil。
    static var keychainGroup: String? {
        let g = infoString("NMeshKeychainGroup")
        return g.isEmpty ? nil : g
    }
    /// このプロセスの bundle ID（os.Logger の subsystem、Keychain の service に使う）。
    static let bundleIdentifier = Bundle.main.bundleIdentifier ?? "nmesh"

    static let url: URL = {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        var name = "nmesh"
        #if DEBUG
        // -nmeshDemo <画面>（Debug のアプリだけ）：見本のデータは別のディレクトリに作る。本物の鍵には触らない
        if UserDefaults.standard.string(forKey: "nmeshDemo") != nil { name = "nmesh-demo" }
        #endif
        let dir = base.appendingPathComponent(name, isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }()

    static var path: String { url.path }

    /// アプリと拡張が書くログ（設定 → ログで見る・共有する）。
    static func logFile(_ name: String) -> URL { url.appendingPathComponent(name) }
}

/// core の設定（config.json を上書きする JSON）。拡張にも、Debug のアプリ内の実行にも使う。
/// SOCKS と 127.0.0.1 の DNS は使わない。DNS はトンネルの中（dns_ip:53）で core が答える。
enum TunnelConfig {
    static var providerBundleIdentifier: String { StateDirectory.tunnelBundleIdentifier }
    /// NETunnelProviderProtocol.providerConfiguration で拡張へ渡すときのキー。
    static let providerConfigKey = "config"

    static func packetflowJSON(listenPort: Int? = nil) -> String {
        var cfg: [String: Any] = ["mode": "packetflow", "socks": "", "dns": "", "dns_install": false, "mtu": 1280]
        if let listenPort { cfg["listen_port"] = listenPort }
        let data = (try? JSONSerialization.data(withJSONObject: cfg, options: [.sortedKeys])) ?? Data("{}".utf8)
        return String(data: data, encoding: .utf8) ?? "{}"
    }
}

/// 1行ずつのログをファイルに追記する（大きくなりすぎたら半分に詰める）。秘密の鍵は渡さないこと。
final class LogFile: @unchecked Sendable {
    private let url: URL
    private let lock = NSLock()
    private let limit = 512 * 1024
    private let formatter = ISO8601DateFormatter()

    init(_ url: URL) { self.url = url }

    func append(_ line: String) {
        let s = formatter.string(from: Date()) + " " + line + "\n"
        lock.lock()
        defer { lock.unlock() }
        if !FileManager.default.fileExists(atPath: url.path) {
            FileManager.default.createFile(atPath: url.path, contents: nil)
        }
        guard let h = try? FileHandle(forUpdating: url) else { return }
        defer { try? h.close() }
        let size = h.seekToEndOfFile()
        if size > limit {
            h.seek(toFileOffset: size / 2)
            let rest = h.readDataToEndOfFile()
            h.truncateFile(atOffset: 0)
            h.write(rest)
        }
        h.write(Data(s.utf8))
    }
}
