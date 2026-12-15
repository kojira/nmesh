import Foundation
import NmeshCore
import UserNotifications

/// 拡張の中で、core の Status（端末の画面と同じ state_code）を 15 秒ごとに見て、
/// 切れた・つながったのローカル通知を出す（決めるのは ConnectionWatch、設定は NotificationSettings）。
/// ネットワークごとに見て、通知にはネットワークの名前を入れ、id もネットワークごとに分ける（DESIGN §21.7）。
final class ConnectionNotifier: @unchecked Sendable {
    private let queue = DispatchQueue(label: "nmesh.connwatch")
    private var timer: DispatchSourceTimer?
    private var watches: [String: ConnectionWatch] = [:]
    private var online = true
    private let log: (String) -> Void

    static let tunnelStoppedIdentifier = "nmesh.tunnel.stopped"

    init(log: @escaping (String) -> Void) { self.log = log }

    func start() {
        // VPN がまた動いたら、前の「止まりました」は消す
        UNUserNotificationCenter.current().removeDeliveredNotifications(withIdentifiers: [Self.tunnelStoppedIdentifier])
        queue.async {
            let t = DispatchSource.makeTimerSource(queue: self.queue)
            t.schedule(deadline: .now() + 15, repeating: 15)
            t.setEventHandler { [weak self] in self?.tick() }
            t.resume()
            self.timer = t
        }
    }

    func stop() {
        queue.sync {
            timer?.cancel()
            timer = nil
        }
    }

    /// NWPathMonitor から。ネットワークがない間は切れたと数えない。
    func setOnline(_ on: Bool) { queue.async { self.online = on } }

    private func tick() {
        guard let st = NodeStatusSnapshot.decode(NmeshNodeStatus()) else { return }
        let center = UNUserNotificationCenter.current()
        var seen = Set<String>()
        for net in st.networkList where net.running == true {
            seen.insert(net.network)
            var watch = watches[net.network] ?? ConnectionWatch()
            watch.scope = net.network
            let peers = (net.peers ?? []).map { ConnectionWatch.Peer(id: $0.pubkey, name: $0.name, connected: $0.state_code == "direct" || $0.state_code == "relayed") }
            let out = watch.update(peers, now: Date(), online: online,
                                   notifyDisconnected: NotificationSettings.disconnected, notifyConnected: NotificationSettings.connected)
            watches[net.network] = watch
            if out.isEmpty { continue }
            if !out.remove.isEmpty { center.removeDeliveredNotifications(withIdentifiers: out.remove) }
            for n in out.post {
                let c = Self.content(n, network: net.displayName)
                c.threadIdentifier = "connection." + net.network
                log("notify: [\(net.network)] \(n.kind) \(n.names.joined(separator: ","))")
                Self.post(n.identifier, c, center: center, log: log)
            }
        }
        // オフにした・抜けたネットワークは、見るのをやめる（戻ったら数え直す）
        for id in watches.keys where !seen.contains(id) { watches[id] = nil }
    }

    /// 「home：mac と切れました」（ネットワークの名前を先に）。
    static func content(_ n: ConnectionWatch.Notice, network: String) -> UNMutableNotificationContent {
        let names = ListFormatter.localizedString(byJoining: n.names)
        let c = UNMutableNotificationContent()
        switch n.kind {
        case .disconnected:
            c.body = String(format: NSLocalizedString("%@: Lost connection to %@", comment: "network name, device names"), network, names)
            c.sound = .default
        case .reconnected:
            c.body = String(format: NSLocalizedString("%@: Connected to %@ again", comment: "network name, device names"), network, names)
        }
        return c
    }

    /// 「nmesh の VPN が止まりました」（利用者が止めたのではないとき、切れたら通知がオンなら）。
    static func postTunnelStopped(log: @escaping (String) -> Void) {
        guard NotificationSettings.disconnected else { return }
        let c = UNMutableNotificationContent()
        c.body = NSLocalizedString("The nmesh VPN stopped", comment: "")
        c.sound = .default
        c.threadIdentifier = "connection"
        post(tunnelStoppedIdentifier, c, center: .current(), log: log)
    }

    private static func post(_ id: String, _ c: UNNotificationContent, center: UNUserNotificationCenter, log: @escaping (String) -> Void) {
        center.add(UNNotificationRequest(identifier: id, content: c, trigger: nil)) { err in
            if let err { log("notify: \(err.localizedDescription)") }
        }
    }
}
