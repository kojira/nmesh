import Foundation
import NmeshCore
import UserNotifications

/// 拡張の中で、core の Status（端末の画面と同じ state_code）を 15 秒ごとに見て、
/// 切れた・つながったのローカル通知を出す（決めるのは ConnectionWatch、設定は NotificationSettings）。
final class ConnectionNotifier: @unchecked Sendable {
    private let queue = DispatchQueue(label: "nmesh.connwatch")
    private var timer: DispatchSourceTimer?
    private var watch = ConnectionWatch()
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

    private struct Status: Decodable {
        struct Peer: Decodable { let name: String; let pubkey: String; let state_code: String? }
        let peers: [Peer]?
    }

    private func tick() {
        guard let st = try? JSONDecoder().decode(Status.self, from: Data(NmeshStatus().utf8)) else { return }
        let peers = (st.peers ?? []).map { ConnectionWatch.Peer(id: $0.pubkey, name: $0.name, connected: $0.state_code == "direct") }
        let out = watch.update(peers, now: Date(), online: online,
                               notifyDisconnected: NotificationSettings.disconnected, notifyConnected: NotificationSettings.connected)
        if out.isEmpty { return }
        let center = UNUserNotificationCenter.current()
        if !out.remove.isEmpty { center.removeDeliveredNotifications(withIdentifiers: out.remove) }
        for n in out.post {
            let names = ListFormatter.localizedString(byJoining: n.names)
            let c = UNMutableNotificationContent()
            switch n.kind {
            case .disconnected:
                c.body = String(format: NSLocalizedString("Lost connection to %@", comment: ""), names)
                c.sound = .default
            case .reconnected:
                c.body = String(format: NSLocalizedString("Connected to %@ again", comment: ""), names)
            }
            c.threadIdentifier = "connection"
            log("notify: \(n.kind) \(n.names.joined(separator: ","))")
            Self.post(n.identifier, c, center: center, log: log)
        }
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
