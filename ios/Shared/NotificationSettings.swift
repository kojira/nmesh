import Foundation

/// 設定 → 通知の 2 つ。App Group の UserDefaults に置き、拡張が見回りのたびに読む。
enum NotificationSettings {
    static let disconnectedKey = "notify.disconnected"
    static let connectedKey = "notify.connected"

    /// App Group（署名なしで使えないときは、このプロセスの UserDefaults）。
    static var defaults: UserDefaults {
        StateDirectory.appGroup.isEmpty ? .standard : UserDefaults(suiteName: StateDirectory.appGroup) ?? .standard
    }

    /// 切れたら通知（既定はオン）。
    static var disconnected: Bool {
        get { defaults.object(forKey: disconnectedKey) as? Bool ?? true }
        set { defaults.set(newValue, forKey: disconnectedKey) }
    }

    /// つながったら通知（既定はオフ）。
    static var connected: Bool {
        get { defaults.bool(forKey: connectedKey) }
        set { defaults.set(newValue, forKey: connectedKey) }
    }
}
