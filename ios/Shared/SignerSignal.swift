import Foundation

/// 拡張とアプリの合図（Darwin の通知。中身は運ばない。名前は App Group から作る）。
enum SignerSignal {
    static var base: String {
        let g = StateDirectory.appGroup
        return g.isEmpty ? "nmesh" : g
    }
    static var request: String { base + ".signer.request" }
    static var response: String { base + ".signer.response" }

    static func post(_ name: String) {
        CFNotificationCenterPostNotification(CFNotificationCenterGetDarwinNotifyCenter(),
                                             CFNotificationName(name as CFString), nil, nil, true)
    }
}
