import Foundation
import NmeshCore
import UserNotifications

/// 本人の公開鍵を、拡張に渡すファイル（App Group の signer-owner.json）。秘密鍵は入れない。
/// アプリが取り込むときに書き、消すときに消す。拡張はこれがあるときだけ署名役を始める。
enum SignerOwnerFile {
    private struct Body: Codable { let pubkey: String }
    static var url: URL { StateDirectory.url.appendingPathComponent("signer-owner.json") }

    static func read() -> String? {
        guard let d = try? Data(contentsOf: url) else { return nil }
        return (try? JSONDecoder().decode(Body.self, from: d))?.pubkey
    }

    static func write(pubkey: String) {
        guard let d = try? JSONEncoder().encode(Body(pubkey: pubkey)) else { return }
        try? d.write(to: url, options: .atomic)
    }

    static func remove() { try? FileManager.default.removeItem(at: url) }
}

/// 拡張の中の承認役（core の Approver）。本人の鍵は持たない（DESIGN.md §19.2）。
///   1. 依頼を App Group に書く（SignerRequestStore）
///   2. 前に出ているアプリへ Darwin の通知、出ていなければローカル通知（中身は出さない）
///   3. アプリの答えを 120 秒待ち、core に返す（承認なら、アプリが作った結果を返すだけの OwnerKey）
/// Debug のアプリ内の実行（DebugRun.swift）でも、同じものをアプリのプロセスで使う。
final class SignerBridge: NSObject, NmeshApproverProtocol, @unchecked Sendable {
    let store: SignerRequestStore
    private let waiter: SignerResponseWaiter
    private let log: (String) -> Void
    private let notify: Bool

    init(store: SignerRequestStore, notify: Bool = true, log: @escaping (String) -> Void) {
        self.store = store
        self.waiter = SignerResponseWaiter(store: store)
        self.notify = notify
        self.log = log
        super.init()
        let me = Unmanaged.passUnretained(self).toOpaque()
        CFNotificationCenterAddObserver(CFNotificationCenterGetDarwinNotifyCenter(), me, { _, observer, _, _, _ in
            guard let observer else { return }
            Unmanaged<SignerBridge>.fromOpaque(observer).takeUnretainedValue().waiter.wake()
        }, SignerSignal.response as CFString, nil, .deliverImmediately)
    }

    deinit {
        CFNotificationCenterRemoveObserver(CFNotificationCenterGetDarwinNotifyCenter(), Unmanaged.passUnretained(self).toOpaque(),
                                           CFNotificationName(SignerSignal.response as CFString), nil)
    }

    /// 起動中の core で署名役を始める（名簿を受け取ってから）。本人の公開鍵がなければ始めない。
    @discardableResult
    func start() -> Bool {
        if NmeshSignerRunning() { return true }
        guard let owner = SignerOwnerFile.read() else {
            log("signer: no owner key imported; not started")
            return false
        }
        var err: NSError?
        let pub = NmeshStartSigner(owner, self, &err)
        if let err {
            log("signer: start failed: \(err.localizedDescription)")
            return false
        }
        log("signer: started (signer key \(pub.prefix(12)))")
        return true
    }

    // core の Go のスレッドから呼ばれる。すぐ戻る。
    func requestApproval(_ id: String?, requestJSON: String?) {
        guard let id, let body = requestJSON else { return }
        do {
            try store.put(id: id, requestJSON: body)
        } catch {
            log("signer: couldn't write the pending request: \(error)")
            var e: NSError?
            NmeshSignerDeny(id, &e)
            return
        }
        SignerSignal.post(SignerSignal.request)
        if notify { postLocalNotification(id: id, body: body) }
        waiter.wait(id: id) { [log] r in
            var err: NSError?
            if let r, r.approved {
                NmeshSignerApprove(id, r.result.map { ForwardedOwnerKey(result: $0) }, &err)
            } else {
                NmeshSignerDeny(id, &err) // 拒否・時間切れ（core も 120 秒で切る）
            }
            if let err { log("signer: answer for \(id.prefix(8)): \(err.localizedDescription)") }
        }
    }

    /// 「署名の依頼：<端末名> から」。kind や URL は出さない（ロック画面に中身を出さない、§19.2）。
    private func postLocalNotification(id: String, body: String) {
        struct Head: Decodable { let device_name: String? }
        let device = (try? JSONDecoder().decode(Head.self, from: Data(body.utf8)))?.device_name ?? ""
        let c = UNMutableNotificationContent()
        c.title = NSLocalizedString("Signing request", comment: "")
        c.body = device.isEmpty ? NSLocalizedString("Open nmesh to review it.", comment: "")
            : String(format: NSLocalizedString("From %@. Open nmesh to review it.", comment: ""), device)
        c.sound = .default
        c.userInfo = ["signer_request": id]
        c.threadIdentifier = "signer"
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: "signer." + id, content: c, trigger: nil)) { [log] err in
            if let err { log("signer: local notification: \(err.localizedDescription)") }
        }
    }
}

/// アプリが本人の鍵で作った結果を、そのまま core に返すだけの OwnerKey（拡張は本人の鍵を持たない）。
/// core が中身（公開鍵・中身・id・署名）を確かめてから頼む側に返す。
final class ForwardedOwnerKey: NSObject, NmeshOwnerKeyProtocol {
    private let result: String
    init(result: String) { self.result = result }

    func signEvent(_ eventJSON: String?, error: NSErrorPointer) -> String { result }
    func encrypt(_ scheme: String?, peerPubkey: String?, plaintext: String?, error: NSErrorPointer) -> String { result }
    func decrypt(_ scheme: String?, peerPubkey: String?, ciphertext: String?, error: NSErrorPointer) -> String { result }
}
