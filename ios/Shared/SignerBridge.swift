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

/// 拡張の中の承認役（core の Approver、DESIGN.md §19.8）。connect と、決まりが「毎回確認」の頼む側の依頼だけが来る。
///   1. 依頼を App Group に書く（SignerRequestStore）
///   2. 前に出ているアプリへ Darwin の通知、出ていなければローカル通知（中身は出さない）
///   3. アプリの答えを 120 秒待ち、core に返す（connect は決まり、ほかは Keychain の本人の鍵で行う）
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

    /// この iPhone の中の署名役（ws://127.0.0.1:4869 と wss://127.0.0.1:4870、メッシュはいらない）を始める。本人の鍵がなければ始めない。
    /// 決まりが「自動で署名」の頼む側には、Keychain の本人の鍵（KeychainOwnerKey）を承認なしで使う。
    @discardableResult
    func startLocal() -> Bool {
        if NmeshLocalSignerRunning() { return true }
        guard let owner = OwnerKeyStore.pubkey else {
            log("signer: no owner key imported; local signer not started")
            return false
        }
        var err: NSError?
        let pub = NmeshStartLocalSigner(StateDirectory.path, owner, self, KeychainOwnerKey(), &err)
        if let err {
            log("signer: local start failed: \(err.localizedDescription)")
            return false
        }
        log("signer: local signer on ws://127.0.0.1:\(NmeshLocalSignerPort) and wss://127.0.0.1:\(NmeshLocalSignerTLSPort) (signer key \(pub.prefix(12)))")
        return true
    }

    /// 起動中の core で、メッシュの署名役を始める（名簿を受け取ってから）。本人の公開鍵がなければ始めない。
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
            if let r, r.approved, Self.isConnect(body) {
                // connect：result は頼む側の決まり（auto か ask）
                NmeshSignerApproveConnect(id, r.result ?? "ask", &err)
            } else if let r, r.approved {
                // 毎回確認：アプリで「承認」を押したら、Keychain の本人の鍵で行う
                NmeshSignerApprove(id, KeychainOwnerKey(), &err)
            } else {
                NmeshSignerDeny(id, &err) // 拒否・時間切れ（core も 120 秒で切る）
            }
            if let err { log("signer: answer for \(id.prefix(8)): \(err.localizedDescription)") }
        }
    }

    private static func isConnect(_ body: String) -> Bool {
        struct Head: Decodable { let method: String }
        return (try? JSONDecoder().decode(Head.self, from: Data(body.utf8)))?.method == "connect"
    }

    /// 「署名の依頼：<端末名か Origin> から」。kind や中身は出さない（ロック画面に中身を出さない、§19.2）。
    private func postLocalNotification(id: String, body: String) {
        struct Head: Decodable { let device_name: String?; let origin: String? }
        let head = try? JSONDecoder().decode(Head.self, from: Data(body.utf8))
        let device = head?.origin ?? head?.device_name ?? ""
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

/// Keychain の本人の鍵で操作する OwnerKey（決まりが「自動で署名」の頼む側に、拡張が承認なしで使う）。
/// 秘密鍵は 1 回の操作の間だけ読む。
final class KeychainOwnerKey: NSObject, NmeshOwnerKeyProtocol {
    private func withKey(_ out: NSErrorPointer, _ f: (String, NSErrorPointer) -> String) -> String {
        guard let sk = try? OwnerKeyStore.secret() else {
            out?.pointee = NSError(domain: "nmesh", code: 1, userInfo: [NSLocalizedDescriptionKey: "owner key unavailable"])
            return ""
        }
        return f(sk, out)
    }

    func signEvent(_ eventJSON: String?, error: NSErrorPointer) -> String {
        withKey(error) { NmeshOwnerSignEvent($0, eventJSON, $1) }
    }

    func encrypt(_ scheme: String?, peerPubkey: String?, plaintext: String?, error: NSErrorPointer) -> String {
        withKey(error) { NmeshOwnerEncrypt($0, scheme, peerPubkey, plaintext, $1) }
    }

    func decrypt(_ scheme: String?, peerPubkey: String?, ciphertext: String?, error: NSErrorPointer) -> String {
        withKey(error) { NmeshOwnerDecrypt($0, scheme, peerPubkey, ciphertext, $1) }
    }
}
