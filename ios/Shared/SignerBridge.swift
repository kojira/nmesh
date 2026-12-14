import Foundation
import NmeshCore
import UserNotifications

/// 拡張の中の承認役（core の Approver、DESIGN.md §19）。connect と、決まりが「毎回確認」の頼む側の依頼だけが来る。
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
    /// 決まりが「自動で署名」の頼む側には、その頼む側の Keychain の本人の鍵（KeychainOwnerKeyring）を承認なしで使う。
    /// 鍵を足したり消したりしても止めなくてよい（core が依頼のたびに signer.json を読む）。
    @discardableResult
    func startLocal() -> Bool {
        if NmeshLocalSignerRunning() { return true }
        let keys = OwnerKeyStore.keys() // 前の版の鍵の項目は、ここで移す
        guard !keys.isEmpty else {
            log("signer: no owner key imported; local signer not started")
            return false
        }
        var err: NSError?
        NmeshStartLocalSigner(StateDirectory.path, self, KeychainOwnerKeyring(), &err)
        if let err {
            log("signer: local start failed: \(err.localizedDescription)")
            return false
        }
        log("signer: local signer on ws://127.0.0.1:\(NmeshLocalSignerPort) and wss://127.0.0.1:\(NmeshLocalSignerTLSPort) (\(keys.count) key(s))")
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
                // 毎回確認：アプリで「承認」を押したら、Keychain の本人の鍵で行う（core が、その依頼の鍵だけを使う）
                NmeshSignerApprove(id, KeychainOwnerKeyring(), &err)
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

    /// 「署名の依頼：<Origin> から」。kind や中身は出さない（ロック画面に中身を出さない）。
    private func postLocalNotification(id: String, body: String) {
        struct Head: Decodable { let origin: String? }
        let head = try? JSONDecoder().decode(Head.self, from: Data(body.utf8))
        let device = head?.origin ?? ""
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

/// Keychain の本人の鍵（いくつでも）で操作する OwnerKeyring。owner はその依頼の頼む側が結ばれた本人の公開鍵（core が決める）。
/// 決まりが「自動で署名」の頼む側に拡張が承認なしで、毎回確認の「承認」のあとにも使う。秘密鍵は 1 回の操作の間だけ読む。
final class KeychainOwnerKeyring: NSObject, NmeshOwnerKeyringProtocol {
    private func withKey(_ owner: String?, _ out: NSErrorPointer, _ f: (String, NSErrorPointer) -> String) -> String {
        guard let owner, let sk = try? OwnerKeyStore.secret(for: owner) else {
            out?.pointee = NSError(domain: "nmesh", code: 1, userInfo: [NSLocalizedDescriptionKey: "owner key unavailable"])
            return ""
        }
        return f(sk, out)
    }

    func signEvent(_ owner: String?, eventJSON: String?, error: NSErrorPointer) -> String {
        withKey(owner, error) { NmeshOwnerSignEvent($0, eventJSON, $1) }
    }

    func encrypt(_ owner: String?, scheme: String?, peerPubkey: String?, plaintext: String?, error: NSErrorPointer) -> String {
        withKey(owner, error) { NmeshOwnerEncrypt($0, scheme, peerPubkey, plaintext, $1) }
    }

    func decrypt(_ owner: String?, scheme: String?, peerPubkey: String?, ciphertext: String?, error: NSErrorPointer) -> String {
        withKey(owner, error) { NmeshOwnerDecrypt($0, scheme, peerPubkey, ciphertext, $1) }
    }
}
