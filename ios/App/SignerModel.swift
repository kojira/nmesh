import Combine
import SwiftUI
import UserNotifications

/// アプリの側の署名役（DESIGN.md §19.2）：拡張が App Group に書いた承認の待ちを読み、承認の画面を出す。
/// 承認 → Face ID → 本人の鍵の操作（このプロセスの中だけ）→ 結果を App Group に書き、拡張へ合図。
/// 拡張は結果を core に返すだけ（本人の鍵は読まない）。
@MainActor
final class SignerModel: NSObject, ObservableObject {
    struct Item: Identifiable, Equatable {
        let record: SignerPendingRecord
        let request: SignerApprovalRequest
        var id: String { record.id }
    }

    @Published private(set) var items: [Item] = []
    @Published var error: String?
    @Published private(set) var ownerState: OwnerKeyStore.State = .none

    let store = SignerRequestStore(directory: StateDirectory.url)
    private var timer: Timer?
    private let log: LogFile

    init(log: LogFile) {
        self.log = log
        super.init()
    }

    var current: Item? { items.first }

    /// 起動時：Darwin の通知（拡張が依頼を書いた）と、通知のタップを受ける。
    func start() {
        let me = Unmanaged.passUnretained(self).toOpaque()
        CFNotificationCenterAddObserver(CFNotificationCenterGetDarwinNotifyCenter(), me, { _, observer, _, _, _ in
            guard let observer else { return }
            let m = Unmanaged<SignerModel>.fromOpaque(observer).takeUnretainedValue()
            Task { @MainActor in m.reload() }
        }, SignerSignal.request as CFString, nil, .deliverImmediately)
        UNUserNotificationCenter.current().delegate = self
        var askNotifications = true
        #if DEBUG
        askNotifications = !UserDefaults.standard.bool(forKey: "nmeshAuto") // 試験では許可のダイアログを出さない
        #endif
        if askNotifications {
            UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
        }
        // 前に出ている間は見回る（Darwin の通知を取りこぼしたとき、期限の切れたものを消す）
        timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.reload() }
        }
        reloadOwner()
        reload()
    }

    func reloadOwner() { ownerState = OwnerKeyStore.state() }

    func reload() {
        let next = store.pending().compactMap { r -> Item? in
            guard let req = try? JSONDecoder().decode(SignerApprovalRequest.self, from: Data(r.request.utf8)) else {
                store.cancel(id: r.id)
                return nil
            }
            return Item(record: r, request: req)
        }
        if next != items { items = next }
        #if DEBUG
        // -nmeshSignerAutoApprove 1（sim-test.sh）：画面の「承認」を自動で押す。Face ID と本人の鍵の操作は本物の道
        if UserDefaults.standard.bool(forKey: "nmeshSignerAutoApprove"), let item = items.first, !autoApproving.contains(item.id) {
            autoApproving.insert(item.id)
            log.append("signer: auto-approve (DEBUG) \(item.request.method)")
            approve(item)
        }
        #endif
    }

    #if DEBUG
    private var autoApproving = Set<String>()
    #endif

    func deny(_ item: Item) {
        answer(item, approved: false, result: nil)
        log.append("signer: denied \(item.request.method)")
    }

    /// 承認：connect は Face ID なし（本人の鍵を使わない）。ほかは Face ID のあと、本人の鍵で 1 回だけ操作する。
    func approve(_ item: Item) {
        let req = item.request
        if req.method == "connect" {
            answer(item, approved: true, result: nil)
            log.append("signer: approved connect")
            return
        }
        let raw = item.record.request
        let reason = NSLocalizedString("Sign with the owner key", comment: "")
        Task.detached {
            do {
                let result = try OwnerKeyStore.withSecret(reason: reason) { sk in try Self.perform(raw: raw, req: req, sk: sk) }
                await MainActor.run {
                    self.answer(item, approved: true, result: result)
                    self.log.append("signer: approved \(req.method)")
                }
            } catch let e as OwnerKeyError where e.cancelled {
                // Face ID を取り消した：待ちは残す（もう一度押せる）
            } catch {
                await MainActor.run {
                    self.error = error.localizedDescription
                    self.reloadOwner()
                }
            }
        }
    }

    /// 本人の鍵の操作。request の event は、core が渡したものをそのまま署名する（core が中身を確かめ直す）。
    nonisolated static func perform(raw: String, req: SignerApprovalRequest, sk: String) throws -> String {
        switch req.method {
        case "sign_event":
            guard let obj = try JSONSerialization.jsonObject(with: Data(raw.utf8)) as? [String: Any], let ev = obj["event"],
                  let d = try? JSONSerialization.data(withJSONObject: ev), let s = String(data: d, encoding: .utf8) else {
                throw CoreError(detail: "bad request")
            }
            return try Core.ownerSignEvent(sk: sk, eventJSON: s)
        case "nip04_encrypt", "nip44_encrypt", "nip04_decrypt", "nip44_decrypt":
            let parts = req.method.split(separator: "_")
            let scheme = String(parts[0])
            guard let peer = req.peer, let text = req.input else { throw CoreError(detail: "bad request") }
            return parts[1] == "encrypt"
                ? try Core.ownerEncrypt(sk: sk, scheme: scheme, peer: peer, text: text)
                : try Core.ownerDecrypt(sk: sk, scheme: scheme, peer: peer, text: text)
        default:
            throw CoreError(detail: "unknown method")
        }
    }

    private func answer(_ item: Item, approved: Bool, result: String?) {
        do {
            try store.respond(id: item.id, approved: approved, result: result)
            SignerSignal.post(SignerSignal.response)
        } catch {
            self.error = NSLocalizedString("The request expired.", comment: "")
        }
        UNUserNotificationCenter.current().removeDeliveredNotifications(withIdentifiers: ["signer." + item.id])
        reload()
    }

    // ---- 本人の鍵 ----

    /// 取り込む：nsec か ncryptsec（パスフレーズ）。npub を返す。前の鍵は置き換える。
    func importOwner(secret: String, passphrase: String) throws -> String {
        let k = try Core.parseOwnerSecret(secret, passphrase: passphrase)
        try OwnerKeyStore.save(secretHex: k.sk, pubkey: k.pubkey)
        // 貼り付けた中身が鍵なら、クリップボードも消す（§19.4）
        if let p = UIPasteboard.general.string?.trimmingCharacters(in: .whitespacesAndNewlines),
           p.hasPrefix("nsec1") || p.hasPrefix("ncryptsec1") {
            UIPasteboard.general.string = ""
        }
        log.append("owner key imported to the Keychain (Face ID)")
        reloadOwner()
        return Core.npub(hex: k.pubkey)
    }

    func removeOwner() async throws {
        try await OwnerKeyStore.remove(reason: NSLocalizedString("Remove the owner key", comment: ""))
        log.append("owner key removed from the Keychain")
        reloadOwner()
    }
}

extension SignerModel: UNUserNotificationCenterDelegate {
    // 前に出ているときは、通知の代わりに承認の画面を出す
    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification,
                                            withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void) {
        Task { @MainActor in self.reload() }
        completionHandler([])
    }

    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse,
                                            withCompletionHandler completionHandler: @escaping () -> Void) {
        Task { @MainActor in self.reload() }
        completionHandler()
    }
}
