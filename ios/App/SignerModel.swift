import Combine
import SwiftUI
import UserNotifications

/// アプリの側の署名役（DESIGN.md §19）：拡張が App Group に書いた承認の待ちを読み、承認の画面を出す。
/// connect（新しい頼む側）は 1 回だけ許し、決まり（自動で署名・毎回確認）を選ぶ。毎回確認の頼む側の依頼は、
/// 「承認」を押すと拡張が Keychain の本人の鍵で行う。
@MainActor
final class SignerModel: NSObject, ObservableObject {
    struct Item: Identifiable, Equatable {
        let record: SignerPendingRecord
        let request: SignerApprovalRequest
        var id: String { record.id }
    }

    @Published private(set) var items: [Item] = []
    @Published var error: String?
    /// 取り込んだ本人の鍵（いくつでも、取り込んだ順）。
    @Published private(set) var keys: [OwnerKeyStore.Key] = []
    var hasKeys: Bool { !keys.isEmpty }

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

    func reloadOwner() {
        #if DEBUG
        if let demoKeys { if keys != demoKeys { keys = demoKeys }; return }
        #endif
        let next = OwnerKeyStore.keys()
        if next != keys { keys = next }
    }

    /// 本人の鍵の見せ方：この iPhone の中の名前、なければ短い npub。知らない鍵（消したあと）は短い npub。
    func label(for pubkey: String) -> String {
        if let l = keys.first(where: { $0.pubkey == pubkey })?.label { return l }
        return shortKey(Core.npub(hex: pubkey))
    }

    #if DEBUG
    /// 見本（スクリーンショット）：Keychain の代わりの鍵。
    private var demoKeys: [OwnerKeyStore.Key]?
    func setDemoKeys(_ k: [OwnerKeyStore.Key]) {
        demoKeys = k
        keys = k
    }
    #endif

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
        // -nmeshSignerAutoApprove 1（sim-test.sh）：画面の「承認」を自動で押す（connect は「自動で署名」）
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

    /// 許す：connect は頼む側の決まり policy（auto＝自動で署名、ask＝毎回確認）を付けて。ほかの依頼（毎回確認の頼む側）は、
    /// 拡張が Keychain の本人の鍵で行う。
    func approve(_ item: Item, policy: String = "auto") {
        let req = item.request
        answer(item, approved: true, result: req.method == "connect" ? policy : nil)
        log.append("signer: approved \(req.method)\(req.method == "connect" ? " (" + policy + ")" : "")")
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

    /// 取り込む：nsec か ncryptsec（パスフレーズ）。npub を返す。ほかの鍵はそのまま（同じ鍵なら置き直すだけ）。
    func importOwner(secret: String, passphrase: String) throws -> String {
        let k = try Core.parseOwnerSecret(secret, passphrase: passphrase)
        try OwnerKeyStore.save(secretHex: k.sk, pubkey: k.pubkey)
        // 貼り付けた中身が鍵なら、クリップボードも消す
        if let p = UIPasteboard.general.string?.trimmingCharacters(in: .whitespacesAndNewlines),
           p.hasPrefix("nsec1") || p.hasPrefix("ncryptsec1") {
            UIPasteboard.general.string = ""
        }
        log.append("owner key imported to the Keychain")
        reloadOwner()
        return Core.npub(hex: k.pubkey)
    }

    /// 消す（画面で確かめてから）：Keychain の項目と、その鍵に結ばれたアプリ。
    func removeOwner(_ pubkey: String) {
        OwnerKeyStore.remove(pubkey: pubkey)
        do { try Core.signerRemoveOwner(pubkey) } catch { log.append("signer: remove clients: \(error.localizedDescription)") }
        log.append("owner key removed from the Keychain")
        reloadOwner()
    }

    /// この iPhone の中だけの名前を変える（空なら短い npub を見せる）。
    func renameOwner(_ pubkey: String, label: String) throws {
        try OwnerKeyStore.rename(pubkey: pubkey, label: label.trimmingCharacters(in: .whitespacesAndNewlines))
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
