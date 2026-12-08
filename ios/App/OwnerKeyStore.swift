import Foundation
import LocalAuthentication
import Security

/// 本人の鍵（§17・§19.2、ネットワークの持ち主の Nostr の鍵）を Keychain に置く。nmesh は作らない・書き出さない。
///
/// - 秘密鍵（hex）：この端末だけ（kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly）、アクセス制御 biometryCurrentSet。
///   読むたびに Face ID。パスコードでの代わりはない。顔の登録を変えると読めなくなる（「取り込み直す」）。
///   **アプリだけのアクセスグループ**（Info.plist の NMeshAppKeychainGroup = $(AppIdentifierPrefix)$(NMESH_BUNDLE_ID)）。
///   拡張は本人の鍵を読まない（承認と本人の鍵の操作はアプリ、§19.2）ので、共有のグループには置かない。
/// - 公開鍵：Face ID なしで読める別の項目（npub の表示、取り込み直しの判定）。拡張には App Group の
///   signer-owner.json で公開鍵だけを渡す（get_public_key と StartSigner）。
/// - 署名していないビルド（シミュレータの試験）では、グループの権限がないので、既定のグループに置く。
/// 秘密鍵はログにもエラーにも出さない。
enum OwnerKeyStore {
    enum State: Equatable {
        case none
        case ready(npub: String)
        /// 顔の登録が変わった・項目が読めない：取り込み直す（公開鍵は残っている）。
        case needsReimport(npub: String)
    }

    private static let service = StateDirectory.bundleIdentifier + ".owner"
    private static let secretAccount = "owner-secret"
    private static let publicAccount = "owner-public"
    /// 前の版（§16 アプリ v1）の項目：nsec、Face ID なし。最初の起動で新しい項目へ移す。
    private static let legacyService = StateDirectory.bundleIdentifier + ".owner-key"
    private static let legacyAccount = "owner"

    private static var appGroup: String? {
        let g = Bundle.main.object(forInfoDictionaryKey: "NMeshAppKeychainGroup") as? String ?? ""
        return g.isEmpty ? nil : g
    }

    /// 公開の記録（Face ID なし）。domainState は取り込んだときの顔の登録（変わったら取り込み直し）。
    private struct PublicRecord: Codable {
        let pubkey: String
        let domainState: Data?
    }

    private static func query(_ service: String, _ account: String, group: String?) -> [String: Any] {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        if let group { q[kSecAttrAccessGroup as String] = group }
        return q
    }

    /// アプリだけのグループを使えなければ（署名なしのビルド）、既定のグループで同じことをする。
    private static func withGroup(_ group: String?, _ f: (String?) -> OSStatus) -> OSStatus {
        if let group {
            let s = f(group)
            if s != errSecMissingEntitlement { return s }
        }
        return f(nil)
    }

    private static func copyData(_ service: String, _ account: String, group: String?, extra: [String: Any] = [:]) -> (OSStatus, Data?) {
        var out: Data?
        let s = withGroup(group) { g in
            var q = query(service, account, group: g)
            q[kSecReturnData as String] = true
            q[kSecMatchLimit as String] = kSecMatchLimitOne
            extra.forEach { q[$0.key] = $0.value }
            var item: CFTypeRef?
            let s = SecItemCopyMatching(q as CFDictionary, &item)
            out = item as? Data
            return s
        }
        return (s, out)
    }

    private static func publicRecord() -> PublicRecord? {
        let (_, d) = copyData(service, publicAccount, group: appGroup)
        return d.flatMap { try? JSONDecoder().decode(PublicRecord.self, from: $0) }
    }

    /// 今の顔の登録（Face ID が使えなければ nil）。
    static func currentDomainState() -> Data? {
        let ctx = LAContext()
        var err: NSError?
        guard ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err) else { return nil }
        return ctx.evaluatedPolicyDomainState
    }

    /// 秘密鍵の項目が、Face ID なしで「あるか」だけを確かめる（画面は出さない）。
    private static func secretExists() -> Bool {
        let ctx = LAContext()
        ctx.interactionNotAllowed = true
        let (s, _) = copyData(service, secretAccount, group: appGroup, extra: [kSecUseAuthenticationContext as String: ctx])
        // 認証が要る（errSecInteractionNotAllowed）＝ある。顔の登録が変わると項目は消えたことになる（errSecItemNotFound）
        return s == errSecSuccess || s == errSecInteractionNotAllowed
    }

    static func state() -> State {
        guard let rec = publicRecord() else { return .none }
        let npub = Core.npub(hex: rec.pubkey)
        if let saved = rec.domainState, let now = currentDomainState(), saved != now { return .needsReimport(npub: npub) }
        return secretExists() ? .ready(npub: npub) : .needsReimport(npub: npub)
    }

    /// 本人の公開鍵（hex）。取り込んでいなければ nil。
    static var pubkey: String? { publicRecord()?.pubkey }

    /// 取り込む：秘密鍵（hex）を Face ID つきの項目に、公開鍵を別の項目と App Group に置く。前の鍵は消す。
    static func save(secretHex sk: String, pubkey: String) throws {
        var acErr: Unmanaged<CFError>?
        guard let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                                                       .biometryCurrentSet, &acErr) else {
            throw CoreError(detail: "Keychain: access control")
        }
        deleteAll()
        let s = withGroup(appGroup) { g in
            var q = query(service, secretAccount, group: g)
            q[kSecValueData as String] = Data(sk.utf8)
            q[kSecAttrAccessControl as String] = ac
            return SecItemAdd(q as CFDictionary, nil)
        }
        if s != errSecSuccess { throw CoreError(detail: "Keychain \(s)") }
        let rec = try JSONEncoder().encode(PublicRecord(pubkey: pubkey, domainState: currentDomainState()))
        let s2 = withGroup(appGroup) { g in
            var q = query(service, publicAccount, group: g)
            q[kSecValueData as String] = rec
            q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            return SecItemAdd(q as CFDictionary, nil)
        }
        if s2 != errSecSuccess {
            deleteAll()
            throw CoreError(detail: "Keychain \(s2)")
        }
        SignerOwnerFile.write(pubkey: pubkey)
    }

    /// Face ID で秘密鍵（hex）を読み、f にだけ渡す。読めなければエラー（取り消し・顔の登録が変わった）。
    /// 先に Face ID（生体だけ、パスコードの代わりなし）を確かめ、その LAContext で Keychain を読む。項目の
    /// biometryCurrentSet はそのうえでの 2 つ目の門（シミュレータの Keychain はアクセス制御を確かめないので、
    /// 1 つ目の門がないと試験で Face ID を通らない）。画面のスレッドでは呼ばない（Face ID を待つ）。
    static func withSecret<T>(reason: String, _ f: (String) throws -> T) throws -> T {
        let ctx = LAContext()
        ctx.localizedReason = reason
        ctx.localizedFallbackTitle = "" // パスコードでの代わりは出さない
        let done = DispatchSemaphore(value: 0)
        var authErr: Error?
        ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { ok, err in
            if !ok { authErr = err ?? LAError(.authenticationFailed) }
            done.signal()
        }
        done.wait()
        if let e = authErr as? LAError {
            switch e.code {
            case .userCancel, .systemCancel, .appCancel: throw OwnerKeyError(status: errSecUserCanceled)
            case .biometryNotEnrolled, .biometryNotAvailable, .biometryLockout: throw OwnerKeyError(status: errSecAuthFailed, la: e.code)
            default: throw OwnerKeyError(status: errSecAuthFailed)
            }
        } else if authErr != nil {
            throw OwnerKeyError(status: errSecAuthFailed)
        }
        let (s, d) = copyData(service, secretAccount, group: appGroup, extra: [kSecUseAuthenticationContext as String: ctx])
        guard s == errSecSuccess, var data = d, let sk = String(data: data, encoding: .utf8) else {
            throw OwnerKeyError(status: s)
        }
        defer { data.resetBytes(in: 0..<data.count) }
        return try f(sk)
    }

    /// Face ID のあとで消す（取り込み直しのときも、今の顔で確かめる）。
    static func remove(reason: String) async throws {
        let ctx = LAContext()
        ctx.localizedFallbackTitle = ""
        try await ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
        deleteAll()
    }

    private static func deleteAll() {
        for a in [secretAccount, publicAccount] {
            _ = withGroup(appGroup) { SecItemDelete(query(service, a, group: $0) as CFDictionary) }
        }
        SignerOwnerFile.remove()
    }

    /// 前の版の項目（nsec、Face ID なし。共有のグループ）を、Face ID つきの項目へ移して消す（最初の起動で 1 回）。
    static func migrateLegacy(parse: (String) throws -> (sk: String, pubkey: String)) {
        let shared = StateDirectory.keychainGroup
        let (s, d) = copyData(legacyService, legacyAccount, group: shared)
        guard s == errSecSuccess, let d, let nsec = String(data: d, encoding: .utf8) else { return }
        if let k = try? parse(nsec), (try? save(secretHex: k.sk, pubkey: k.pubkey)) != nil {
            _ = withGroup(shared) { SecItemDelete(query(legacyService, legacyAccount, group: $0) as CFDictionary) }
        }
    }
}

/// 本人の鍵を読めなかった理由。
struct OwnerKeyError: LocalizedError {
    let status: OSStatus
    var la: LAError.Code?
    var cancelled: Bool { status == errSecUserCanceled }
    var errorDescription: String? {
        switch status {
        case errSecUserCanceled: return NSLocalizedString("Face ID was cancelled.", comment: "")
        case errSecAuthFailed where la == .biometryNotEnrolled || la == .biometryNotAvailable:
            return NSLocalizedString("Face ID is not set up on this iPhone. The owner key needs Face ID.", comment: "")
        case errSecAuthFailed where la == .biometryLockout:
            return NSLocalizedString("Face ID is locked. Unlock the iPhone with the passcode, then try again.", comment: "")
        case errSecAuthFailed: return NSLocalizedString("Face ID didn't match.", comment: "")
        case errSecItemNotFound: return NSLocalizedString("The owner key can't be used. Face ID changed or the key was removed. Import it again.", comment: "")
        default: return String(format: NSLocalizedString("Couldn't read the owner key (Keychain %d).", comment: ""), Int(status))
        }
    }
}

/// 端末の詳細の「Safari で開く」で保存した組み合わせ（名前・http/https・ポート）。この端末の UserDefaults に置く。
struct WebShortcut: Codable, Hashable, Identifiable {
    var id = UUID()
    var name: String
    var scheme: String
    var port: Int
}

enum ShortcutStore {
    private static func key(_ pubkey: String) -> String { "shortcuts." + pubkey }

    static func load(for pubkey: String) -> [WebShortcut] {
        guard let d = UserDefaults.standard.data(forKey: key(pubkey)) else { return [] }
        return (try? JSONDecoder().decode([WebShortcut].self, from: d)) ?? []
    }

    static func save(_ list: [WebShortcut], for pubkey: String) {
        UserDefaults.standard.set(try? JSONEncoder().encode(list), forKey: key(pubkey))
    }
}
