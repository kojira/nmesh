import Foundation
import NmeshCore
import Security

/// 本人の鍵（Nostr の鍵、いくつでも）を Keychain に置く。nmesh は作らない・書き出さない（DESIGN.md §19）。
///
/// - アプリと拡張の**共有のアクセスグループ**（Info.plist の NMeshKeychainGroup = $(AppIdentifierPrefix)$(NMESH_BUNDLE_ID).shared）。
///   拡張は、決まりが「自動で署名」の頼む側に、承認なしで本人の鍵を使う。
/// - kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly：この端末だけ（バックアップ・iCloud に出ない）。同期しない。
///   生体認証の門はない：ロックを解いた iPhone を持つ人は持ち主（端末の守りは OS の仕事）。
/// - 署名していないビルド（シミュレータの試験）では、グループの権限がないので、既定のグループに置く。
/// 秘密鍵はログにもエラーにも出さない。
enum OwnerKeyStore {
    /// 取り込んだ本人の鍵（秘密鍵は持たない）。label は、この iPhone の中だけの名前（なければ短い npub を見せる）。
    struct Key: Identifiable, Equatable, Hashable {
        let pubkey: String
        let label: String?
        let added: Date
        var id: String { pubkey }
        var npub: String { NmeshNpub(pubkey) }
    }

    /// 項目の service（アプリと拡張で同じ。bundle ID は使わない：拡張は ID がちがう）。
    /// 本人の鍵ごとに 1 つの項目、account は本人の公開鍵（hex）、kSecAttrLabel はこの iPhone の中だけの名前。
    private static let service = "nmesh.owner-key"
    /// 前の版（本人の鍵は 1 つ）の項目の account。見つけたら、本人の公開鍵の項目へ移す（migrateLegacy）。
    private static let legacyAccount = "owner"

    private struct Record: Codable {
        let sk: String
        let pubkey: String
    }

    private static func query(_ account: String?, group: String?) -> [String: Any] {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
        ]
        if let account { q[kSecAttrAccount as String] = account }
        if let group { q[kSecAttrAccessGroup as String] = group }
        return q
    }

    /// グループを使えなければ（署名なしのビルド）、既定のグループで同じことをする。
    private static func withGroup(_ group: String?, _ f: (String?) -> OSStatus) -> OSStatus {
        if let group {
            let s = f(group)
            if s != errSecMissingEntitlement { return s }
        }
        return f(nil)
    }

    private static func copyData(_ account: String) -> (OSStatus, Data?) {
        var out: Data?
        let s = withGroup(StateDirectory.keychainGroup) { g in
            var q = query(account, group: g)
            q[kSecReturnData as String] = true
            q[kSecMatchLimit as String] = kSecMatchLimitOne
            var item: CFTypeRef?
            let s = SecItemCopyMatching(q as CFDictionary, &item)
            out = item as? Data
            return s
        }
        return (s, out)
    }

    /// 取り込んだ本人の鍵（取り込んだ順）。秘密鍵は読まない（項目の属性だけ）。
    static func keys() -> [Key] {
        migrateLegacy()
        var items: [[String: Any]] = []
        _ = withGroup(StateDirectory.keychainGroup) { g in
            var q = query(nil, group: g)
            q[kSecReturnAttributes as String] = true
            q[kSecMatchLimit as String] = kSecMatchLimitAll
            var out: CFTypeRef?
            let s = SecItemCopyMatching(q as CFDictionary, &out)
            items = out as? [[String: Any]] ?? []
            return s
        }
        return items.compactMap { a -> Key? in
            guard let acct = a[kSecAttrAccount as String] as? String, acct.count == 64 else { return nil }
            let label = (a[kSecAttrLabel as String] as? String).flatMap { $0.isEmpty ? nil : $0 }
            return Key(pubkey: acct, label: label, added: a[kSecAttrCreationDate as String] as? Date ?? .distantPast)
        }
        .sorted { ($0.added, $0.pubkey) < ($1.added, $1.pubkey) }
    }

    /// 本人の公開鍵 pubkey（hex）の秘密鍵（hex）。アプリ（毎回確認の承認のあと）と拡張（自動で署名）が、その操作の間だけ使う。
    static func secret(for pubkey: String) throws -> String {
        let (s, d) = copyData(pubkey)
        guard s == errSecSuccess, let d, let r = try? JSONDecoder().decode(Record.self, from: d), r.pubkey == pubkey else {
            throw OwnerKeyError(status: s == errSecSuccess ? errSecDecode : s)
        }
        return r.sk
    }

    /// 取り込む：秘密鍵（hex）と公開鍵を、共有のグループの、その公開鍵の項目に置く。ほかの鍵はそのまま。
    /// 同じ鍵をもう取り込んでいれば、名前は残して置き直す。
    static func save(secretHex sk: String, pubkey: String, label: String? = nil) throws {
        let old = keys().first { $0.pubkey == pubkey }
        _ = withGroup(StateDirectory.keychainGroup) { SecItemDelete(query(pubkey, group: $0) as CFDictionary) }
        let s = add(sk: sk, pubkey: pubkey, label: label ?? old?.label)
        if s != errSecSuccess { throw OwnerKeyError(status: s) }
    }

    private static func add(sk: String, pubkey: String, label: String?) -> OSStatus {
        guard let data = try? JSONEncoder().encode(Record(sk: sk, pubkey: pubkey)) else { return errSecParam }
        return withGroup(StateDirectory.keychainGroup) { g in
            var q = query(pubkey, group: g)
            q[kSecValueData as String] = data
            q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            if let label, !label.isEmpty { q[kSecAttrLabel as String] = label }
            return SecItemAdd(q as CFDictionary, nil)
        }
    }

    /// この iPhone の中だけの名前を変える（空なら名前なし＝短い npub を見せる）。
    static func rename(pubkey: String, label: String) throws {
        let s = withGroup(StateDirectory.keychainGroup) { g in
            SecItemUpdate(query(pubkey, group: g) as CFDictionary, [kSecAttrLabel as String: label] as CFDictionary)
        }
        if s != errSecSuccess { throw OwnerKeyError(status: s) }
    }

    /// 消す（画面で確かめてから）。その鍵に結ばれた頼む側は、呼ぶ側が消す（Core.signerRemoveOwner）。
    static func remove(pubkey: String) {
        _ = withGroup(StateDirectory.keychainGroup) { SecItemDelete(query(pubkey, group: $0) as CFDictionary) }
    }

    /// 前の版の項目（account "owner"、本人の鍵は 1 つ）を、本人の公開鍵の項目へ移す。signer.json の前の版の署名役の鍵と
    /// 頼む側も、その鍵に結ぶ（bunker の公開鍵と、許したアプリと決まりはそのまま）。アプリと拡張のどちらが先でもよい
    /// （どの段も、もう一度やっても同じ）。
    static func migrateLegacy() {
        let (s, d) = copyData(legacyAccount)
        guard s == errSecSuccess, let d, let r = try? JSONDecoder().decode(Record.self, from: d) else { return }
        let added = add(sk: r.sk, pubkey: r.pubkey, label: nil)
        guard added == errSecSuccess || added == errSecDuplicateItem else { return }
        var err: NSError?
        NmeshSignerAdoptLegacy(StateDirectory.path, r.pubkey, &err)
        if err != nil { return } // 次にもう一度（前の版の項目は残す）
        _ = withGroup(StateDirectory.keychainGroup) { SecItemDelete(query(legacyAccount, group: $0) as CFDictionary) }
    }

    #if DEBUG
    /// 試験用（sim-local-signer-test.sh）：本人の鍵の項目を全部消す（シミュレータの Keychain は、アプリを消しても残る）。
    static func removeAllForTest() {
        _ = withGroup(StateDirectory.keychainGroup) { SecItemDelete(query(nil, group: $0) as CFDictionary) }
    }

    /// 試験用（sim-local-signer-test.sh）：前の版の形の項目を置く（使い捨ての鍵）。
    static func saveLegacyForTest(secretHex sk: String, pubkey: String) {
        guard let data = try? JSONEncoder().encode(Record(sk: sk, pubkey: pubkey)) else { return }
        _ = withGroup(StateDirectory.keychainGroup) { g in
            var q = query(legacyAccount, group: g)
            SecItemDelete(q as CFDictionary)
            q[kSecValueData as String] = data
            q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            return SecItemAdd(q as CFDictionary, nil)
        }
    }
    #endif
}

/// 本人の鍵を読めなかった理由。
struct OwnerKeyError: LocalizedError {
    let status: OSStatus
    var errorDescription: String? {
        switch status {
        case errSecItemNotFound: return NSLocalizedString("The owner key isn't imported. Import it again.", comment: "")
        case errSecInteractionNotAllowed: return NSLocalizedString("Unlock the iPhone once after it starts, then try again.", comment: "")
        default: return String(format: NSLocalizedString("Couldn't read the owner key (Keychain %d).", comment: ""), Int(status))
        }
    }
}
