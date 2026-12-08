import Foundation
import NmeshCore
import Security

/// 本人の鍵（Nostr の鍵）を Keychain に置く。nmesh は作らない・書き出さない（DESIGN.md §19.8）。
///
/// - アプリと拡張の**共有のアクセスグループ**（Info.plist の NMeshKeychainGroup = $(AppIdentifierPrefix)$(NMESH_BUNDLE_ID).shared）。
///   拡張は、決まりが「自動で署名」の頼む側に、承認なしで本人の鍵を使う（Amber と同じ）。
/// - kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly：この端末だけ（バックアップ・iCloud に出ない）。同期しない。
///   生体認証の門はない：ロックを解いた iPhone を持つ人は持ち主（端末の守りは OS の仕事）。
/// - 署名していないビルド（シミュレータの試験）では、グループの権限がないので、既定のグループに置く。
/// 秘密鍵はログにもエラーにも出さない。
enum OwnerKeyStore {
    enum State: Equatable {
        case none
        case ready(npub: String)
    }

    /// 項目の service（アプリと拡張で同じ。bundle ID は使わない：拡張は ID がちがう）。
    private static let service = "nmesh.owner-key"
    private static let account = "owner"

    private struct Record: Codable {
        let sk: String
        let pubkey: String
    }

    private static func query(_ service: String, _ account: String, group: String?) -> [String: Any] {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
        ]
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

    private static func copyData(_ service: String, _ account: String, group: String?) -> (OSStatus, Data?) {
        var out: Data?
        let s = withGroup(group) { g in
            var q = query(service, account, group: g)
            q[kSecReturnData as String] = true
            q[kSecMatchLimit as String] = kSecMatchLimitOne
            var item: CFTypeRef?
            let s = SecItemCopyMatching(q as CFDictionary, &item)
            out = item as? Data
            return s
        }
        return (s, out)
    }

    private static func record() -> Record? {
        let (_, d) = copyData(service, account, group: StateDirectory.keychainGroup)
        return d.flatMap { try? JSONDecoder().decode(Record.self, from: $0) }
    }

    static func state() -> State {
        if let r = record() { return .ready(npub: NmeshNpub(r.pubkey)) }
        return .none
    }

    /// 本人の公開鍵（hex）。取り込んでいなければ nil。
    static var pubkey: String? { record()?.pubkey }

    /// 本人の秘密鍵（hex）。アプリ（毎回確認の承認のあと）と拡張（自動で署名）が、その操作の間だけ使う。
    static func secret() throws -> String {
        let (s, d) = copyData(service, account, group: StateDirectory.keychainGroup)
        guard s == errSecSuccess, let d, let r = try? JSONDecoder().decode(Record.self, from: d) else {
            throw OwnerKeyError(status: s == errSecSuccess ? errSecDecode : s)
        }
        return r.sk
    }

    /// 取り込む：秘密鍵（hex）と公開鍵を共有のグループの 1 つの項目に置き、公開鍵を App Group に書く。前の鍵は消す。
    static func save(secretHex sk: String, pubkey: String) throws {
        deleteAll()
        let data = try JSONEncoder().encode(Record(sk: sk, pubkey: pubkey))
        let s = withGroup(StateDirectory.keychainGroup) { g in
            var q = query(service, account, group: g)
            q[kSecValueData as String] = data
            q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            return SecItemAdd(q as CFDictionary, nil)
        }
        if s != errSecSuccess { throw OwnerKeyError(status: s) }
        SignerOwnerFile.write(pubkey: pubkey)
    }

    /// 消す（画面で確かめてから）。
    static func remove() { deleteAll() }

    private static func deleteAll() {
        _ = withGroup(StateDirectory.keychainGroup) { SecItemDelete(query(service, account, group: $0) as CFDictionary) }
        SignerOwnerFile.remove()
    }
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
