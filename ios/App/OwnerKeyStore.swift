import Foundation
import Security

/// 本人の鍵（§17、ネットワークの持ち主の nsec）を Keychain に置く。
/// - この端末だけ（kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly。バックアップや別の端末へは移らない）。
/// - 共有のアクセスグループ（Info.plist の NMeshKeychainGroup = $(AppIdentifierPrefix)io.github.kojira.nmesh.shared）に入れ、
///   あとで拡張（NIP-46 の署名役など）からも読めるようにする。
///   署名していないビルド（シミュレータでの確認）では、そのグループの権限がないので、アプリだけのグループに置く。
/// nsec はログにもエラーにも出さない。
enum OwnerKeyStore {
    private static let service = "io.github.kojira.nmesh.owner-key"
    private static let account = "owner"

    static var accessGroup: String? {
        let g = Bundle.main.object(forInfoDictionaryKey: "NMeshKeychainGroup") as? String
        return g?.isEmpty == false ? g : nil
    }

    private static func query(group: String?) -> [String: Any] {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        if let group { q[kSecAttrAccessGroup as String] = group }
        return q
    }

    /// 共有のグループを使えなければ（権限なし）、アプリだけのグループで同じことをする。
    private static func withGroup(_ f: (String?) -> OSStatus) -> OSStatus {
        if let g = accessGroup {
            let s = f(g)
            if s != errSecMissingEntitlement { return s }
        }
        return f(nil)
    }

    static func load() -> String? {
        var out: String?
        _ = withGroup { group in
            var q = query(group: group)
            q[kSecReturnData as String] = true
            q[kSecMatchLimit as String] = kSecMatchLimitOne
            var item: CFTypeRef?
            let s = SecItemCopyMatching(q as CFDictionary, &item)
            if s == errSecSuccess, let d = item as? Data { out = String(data: d, encoding: .utf8) }
            return s
        }
        return out
    }

    static func save(_ nsec: String) throws {
        let s = withGroup { group in
            SecItemDelete(query(group: group) as CFDictionary)
            var q = query(group: group)
            q[kSecValueData as String] = Data(nsec.utf8)
            q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            return SecItemAdd(q as CFDictionary, nil)
        }
        if s != errSecSuccess { throw CoreError(detail: "Keychain \(s)") }
    }

    static func delete() {
        _ = withGroup { SecItemDelete(query(group: $0) as CFDictionary) }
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
