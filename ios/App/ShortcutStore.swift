import Foundation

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
