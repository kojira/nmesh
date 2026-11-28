import Foundation

/// アプリと拡張が共有する状態ディレクトリ（App Group のコンテナ）。
/// 鍵（keys.json）・config.json・netkeys.json・名簿をここに置く。
enum SharedState {
    static let appGroup = "group.io.github.kojira.nmesh"

    static func directory() -> URL {
        // App Group は有料の開発者アカウントで署名したときだけ使える。
        // 署名なし（シミュレータでのビルド確認）では nil になるので、アプリ自身の場所を使う。
        let base = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup)
            ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        let dir = base.appendingPathComponent("nmesh", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }
}
