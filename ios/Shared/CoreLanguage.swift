import Foundation
import NmeshCore

/// Go の core の文言（エラー、状態のぶつかり・止まった理由、ログ）の言語。アプリの言語（日本語か英語）に合わせる。
/// 画面の文字は Localizable.xcstrings。相手の状態は core の state_code から Swift で訳す（Components.swift）。
enum CoreLanguage {
    /// "ja" か "en"（この bundle が選んだ言語。設定 → nmesh → 言語 にも従う）。
    static var current: String {
        (Bundle.main.preferredLocalizations.first ?? "en").hasPrefix("ja") ? "ja" : "en"
    }

    static func apply() { NmeshSetLang(current) }
}
