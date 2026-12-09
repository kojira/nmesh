import Foundation

/// 端末が話してよい相手（名簿の reach、DESIGN §20）の選び方。「すべて」か、選んだ端末だけ。
/// core へは、名前をカンマで区切った文字列で渡す（空なら全員）。
struct ReachSelection: Equatable {
    var all: Bool
    var selected: Set<String>

    init(reach: [String]?) {
        let r = reach ?? []
        all = r.isEmpty
        selected = Set(r.map { $0.lowercased() })
    }

    func contains(_ name: String) -> Bool { selected.contains(name.lowercased()) }

    mutating func toggle(_ name: String) {
        let n = name.lowercased()
        if selected.contains(n) { selected.remove(n) } else { selected.insert(n) }
    }

    /// 「すべて」でなく、1つも選んでいなければ保存できない（core では空は全員になるため）。
    var isValid: Bool { all || !selected.isEmpty }

    /// core に渡す値。candidates（名簿の端末の名前）の順で、選んだものだけ。
    func coreValue(candidates: [String]) -> String {
        all ? "" : candidates.filter { contains($0) }.joined(separator: ",")
    }
}
