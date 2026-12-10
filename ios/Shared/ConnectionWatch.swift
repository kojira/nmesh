import Foundation

/// 相手ごとの「つながっている／切れた」を見て、出す通知を決める（拡張が core の Status を 15 秒ごとに渡す）。
/// 通知を出すこと自体はしない（ConnectionNotifier）。純粋な状態なので単体テストする（ConnectionWatchTests）。
///
/// - 切れた：つながっていた相手が threshold（3 分）より長くつながらないとき、1 回の切断に 1 回。
///   WireGuard は 2 分ごとに鍵を替え、ネットワークが変わると少し切れるので、それより短い切断は数えない。
/// - この iPhone がネットワークにつながっていない間は数えない（戻ってから threshold を数え直す）。
/// - つながった：切れたの通知を出した相手が戻ったとき（同じ identifier で置き換える）、
///   または「つながったら通知」がオンで、切れていた（threshold より長く、か最初から）相手がつながったとき。
/// - 同じ回にまとめて出す（相手が何台でも、種類ごとに 1 つ）。切れたの通知は minInterval より詰めて出さない。
struct ConnectionWatch {
    struct Peer: Equatable {
        let id: String // 公開鍵
        let name: String
        let connected: Bool
    }

    struct Notice: Equatable {
        enum Kind: Equatable { case disconnected, reconnected }
        let kind: Kind
        let names: [String]
        let identifier: String
    }

    struct Output: Equatable {
        var post: [Notice] = []
        /// 消す、前に出した通知（まとめた切れたの通知で、全員が戻ったもの）。
        var remove: [String] = []
        var isEmpty: Bool { post.isEmpty && remove.isEmpty }
    }

    private enum State: Equatable {
        case up
        case lost(since: Date) // つながらないが、まだ threshold 以内
        case down
    }

    /// ネットワーク ID（通知の id をネットワークごとに分ける、§21.7）。空なら分けない。
    var scope = ""
    var threshold: TimeInterval = 180
    var minInterval: TimeInterval = 60

    private var states: [String: State] = [:]
    /// 切れたの通知を出して、まだ戻っていない相手 → その通知の identifier。
    private var downNotice: [String: String] = [:]
    private var lastDownPost: Date?

    static func identifier(for ids: [String], scope: String = "") -> String {
        "nmesh.conn." + (scope.isEmpty ? "" : scope + ":") + ids.sorted().joined(separator: ",")
    }

    mutating func update(_ peers: [Peer], now: Date, online: Bool, notifyDisconnected: Bool, notifyConnected: Bool) -> Output {
        var out = Output()
        var wentDown: [Peer] = []
        var cameBack: [Peer] = []
        var noticeOfCameBack: [String: String] = [:]
        let canPostDown = lastDownPost.map { now.timeIntervalSince($0) >= minInterval } ?? true

        for p in peers {
            let prev = states[p.id]
            if p.connected {
                if prev == .down {
                    if let id = downNotice.removeValue(forKey: p.id) {
                        noticeOfCameBack[p.id] = id
                        cameBack.append(p)
                    } else if notifyConnected {
                        cameBack.append(p)
                    }
                }
                states[p.id] = .up
                continue
            }
            switch prev {
            case nil:
                states[p.id] = .down // 最初からつながっていない：切れたとは言わない
            case .up:
                states[p.id] = .lost(since: now)
            case .lost(let since):
                if !online {
                    states[p.id] = .lost(since: now) // ネットワークがない間は数えない
                } else if now.timeIntervalSince(since) >= threshold {
                    if !notifyDisconnected {
                        states[p.id] = .down
                    } else if canPostDown {
                        states[p.id] = .down
                        wentDown.append(p)
                    } // 詰めすぎ：次の回に出す
                }
            case .down:
                break
            }
        }
        // 名簿から消えた相手は忘れる
        let present = Set(peers.map(\.id))
        states = states.filter { present.contains($0.key) }
        for (peer, id) in downNotice where !present.contains(peer) {
            downNotice[peer] = nil
            if !downNotice.values.contains(id) { out.remove.append(id) }
        }

        if !wentDown.isEmpty {
            let id = Self.identifier(for: wentDown.map(\.id), scope: scope)
            for p in wentDown { downNotice[p.id] = id }
            out.post.append(Notice(kind: .disconnected, names: wentDown.map(\.name), identifier: id))
            lastDownPost = now
        }
        if !cameBack.isEmpty {
            // 戻った相手がみな同じ切れたの通知に入っていて、その通知の相手が全員戻ったなら、同じ identifier で置き換える
            var id = Self.identifier(for: cameBack.map(\.id), scope: scope)
            let olds = Set(noticeOfCameBack.values)
            if olds.count == 1, noticeOfCameBack.count == cameBack.count, let old = olds.first, !downNotice.values.contains(old) {
                id = old
            }
            for old in Set(noticeOfCameBack.values) where old != id && !downNotice.values.contains(old) {
                out.remove.append(old)
            }
            out.post.append(Notice(kind: .reconnected, names: cameBack.map(\.name), identifier: id))
        }
        out.remove.sort()
        return out
    }
}
