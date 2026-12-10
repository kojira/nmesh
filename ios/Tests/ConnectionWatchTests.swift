import XCTest

/// ConnectionWatch：切れた・つながったの通知を、いつ・何回出すか。
final class ConnectionWatchTests: XCTestCase {
    private var watch = ConnectionWatch()
    private var now = Date(timeIntervalSince1970: 1_800_000_000)

    private func mac(_ up: Bool) -> ConnectionWatch.Peer { .init(id: "pk-mac", name: "mac", connected: up) }
    private func pc(_ up: Bool) -> ConnectionWatch.Peer { .init(id: "pk-pc", name: "pc", connected: up) }

    private func step(_ peers: [ConnectionWatch.Peer], after seconds: TimeInterval = 15, online: Bool = true,
                      disconnected: Bool = true, connected: Bool = false) -> ConnectionWatch.Output {
        now += seconds
        return watch.update(peers, now: now, online: online, notifyDisconnected: disconnected, notifyConnected: connected)
    }

    /// 時間を進めながら同じ状態を渡し続け、出た通知を全部集める。
    private func run(_ peers: [ConnectionWatch.Peer], for seconds: TimeInterval, online: Bool = true,
                     disconnected: Bool = true, connected: Bool = false) -> [ConnectionWatch.Notice] {
        var posts: [ConnectionWatch.Notice] = []
        var t: TimeInterval = 0
        while t < seconds {
            posts += step(peers, online: online, disconnected: disconnected, connected: connected).post
            t += 15
        }
        return posts
    }

    func testLostLongerThanThresholdNotifiesOnceThenReconnectReplaces() {
        XCTAssertTrue(step([mac(true)]).isEmpty)
        XCTAssertEqual(run([mac(false)], for: 170), []) // 3 分まではなにも出さない
        let down = run([mac(false)], for: 600)
        XCTAssertEqual(down.count, 1) // 1 回の切断に 1 回
        XCTAssertEqual(down.first?.kind, .disconnected)
        XCTAssertEqual(down.first?.names, ["mac"])
        let back = step([mac(true)])
        XCTAssertEqual(back.post.count, 1)
        XCTAssertEqual(back.post.first?.kind, .reconnected) // 「つながったら通知」がオフでも、切れたの続きとして出す
        XCTAssertEqual(back.post.first?.identifier, down.first?.identifier) // 同じ identifier で置き換える
        XCTAssertTrue(step([mac(true)]).isEmpty)
    }

    func testFlappingUnderThresholdNotifiesNothing() {
        _ = step([mac(true)])
        for _ in 0..<10 {
            XCTAssertEqual(run([mac(false)], for: 150), [])
            XCTAssertEqual(run([mac(true)], for: 30, connected: true), [])
        }
    }

    func testNoNetworkDoesNotCount() {
        _ = step([mac(true)])
        XCTAssertEqual(run([mac(false)], for: 900, online: false), [])
        XCTAssertEqual(run([mac(false)], for: 150), []) // 戻ってから数え直す
        XCTAssertEqual(run([mac(false)], for: 60).map(\.kind), [.disconnected])
    }

    func testDisconnectedOffNotifiesNothing() {
        _ = step([mac(true)])
        XCTAssertEqual(run([mac(false)], for: 600, disconnected: false), [])
        XCTAssertTrue(step([mac(true)], disconnected: false).isEmpty) // 切れたを出していないので、戻ったも出さない
    }

    func testConnectedOnNotifiesAfterLongOutageAndAtFirstConnect() {
        _ = step([mac(false)]) // 最初からつながっていない：切れたとは言わない
        XCTAssertEqual(run([mac(false)], for: 600, disconnected: false, connected: true), [])
        XCTAssertEqual(step([mac(true)], disconnected: false, connected: true).post.map(\.kind), [.reconnected])
        // 3 分以内に戻ったときは出さない
        XCTAssertEqual(run([mac(false)], for: 120, disconnected: false, connected: true), [])
        XCTAssertTrue(step([mac(true)], disconnected: false, connected: true).isEmpty)
    }

    func testCoalescesPeersInOneNotice() {
        _ = step([mac(true), pc(true)])
        let down = run([mac(false), pc(false)], for: 600)
        XCTAssertEqual(down.count, 1)
        XCTAssertEqual(Set(down[0].names), ["mac", "pc"])
        let back = step([mac(true), pc(true)])
        XCTAssertEqual(back.post.count, 1)
        XCTAssertEqual(back.post[0].identifier, down[0].identifier)
    }

    func testPartialReturnFromCoalescedNoticeKeepsTheOther() {
        _ = step([mac(true), pc(true)])
        let down = run([mac(false), pc(false)], for: 600)
        let back = step([mac(true), pc(false)])
        XCTAssertEqual(back.post.map(\.names), [["mac"]])
        XCTAssertNotEqual(back.post[0].identifier, down[0].identifier) // pc の分の通知は残す
        XCTAssertEqual(back.remove, [])
        let rest = step([mac(true), pc(true)])
        XCTAssertEqual(rest.post.map(\.names), [["pc"]])
        XCTAssertEqual(rest.post[0].identifier, down[0].identifier) // 全員戻ったので、まとめた切れたの通知を置き換える
        XCTAssertEqual(rest.remove, [])
    }

    func testRateLimitDelaysSecondDisconnect() {
        let t0 = now
        func at(_ dt: TimeInterval, _ peers: [ConnectionWatch.Peer]) -> [ConnectionWatch.Notice] {
            watch.update(peers, now: t0 + dt, online: true, notifyDisconnected: true, notifyConnected: false).post
        }
        _ = at(0, [mac(true), pc(true)])
        _ = at(1, [mac(false), pc(true)])
        _ = at(30, [mac(false), pc(false)])
        XCTAssertEqual(at(181, [mac(false), pc(false)]).map(\.names), [["mac"]])
        XCTAssertEqual(at(210, [mac(false), pc(false)]), []) // pc も 3 分たったが、前の通知から 60 秒たっていない
        XCTAssertEqual(at(241, [mac(false), pc(false)]).map(\.names), [["pc"]])
        XCTAssertEqual(at(400, [mac(false), pc(false)]), [])
    }

    func testRemovedPeerIsForgotten() {
        _ = step([mac(true)])
        let down = run([mac(false)], for: 600)
        XCTAssertEqual(down.count, 1)
        let gone = step([])
        XCTAssertEqual(gone.remove, [down[0].identifier])
        XCTAssertTrue(step([mac(true)]).isEmpty)
    }

    /// ネットワークごとに見るとき（§21.7）：同じ相手でも、通知の id はネットワークで分かれる。
    func testScopeSeparatesIdentifiersPerNetwork() {
        var home = ConnectionWatch()
        home.scope = "aaaa"
        var work = ConnectionWatch()
        work.scope = "bbbb"
        var t = now
        var ids: [String] = []
        for w in [0, 1] {
            var watch = w == 0 ? home : work
            t = now
            _ = watch.update([mac(true)], now: t, online: true, notifyDisconnected: true, notifyConnected: false)
            for _ in 0..<20 {
                t += 15
                ids += watch.update([mac(false)], now: t, online: true, notifyDisconnected: true, notifyConnected: false).post.map(\.identifier)
            }
        }
        XCTAssertEqual(ids, ["nmesh.conn.aaaa:pk-mac", "nmesh.conn.bbbb:pk-mac"])
        XCTAssertEqual(ConnectionWatch.identifier(for: ["b", "a"]), "nmesh.conn.a,b") // 分けないときは今までどおり
    }
}
