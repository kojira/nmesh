import XCTest

/// App Group の承認の待ち（SignerRequestStore）と、拡張の待ち（SignerResponseWaiter）の時間切れ。
final class SignerRequestStoreTests: XCTestCase {
    private var dir: URL!
    private var clock = Date(timeIntervalSince1970: 1_800_000_000)

    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("signer-store-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: dir)
    }

    private func store() -> SignerRequestStore { SignerRequestStore(directory: dir, now: { [unowned self] in self.clock }) }

    private let id1 = String(repeating: "a", count: 32)
    private let id2 = String(repeating: "b", count: 32)

    func testPutPendingRespondTake() throws {
        let s = store()
        try s.put(id: id1, requestJSON: #"{"method":"sign_event"}"#)
        clock += 1
        try s.put(id: id2, requestJSON: #"{"method":"connect"}"#)
        XCTAssertEqual(s.pending().map(\.id), [id1, id2]) // 古い順
        XCTAssertNil(s.takeResponse(id: id1))

        try s.respond(id: id1, approved: true, result: #"{"sig":"x"}"#)
        XCTAssertEqual(s.pending().map(\.id), [id2], "答えたものは一覧に出さない")
        XCTAssertThrowsError(try s.respond(id: id1, approved: false, result: nil)) { XCTAssertEqual($0 as? SignerStoreError, .notPending) }

        let r = s.takeResponse(id: id1)
        XCTAssertEqual(r, SignerResponseRecord(id: id1, approved: true, result: #"{"sig":"x"}"#))
        XCTAssertNil(s.takeResponse(id: id1), "読んだら消える")
        XCTAssertFalse(FileManager.default.fileExists(atPath: s.pendingDir.appendingPathComponent(id1 + ".json").path))
    }

    func testFilesAreOwnerOnly() throws {
        let s = store()
        try s.put(id: id1, requestJSON: "{}")
        let attrs = try FileManager.default.attributesOfItem(atPath: s.pendingDir.appendingPathComponent(id1 + ".json").path)
        XCTAssertEqual((attrs[.posixPermissions] as? NSNumber)?.intValue, 0o600)
    }

    func testExpiredRequestCannotBeAnswered() throws {
        let s = store()
        try s.put(id: id1, requestJSON: "{}", ttl: 120)
        clock += 119
        XCTAssertEqual(s.pending().count, 1)
        clock += 1
        XCTAssertThrowsError(try s.respond(id: id1, approved: true, result: "r")) { XCTAssertEqual($0 as? SignerStoreError, .notPending) }
        XCTAssertEqual(s.pending().count, 0, "期限の切れたものは消える")
        XCTAssertNil(s.takeResponse(id: id1))
    }

    func testRejectsIDsThatAreNotHex() {
        let s = store()
        XCTAssertThrowsError(try s.put(id: "../x", requestJSON: "{}")) { XCTAssertEqual($0 as? SignerStoreError, .badID) }
        XCTAssertThrowsError(try s.respond(id: "", approved: true, result: nil))
        XCTAssertFalse(SignerRequestStore.validID(String(repeating: "a", count: 65)))
    }

    func testWaiterReturnsResponse() throws {
        let s = SignerRequestStore(directory: dir)
        let w = SignerResponseWaiter(store: s, poll: 0.05)
        try s.put(id: id1, requestJSON: "{}")
        let got = expectation(description: "answer")
        w.wait(id: id1, timeout: 5) { r in
            XCTAssertEqual(r?.approved, false)
            got.fulfill()
        }
        try s.respond(id: id1, approved: false, result: nil)
        w.wake()
        wait(for: [got], timeout: 3)
        XCTAssertTrue(s.pending().isEmpty)
    }

    func testWaiterTimesOutAndCancels() throws {
        let s = SignerRequestStore(directory: dir)
        let w = SignerResponseWaiter(store: s, poll: 0.05)
        try s.put(id: id1, requestJSON: "{}")
        let start = Date()
        let got = expectation(description: "timeout")
        w.wait(id: id1, timeout: 0.3) { r in
            XCTAssertNil(r)
            XCTAssertGreaterThanOrEqual(Date().timeIntervalSince(start), 0.29)
            got.fulfill()
        }
        wait(for: [got], timeout: 3)
        XCTAssertTrue(s.pending().isEmpty, "時間切れで待ちは消える")
        XCTAssertThrowsError(try s.respond(id: id1, approved: true, result: "late"))
        XCTAssertEqual(w.waitingCount, 0)
    }

    func testDefaultTimeoutMatchesCore() {
        XCTAssertEqual(SignerRequestStore.defaultTTL, 120)
    }
}
