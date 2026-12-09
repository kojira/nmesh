import XCTest

/// ReachSelection：名簿の reach（§20）と画面の選択の行き来。
final class ReachSelectionTests: XCTestCase {
    func testMissingOrEmptyMeansAll() {
        XCTAssertTrue(ReachSelection(reach: nil).all)
        XCTAssertTrue(ReachSelection(reach: []).all)
        XCTAssertEqual(ReachSelection(reach: nil).coreValue(candidates: ["mac", "phone"]), "")
    }

    func testSelectedDevicesInRosterOrder() {
        var s = ReachSelection(reach: ["Phone"])
        XCTAssertFalse(s.all)
        XCTAssertTrue(s.contains("phone"))
        s.toggle("mac")
        XCTAssertEqual(s.coreValue(candidates: ["mac", "server", "phone"]), "mac,phone")
        s.toggle("phone")
        XCTAssertEqual(s.coreValue(candidates: ["mac", "server", "phone"]), "mac")
    }

    func testNothingSelectedIsInvalid() {
        var s = ReachSelection(reach: nil)
        XCTAssertTrue(s.isValid)
        s.all = false
        XCTAssertFalse(s.isValid)
        s.toggle("mac")
        XCTAssertTrue(s.isValid)
        s.all = true
        XCTAssertEqual(s.coreValue(candidates: ["mac"]), "")
    }
}
