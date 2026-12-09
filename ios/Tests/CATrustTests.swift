import Security
import XCTest

/// CATrust：信頼の設定に照らす（入れていない CA は通らない）と、URLSession のエラーの分け方。
final class CATrustTests: XCTestCase {
    /// テストのためにその場で作った自己署名の CA（nmesh test CA (home.mesh)、Name Constraints つき）。秘密鍵は捨てた。どこにも信頼されていない。
    private let untrustedCA = Data(base64Encoded: """
    MIIB9DCCAZqgAwIBAgIULRKfwbc+LVmNy2qBoHl8f7v82QgwCgYIKoZIzj0EAwIwSDEOMAwGA1UE
    CgwFbm1lc2gxEjAQBgNVBAsMCWhvbWUubWVzaDEiMCAGA1UEAwwZbm1lc2ggdGVzdCBDQSAoaG9t
    ZS5tZXNoKTAeFw0yNjEyMDkwMDMxNTVaFw0zNjEyMDYwMDMxNTVaMEgxDjAMBgNVBAoMBW5tZXNo
    MRIwEAYDVQQLDAlob21lLm1lc2gxIjAgBgNVBAMMGW5tZXNoIHRlc3QgQ0EgKGhvbWUubWVzaCkw
    WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATIdjDvUaTqnWs6lFkYGQ+B+m6yQ+7a9kg5zd2ua8SL
    vh/rU8eHQoMGJgAfEdGjsqbamBdFAjfzM+uQos+xcDGeo2IwYDAdBgNVHQ4EFgQUYyM3Zc4goTn0
    h+rCA4uejpukELcwEgYDVR0TAQH/BAgwBgEB/wIBADAOBgNVHQ8BAf8EBAMCAQYwGwYDVR0eAQH/
    BBEwD6ANMAuCCWhvbWUubWVzaDAKBggqhkjOPQQDAgNIADBFAiA56HCscjX+v9kMKwRFfII7gbZa
    UZjiLIxakoU47O+V5wIhAJgD9wclH/lQLCZXTqgVnmlsGd6z6YkI871aiRefrAkA
    """, options: .ignoreUnknownCharacters)!

    func testUntrustedCAIsNotTrusted() {
        XCTAssertEqual(CATrust.evaluate(der: untrustedCA), .notTrusted)
    }

    func testGarbageIsInvalid() {
        XCTAssertEqual(CATrust.evaluate(der: Data([1, 2, 3])), .invalid)
    }

    func testClassify() {
        XCTAssertEqual(CATrust.classify(nil), .ok)
        XCTAssertEqual(CATrust.classify(URLError(.serverCertificateUntrusted)), .certificate)
        XCTAssertEqual(CATrust.classify(URLError(.serverCertificateHasUnknownRoot)), .certificate)
        XCTAssertEqual(CATrust.classify(URLError(.secureConnectionFailed)), .certificate)
        XCTAssertEqual(CATrust.classify(URLError(.timedOut)), .unreachable)
        XCTAssertEqual(CATrust.classify(URLError(.cannotFindHost)), .unreachable)
        XCTAssertEqual(CATrust.classify(NSError(domain: "x", code: 1)), .unreachable)
    }

    /// 待っている人のいない 127.0.0.1 のポートへの wss:// は、信頼ではなく「つながらない」。
    func testProbeWebSocketClosedPortIsUnreachable() async {
        let r = await CATrust.probeWebSocket(URL(string: "wss://127.0.0.1:9/")!)
        XCTAssertEqual(r, .unreachable)
    }
}
