import Foundation
import Security

/// この iPhone が、ネットワークの CA を信頼しているか（「証明書信頼設定」でオンにしたか）を確かめる。
/// NmeshCore に頼らない（単体テストに入れる）。
enum CATrust {
    enum Local: Equatable {
        /// システムの信頼の設定で、CA が信頼されている（プロファイルを入れて、証明書信頼設定でオンにした）。
        case trusted
        /// まだ（プロファイルを入れていない、または証明書信頼設定でオンにしていない）。
        case notTrusted
        /// 証明書として読めない。
        case invalid
    }

    /// CA の証明書（DER）だけで、システムの信頼の設定に照らす（SSL の決まり、名前なし）。
    /// 自己署名の CA は、ユーザーが信頼したときだけ通る。ネットワークは使わないが、画面のスレッドでは呼ばない。
    static func evaluate(der: Data) -> Local {
        guard let cert = SecCertificateCreateWithData(nil, der as CFData) else { return .invalid }
        var trust: SecTrust?
        guard SecTrustCreateWithCertificates(cert, SecPolicyCreateSSL(true, nil), &trust) == errSecSuccess, let trust else {
            return .invalid
        }
        SecTrustSetNetworkFetchAllowed(trust, false)
        return SecTrustEvaluateWithError(trust, nil) ? .trusted : .notTrusted
    }

    enum Probe: Equatable {
        /// HTTPS で答えが返った（証明書が通った。答えの中身は問わない）。
        case ok
        /// 証明書が信頼されていない、または名前が合わない。
        case certificate
        /// つながらない（VPN が切れている、相手が serve をしていない、など）。信頼とは別。
        case unreachable
    }

    /// URLSession のエラーを、確かめの結果に分ける。nil は答えが返ったとき。
    static func classify(_ error: Error?) -> Probe {
        guard let error else { return .ok }
        let ns = error as NSError
        guard ns.domain == NSURLErrorDomain else { return .unreachable }
        switch ns.code {
        case NSURLErrorServerCertificateUntrusted, NSURLErrorServerCertificateHasUnknownRoot,
             NSURLErrorServerCertificateHasBadDate, NSURLErrorServerCertificateNotYetValid,
             NSURLErrorSecureConnectionFailed, NSURLErrorClientCertificateRejected:
            return .certificate
        default:
            return .unreachable
        }
    }

    /// url へ HTTPS でつないでみる（5 秒）。
    static func probe(_ url: URL) async -> Probe {
        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 5)
        req.httpMethod = "HEAD"
        let session = URLSession(configuration: .ephemeral)
        defer { session.invalidateAndCancel() }
        do {
            _ = try await session.data(for: req)
            return .ok
        } catch {
            return classify(error)
        }
    }
}
