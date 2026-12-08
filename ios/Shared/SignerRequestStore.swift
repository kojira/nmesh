import Foundation

// NIP-46 の署名役の、承認の待ち（DESIGN.md §19.2「依頼が来てから」）。拡張とアプリが App Group の状態ディレクトリで渡し合う。
//
//   拡張：core の Approver に依頼が来たら put（signer-pending/<id>.json）→ 通知 → wait で答えを待つ（120 秒）。
//   アプリ：pending で一覧を読み、承認の画面 → Face ID → 本人の鍵の操作 → respond（signer-responses/<id>.json）。
//   拡張：答えを takeResponse で読み（両方のファイルを消す）、core に返す。時間切れなら cancel。
//
// 待ちのファイルには、暗号化・復号の本文も入る（アプリが本人の鍵で操作するため）。答えたら・時間切れで消す。
// このファイルは NmeshCore に頼らない（単体テストで使う）。

/// 待ちの依頼（signer-pending/<id>.json）。request は core の SignerApprovalRequest の JSON。
struct SignerPendingRecord: Codable, Equatable {
    let id: String
    let request: String
    let created: Date
    let expires: Date
}

/// アプリの答え（signer-responses/<id>.json）。result は本人の鍵の操作の結果（署名したイベントの JSON、暗号文、平文）。
/// connect のように鍵の要らない依頼では nil。
struct SignerResponseRecord: Codable, Equatable {
    let id: String
    let approved: Bool
    let result: String?
}

enum SignerStoreError: Error, Equatable {
    case badID
    case notPending // 時間切れか、もう答えた
}

final class SignerRequestStore: @unchecked Sendable {
    /// 承認の待ちの長さ（core の signerPendingTTL と同じ）。
    static let defaultTTL: TimeInterval = 120

    let pendingDir: URL
    let responseDir: URL
    private let now: () -> Date

    init(directory: URL, now: @escaping () -> Date = Date.init) {
        pendingDir = directory.appendingPathComponent("signer-pending", isDirectory: true)
        responseDir = directory.appendingPathComponent("signer-responses", isDirectory: true)
        self.now = now
    }

    /// id は core が作る hex（32 文字）。ファイル名に使うので、それ以外は受けない。
    static func validID(_ id: String) -> Bool {
        !id.isEmpty && id.count <= 64 && id.allSatisfy { $0.isHexDigit }
    }

    private func file(_ dir: URL, _ id: String) -> URL { dir.appendingPathComponent(id + ".json") }

    private func write<T: Encodable>(_ v: T, to url: URL) throws {
        let fm = FileManager.default
        try fm.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true,
                               attributes: [.posixPermissions: 0o700])
        let data = try JSONEncoder().encode(v)
        // ロック中でも拡張が読み書きできるように（最初のロック解除のあと）
        #if os(iOS)
        try data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        #else
        try data.write(to: url, options: .atomic)
        #endif
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    private func read<T: Decodable>(_ type: T.Type, _ url: URL) -> T? {
        guard let d = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder().decode(T.self, from: d)
    }

    /// 拡張：待ちの依頼を書く。
    func put(id: String, requestJSON: String, ttl: TimeInterval = SignerRequestStore.defaultTTL) throws {
        guard Self.validID(id) else { throw SignerStoreError.badID }
        let t = now()
        try write(SignerPendingRecord(id: id, request: requestJSON, created: t, expires: t.addingTimeInterval(ttl)),
                  to: file(pendingDir, id))
    }

    /// アプリ：まだ答えていない、期限内の依頼（古い順）。期限の切れたものは消す。
    func pending() -> [SignerPendingRecord] {
        let fm = FileManager.default
        let names = (try? fm.contentsOfDirectory(atPath: pendingDir.path)) ?? []
        var out: [SignerPendingRecord] = []
        let t = now()
        for name in names where name.hasSuffix(".json") {
            let id = String(name.dropLast(5))
            guard Self.validID(id), let r = read(SignerPendingRecord.self, file(pendingDir, id)) else { continue }
            if r.expires <= t {
                cancel(id: id)
                continue
            }
            if fm.fileExists(atPath: file(responseDir, id).path) { continue } // 答え済み（拡張が読むのを待つ）
            out.append(r)
        }
        return out.sorted { $0.created < $1.created }
    }

    /// アプリ：答えを書く。待ちがない・期限が切れていれば notPending。
    func respond(id: String, approved: Bool, result: String?) throws {
        guard Self.validID(id) else { throw SignerStoreError.badID }
        guard let p = read(SignerPendingRecord.self, file(pendingDir, id)), p.expires > now(),
              !FileManager.default.fileExists(atPath: file(responseDir, id).path) else {
            throw SignerStoreError.notPending
        }
        try write(SignerResponseRecord(id: id, approved: approved, result: result), to: file(responseDir, id))
    }

    /// 拡張：答えがあれば読み、待ちと答えのファイルを消す。
    func takeResponse(id: String) -> SignerResponseRecord? {
        guard Self.validID(id), let r = read(SignerResponseRecord.self, file(responseDir, id)) else { return nil }
        cancel(id: id)
        return r
    }

    /// 待ちと答えを消す（時間切れ、拒否のあと）。
    func cancel(id: String) {
        guard Self.validID(id) else { return }
        try? FileManager.default.removeItem(at: file(pendingDir, id))
        try? FileManager.default.removeItem(at: file(responseDir, id))
    }
}

/// 拡張：答えを待つ。poll ごとにファイルを見る（wake で、すぐ見る）。timeout で nil を返し、待ちを消す。
final class SignerResponseWaiter: @unchecked Sendable {
    private let store: SignerRequestStore
    private let queue = DispatchQueue(label: "nmesh.signer.wait")
    private var waits: [String: (deadline: Date, done: (SignerResponseRecord?) -> Void)] = [:]
    private var timer: DispatchSourceTimer?
    private let poll: TimeInterval

    init(store: SignerRequestStore, poll: TimeInterval = 0.5) {
        self.store = store
        self.poll = poll
    }

    /// id の答えを timeout まで待つ。done は 1 回だけ、このクラスのキューで呼ばれる。
    func wait(id: String, timeout: TimeInterval = SignerRequestStore.defaultTTL, done: @escaping (SignerResponseRecord?) -> Void) {
        queue.async {
            self.waits[id] = (Date().addingTimeInterval(timeout), done)
            self.startTimer()
            self.check()
        }
    }

    /// アプリが答えた合図（Darwin の通知）のとき。
    func wake() { queue.async { self.check() } }

    var waitingCount: Int { queue.sync { waits.count } }

    private func startTimer() {
        guard timer == nil else { return }
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now() + poll, repeating: poll)
        t.setEventHandler { [weak self] in self?.check() }
        t.resume()
        timer = t
    }

    private func check() {
        let t = Date()
        for (id, w) in waits {
            if let r = store.takeResponse(id: id) {
                waits[id] = nil
                w.done(r)
            } else if w.deadline <= t {
                waits[id] = nil
                store.cancel(id: id)
                w.done(nil)
            }
        }
        if waits.isEmpty {
            timer?.cancel()
            timer = nil
        }
    }
}
