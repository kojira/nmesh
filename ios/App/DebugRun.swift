#if DEBUG
import Foundation
import NmeshCore
import SwiftUI

/// デバッグ用：Packet Tunnel を使わず、Go の core をアプリのプロセスの中で動かす（Debug ビルドだけ）。
/// 有料の開発者アカウントがなくても、シミュレータで名簿の受け取り・Nostr での発見・WireGuard の
/// ハンドシェイクを確かめるためのもの。OS にはパケットを渡さない（packetflow の書き出しは
/// ここで受けて、ping の応答だけ数え、ほかは捨てる）。
///
/// 起動引数（`xcrun simctl launch <udid> <NMESH_BUNDLE_ID> -nmeshAuto 1 ...`）:
///   -nmeshAuto 1          起動したら init（鍵がなければ）→ invite.txt があれば join → Start
///   -nmeshPing <IPv4>[,<IPv4>…]  名簿を受け取ったら、この宛先へ ICMP エコーを送り続ける（カンマで区切ると、どれにも。
///                         送り元は、宛先の範囲のネットワークでの自分の IP）
///   -nmeshPingSize <n>    ICMP のデータの大きさ（既定 56、最大 1200）
///   -nmeshPingInterval <秒> ping の間隔（既定 1、0.01 まで）
///   -nmeshPingBurst <n>   1回に送る数（既定 1。メモリを測るときに流す量を増やす）
///   -nmeshTab devices     Debug タブではなく端末の一覧を開く（core はアプリの中で動かしたまま）
///   -nmeshPort <n>        WireGuard の UDP ポート（既定 41960。シミュレータは Mac と同じポートの空間を使う）
///   -nmeshSignerAutoApprove 1       承認の画面の「承認」・「許可」を自動で押す（connect は「自動で署名」。SignerModel）
///   -nmeshLocalSigner 1             メッシュなしで、この iPhone の中の署名役（ws://127.0.0.1:4869 と wss://127.0.0.1:4870）
///                                   だけをアプリの中で始め、bunker:// を local-bunker.txt（ws://）と local-bunker-tls.txt（wss://）
///                                   に書く（sim-local-signer-test.sh）
///   invite.txt、invite2.txt… があれば、それぞれで参加する（2つのネットワーク、§21）
///   -nmeshNet <ID>        そのネットワークを開いて出す
///   動いている間に置くと読む（sim-multinet-test.sh）：ctl-new-id（新しい参加の前の鍵を作り npub-new.txt に書く）、
///   ctl-join.txt（その招待で止めずに参加する）、ctl-off.txt（その ID のネットワークを止めずにオフにする）
///   owner-import.txt があれば、起動時にその nsec を本人の鍵として取り込み、消す（試験用の使い捨ての鍵だけ）
/// 状態ディレクトリは StateDirectory（今はアプリのコンテナの Library/Application Support/nmesh）。
/// そこへ npub.txt（-nmeshAuto のとき）と debug-status.json（2秒ごと）を書く。
@MainActor
final class DebugRunner: ObservableObject {
    @Published var npub = ""
    @Published var invite = ""
    @Published var running = false
    @Published var message = ""
    @Published var summary = ""
    /// 参加や起動で状態が変わったとき（AppModel が名簿を読み直す）。
    var onChange: (() -> Void)?

    let dir = StateDirectory.url

    private var timer: Timer?
    private let pinger = DebugPinger()
    private var pingTargets: [String] = []
    private var startedAt: Date?
    private var pingInterval: TimeInterval = 1
    private var pingBurst = 1
    private var listenPort = 41960
    private var pingTimer: Timer?

    /// NIP-46 の署名役の承認役（拡張と同じもの。アプリのプロセスの中で、同じ App Group の待ちを使う）。
    private lazy var signerBridge = SignerBridge(store: SignerRequestStore(directory: dir), notify: false) { [weak self] line in
        Task { @MainActor in self?.appendLog(line) }
    }
    private var debugLog: DebugLogger?

    init() { loadID() }

    private func appendLog(_ line: String) { debugLog?.log(line) }

    /// メッシュなしで、この iPhone の中の署名役だけをアプリのプロセスで始める（-nmeshLocalSigner 1）。
    func startLocalSignerOnly() {
        let bridge = signerBridge
        let dir = self.dir
        DispatchQueue.global().async {
            guard bridge.startLocal() else { return }
            // 1 つ目の鍵の bunker（wss:// と ws://）。鍵ごとの bunker も local-bunker-<本人の公開鍵>.txt（ws://）と
            // local-bunker-tls-<本人の公開鍵>.txt（wss://）に
            let keys = OwnerKeyStore.keys()
            var jobs: [(String, Bool, String)] = []
            if let first = keys.first {
                jobs = [(first.pubkey, true, "local-bunker-tls.txt"), (first.pubkey, false, "local-bunker.txt")]
            }
            for k in keys {
                jobs += [(k.pubkey, false, "local-bunker-\(k.pubkey).txt"), (k.pubkey, true, "local-bunker-tls-\(k.pubkey).txt")]
            }
            for (owner, tls, name) in jobs.reversed() { // local-bunker.txt を最後に（試験はそれを待つ）
                var err: NSError?
                let uri = NmeshLocalSignerBunker(dir.path, owner, tls, &err)
                if err == nil { try? (uri + "\n").write(to: dir.appendingPathComponent(name), atomically: true, encoding: .utf8) }
            }
        }
    }

    /// この iPhone の中の署名役を始める（本人の鍵を取り込んでいれば）。画面のスレッドでは待たない。
    func startSigner() {
        guard running else { return }
        let bridge = signerBridge
        DispatchQueue.global().async { bridge.startLocal() }
    }

    private func loadID() {
        var err: NSError?
        let id = NmeshID(dir.path, &err)
        if err == nil { npub = id }
    }

    private var autoRan = false

    /// 起動引数で指定されたときの自動実行（headless の試験用）。1回だけ。
    func autoRunIfRequested() {
        guard !autoRan else { return }
        autoRan = true
        let d = UserDefaults.standard
        pingTargets = (d.string(forKey: "nmeshPing") ?? "").split(separator: ",").map(String.init)
        let size = d.integer(forKey: "nmeshPingSize")
        if size > 0 { pinger.payloadSize = min(size, 1200) }
        let interval = d.double(forKey: "nmeshPingInterval")
        if interval > 0 { pingInterval = max(interval, 0.01) }
        let burst = d.integer(forKey: "nmeshPingBurst")
        if burst > 0 { pingBurst = min(burst, 256) }
        let port = d.integer(forKey: "nmeshPort")
        if port > 0 { listenPort = port }
        guard d.bool(forKey: "nmeshAuto") else { return }
        loadID() // 初めての起動なら、AppModel が先に鍵を作っている
        if npub.isEmpty { initKeys() }
        try? (npub + "\n").write(to: dir.appendingPathComponent("npub.txt"), atomically: true, encoding: .utf8)
        for name in ["invite.txt", "invite2.txt", "invite3.txt"] {
            let inviteFile = dir.appendingPathComponent(name)
            if let s = try? String(contentsOf: inviteFile, encoding: .utf8) {
                invite = s.trimmingCharacters(in: .whitespacesAndNewlines)
                if join() {
                    try? FileManager.default.removeItem(at: inviteFile) // 一度使った招待は消す
                }
            }
        }
        start()
    }

    func initKeys() {
        var err: NSError?
        let id = NmeshInit(dir.path, &err)
        if let err { message = "init: \(err.localizedDescription)"; return }
        npub = id
        try? (id + "\n").write(to: dir.appendingPathComponent("npub.txt"), atomically: true, encoding: .utf8)
        message = "Created the keys"
    }

    @discardableResult
    func join() -> Bool {
        var err: NSError?
        NmeshJoinNetwork(dir.path, invite.trimmingCharacters(in: .whitespacesAndNewlines), &err)
        if let err { message = "join: \(err.localizedDescription)"; return false }
        message = "Set up the join"
        networksChanged()
        onChange?()
        return true
    }

    /// 参加・作る・抜けるのあと：動いている core に、足す・外すを知らせる（止めずに）。
    func networksChanged() {
        guard running else { return }
        DispatchQueue.global().async {
            var err: NSError?
            NmeshReloadNetworks(&err)
        }
    }

    func start() {
        guard !running else { return }
        let dl = DebugLogger(file: dir.appendingPathComponent("debug.log"))
        debugLog = dl
        NmeshSetLogger(dl)
        NmeshSetPacketWriter(pinger)
        // SOCKS と 127.0.0.1 の DNS の待ち受けは使わない（拡張と同じ packetflow の設定）。WireGuard の UDP ポートは、
        // 起動のときにあるネットワークごとに listenPort、listenPort+1…（シミュレータは Mac と同じポートの空間）
        setPorts()
        let cfg = #"{"mode":"packetflow","socks":"","dns":"","dns_install":false,"mtu":1280}"#
        var err: NSError?
        guard NmeshStart(dir.path, cfg, &err) else {
            message = "start: \(err?.localizedDescription ?? "?")"
            return
        }
        running = true
        startedAt = Date()
        message = "Started"
        onChange?()
        timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.tick() }
        }
        if !pingTargets.isEmpty {
            pingTimer = Timer.scheduledTimer(withTimeInterval: pingInterval, repeats: true) { [weak self] _ in
                Task { @MainActor in self?.ping() }
            }
        }
        tick()
        startSigner()
    }

    private func ping() {
        let st = NmeshNodeStatus()
        for target in pingTargets {
            guard let me = Self.myIP(st, for: target) else { continue }
            for _ in 0..<pingBurst { pinger.send(from: me, to: target) }
        }
    }

    func stop() {
        timer?.invalidate()
        timer = nil
        pingTimer?.invalidate()
        pingTimer = nil
        guard running else { return }
        DispatchQueue.global().async { NmeshStop() } // 止まるまで待つので、画面のスレッドでは呼ばない
        running = false
        message = "Stopped"
        writeStatus(core: "{}")
    }

    /// 画面と見回りだけ止めた状態にする（core は呼んだ側が止める。抜けるとき）。
    func markStopped() {
        timer?.invalidate()
        timer = nil
        pingTimer?.invalidate()
        pingTimer = nil
        running = false
    }

    /// 各ネットワークの config.json の listen_port を listenPort、listenPort+1…のどれかにする（ID の順）。
    /// もう割り当ててあるもの（動いているもの）は変えない。
    private func setPorts() {
        let nets = dir.appendingPathComponent("networks")
        let ids = ((try? FileManager.default.contentsOfDirectory(atPath: nets.path)) ?? []).sorted()
        let range = listenPort..<(listenPort + 16)
        var configs: [(URL, [String: Any])] = []
        var used = Set<Int>()
        for id in ids {
            let f = nets.appendingPathComponent(id).appendingPathComponent("config.json")
            guard let d = try? Data(contentsOf: f), let obj = try? JSONSerialization.jsonObject(with: d) as? [String: Any] else { continue }
            if let p = obj["listen_port"] as? Int, range.contains(p), !used.contains(p) {
                used.insert(p)
            } else {
                configs.append((f, obj))
            }
        }
        for (f, var obj) in configs {
            guard let p = range.first(where: { !used.contains($0) }) else { break }
            used.insert(p)
            obj["listen_port"] = p
            if let out = try? JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys]) { try? out.write(to: f) }
        }
    }

    /// 試験の操作のファイル（動いている間）。
    private func controlFiles() {
        let fm = FileManager.default
        let newID = dir.appendingPathComponent("ctl-new-id")
        if fm.fileExists(atPath: newID.path) {
            try? fm.removeItem(at: newID)
            var err: NSError?
            let id = NmeshNewJoinID(dir.path, &err)
            if err == nil { try? (id + "\n").write(to: dir.appendingPathComponent("npub-new.txt"), atomically: true, encoding: .utf8) }
        }
        let join = dir.appendingPathComponent("ctl-join.txt")
        if let s = try? String(contentsOf: join, encoding: .utf8) {
            try? fm.removeItem(at: join)
            invite = s.trimmingCharacters(in: .whitespacesAndNewlines)
            joinWhileRunning()
        }
        let off = dir.appendingPathComponent("ctl-off.txt")
        if let s = try? String(contentsOf: off, encoding: .utf8) {
            try? fm.removeItem(at: off)
            var err: NSError?
            NmeshSetNetworkEnabled(dir.path, s.trimmingCharacters(in: .whitespacesAndNewlines), false, &err)
            message = err.map { "off: \($0.localizedDescription)" } ?? "Turned off"
            onChange?()
        }
    }

    /// 動いている間に参加する（JoinNetwork が、止めずに core に足す。ポートは core が空いているものを選ぶ）。
    private func joinWhileRunning() {
        var err: NSError?
        NmeshJoinNetwork(dir.path, invite, &err)
        message = err.map { "join: \($0.localizedDescription)" } ?? "Joined (without stopping)"
        onChange?()
    }

    private var ticks = 0

    private func tick() {
        controlFiles()
        let core = NmeshNodeStatus()
        ticks += 1
        if ticks % 2 == 1 { writeStatus(core: core) }
        summary = Self.summarize(core) + "\n" + pinger.summary()
    }

    /// debug-status.json：core の Status と、ping の数と、プロセスのメモリ。
    private func writeStatus(core: String) {
        var out: [String: Any] = [
            "updated": ISO8601DateFormatter().string(from: Date()),
            "running": running,
            "npub": npub,
            "ping": pinger.stats(),
            "footprint_bytes": Self.footprint(),
        ]
        if let started = startedAt { out["uptime_s"] = Int(Date().timeIntervalSince(started)) }
        if let obj = try? JSONSerialization.jsonObject(with: Data(core.utf8)) { out["core"] = obj }
        if let data = try? JSONSerialization.data(withJSONObject: out, options: [.prettyPrinted, .sortedKeys]) {
            try? data.write(to: dir.appendingPathComponent("debug-status.json"), options: .atomic)
        }
    }

    /// target の範囲のネットワークでの自分の IP（名簿に自分が載り、動いているときだけ）。
    static func myIP(_ core: String, for target: String) -> String? {
        guard let st = NodeStatusSnapshot.decode(core), st.dns_ip != nil else { return nil }
        for n in st.networkList where n.ready {
            guard let cidr = n.cidr, let me = n.me, inRange(target, cidr) else { continue }
            return me.ip
        }
        return nil
    }

    static func inRange(_ ip: String, _ cidr: String) -> Bool {
        let parts = cidr.split(separator: "/")
        guard parts.count == 2, let bits = Int(parts[1]), let a = DebugPinger.ipv4(ip), let b = DebugPinger.ipv4(String(parts[0])) else { return false }
        let v = { (x: [UInt8]) in x.reduce(UInt32(0)) { $0 << 8 | UInt32($1) } }
        let m: UInt32 = bits == 0 ? 0 : ~UInt32(0) << UInt32(32 - bits)
        return v(a) & m == v(b) & m
    }

    static func summarize(_ core: String) -> String {
        guard let obj = try? JSONSerialization.jsonObject(with: Data(core.utf8)) as? [String: Any] else { return core }
        var lines: [String] = []
        for net in obj["networks"] as? [[String: Any]] ?? [] {
            let me = (net["me"] as? [String: Any]).map { "\($0["name"] ?? "") \($0["ip"] ?? "")" } ?? "(waiting for the member list)"
            lines.append("[\(net["name"] ?? net["network"] ?? "")] me: \(me)  member list v\(net["roster_version"] ?? 0)  UDP \(net["listen_port"] ?? 0)\((net["enabled"] as? Bool) == false ? "  off" : "")")
            lines.append("  seen from outside: \((net["external"] as? [String])?.joined(separator: ", ") ?? "-")")
            for p in net["peers"] as? [[String: Any]] ?? [] {
                lines.append("  \(p["name"] ?? "") \(p["ip"] ?? "") \(p["state_code"] ?? "") cands \(p["cands"] ?? 0) rx \(p["rx_bytes"] ?? 0) tx \(p["tx_bytes"] ?? 0)")
            }
        }
        if let mem = obj["mem"] as? [String: Any] {
            let mb = { (k: String) in String(format: "%.1f", Double(mem[k] as? Int ?? 0) / 1_048_576) }
            lines.append("Go: heap \(mb("heap_alloc"))MB sys \(mb("sys"))MB goroutines \(mem["goroutines"] ?? 0)")
        }
        lines.append(String(format: "footprint %.1fMB", Double(footprint()) / 1_048_576))
        return lines.joined(separator: "\n")
    }

    /// プロセスの phys_footprint（iOS がメモリの上限と比べる値）。
    static func footprint() -> UInt64 {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size)
        let kr = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
            }
        }
        return kr == KERN_SUCCESS ? info.phys_footprint : 0
    }
}

/// packetflow の書き出し先（メッシュ → OS の代わり）。ICMP エコー応答だけ数え、ほかは捨てる。
/// ping は IPv4/ICMP のパケットをここで組み立て、NmeshWritePacket でメッシュへ入れる。
final class DebugPinger: NSObject, NmeshPacketWriterProtocol, @unchecked Sendable {
    private let lock = NSLock()
    private var sent = 0, received = 0, otherPackets = 0, rxBytes = 0
    /// 宛先ごとの送った数・返ってきた数（2つのネットワークの試験、sim-multinet-test.sh）。
    private var sentTo: [String: Int] = [:], receivedFrom: [String: Int] = [:]
    private var seq: UInt16 = 0
    private var sentAt: [UInt16: Date] = [:]
    private var lastRTT: Double = 0, minRTT: Double = 0, maxRTT: Double = 0, sumRTT: Double = 0
    private let ident = UInt16.random(in: 1...0xffff)
    var payloadSize = 56

    func send(from: String, to: String) {
        guard let src = Self.ipv4(from), let dst = Self.ipv4(to) else { return }
        lock.lock()
        seq &+= 1
        let s = seq
        sentAt[s] = Date()
        sent += 1
        sentTo[to, default: 0] += 1
        lock.unlock()
        let pkt = Self.echoRequest(src: src, dst: dst, ident: ident, seq: s, payload: payloadSize)
        NmeshWritePacket(pkt, nil)
    }

    func writePacket(_ pkt: Data?) {
        guard let pkt else { return }
        let b = [UInt8](pkt)
        lock.lock()
        defer { lock.unlock() }
        rxBytes += b.count
        // IPv4、ICMP（1）、エコー応答（type 0）、自分の ident
        guard b.count >= 28, b[0] >> 4 == 4, b[9] == 1 else { otherPackets += 1; return }
        let ihl = Int(b[0] & 0x0f) * 4
        guard b.count >= ihl + 8, b[ihl] == 0,
              UInt16(b[ihl + 4]) << 8 | UInt16(b[ihl + 5]) == ident else { otherPackets += 1; return }
        let s = UInt16(b[ihl + 6]) << 8 | UInt16(b[ihl + 7])
        guard let t = sentAt.removeValue(forKey: s) else { return }
        receivedFrom[b[12..<16].map(String.init).joined(separator: "."), default: 0] += 1
        let rtt = Date().timeIntervalSince(t) * 1000
        received += 1
        lastRTT = rtt
        sumRTT += rtt
        minRTT = received == 1 ? rtt : min(minRTT, rtt)
        maxRTT = max(maxRTT, rtt)
        if sentAt.count > 4096 { sentAt.removeAll() } // 返ってこなかった分を溜めない
    }

    func stats() -> [String: Any] {
        lock.lock()
        defer { lock.unlock() }
        return ["sent": sent, "received": received, "other_packets": otherPackets, "rx_bytes": rxBytes,
                "payload": payloadSize, "sent_to": sentTo, "received_from": receivedFrom,
                "rtt_ms": ["last": lastRTT, "min": minRTT, "max": maxRTT, "avg": received > 0 ? sumRTT / Double(received) : 0]]
    }

    func summary() -> String {
        let s = stats()
        let rtt = s["rtt_ms"] as? [String: Double] ?? [:]
        return String(format: "ping %d/%d  rtt %.1fms", s["received"] as? Int ?? 0, s["sent"] as? Int ?? 0, rtt["last"] ?? 0)
    }

    static func ipv4(_ s: String) -> [UInt8]? {
        let parts = s.split(separator: ".").compactMap { UInt8($0) }
        return parts.count == 4 ? parts : nil
    }

    static func checksum(_ b: [UInt8]) -> UInt16 {
        var sum: UInt32 = 0
        var i = 0
        while i + 1 < b.count { sum += UInt32(b[i]) << 8 | UInt32(b[i + 1]); i += 2 }
        if i < b.count { sum += UInt32(b[i]) << 8 }
        while sum >> 16 != 0 { sum = (sum & 0xffff) + (sum >> 16) }
        return ~UInt16(sum)
    }

    /// IPv4 ヘッダ（20バイト）＋ ICMP エコー要求。
    static func echoRequest(src: [UInt8], dst: [UInt8], ident: UInt16, seq: UInt16, payload: Int) -> Data {
        var icmp: [UInt8] = [8, 0, 0, 0, UInt8(ident >> 8), UInt8(ident & 0xff), UInt8(seq >> 8), UInt8(seq & 0xff)]
        icmp += (0..<payload).map { UInt8($0 & 0xff) }
        let ic = checksum(icmp)
        icmp[2] = UInt8(ic >> 8); icmp[3] = UInt8(ic & 0xff)
        let total = 20 + icmp.count
        var ip: [UInt8] = [0x45, 0, UInt8(total >> 8), UInt8(total & 0xff), 0, 0, 0x40, 0, 64, 1, 0, 0]
        ip += src + dst
        let hc = checksum(ip)
        ip[10] = UInt8(hc >> 8); ip[11] = UInt8(hc & 0xff)
        return Data(ip + icmp)
    }
}

/// Debug ビルドだけ：core をアプリの中で動かす画面（Debug タブ）。開発用なので英語だけ（訳さない）。
struct DebugRunView: View {
    @ObservedObject var run: DebugRunner

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(verbatim: "Run in the app (Debug)").font(.headline)
            if run.npub.isEmpty {
                Button { run.initKeys() } label: { Text(verbatim: "init (create keys)") }
            } else {
                Text(verbatim: run.npub).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
            }
            TextField(text: $run.invite) { Text(verbatim: "Invite") }
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .font(.system(.caption, design: .monospaced))
            HStack(spacing: 16) {
                Button { run.join() } label: { Text(verbatim: "Join") }.disabled(run.invite.isEmpty || run.running)
                Button { run.start() } label: { Text(verbatim: "Start") }.disabled(run.running || run.npub.isEmpty)
                Button { run.stop() } label: { Text(verbatim: "Stop") }.disabled(!run.running)
            }
            .buttonStyle(.bordered)
            Text(verbatim: run.message).font(.footnote)
            ScrollView {
                Text(verbatim: run.summary)
                    .font(.system(.footnote, design: .monospaced))
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .padding()
    }
}

/// Go のログを debug.log に追記する（シミュレータの試験で読む）。
final class DebugLogger: NSObject, NmeshLoggerProtocol, @unchecked Sendable {
    private let handle: FileHandle?
    private let lock = NSLock()
    init(file: URL) {
        if !FileManager.default.fileExists(atPath: file.path) {
            FileManager.default.createFile(atPath: file.path, contents: nil)
        }
        handle = try? FileHandle(forWritingTo: file)
        handle?.seekToEndOfFile()
    }

    func log(_ line: String?) {
        let s = ISO8601DateFormatter().string(from: Date()) + " " + (line ?? "") + "\n"
        lock.lock()
        handle?.write(Data(s.utf8))
        lock.unlock()
    }
}
#endif
