import Foundation
import Network
import NetworkExtension
import NmeshCore
import os

// nmesh の Go の core をこのプロセスの中で動かし、packetFlow とつなぐ（DESIGN §21.7）。
// トンネルは1つ。オンのネットワークを全部乗せる：アドレスは各ネットワークでの自分の IP、経路は各ネットワークの範囲と
// DNS のアドレス（198.18.0.53）、matchDomains はオンのネットワークのドメイン全部。Go の振り分け役が宛先の範囲で分ける。
// ネットワークのオン・オフ、参加・抜けるは、トンネルを止めずに setTunnelNetworkSettings をやり直して反映する。
// 本人の鍵を取り込んでいれば、この iPhone の中の NIP-46 の署名役（ws://127.0.0.1:4869 と wss://127.0.0.1:4870）も動かす。
// 署名役は端末に1つで、どのネットワークにも属さない。ネットワークがない・全部オフのときは、経路のない VPN で署名役だけを動かす（§19）。
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let log = os.Logger(subsystem: StateDirectory.bundleIdentifier, category: "tunnel")
    private var pathMonitor: NWPathMonitor?
    private var running = false
    /// トンネルの設定とネットワークの操作を1つずつ（設定のやり直しが重ならないように）。
    private let queue = DispatchQueue(label: "nmesh.tunnel")
    /// 今のトンネルの設定（同じなら、やり直さない）。
    private var applied: TunnelPlan?
    private var planTimer: DispatchSourceTimer?
    /// NIP-46 の署名役の承認役（毎回確認の頼む側の承認はアプリの画面で）。
    private lazy var signer = SignerBridge(store: SignerRequestStore(directory: StateDirectory.url)) { [weak self] in
        self?.logLine($0)
    }
    private lazy var fileLog = LogFile(StateDirectory.logFile("tunnel.log"))
    /// 切れた・つながったの通知（設定 → 通知）。
    private lazy var notifier = ConnectionNotifier { [weak self] in self?.logLine($0) }

    /// 拡張の Go のメモリの上限（MB）。拡張は約 50MB までなので、GC を早めに回す（DESIGN §16、§21.7）。
    static let goMemoryLimitMB = 30
    /// 起動のとき、オンのネットワークの名簿を待つ上限（来なければ、来たものだけで始め、残りは後で足す）。
    static let startWait: TimeInterval = 30

    private func logLine(_ s: String) {
        log.info("\(s, privacy: .public)")
        fileLog.append(s)
    }

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        CoreLanguage.apply()
        NmeshSetLogger(GoLogger(log: log, file: fileLog))
        NmeshSetMemoryLimit(Self.goMemoryLimitMB)
        signer.startLocal()
        NmeshSetPacketWriter(FlowWriter(flow: packetFlow))
        running = true
        queue.async { [weak self] in
            guard let self else { return }
            self.ensureCore()
            let deadline = Date().addingTimeInterval(Self.startWait)
            self.waitForNetworks(deadline: deadline) {
                let plan = self.currentPlan()
                self.apply(plan) { error in
                    if let error {
                        NmeshStop()
                        completionHandler(error)
                        return
                    }
                    self.readPackets()
                    self.watchPath()
                    self.notifier.start()
                    self.startPlanTimer()
                    completionHandler(nil)
                }
            }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        logLine("tunnel: stop (reason \(reason.rawValue))")
        // 利用者が止めたのでも、設定を消した・替えたのでも、ネットワークがないのでもない：「nmesh の VPN が止まりました」
        if running, !Self.isExpectedStop(reason) { ConnectionNotifier.postTunnelStopped { [weak self] in self?.logLine($0) } }
        notifier.stop()
        running = false
        planTimer?.cancel()
        planTimer = nil
        pathMonitor?.cancel()
        pathMonitor = nil
        NmeshStopLocalSigner()
        NmeshStop()
        completionHandler()
    }

    /// 止めたのが利用者・設定・OS の決まった事情（ネットワークがない、スリープ）のときは知らせない。
    static func isExpectedStop(_ reason: NEProviderStopReason) -> Bool {
        switch reason {
        case .userInitiated, .providerDisabled, .configurationDisabled, .configurationRemoved, .superceded,
             .userLogout, .userSwitch, .appUpdate, .noNetworkAvailable, .sleep:
            return true
        default:
            return false
        }
    }

    // アプリからの問い合わせ（ctl.sock の代わり）。
    //   "status"                → すべてのネットワークの状態（mobile.NodeStatus の JSON）
    //   "ping <名前|IP>"        → {"ms":…} か {"error":"…"}（ネットワークは宛先から選ぶ）
    //   "reload [<id>]"         → 管理の操作で変えた名簿と鍵を読み直し、メンバーへ合図（{"ok":true}）
    //   "net-enable <id> on|off"→ ネットワークのオン・オフ（{"ok":true} か {"error":"…"}）。トンネルは止めない
    //   "exit <id> [<端末名>]"  → この iPhone の出口を使う・やめる（§25、{"ok":true} か {"error":"…"}）
    //   "net-added <id>"        → アプリが参加した・作ったネットワークを起動して、トンネルに足す
    //   "net-leave <id>"        → そのネットワークだけを止めて抜ける（networks/<id>/ を消す）
    //   "signer-start"          → 本人の鍵を取り込んだあと、この iPhone の中の署名役を始める（{"ok":true|false}）
    //   "signer-stop"           → 本人の鍵を消したあと、この iPhone の中の署名役を止める
    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        let msg = String(data: messageData, encoding: .utf8) ?? ""
        let parts = msg.split(separator: " ", maxSplits: 2).map(String.init)
        let reply: (Error?) -> Void = { err in
            let out: [String: Any] = err.map { ["error": $0.localizedDescription] } ?? ["ok": true]
            completionHandler?(try? JSONSerialization.data(withJSONObject: out))
        }
        switch parts.first ?? "" {
        case "ping" where parts.count >= 2:
            let to = String(msg.dropFirst(5))
            DispatchQueue.global().async {
                var ms: Double = 0
                var err: NSError?
                NmeshPing(to, &ms, &err)
                let out: [String: Any] = err.map { ["error": $0.localizedDescription] } ?? ["ms": ms]
                completionHandler?(try? JSONSerialization.data(withJSONObject: out))
            }
        case "reload":
            let id = parts.count >= 2 ? parts[1] : ""
            DispatchQueue.global().async {
                NmeshReloadNetwork(id)
                reply(nil)
            }
        case "exit" where parts.count >= 2:
            // "exit <id> <端末名>" で使う、"exit <id>" でやめる（§25）
            queue.async { [weak self] in
                var err: NSError?
                self?.ensureCore()
                NmeshSetExit(StateDirectory.path, parts[1], parts.count == 3 ? parts[2] : "", &err)
                self?.logLine("tunnel: exit \(parts.count == 3 ? parts[2] : "off")\(err.map { " (" + $0.localizedDescription + ")" } ?? "")")
                self?.replanSoon()
                reply(err)
            }
        case "net-enable" where parts.count == 3:
            queue.async { [weak self] in
                var err: NSError?
                self?.ensureCore()
                NmeshSetNetworkEnabled(StateDirectory.path, parts[1], parts[2] == "on", &err)
                self?.logLine("tunnel: network \(parts[1]) \(parts[2])\(err.map { " (" + $0.localizedDescription + ")" } ?? "")")
                self?.replanSoon()
                reply(err)
            }
        case "net-added":
            queue.async { [weak self] in
                guard let self else { return }
                var err: NSError?
                if !self.ensureCore() {
                    NmeshReloadNetworks(&err)
                }
                self.logLine("tunnel: networks reloaded\(err.map { " (" + $0.localizedDescription + ")" } ?? "")")
                self.replanSoon()
                reply(err)
            }
        case "net-leave" where parts.count == 2:
            queue.async { [weak self] in
                var err: NSError?
                NmeshLeaveNetwork(StateDirectory.path, parts[1], &err)
                self?.logLine("tunnel: left network \(parts[1])\(err.map { " (" + $0.localizedDescription + ")" } ?? "")")
                self?.replanSoon()
                reply(err)
            }
        case "signer-stop":
            NmeshStopLocalSigner()
            reply(nil)
        case "signer-start":
            DispatchQueue.global().async { [signer] in
                let ok = signer.startLocal()
                completionHandler?(Data(#"{"ok":\#(ok)}"#.utf8))
            }
        default:
            completionHandler?(NmeshNodeStatus().data(using: .utf8))
        }
    }

    // ---- core とトンネルの設定 ----

    /// core が動いていなくて、ネットワークがあれば起動する（ネットワークのない、署名役だけのトンネルに、あとから参加したとき）。
    /// 起動したら true。queue の上で呼ぶ。
    @discardableResult
    private func ensureCore() -> Bool {
        guard running, !NmeshRunning() else { return false }
        var listErr: NSError?
        let list = NmeshNetworks(StateDirectory.path, &listErr)
        guard listErr == nil, list != "[]" else { return false }
        // アプリが providerConfiguration で渡した設定（なければ同じ既定）
        let proto = protocolConfiguration as? NETunnelProviderProtocol
        let cfg = proto?.providerConfiguration?[TunnelConfig.providerConfigKey] as? String ?? TunnelConfig.packetflowJSON()
        var err: NSError?
        if !NmeshStart(StateDirectory.path, cfg, &err) {
            logLine("tunnel: core start: \(err?.localizedDescription ?? "?")")
            return false
        }
        return true
    }

    private func status() -> NodeStatusSnapshot? { NodeStatusSnapshot.decode(NmeshNodeStatus()) }

    private func currentPlan() -> TunnelPlan { TunnelPlan(status()) }

    /// オンのネットワークが全部トンネルに入れられるようになる（名簿に自分が載る）か、deadline まで待つ。
    /// ぶつかった・止まったネットワークは待たない。
    private func waitForNetworks(deadline: Date, done: @escaping () -> Void) {
        let st = status()
        let pending = (st?.networkList ?? []).filter { $0.enabled != false && !$0.ready && ($0.conflict ?? "").isEmpty && ($0.error ?? "").isEmpty }
        if st == nil || pending.isEmpty || Date() > deadline || !running {
            done()
            return
        }
        queue.asyncAfter(deadline: .now() + 0.5) { [weak self] in
            self?.waitForNetworks(deadline: deadline, done: done)
        }
    }

    /// 5秒ごとに、トンネルの設定にするものが変わっていないか見る（名簿が届いた、ネットワークが止まった、など）。
    /// アプリからの操作のあとは replanSoon で早めに見る。
    private func startPlanTimer() {
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now() + 5, repeating: 5, leeway: .seconds(1))
        t.setEventHandler { [weak self] in self?.replan() }
        t.resume()
        planTimer = t
    }

    /// 操作のあと：名簿を待つ間も、少しずつ見直す（オンにした直後は、名簿に自分が載るまで足せない）。
    private func replanSoon() {
        replan()
        for d in [0.5, 1.5, 3.0, 6.0, 10.0] {
            queue.asyncAfter(deadline: .now() + d) { [weak self] in self?.replan() }
        }
    }

    /// 設定が変わっていれば、トンネルを止めずにやり直す。queue の上で呼ぶ。
    private func replan() {
        guard running else { return }
        let plan = currentPlan()
        if plan == applied { return }
        apply(plan) { [weak self] error in
            if let error { self?.logLine("tunnel: settings: \(error.localizedDescription)") }
        }
    }

    private func apply(_ plan: TunnelPlan, done: @escaping (Error?) -> Void) {
        applied = plan
        logLine(plan.signerOnly ? "tunnel: settings: signer only" :
            "tunnel: settings: \(plan.networks.count) network(s) \(plan.addresses.joined(separator: ",")) domains \(plan.matchDomains.joined(separator: ","))\(plan.exit.map { " exit " + $0 } ?? "")")
        setTunnelNetworkSettings(Self.settings(for: plan)) { [weak self] error in
            if error != nil { self?.queue.async { self?.applied = nil } } // 次の見直しで、もう一度
            done(error)
        }
    }

    static func settings(for plan: TunnelPlan) -> NEPacketTunnelNetworkSettings {
        // tunnelRemoteAddress は表示用。メッシュには相手が複数いるので、決まった1つはない
        let s = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        s.mtu = 1280
        if plan.signerOnly {
            // 署名役だけ：経路も DNS もない（ほかの通信はトンネルを通らない）。アドレスは使われない予約の範囲
            let v4 = NEIPv4Settings(addresses: [TunnelPlan.signerOnlyAddress], subnetMasks: ["255.255.255.255"])
            v4.includedRoutes = []
            s.ipv4Settings = v4
            return s
        }
        // 各ネットワークでの自分の IP（/32）。範囲 B への接続の送り元に B のアドレスを OS が選ぶかは実機で確かめる
        // （§21.10。選ばなければ、Go の振り分け役が「送り元の違うパケット」をログに出す）
        let v4 = NEIPv4Settings(addresses: plan.addresses, subnetMasks: plan.addresses.map { _ in "255.255.255.255" })
        v4.includedRoutes = plan.routes.map { NEIPv4Route(destinationAddress: $0.address, subnetMask: $0.mask) }
        if plan.exit != nil {
            // 出口（§25）：IPv4 の外の宛先を全部トンネルへ（core が出口へ送る。出口とつながっていなければ捨てる）。
            // WireGuard・Nostr・STUN の通信は拡張のものなので、トンネルを通らない
            v4.includedRoutes = [NEIPv4Route.default()]
        }
        s.ipv4Settings = v4
        if plan.exit != nil {
            // IPv6 は出口を通さない。既定の経路をトンネルへ入れて、core が捨てる（外へ漏らさない）
            let v6 = NEIPv6Settings(addresses: ["fd00:6e6d:6573:6800::1"], networkPrefixLengths: [128])
            v6.includedRoutes = [NEIPv6Route.default()]
            s.ipv6Settings = v6
        }
        if let dnsIP = plan.dnsIP {
            // DNS は範囲によらない決まったアドレス（198.18.0.53、§21.3）。オンのネットワークのドメインだけ。
            // 出口を使うときは全部の名前（matchDomains を空に）
            let dns = NEDNSSettings(servers: [dnsIP])
            dns.matchDomains = plan.exit != nil ? [""] : plan.matchDomains
            s.dnsSettings = dns
        }
        return s
    }

    // ---- パケット ----

    private func readPackets() {
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self, self.running else { return }
            for p in packets {
                NmeshWritePacket(p, nil) // 捨てたものは core が数える
            }
            self.readPackets()
        }
    }

    /// NWPathMonitor の変化を core に知らせる（5秒ごとの見回りを待たない）。
    private func watchPath() {
        let m = NWPathMonitor()
        m.pathUpdateHandler = { [weak self] path in
            NmeshNetworkChanged()
            self?.notifier.setOnline(path.status == .satisfied)
        }
        m.start(queue: DispatchQueue(label: "nmesh.path"))
        pathMonitor = m
    }
}

/// メッシュから OS へのパケット。Go のスレッドから呼ばれる。
final class FlowWriter: NSObject, NmeshPacketWriterProtocol {
    private let flow: NEPacketTunnelFlow
    init(flow: NEPacketTunnelFlow) { self.flow = flow }

    func writePacket(_ pkt: Data?) {
        guard let pkt, let first = pkt.first else { return }
        // Data(pkt) でコピーする（Go 側のバッファは呼び出しの間だけ有効）
        let proto = NSNumber(value: first >> 4 == 6 ? AF_INET6 : AF_INET)
        flow.writePackets([Data(pkt)], withProtocols: [proto])
    }
}

final class GoLogger: NSObject, NmeshLoggerProtocol {
    private let log: os.Logger
    private let file: LogFile
    init(log: os.Logger, file: LogFile) { self.log = log; self.file = file }
    func log(_ line: String?) {
        log.info("\(line ?? "", privacy: .public)")
        file.append(line ?? "")
    }
}
