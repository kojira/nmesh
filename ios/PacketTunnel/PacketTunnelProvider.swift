import Foundation
import Network
import NetworkExtension
import NmeshCore
import os

// nmesh の Go の core をこのプロセスの中で動かし、packetFlow とつなぐ。
// 経路はメッシュの範囲だけ、DNS は名簿のドメインだけ（matchDomains）。
// 本人の鍵を取り込んでいれば、この iPhone の中の NIP-46 の署名役（ws://127.0.0.1:4869 と wss://127.0.0.1:4870、Amber のように）も動かす。
// VPN の拡張は後ろでも動き続けるので、Safari の web アプリが後ろからでも頼める。ネットワークに参加していなければ、
// 経路のない VPN で署名役だけを動かす（DESIGN.md §19.8）。
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let log = os.Logger(subsystem: StateDirectory.bundleIdentifier, category: "tunnel")
    private var pathMonitor: NWPathMonitor?
    private var running = false
    /// NIP-46 の署名役の承認役（本人の鍵は持たない。承認と本人の鍵の操作はアプリ、§19.2）。
    private lazy var signer = SignerBridge(store: SignerRequestStore(directory: StateDirectory.url)) { [weak self] in
        self?.logLine($0)
    }
    private lazy var fileLog = LogFile(StateDirectory.logFile("tunnel.log"))
    /// 切れた・つながったの通知（設定 → 通知）。
    private lazy var notifier = ConnectionNotifier { [weak self] in self?.logLine($0) }

    private func logLine(_ s: String) {
        log.info("\(s, privacy: .public)")
        fileLog.append(s)
    }

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        NmeshSetLogger(GoLogger(log: log, file: fileLog))
        signer.startLocal()
        var infoErr: NSError?
        let info = NmeshInfo(StateDirectory.path, &infoErr)
        struct Joined: Decodable { let joined: Bool }
        if (try? JSONDecoder().decode(Joined.self, from: Data(info.utf8)))?.joined != true {
            // 参加していない：署名役だけ（経路も DNS もない VPN）
            setTunnelNetworkSettings(Self.signerOnlySettings()) { error in completionHandler(error) }
            return
        }
        NmeshSetPacketWriter(FlowWriter(flow: packetFlow))
        // アプリが providerConfiguration で渡した設定（なければ同じ既定）
        let proto = protocolConfiguration as? NETunnelProviderProtocol
        let cfg = proto?.providerConfiguration?[TunnelConfig.providerConfigKey] as? String ?? TunnelConfig.packetflowJSON()
        var err: NSError?
        guard NmeshStart(StateDirectory.path, cfg, &err) else {
            completionHandler(err ?? NSError(domain: "nmesh", code: 1))
            return
        }
        running = true
        waitForRoster(deadline: Date().addingTimeInterval(60)) { [weak self] st in
            guard let self else { return }
            guard let st else {
                NmeshStop()
                completionHandler(NSError(domain: "nmesh", code: 2, userInfo: [NSLocalizedDescriptionKey: "名簿を受け取れませんでした"]))
                return
            }
            self.setTunnelNetworkSettings(Self.settings(for: st)) { error in
                if let error {
                    NmeshStop()
                    completionHandler(error)
                    return
                }
                self.readPackets()
                self.watchPath()
                self.notifier.start()
                completionHandler(nil)
                // 本人の鍵を取り込んでいれば、署名役（メッシュ IP と署名役用のアドレスの 443 の /nip46）を始める
                DispatchQueue.global().async { self.signer.start() }
            }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        logLine("tunnel: stop (reason \(reason.rawValue))")
        // 利用者が止めたのでも、設定を消した・替えたのでも、ネットワークがないのでもない：「nmesh の VPN が止まりました」
        if running, !Self.isExpectedStop(reason) { ConnectionNotifier.postTunnelStopped { [weak self] in self?.logLine($0) } }
        notifier.stop()
        running = false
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
    //   "status"         → core の Status の JSON
    //   "ping <名前|IP>" → {"ms":…} か {"error":"…"}
    //   "reload"         → 管理の操作で変えた名簿と鍵を読み直し、メンバーへ合図（{"ok":true}）
    //   "signer-start"   → 本人の鍵を取り込んだあと、署名役を始める（{"ok":true|false}）
    //   "signer-stop"    → 本人の鍵を消したあと、この iPhone の中の署名役を止める
    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        let msg = String(data: messageData, encoding: .utf8) ?? ""
        if msg.hasPrefix("ping ") {
            let to = String(msg.dropFirst(5))
            DispatchQueue.global().async {
                var ms: Double = 0
                var err: NSError?
                NmeshPing(to, &ms, &err)
                let out: [String: Any] = err.map { ["error": $0.localizedDescription] } ?? ["ms": ms]
                completionHandler?(try? JSONSerialization.data(withJSONObject: out))
            }
            return
        }
        if msg == "reload" {
            DispatchQueue.global().async {
                NmeshReload()
                completionHandler?(Data(#"{"ok":true}"#.utf8))
            }
            return
        }
        if msg == "signer-stop" {
            NmeshStopLocalSigner()
            completionHandler?(Data(#"{"ok":true}"#.utf8))
            return
        }
        if msg == "signer-start" {
            DispatchQueue.global().async { [signer, running] in
                let local = signer.startLocal()
                let ok = (running ? signer.start() : false) || local
                completionHandler?(Data(#"{"ok":\#(ok)}"#.utf8))
            }
            return
        }
        completionHandler?(NmeshStatus().data(using: .utf8))
    }

    // ---- 起動 ----

    struct CoreStatus: Decodable {
        struct Me: Decodable { let ip: String }
        let me: Me?
        let cidr: String?
        let domain: String?
        let dns_ip: String?
    }

    /// 名簿に自分が載り、packetflow の準備ができる（dns_ip が出る）まで待つ。
    private func waitForRoster(deadline: Date, done: @escaping (CoreStatus?) -> Void) {
        let data = NmeshStatus().data(using: .utf8) ?? Data()
        if let st = try? JSONDecoder().decode(CoreStatus.self, from: data), st.me != nil, st.cidr != nil, st.dns_ip != nil {
            done(st)
            return
        }
        if Date() > deadline || !running {
            done(nil)
            return
        }
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.5) { [weak self] in
            self?.waitForRoster(deadline: deadline, done: done)
        }
    }

    /// 署名役だけのとき：経路も DNS もない（ほかの通信はトンネルを通らない）。アドレスは使われない予約の範囲。
    static func signerOnlySettings() -> NEPacketTunnelNetworkSettings {
        let s = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let v4 = NEIPv4Settings(addresses: ["198.18.0.1"], subnetMasks: ["255.255.255.255"])
        v4.includedRoutes = []
        s.ipv4Settings = v4
        s.mtu = 1280
        return s
    }

    static func settings(for st: CoreStatus) -> NEPacketTunnelNetworkSettings {
        // tunnelRemoteAddress は表示用。メッシュには相手が複数いるので、決まった1つはない
        let s = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let v4 = NEIPv4Settings(addresses: [st.me!.ip], subnetMasks: ["255.255.255.255"])
        let (net, mask) = Self.split(cidr: st.cidr!)
        v4.includedRoutes = [NEIPv4Route(destinationAddress: net, subnetMask: mask)]
        s.ipv4Settings = v4
        s.mtu = 1280
        let dns = NEDNSSettings(servers: [st.dns_ip!])
        dns.matchDomains = [st.domain ?? "mesh"]
        s.dnsSettings = dns
        return s
    }

    static func split(cidr: String) -> (String, String) {
        let parts = cidr.split(separator: "/")
        let bits = parts.count == 2 ? Int(parts[1]) ?? 32 : 32
        let m: UInt32 = bits == 0 ? 0 : ~UInt32(0) << UInt32(32 - bits)
        let mask = [24, 16, 8, 0].map { String((m >> UInt32($0)) & 0xff) }.joined(separator: ".")
        return (String(parts[0]), mask)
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
