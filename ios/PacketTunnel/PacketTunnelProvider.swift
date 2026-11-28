import Foundation
import Network
import NetworkExtension
import NmeshCore
import os

// nmesh の Go の core をこのプロセスの中で動かし、packetFlow とつなぐ。
// 経路はメッシュの範囲だけ、DNS は名簿のドメインだけ（matchDomains）。
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let log = os.Logger(subsystem: "io.github.kojira.nmesh", category: "tunnel")
    private var pathMonitor: NWPathMonitor?
    private var running = false

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        NmeshSetLogger(GoLogger(log: log))
        NmeshSetPacketWriter(FlowWriter(flow: packetFlow))
        let dir = SharedState.directory()
        // SOCKS と 127.0.0.1 の DNS は使わない。DNS はトンネルの中（dns_ip:53）で core が答える
        let cfg = #"{"mode":"packetflow","socks":"","dns":"","dns_install":false,"mtu":1280}"#
        var err: NSError?
        guard NmeshStart(dir.path, cfg, &err) else {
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
                completionHandler(nil)
            }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        running = false
        pathMonitor?.cancel()
        pathMonitor = nil
        NmeshStop()
        completionHandler()
    }

    // アプリからの問い合わせ（ctl.sock の代わり）。今は "status" だけ。
    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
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
        m.pathUpdateHandler = { _ in NmeshNetworkChanged() }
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
    init(log: os.Logger) { self.log = log }
    func log(_ line: String?) {
        log.info("\(line ?? "", privacy: .public)")
    }
}
