@preconcurrency import NetworkExtension
import SwiftUI

/// VPN のオン・オフ（NETunnelProviderManager）。構成の読み込み・保存・起動・停止と、拡張への問い合わせ。
/// 拡張へは providerConfiguration で core の設定（TunnelConfig）を渡す。
/// シミュレータでは Packet Tunnel を動かせない（有料のアカウントの署名も要る）ので、その旨を出す。
@MainActor
final class TunnelController: ObservableObject {
    enum Phase: Equatable { case unknown, off, connecting, on, disconnecting }

    @Published private(set) var phase: Phase = .unknown
    /// 画面に出す、オンにできなかった理由など。
    @Published var problem: LocalizedStringKey?
    @Published var problemDetail: String?

    private var manager: NETunnelProviderManager?
    private var observer: NSObjectProtocol?

    static var isSimulator: Bool {
        #if targetEnvironment(simulator)
        true
        #else
        false
        #endif
    }

    var isOn: Bool { phase == .on || phase == .connecting }

    func load() {
        if Self.isSimulator {
            phase = .off
            return
        }
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, error in
            Task { @MainActor in
                guard let self else { return }
                if let error {
                    self.fail("Couldn't load the VPN configuration", error)
                    return
                }
                self.manager = managers?.first
                self.observe()
                self.updatePhase()
            }
        }
    }

    private func makeManager() -> NETunnelProviderManager {
        let m = NETunnelProviderManager()
        m.localizedDescription = "nmesh"
        return m
    }

    private func configure(_ m: NETunnelProviderManager) {
        let p = (m.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
        p.providerBundleIdentifier = TunnelConfig.providerBundleIdentifier
        p.serverAddress = "nmesh"
        p.providerConfiguration = [TunnelConfig.providerConfigKey: TunnelConfig.packetflowJSON()]
        m.protocolConfiguration = p
        m.isEnabled = true
    }

    func setOn(_ on: Bool) {
        problem = nil
        problemDetail = nil
        if Self.isSimulator {
            problem = "The VPN can't run in the Simulator. It needs a real device and an app signed with a paid developer account."
            phase = .off
            return
        }
        on ? start() : stop()
    }

    private func start() {
        let m = manager ?? makeManager()
        configure(m)
        phase = .connecting
        // 最初の1回は、iOS の「VPN 構成の追加」のダイアログが出る
        m.saveToPreferences { [weak self] error in
            Task { @MainActor in
                guard let self else { return }
                if let error { self.fail("Couldn't save the VPN configuration", error); return }
                self.manager = m
                self.observe()
                m.loadFromPreferences { error in
                    Task { @MainActor in
                        if let error { self.fail("Couldn't save the VPN configuration", error); return }
                        do {
                            try m.connection.startVPNTunnel()
                        } catch {
                            self.fail("Couldn't start the VPN", error)
                        }
                    }
                }
            }
        }
    }

    private func stop() {
        manager?.connection.stopVPNTunnel()
        phase = .disconnecting
    }

    private func fail(_ message: LocalizedStringKey, _ error: Error) {
        problem = message
        problemDetail = error.localizedDescription
        updatePhase()
    }

    private func observe() {
        guard observer == nil, let m = manager else { return }
        observer = NotificationCenter.default.addObserver(forName: .NEVPNStatusDidChange, object: m.connection, queue: .main) { [weak self] _ in
            Task { @MainActor in self?.updatePhase() }
        }
    }

    private func updatePhase() {
        switch manager?.connection.status {
        case .connected: phase = .on
        case .connecting, .reasserting: phase = .connecting
        case .disconnecting: phase = .disconnecting
        default: phase = .off
        }
    }

    #if DEBUG
    /// 見本の画面（Demo.swift）でスイッチをオンに見せる。
    func setDemoOn() { phase = .on }
    #endif

    // ---- 拡張への問い合わせ（ctl.sock の代わり）----

    private func send(_ message: String) async -> Data? {
        guard phase == .on, let s = manager?.connection as? NETunnelProviderSession else { return nil }
        return await withCheckedContinuation { cont in
            do {
                try s.sendProviderMessage(Data(message.utf8)) { cont.resume(returning: $0) }
            } catch {
                cont.resume(returning: nil)
            }
        }
    }

    /// すべてのネットワークの状態（拡張の "status"）。
    func status() async -> CoreNodeStatus? {
        guard let d = await send("status") else { return nil }
        return try? JSONDecoder().decode(CoreNodeStatus.self, from: d)
    }

    /// 往復の時間（ミリ秒）。拡張の答えは {"ms":…} か {"error":"…"}。
    func ping(_ to: String) async throws -> Double {
        guard let d = await send("ping " + to) else { throw CoreError(detail: NSLocalizedString("VPN off", comment: "")) }
        let obj = try JSONSerialization.jsonObject(with: d) as? [String: Any]
        if let ms = obj?["ms"] as? Double { return ms }
        throw CoreError(detail: obj?["error"] as? String ?? "?")
    }

    /// 管理の操作のあと、ネットワーク net の名簿と鍵を読み直させる（nil なら動いている全部）。
    func reload(net: String? = nil) async { _ = await send("reload" + (net.map { " " + $0 } ?? "")) }

    /// ネットワークの操作（net-enable・net-added・net-leave、DESIGN §21.7）。トンネルは止めない。
    /// 拡張の答えが {"error":"…"} なら投げる。VPN がオフなら false（呼んだ側が状態ディレクトリを直接変える）。
    func networkCommand(_ message: String) async throws -> Bool {
        guard phase == .on else { return false }
        guard let d = await send(message) else { throw CoreError(detail: "VPN") }
        if let obj = try? JSONSerialization.jsonObject(with: d) as? [String: Any], let e = obj["error"] as? String {
            throw CoreError(detail: e)
        }
        return true
    }

    /// 本人の鍵を取り込んだあと、拡張で署名役を始める（VPN がオンのとき）。
    func startSigner() async { _ = await send("signer-start") }

    /// 本人の鍵を消したあと、この iPhone の中の署名役を止める。
    func stopSigner() async { _ = await send("signer-stop") }
}
