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

    func status() async -> CoreStatus? {
        guard let d = await send("status") else { return nil }
        return try? JSONDecoder().decode(CoreStatus.self, from: d)
    }

    /// 往復の時間（ミリ秒）。拡張の答えは {"ms":…} か {"error":"…"}。
    func ping(_ to: String) async throws -> Double {
        guard let d = await send("ping " + to) else { throw CoreError(detail: "VPN off") }
        let obj = try JSONSerialization.jsonObject(with: d) as? [String: Any]
        if let ms = obj?["ms"] as? Double { return ms }
        throw CoreError(detail: obj?["error"] as? String ?? "?")
    }

    func reload() async { _ = await send("reload") }

    /// 本人の鍵を取り込んだあと、拡張で署名役を始める（VPN がオンのとき）。
    func startSigner() async { _ = await send("signer-start") }

    /// 本人の鍵を消したあと、この iPhone の中の署名役を止める。
    func stopSigner() async { _ = await send("signer-stop") }
}
