@preconcurrency import NetworkExtension
import SwiftUI

@main
struct NMeshApp: App {
    var body: some Scene {
        WindowGroup { ContentView() }
    }
}

/// 最小限の画面：起動・停止のボタンと状態の表示。
struct ContentView: View {
    @StateObject private var vpn = TunnelController()

    var body: some View {
        VStack(spacing: 16) {
            Text("nmesh").font(.largeTitle)
            HStack(spacing: 24) {
                Button("Start") { vpn.start() }
                Button("Stop") { vpn.stop() }
            }
            .buttonStyle(.borderedProminent)
            ScrollView {
                Text(vpn.status)
                    .font(.system(.footnote, design: .monospaced))
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .padding()
        .onAppear { vpn.load() }
    }
}

@MainActor
final class TunnelController: ObservableObject {
    @Published var status = "未接続"
    private var manager: NETunnelProviderManager?
    private var timer: Timer?

    func load() {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, error in
            Task { @MainActor in
                guard let self else { return }
                if let error { self.status = "設定を読めません: \(error.localizedDescription)"; return }
                self.manager = managers?.first ?? Self.makeManager()
            }
        }
    }

    static func makeManager() -> NETunnelProviderManager {
        let m = NETunnelProviderManager()
        let p = NETunnelProviderProtocol()
        p.providerBundleIdentifier = "io.github.kojira.nmesh.tunnel"
        p.serverAddress = "nmesh"
        m.protocolConfiguration = p
        m.localizedDescription = "nmesh"
        m.isEnabled = true
        return m
    }

    func start() {
        guard let m = manager else { return }
        m.isEnabled = true
        // VPN の構成を保存するには、Network Extension の権限（有料の開発者アカウント）が要る
        m.saveToPreferences { [weak self] error in
            Task { @MainActor in
                guard let self else { return }
                if let error { self.status = "保存できません: \(error.localizedDescription)"; return }
                m.loadFromPreferences { _ in
                    do {
                        try m.connection.startVPNTunnel()
                        Task { @MainActor in self.poll() }
                    } catch {
                        Task { @MainActor in self.status = "起動できません: \(error.localizedDescription)" }
                    }
                }
            }
        }
    }

    func stop() {
        manager?.connection.stopVPNTunnel()
        timer?.invalidate()
        status = "停止"
    }

    /// 拡張に状態を問い合わせる（sendProviderMessage が ctl.sock の代わり）。
    private func poll() {
        timer?.invalidate()
        timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in
            Task { @MainActor in
                guard let self, let s = self.manager?.connection as? NETunnelProviderSession else { return }
                try? s.sendProviderMessage(Data("status".utf8)) { data in
                    let text = data.flatMap { String(data: $0, encoding: .utf8) } ?? "（応答なし）"
                    Task { @MainActor in self.status = text }
                }
            }
        }
    }
}
