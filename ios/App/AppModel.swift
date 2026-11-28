import Combine
import SwiftUI

/// 端末の一覧の1行（名簿のメンバーと、core の状態を合わせたもの）。
struct DeviceRow: Identifiable, Hashable {
    enum State { case direct, noDirect, trying, offline }
    let member: Member
    let fqdn: String
    let state: State
    let lastSeen: Date?
    let rx: Int64
    let tx: Int64
    var id: String { member.pubkey }
}

/// アプリ全体の状態。画面はここだけを見る。
@MainActor
final class AppModel: ObservableObject {
    enum Tab: Hashable { case devices, admin, keys, settings, debug }

    @Published var tab: Tab = .devices
    @Published private(set) var deviceNpub = ""
    @Published private(set) var info: NetworkInfo?
    @Published private(set) var status: CoreStatus?
    @Published private(set) var adminRoster: AdminResult?
    @Published private(set) var ownerNpub: String?
    @Published var pingMs: [String: Double] = [:]
    /// 読み取った・リンクで開いた招待。入ると参加の確認を出す。
    @Published var pendingInvite: String?
    @Published var bootError: String?

    let tunnel = TunnelController()
    let log = LogFile(StateDirectory.logFile("app.log"))
    #if DEBUG
    let debugRun = DebugRunner()
    /// -nmeshDemo <画面>：見本のデータでその画面を開く（スクリーンショット用、Demo.swift）
    @Published var demoScreen: Demo.Screen?
    var demo: Bool { demoScreen != nil }
    #endif

    private var forward: [AnyCancellable] = []

    var joined: Bool { info?.joined ?? false }
    var isAdmin: Bool { info?.is_admin ?? false }
    var roster: Roster? { adminRoster?.roster ?? info?.roster }

    /// 初めての起動：端末の鍵がなければ作る（Go の Init）。
    func bootstrap() {
        #if DEBUG
        if let name = UserDefaults.standard.string(forKey: "nmeshDemo") {
            Demo.prepare(name, model: self)
            return
        }
        debugRun.onChange = { [weak self] in self?.reloadInfo() }
        forward.append(debugRun.objectWillChange.sink { [weak self] _ in self?.objectWillChange.send() })
        // -nmeshAuto 1 では Debug タブを開く。-nmeshTab devices で端末の一覧を開く（スクリーンショット用）
        if UserDefaults.standard.bool(forKey: "nmeshAuto") {
            tab = UserDefaults.standard.string(forKey: "nmeshTab") == "devices" ? .devices : .debug
        }
        #endif
        forward.append(tunnel.objectWillChange.sink { [weak self] _ in self?.objectWillChange.send() })
        do {
            deviceNpub = try Core.ensureDeviceKey()
        } catch {
            bootError = error.localizedDescription
            log.append("device key: \(error.localizedDescription)")
        }
        reloadOwnerKey()
        reloadInfo()
        tunnel.load()
        #if DEBUG
        debugRun.autoRunIfRequested()
        // -nmeshOpenURL <nmesh://invite/…>：リンクで開いたのと同じ処理（simctl openurl の確認ダイアログを避ける）
        if let s = UserDefaults.standard.string(forKey: "nmeshOpenURL"), let url = URL(string: s) { handleURL(url) }
        #endif
    }

    func reloadInfo() {
        info = try? Core.info()
        adminRoster = isAdmin ? try? Core.adminShow() : nil
        if !isAdmin && tab == .admin { tab = .devices }
    }

    func reloadOwnerKey() {
        ownerNpub = OwnerKeyStore.load().flatMap { try? Core.ownerNpub(nsec: $0) }
    }

    // ---- 状態（VPN の拡張か、Debug のアプリ内の実行から）----

    /// core が動いているか（VPN オン、または Debug のアプリ内の実行）。
    var running: Bool {
        #if DEBUG
        if demo { return true }
        if debugRun.running { return true }
        #endif
        return tunnel.phase == .on
    }

    func refresh() async {
        #if DEBUG
        if demo { return }
        if debugRun.running {
            status = Core.inProcessStatus()
            reloadInfoIfRosterChanged()
            await pingDirectPeers()
            return
        }
        #endif
        status = await tunnel.status()
        reloadInfoIfRosterChanged()
        await pingDirectPeers()
    }

    private func reloadInfoIfRosterChanged() {
        if let v = status?.roster_version, v != info?.roster?.version { reloadInfo() }
    }

    private func pingDirectPeers() async {
        for p in status?.peers ?? [] where p.state_code == "direct" {
            if let ms = try? await ping(p.ip) { pingMs[p.pubkey] = ms }
        }
    }

    func ping(_ to: String) async throws -> Double {
        #if DEBUG
        if demo { return 12 }
        if debugRun.running {
            return try await Task.detached { try Core.inProcessPing(to) }.value
        }
        #endif
        return try await tunnel.ping(to)
    }

    /// 管理の操作のあと：起動中の core に名簿と鍵を読み直させ、メンバーへ合図を送る。
    func notifyRosterChanged() async {
        reloadInfo()
        #if DEBUG
        if debugRun.running {
            await Task.detached { Core.inProcessReload() }.value
            return
        }
        #endif
        await tunnel.reload()
    }

    // ---- 一覧 ----

    var deviceRows: [DeviceRow] {
        guard let r = roster else { return [] }
        let peers = Dictionary((status?.peers ?? []).map { ($0.pubkey, $0) }, uniquingKeysWith: { a, _ in a })
        let me = info?.me?.pubkey
        let iso = ISO8601DateFormatter()
        return r.memberList.filter { $0.pubkey != me }.map { m in
            let p = peers[m.pubkey]
            let state: DeviceRow.State
            switch p?.state_code {
            case "direct": state = .direct
            case "no_direct": state = .noDirect
            case "trying": state = .trying
            default: state = .offline
            }
            return DeviceRow(member: m, fqdn: r.fqdn(m.name), state: state,
                             lastSeen: p?.last_handshake.flatMap { iso.date(from: $0) },
                             rx: p?.rx_bytes ?? 0, tx: p?.tx_bytes ?? 0)
        }
    }

    var connectedCount: Int { deviceRows.filter { $0.state == .direct }.count }

    // ---- 参加・抜ける ----

    func handleURL(_ url: URL) {
        // nmesh://invite/<招待の本体>
        guard url.scheme == "nmesh", url.host == "invite" else { return }
        pendingInvite = url.absoluteString
    }

    func join(_ invite: String) throws {
        try Core.join(invite)
        log.append("joined a network")
        reloadInfo()
        tab = .devices
        tunnel.setOn(true)
    }

    func leave() async throws {
        tunnel.setOn(false)
        #if DEBUG
        debugRun.markStopped() // core は Leave の中で止める（止まるまで待ってから消す）
        #endif
        try await Task.detached { try Core.leave() }.value
        log.append("left the network")
        status = nil
        pingMs = [:]
        reloadInfo()
    }

    // ---- 管理 ----

    func createNetwork(networkName: String, deviceName: String, domain: String) throws {
        // TODO(§17): 本人の鍵で「この端末を管理者に」の証明書に署名する（NIP-46）。
        // core にまだ証明書（admin_certs）がないので、今は今までの admin create に
        // §17.1 のドメインを渡すだけ。本人の鍵は名前（ドメイン）を決めるのにだけ使う。
        _ = try Core.adminCreate(deviceName: deviceName, networkName: networkName, domain: domain)
        log.append("created a network")
        reloadInfo()
        tab = .devices
    }

    func addDevice(pubkey: String, name: String) async throws -> AdminResult {
        let r = try Core.adminAdd(pubkey: pubkey, name: name)
        log.append("added a device to the roster")
        await notifyRosterChanged()
        return r
    }

    func removeDevice(_ name: String) async throws {
        _ = try Core.adminRemove(name: name)
        log.append("removed a device from the roster")
        await notifyRosterChanged()
    }

    // ---- 本人の鍵 ----

    func setOwnerKey(nsec: String) throws {
        let npub = try Core.ownerNpub(nsec: nsec)
        #if DEBUG
        if demo { ownerNpub = npub; return }
        #endif
        try OwnerKeyStore.save(nsec.trimmingCharacters(in: .whitespacesAndNewlines))
        ownerNpub = npub
        log.append("owner key saved to the Keychain")
    }

    func generateOwnerKey() throws {
        try setOwnerKey(nsec: try Core.generateOwnerKey())
    }

    func deleteOwnerKey() {
        OwnerKeyStore.delete()
        ownerNpub = nil
        log.append("owner key deleted from the Keychain")
    }

    #if DEBUG
    /// 見本の状態を入れる（Demo.swift から）。名簿や鍵は、見本のディレクトリに Go の API で本当に作ってある。
    func setDemo(device: String, status: CoreStatus?, owner: String?, ping: [String: Double]) {
        deviceNpub = device
        reloadInfo()
        self.status = status
        ownerNpub = owner
        pingMs = ping
    }
    #endif
}
