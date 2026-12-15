import Combine
import SwiftUI

/// 端末の一覧の1行（名簿のメンバーと、core の状態を合わせたもの）。
struct DeviceRow: Identifiable, Hashable {
    enum State: Hashable {
        case direct, noDirect, trying, offline
        /// 直接はつながらないが、中継役（名前）を通して届く（§23）
        case relayed(String)
        /// 届く（直接か中継）
        var isUp: Bool {
            if case .relayed = self { return true }
            return self == .direct
        }
    }
    let member: Member
    let fqdn: String
    let state: State
    let lastSeen: Date?
    let rx: Int64
    let tx: Int64
    var id: String { member.pubkey }
}

/// アプリ全体の状態。画面はここだけを見る。
/// 1台でいくつものネットワーク（DESIGN §21.7）：networks が一覧、selected が今開いているネットワーク。
/// info・status・adminRoster・caTrust は、開いているネットワークのもの（端末・管理・CA の案内の画面はそれを見る）。
@MainActor
final class AppModel: ObservableObject {
    enum Tab: Hashable { case devices, admin, keys, settings, debug }

    @Published var tab: Tab = .devices
    /// 参加の前の鍵の npub（招待で参加する画面を開くたびに新しく作る、§21.7）。
    @Published private(set) var deviceNpub = ""
    /// この端末のネットワーク（ディスクの状態）。
    @Published private(set) var networks: [NetEntry] = []
    /// すべてのネットワークの動いている状態（VPN か Debug のアプリ内の実行。止まっていれば nil）。
    @Published private(set) var nodeStatus: CoreNodeStatus?
    /// 開いているネットワークの ID（一覧から選ぶ。ネットワークが1つだけなら、それ）。
    @Published var selected: String? { didSet { if selected != oldValue { selectionChanged() } } }
    @Published private(set) var info: NetworkInfo?
    @Published private(set) var status: CoreStatus?
    @Published private(set) var adminRoster: AdminResult?
    /// 一覧の操作（オン・オフ、抜ける）のエラー。
    @Published var networkError: String?
    /// 参加した・作ったネットワーク（ホームが参加・作るの画面を閉じて、そのネットワークを開く）。
    @Published var addedNetwork: String?
    @Published private(set) var ownerNpub: String?
    @Published var pingMs: [String: Double] = [:]
    /// この iPhone が、名簿の CA を信頼しているか（ホームの「Safari で開けるようにする」のカード）。CA がなければ nil。
    @Published private(set) var caTrust: CATrust.Local?
    /// この iPhone が、この iPhone だけの CA（署名役の wss://127.0.0.1）を信頼しているか（つなぎ先の画面のカード）。
    @Published private(set) var localCATrust: CATrust.Local?
    /// 読み取った・リンクで開いた招待。入ると参加の確認を出す。
    @Published var pendingInvite: String?
    @Published var bootError: String?

    let tunnel = TunnelController()
    let log = LogFile(StateDirectory.logFile("app.log"))
    /// NIP-46 の署名役のアプリ側（承認の画面、本人の鍵）。
    lazy var signer = SignerModel(log: log)
    #if DEBUG
    let debugRun = DebugRunner()
    /// -nmeshDemo <画面>：見本のデータでその画面を開く（スクリーンショット用、Demo.swift）
    @Published var demoScreen: Demo.Screen?
    var demo: Bool { demoScreen != nil }
    #endif

    private var forward: [AnyCancellable] = []

    /// どれかのネットワークに入っている。
    var joined: Bool { !networks.isEmpty }
    /// 開いているネットワークの管理者か。
    var isAdmin: Bool { info?.is_admin ?? false }
    /// どれかのネットワークの管理者か（管理のタブを出す）。
    var isAnyAdmin: Bool { networks.contains { $0.is_admin } }
    var roster: Roster? { adminRoster?.roster ?? info?.roster }
    /// 開いているネットワークの一覧の1つ。
    var selectedEntry: NetEntry? { networks.first { $0.id == selected } }
    /// 一覧の行（名前、ドメイン、オン・オフ、端末の数とつながっている数、ぶつかり）。
    var networkRows: [NetworkRow] {
        let snap = nodeStatus.flatMap { try? JSONEncoder().encode($0) }.flatMap { try? JSONDecoder().decode(NodeStatusSnapshot.self, from: $0) }
        return NetworkRow.rows(entries: networks, status: snap)
    }

    private var booted = false

    /// 初めての起動：端末の鍵がなければ作る（Go の Init）。1回だけ。
    func bootstrap() {
        guard !booted else { return }
        booted = true
        #if DEBUG
        if let name = UserDefaults.standard.string(forKey: "nmeshDemo") {
            Demo.prepare(name, model: self)
            return
        }
        resetOwnerKeysForTestIfRequested()
        debugRun.onChange = { [weak self] in self?.reloadInfo() }
        forward.append(debugRun.objectWillChange.sink { [weak self] _ in self?.objectWillChange.send() })
        // -nmeshAuto 1 では Debug タブを開く。-nmeshTab devices で端末の一覧を開く（スクリーンショット用）
        if UserDefaults.standard.bool(forKey: "nmeshAuto") {
            tab = UserDefaults.standard.string(forKey: "nmeshTab") == "devices" ? .devices : .debug
        }
        #endif
        forward.append(tunnel.objectWillChange.sink { [weak self] _ in self?.objectWillChange.send() })
        forward.append(signer.objectWillChange.sink { [weak self] _ in self?.objectWillChange.send() })
        do {
            deviceNpub = try Core.ensureDeviceKey()
        } catch {
            bootError = error.localizedDescription
            log.append("device key: \(error.localizedDescription)")
        }
        if let s = UserDefaults.standard.string(forKey: "nmeshNet") { selected = s }
        signer.start()
        reloadOwnerKey()
        reloadInfo()
        tunnel.load()
        #if DEBUG
        importOwnerForTestIfRequested()
        if UserDefaults.standard.bool(forKey: "nmeshLocalSigner") { debugRun.startLocalSignerOnly() }
        debugRun.autoRunIfRequested()
        // -nmeshOpenURL <nmesh://invite/…>：リンクで開いたのと同じ処理（simctl openurl の確認ダイアログを避ける）
        if let s = UserDefaults.standard.string(forKey: "nmeshOpenURL"), let url = URL(string: s) { handleURL(url) }
        #endif
    }

    /// ネットワークの一覧と、開いているネットワークの要約を読み直す。
    func reloadInfo() {
        networks = (try? Core.networks()) ?? []
        if let s = selected, !networks.contains(where: { $0.id == s }) { selected = nil }
        if selected == nil, networks.count == 1 { selected = networks[0].id }
        loadSelected()
    }

    private func loadSelected() {
        guard let net = selected else {
            info = nil
            adminRoster = nil
            status = nil
            caTrust = nil
            if tab == .admin { tab = .devices }
            return
        }
        info = try? Core.info(net: net)
        adminRoster = isAdmin ? try? Core.adminShow(net: net) : nil
        status = nodeStatus?.networks?.first { $0.network == net }
        // 管理のタブはネットワークが1つだけのとき（2つ以上なら、各ネットワークの詳細から）
        if tab == .admin && !(isAdmin && networks.count == 1) { tab = .devices }
    }

    private func selectionChanged() {
        pingMs = [:]
        caTrust = nil
        loadSelected()
        refreshCATrust()
    }

    /// 名簿の CA を、この iPhone が信頼しているか見直す（ネットワークの画面を開いたとき、アプリに戻ったとき）。
    func refreshCATrust() {
        guard let net = selected, roster?.ca != nil, let der = (try? Core.caInfo(net: net))?.der else { caTrust = nil; return }
        Task {
            let t = await Task.detached { CATrust.evaluate(der: der) }.value
            if selected == net { caTrust = t }
        }
    }

    /// ネットワークごとの CA の信頼（一覧の CA のカード、§21.7）。ネットワーク ID → 信頼しているか。CA のないネットワークは入らない。
    @Published private(set) var caTrustByNetwork: [String: CATrust.Local] = [:]

    /// 一覧の CA のカードのために、全部のネットワークの CA の信頼を見直す。
    func refreshAllCATrust() {
        let nets = networks.map(\.id)
        Task {
            var out: [String: CATrust.Local] = [:]
            for net in nets {
                guard let der = (try? Core.caInfo(net: net))?.der else { continue }
                out[net] = await Task.detached { CATrust.evaluate(der: der) }.value
            }
            caTrustByNetwork = out
        }
    }

    /// この iPhone だけの CA を、この iPhone が信頼しているか見直す（つなぎ先の画面を開いたとき、アプリに戻ったとき）。
    func refreshLocalCATrust() {
        guard let der = (try? Core.localCAInfo())?.der else { localCATrust = nil; return }
        Task {
            let t = await Task.detached { CATrust.evaluate(der: der) }.value
            localCATrust = t
        }
    }

    /// 本人の鍵を読み直す。ownerNpub（ネットワークを作るときの既定のドメイン、§17）は最初に取り込んだ鍵。
    func reloadOwnerKey() {
        signer.reloadOwner()
        ownerNpub = signer.keys.first?.npub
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
            setNodeStatus(Core.inProcessNodeStatus().flatMap { try? JSONDecoder().decode(CoreNodeStatus.self, from: $0) })
            await pingDirectPeers()
            return
        }
        #endif
        setNodeStatus(await tunnel.status())
        await pingDirectPeers()
    }

    private func setNodeStatus(_ s: CoreNodeStatus?) {
        nodeStatus = s
        status = selected.flatMap { net in s?.networks?.first { $0.network == net } }
        // 名簿が変わった（版が上がった、初めて届いた）なら、一覧と要約を読み直す
        let changed = (s?.networks ?? []).contains { st in
            guard let v = st.roster_version, v > 0 else { return false }
            let e = networks.first { $0.id == st.network }
            return e == nil || (st.network == selected && v != info?.roster?.version) || (e?.members ?? 0) == 0
        }
        if changed { reloadInfo() }
    }

    private func pingDirectPeers() async {
        for p in status?.peers ?? [] where p.state_code == "direct" || p.state_code == "relayed" {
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

    /// 管理の操作のあと：起動中の core に、開いているネットワークの名簿と鍵を読み直させ、メンバーへ合図を送る。
    func notifyRosterChanged() async {
        reloadInfo()
        let net = selected
        #if DEBUG
        if debugRun.running {
            await Task.detached { Core.inProcessReload(net: net) }.value
            return
        }
        #endif
        await tunnel.reload(net: net)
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
            case "relayed": state = .relayed(p?.via ?? "")
            case "no_direct": state = .noDirect
            case "trying": state = .trying
            default: state = .offline
            }
            return DeviceRow(member: m, fqdn: r.fqdn(m.name), state: state,
                             lastSeen: p?.last_handshake.flatMap { iso.date(from: $0) },
                             rx: p?.rx_bytes ?? 0, tx: p?.tx_bytes ?? 0)
        }
    }

    var connectedCount: Int { deviceRows.filter { $0.state.isUp }.count }

    // ---- 参加・抜ける ----

    func handleURL(_ url: URL) {
        // nmesh://invite/<招待の本体>
        guard url.scheme == "nmesh", url.host == "invite" else { return }
        pendingInvite = url.absoluteString
    }

    /// 招待で参加する画面を開いたとき：ほかのネットワークに入っていれば、新しい参加の前の鍵を作る（§21.7。
    /// 2人の管理者に同じ ID を見せない）。まだどこにも入っていなければ、最初に作った鍵のまま。
    func prepareJoinID() {
        #if DEBUG
        if demo { return }
        #endif
        do {
            deviceNpub = networks.isEmpty ? try Core.ensureDeviceKey() : try Core.newJoinID()
            bootError = nil
        } catch {
            bootError = error.localizedDescription
        }
    }

    /// 参加した・作ったネットワークを開き、動いている core に知らせる（VPN がオフなら入れる）。
    /// 返すのは、オンのネットワークが多すぎてオフで足したとき true。
    private func added(_ r: JoinResult) async -> Bool {
        reloadInfo()
        selected = r.network
        tab = .devices
        addedNetwork = r.network
        #if DEBUG
        if debugRun.running {
            debugRun.networksChanged()
            return r.disabled ?? false
        }
        #endif
        if tunnel.isOn {
            do { _ = try await tunnel.networkCommand("net-added " + r.network) } catch { networkError = error.localizedDescription }
        } else {
            tunnel.setOn(true)
        }
        return r.disabled ?? false
    }

    @discardableResult
    func join(_ invite: String) async throws -> Bool {
        let r = try Core.joinNetwork(invite)
        log.append("joined a network")
        return await added(r)
    }

    /// ネットワーク net をオン・オフする（動いていれば、トンネルを止めずに）。
    func setEnabled(_ net: String, on: Bool) async {
        networkError = nil
        do {
            #if DEBUG
            if debugRun.running {
                try Core.setNetworkEnabled(net, on: on) // このプロセスの core が止めずに反映する
                reloadInfo()
                return
            }
            #endif
            if try await !tunnel.networkCommand("net-enable \(net) \(on ? "on" : "off")") {
                try Core.setNetworkEnabled(net, on: on)
            }
            log.append("network \(on ? "on" : "off")")
        } catch {
            networkError = error.localizedDescription
        }
        reloadInfo()
    }

    /// ネットワーク net から抜ける（鍵ごと消す）。ほかのネットワークと署名役は動き続ける。
    func leave(_ net: String) async throws {
        #if DEBUG
        if debugRun.running {
            try await Task.detached { try Core.leaveNetwork(net) }.value
            finishLeave(net)
            return
        }
        #endif
        if try await !tunnel.networkCommand("net-leave " + net) {
            try await Task.detached { try Core.leaveNetwork(net) }.value
        }
        finishLeave(net)
    }

    private func finishLeave(_ net: String) {
        log.append("left a network")
        if selected == net { selected = nil }
        pingMs = [:]
        reloadInfo()
        if networks.isEmpty, tunnel.isOn, !signer.hasKeys { tunnel.setOn(false) }
    }

    // ---- 管理 ----

    @discardableResult
    func createNetwork(networkName: String, deviceName: String, domain: String) async throws -> Bool {
        // TODO(§17): 本人の鍵で「この端末を管理者に」の証明書に署名する（NIP-46）。
        // core にまだ証明書（admin_certs）がないので、今は今までの admin create に
        // §17.1 のドメインを渡すだけ。本人の鍵は名前（ドメイン）を決めるのにだけ使う。
        let r = try Core.createNetwork(deviceName: deviceName, networkName: networkName, domain: domain)
        log.append("created a network")
        return await added(r)
    }

    func addDevice(pubkey: String, name: String, reach: String, asAdmin: Bool = false) async throws -> AdminResult {
        let r = try Core.adminAdd(pubkey: pubkey, name: name, reach: reach, asAdmin: asAdmin, net: selected)
        log.append("added a device to the roster")
        await notifyRosterChanged()
        return r
    }

    /// 端末が話してよい相手を変える（§20）。reach が空なら全員。
    func setReach(_ name: String, reach: String) async throws {
        _ = try Core.adminReach(name: name, reach: reach, net: selected)
        log.append("changed a device's reach")
        await notifyRosterChanged()
    }

    /// 端末に中継を任せるか（§23）。
    func setRelay(_ name: String, on: Bool) async throws {
        _ = try Core.adminRelay(name: name, on: on, net: selected)
        log.append("changed a device's relay")
        await notifyRosterChanged()
    }

    /// 端末を出口にするか（§25）。
    func setExitNode(_ name: String, on: Bool) async throws {
        _ = try Core.adminExit(name: name, on: on, net: selected)
        log.append("changed a device's exit node")
        await notifyRosterChanged()
    }

    /// この iPhone が使う出口を選ぶ（name が空ならやめる、§25）。名簿には書かない。
    func useExit(_ net: String, name: String) async {
        networkError = nil
        do {
            #if DEBUG
            if debugRun.running {
                try Core.setExit(net, name: name)
                await refresh()
                return
            }
            #endif
            if try await !tunnel.networkCommand("exit \(net)" + (name.isEmpty ? "" : " " + name)) {
                try Core.setExit(net, name: name)
            }
            log.append(name.isEmpty ? "stopped using an exit node" : "using an exit node")
        } catch {
            networkError = error.localizedDescription
        }
        await refresh()
    }

    /// 出口を使っているネットワークの出口（VPN の行に「出口：名前」と出す、§25）。
    var exitInUse: NodeStatusSnapshot.Exit? {
        (nodeStatus?.networks ?? []).compactMap(\.exit).first { $0.problem == nil || $0.problem?.isEmpty == true }
    }

    /// 端末を管理者にする・戻す（§24）。
    func setAdmin(_ name: String, on: Bool) async throws {
        _ = try Core.adminSetAdmin(name: name, on: on, net: selected)
        log.append(on ? "made a device an admin" : "made a device a member")
        await notifyRosterChanged()
    }

    /// 経路を足す・置き換える（§22）。
    func saveRoute(_ f: RouteForm) async throws {
        _ = try Core.adminRouteAdd(via: f.via, cidrs: f.coreCIDRs, dns: f.coreDNS, users: f.coreUsers, net: selected)
        log.append("saved a route")
        await notifyRosterChanged()
    }

    func removeRoute(via: String) async throws {
        _ = try Core.adminRouteRemove(via: via, net: selected)
        log.append("removed a route")
        await notifyRosterChanged()
    }

    func removeDevice(_ name: String) async throws {
        _ = try Core.adminRemove(name: name, net: selected)
        log.append("removed a device from the roster")
        await notifyRosterChanged()
    }

    // ---- 本人の鍵 ----

    /// 本人の鍵を取り込む（nsec か ncryptsec）。nmesh は作らない・書き出さない。npub を返す。
    @discardableResult
    func importOwnerKey(secret: String, passphrase: String) async throws -> String {
        #if DEBUG
        if demo {
            let k = try Core.parseOwnerSecret(secret, passphrase: passphrase)
            ownerNpub = Core.npub(hex: k.pubkey)
            return ownerNpub ?? ""
        }
        #endif
        let npub = try signer.importOwner(secret: secret, passphrase: passphrase)
        reloadOwnerKey()
        await startSigner()
        return npub
    }

    /// 消す（画面で確かめてから）。その鍵に結ばれたアプリも外す。鍵がなくなったら、この iPhone の中の署名役も止める。
    func removeOwnerKey(_ pubkey: String) async {
        #if DEBUG
        if demo { return }
        #endif
        signer.removeOwner(pubkey)
        reloadOwnerKey()
        guard !signer.hasKeys else { return }
        #if DEBUG
        if debugRun.running { Core.stopLocalSigner(); return }
        #endif
        await tunnel.stopSigner()
    }

    /// 本人の鍵を取り込んだあと、動いている core で署名役を始める（拡張か、Debug のアプリ内の実行）。
    func startSigner() async {
        #if DEBUG
        if demo { return }
        if debugRun.running {
            debugRun.startSigner()
            return
        }
        #endif
        await tunnel.startSigner()
    }

    #if DEBUG
    /// 試験用（sim-test.sh、sim-local-signer-test.sh）：状態ディレクトリの owner-import.txt（試験の中で作った使い捨ての鍵、1 行に 1 つ）を
    /// 取り込み、消す。owner-legacy.txt（hex の秘密鍵）は、前の版の形の Keychain の項目として置き、今の形へ移させる。
    /// 試験用：owner-reset.txt があれば、Keychain の本人の鍵を全部消す（シミュレータの Keychain はアプリを消しても残る）。
    /// 起動のいちばん初め（前の鍵の項目を移す前）に呼ぶ。
    private func resetOwnerKeysForTestIfRequested() {
        let reset = StateDirectory.url.appendingPathComponent("owner-reset.txt")
        guard FileManager.default.fileExists(atPath: reset.path) else { return }
        try? FileManager.default.removeItem(at: reset)
        OwnerKeyStore.removeAllForTest()
    }

    private func importOwnerForTestIfRequested() {
        let legacy = StateDirectory.url.appendingPathComponent("owner-legacy.txt")
        if let s = try? String(contentsOf: legacy, encoding: .utf8) {
            try? FileManager.default.removeItem(at: legacy)
            let sk = s.trimmingCharacters(in: .whitespacesAndNewlines)
            if let k = try? Core.parseOwnerSecret(sk, passphrase: "") {
                OwnerKeyStore.saveLegacyForTest(secretHex: k.sk, pubkey: k.pubkey)
                reloadOwnerKey() // ここで移す
                log.append("test: legacy owner key placed (\(signer.keys.count) key(s) after migration)")
            }
        }
        let f = StateDirectory.url.appendingPathComponent("owner-import.txt")
        guard let s = try? String(contentsOf: f, encoding: .utf8) else { return }
        try? FileManager.default.removeItem(at: f)
        do {
            var out: [String] = []
            for line in s.split(separator: "\n") where !line.trimmingCharacters(in: .whitespaces).isEmpty {
                out.append(try signer.importOwner(secret: String(line), passphrase: ""))
            }
            reloadOwnerKey()
            try? "ok \(out.joined(separator: " "))\n".write(to: StateDirectory.url.appendingPathComponent("owner-import.result"), atomically: true, encoding: .utf8)
        } catch {
            log.append("test owner import: \(error.localizedDescription)")
            try? "error: \(error.localizedDescription)\n".write(to: StateDirectory.url.appendingPathComponent("owner-import.result"), atomically: true, encoding: .utf8)
        }
    }

    /// 見本の状態を入れる（Demo.swift から）。名簿や鍵は、見本のディレクトリに Go の API で本当に作ってある。
    func setDemo(device: String, status: CoreStatus?, owner: String?, ping: [String: Double]) {
        deviceNpub = device
        reloadInfo()
        if let status { nodeStatus = CoreNodeStatus(dns_ip: status.dns_ip, networks: [status]) }
        self.status = status
        ownerNpub = owner
        pingMs = ping
    }
    #endif
}
