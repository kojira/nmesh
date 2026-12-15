import SwiftUI

/// ① ホーム。ネットワークが1つ（かまだない）なら、今までと同じ：VPN のスイッチと端末の一覧（一覧を飛ばして詳細を出す、§21.7）。
/// 2つ以上なら、ネットワークの一覧（名前、ドメイン、オン・オフ、端末の数）→ ネットワークの詳細。
/// どちらも「＋」から「招待で参加する」「新しいネットワークを作る」。
struct HomeView: View {
    @EnvironmentObject var model: AppModel
    @ObservedObject var tunnel: TunnelController
    @State private var showJoin = false
    @State private var showCreate = false
    @State private var openNetwork: String?

    var body: some View {
        NavigationView {
            Group {
                if model.networks.count > 1 {
                    NetworkListView(tunnel: tunnel, openNetwork: $openNetwork)
                } else {
                    SingleNetworkView(tunnel: tunnel)
                }
            }
            .background(links)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) { addMenu }
            }
        }
        .navigationViewStyle(.stack)
        // 画面が出ている間、3秒ごとに状態を読み直す（画面を閉じると止まる）
        .task {
            while !Task.isCancelled {
                await model.refresh()
                try? await Task.sleep(nanoseconds: 3_000_000_000)
            }
        }
        .onReceive(model.$pendingInvite) { if $0 != nil { showJoin = true } }
        .onReceive(model.$addedNetwork) { net in
            guard let net else { return }
            showJoin = false
            showCreate = false
            model.addedNetwork = nil
            if model.networks.count > 1 {
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.6) { openNetwork = net }
            }
        }
    }

    private var links: some View {
        VStack {
            NavigationLink(destination: JoinView(), isActive: $showJoin) { EmptyView() }
            NavigationLink(destination: CreateNetworkView(), isActive: $showCreate) { EmptyView() }
        }
        .hidden()
    }

    private var addMenu: some View {
        Menu {
            Button { showJoin = true } label: { Label("Join a network", systemImage: "qrcode.viewfinder") }
            Button { showCreate = true } label: { Label("Create a new network", systemImage: "plus.circle") }
        } label: {
            Image(systemName: "plus").accessibilityLabel(Text("Add a network"))
        }
    }
}

/// VPN 全体のスイッチ（トンネルは1つ。オンのネットワークを全部乗せる）。
struct VPNCard: View {
    @EnvironmentObject var model: AppModel
    @ObservedObject var tunnel: TunnelController
    /// 1つのネットワークだけのとき、その端末の数を出す。
    var single = false

    var body: some View {
        Toggle(isOn: Binding(get: { tunnel.isOn }, set: { tunnel.setOn($0) })) {
            VStack(alignment: .leading, spacing: 2) {
                Text(vpnTitle).font(.title3.bold())
                if model.running {
                    if single {
                        Text("Connected to \(model.connectedCount) of \(model.deviceRows.count) devices")
                            .font(.subheadline).foregroundColor(.secondary)
                    } else {
                        Text("\(model.networks.filter(\.enabled).count) of \(model.networks.count) networks on")
                            .font(.subheadline).foregroundColor(.secondary)
                    }
                    if let e = model.exitInUse {
                        Text(e.connected ? "Exit node: \(e.name)" : "Exit node: \(e.name) (not connected directly)")
                            .font(.subheadline).foregroundColor(e.connected ? .secondary : .orange)
                    }
                }
            }
        }
        .toggleStyle(SwitchToggleStyle(tint: .green))
        .padding(.vertical, 6)
        if let p = tunnel.problem {
            ErrorText(title: p, detail: tunnel.problemDetail)
            #if DEBUG
            Text("In Debug builds, use the Debug tab.")
                .font(.footnote).foregroundColor(.secondary)
            #endif
        }
    }

    private var vpnTitle: LocalizedStringKey {
        switch tunnel.phase {
        case .on: return "VPN on"
        case .connecting: return "Connecting…"
        case .disconnecting: return "Disconnecting…"
        default:
            #if DEBUG
            if model.running { return "Running in the app (Debug)" }
            #endif
            return "VPN off"
        }
    }
}

/// ネットワークが1つだけのときのホーム（今までの画面）。
struct SingleNetworkView: View {
    @EnvironmentObject var model: AppModel
    @ObservedObject var tunnel: TunnelController

    var body: some View {
        List {
            Section { VPNCard(tunnel: tunnel, single: true) }
            if model.roster?.ca != nil && model.caTrust != .trusted {
                Section { CAGuideCard(net: model.selected) }
            }
            if let entry = model.selectedEntry, !entry.enabled {
                Section { NetworkOffNotice(net: entry.id) }
            }
            if let p = model.status?.conflict ?? model.status?.error, !p.isEmpty {
                Section { ErrorText(title: "This network isn't running", detail: p) }
            }
            DevicesSection()
            if let net = model.selected { ExitSection(net: net) }
        }
        .listStyle(.insetGrouped)
        .refreshable { await model.refresh() }
        .onAppear { model.refreshCATrust() }
        .onReceive(NotificationCenter.default.publisher(for: UIApplication.willEnterForegroundNotification)) { _ in model.refreshCATrust() }
        .navigationTitle(networkTitle(model.roster))
        .toolbar {
            ToolbarItem(placement: .navigationBarLeading) {
                if let d = model.roster?.domain { Text(d).font(.caption).foregroundColor(.secondary) }
            }
        }
    }
}

/// ネットワーク名。名前のないネットワーク（CLI で --name なし）なら「端末」。
func networkTitle(_ r: Roster?) -> Text {
    if let n = r?.name, !n.isEmpty { return Text(verbatim: n) }
    return Text("Devices")
}

/// オフのネットワーク：オンにするボタン。
struct NetworkOffNotice: View {
    let net: String
    @EnvironmentObject var model: AppModel
    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("This network is off").font(.body.weight(.semibold))
            Button("Turn on") { Task { await model.setEnabled(net, on: true) } }
        }
    }
}

/// 開いているネットワークの端末の一覧。
struct DevicesSection: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        Section {
            if model.deviceRows.isEmpty {
                Text(model.roster == nil ? "Connecting…" : "No other devices yet.")
                    .foregroundColor(.secondary)
            }
            ForEach(model.deviceRows) { row in
                NavigationLink(destination: DeviceDetailView(row: row)) { DeviceRowView(row: row, ping: model.pingMs[row.id]) }
            }
        } header: {
            Text("Devices")
        } footer: {
            if let me = model.info?.me {
                Text("This device: \(me.name) · \(me.ip)")
            }
        }
    }
}

/// この iPhone が使う出口（§25）：なし か、管理者が出口にした端末。名簿には書かない。
/// 使える出口がなく、選んでもいなければ出さない。
struct ExitSection: View {
    let net: String
    @EnvironmentObject var model: AppModel

    var body: some View {
        let st = model.status?.network == net ? model.status : nil
        let exits = st?.exits ?? []
        let chosen = st?.exit
        if !exits.isEmpty || chosen != nil {
            Section {
                Picker("Exit node", selection: Binding(get: { chosen?.name ?? "" }, set: { name in Task { await model.useExit(net, name: name) } })) {
                    Text("None").tag("")
                    ForEach(exits, id: \.self) { Text(verbatim: $0).tag($0) }
                    if let c = chosen?.name, !exits.contains(c) { Text(verbatim: c).tag(c) }
                }
                if let p = chosen?.problem, !p.isEmpty {
                    ErrorText(title: "Can't use this exit node", detail: p)
                } else if let c = chosen, !c.connected {
                    Text("Not connected directly to \(c.name). Internet traffic is blocked until it connects.")
                        .font(.footnote).foregroundColor(.orange)
                }
            } footer: {
                Text("Sends this iPhone's internet traffic (IPv4) through that device. IPv6 is blocked while it's on. The exit device sees where your traffic goes.")
            }
        }
    }
}

/// ネットワークが2つ以上のとき：ネットワークの一覧（§21.7）。
struct NetworkListView: View {
    @EnvironmentObject var model: AppModel
    @ObservedObject var tunnel: TunnelController
    @Binding var openNetwork: String?

    var body: some View {
        List {
            Section { VPNCard(tunnel: tunnel) }
            // ネットワークごとの CA の案内（まだ信頼していないものだけ）
            ForEach(model.networks.filter { model.caTrustByNetwork[$0.id].map { $0 != .trusted } ?? false }) { e in
                Section { CAGuideCard(net: e.id, networkName: e.displayName) }
            }
            Section {
                ForEach(model.networkRows) { row in
                    NavigationLink(tag: row.id, selection: $openNetwork) {
                        NetworkDetailView(net: row.id)
                    } label: {
                        NetworkRowView(row: row)
                    }
                }
            } header: {
                Text("Networks")
            }
            if let e = model.networkError {
                Section { ErrorText(title: "Couldn't change the network", detail: e) }
            }
        }
        .listStyle(.insetGrouped)
        .refreshable { await model.refresh() }
        .onAppear { model.refreshAllCATrust() }
        .onReceive(NotificationCenter.default.publisher(for: UIApplication.willEnterForegroundNotification)) { _ in model.refreshAllCATrust() }
        .navigationTitle(Text("Networks"))
    }
}

/// 一覧の1行：名前、ドメイン、端末の数とつながっている数、ぶつかり、オン・オフのスイッチ。
struct NetworkRowView: View {
    let row: NetworkRow
    @EnvironmentObject var model: AppModel

    var body: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(verbatim: row.name).font(.body.weight(.semibold))
                    if row.isAdmin { Image(systemName: "person.badge.key").font(.caption).foregroundColor(.secondary).accessibilityLabel(Text("Admin")) }
                }
                Text(verbatim: row.domain).font(.footnote).foregroundColor(.secondary)
                Text(summary).font(.footnote).foregroundColor(.secondary)
                if let p = row.problem {
                    Label(p, systemImage: "exclamationmark.triangle").font(.footnote).foregroundColor(.orange).lineLimit(3)
                }
            }
            Spacer(minLength: 8)
            Toggle("", isOn: Binding(get: { row.enabled }, set: { on in Task { await model.setEnabled(row.id, on: on) } }))
                .labelsHidden()
                .accessibilityLabel(Text(verbatim: row.name))
        }
        .padding(.vertical, 2)
    }

    private var summary: String {
        if !row.enabled { return NSLocalizedString("Off", comment: "") }
        if model.running && row.running {
            return String(format: NSLocalizedString("%lld of %lld devices online", comment: ""), Int64(row.online), Int64(row.devices))
        }
        return String(format: NSLocalizedString("%lld devices", comment: ""), Int64(row.devices))
    }
}

/// ネットワークの詳細（§21.7）：オン・オフ、CA の案内、端末の一覧、管理（管理者のとき）、この端末の名前と ID、抜ける。
struct NetworkDetailView: View {
    let net: String
    @EnvironmentObject var model: AppModel
    @State private var confirmLeave = false
    @State private var error: String?

    var body: some View {
        List {
            if let e = model.selectedEntry, e.id == net {
                Section {
                    Toggle(isOn: Binding(get: { e.enabled }, set: { on in Task { await model.setEnabled(net, on: on) } })) {
                        Text("On")
                    }
                    if let p = model.status?.conflict ?? model.status?.error, !p.isEmpty {
                        ErrorText(title: "This network isn't running", detail: p)
                    }
                    if let w = model.status?.warning, !w.isEmpty { ErrorText(title: "Warning", detail: w) }
                    if let err = model.networkError { ErrorText(title: "Couldn't change the network", detail: err) }
                }
                if model.roster?.ca != nil && model.caTrust != .trusted {
                    Section { CAGuideCard(net: net) }
                }
                DevicesSection()
                ExitSection(net: net)
                Section {
                    if model.isAdmin {
                        NavigationLink(destination: AdminView(embedded: true)) { Label("Manage this network", systemImage: "person.badge.key") }
                    }
                    if model.roster?.ca != nil {
                        NavigationLink(destination: CAGuideView(net: net)) { Text("Certificate for browsers") }
                    }
                    NavigationLink(destination: RelaysView(relays: model.info?.relays ?? [])) {
                        HStack {
                            Text("Relays")
                            Spacer()
                            Text("\(model.info?.relays?.count ?? 0)").foregroundColor(.secondary)
                        }
                    }
                }
                Section {
                    if let me = model.info?.me { LabeledRow(title: "This device's name", value: me.name) }
                    CopyRow(title: "This device's ID", value: e.device_npub, display: shortKey(e.device_npub))
                    LabeledRow(title: "Address range", value: model.roster?.cidr ?? e.cidr ?? "—")
                }
                Section {
                    Button("Leave this network", role: .destructive) { confirmLeave = true }
                } footer: {
                    if model.isAdmin && (model.roster?.admins.count ?? 1) <= 1 {
                        Text("Nobody can manage this network after you leave.")
                    }
                }
                if let error { Section { ErrorText(title: "Couldn't leave the network", detail: error) } }
            }
        }
        .listStyle(.insetGrouped)
        .refreshable { await model.refresh() }
        .onAppear {
            if model.selected != net { model.selected = net }
            model.refreshCATrust()
        }
        .navigationTitle(networkTitle(model.roster))
        .navigationBarTitleDisplayMode(.inline)
        .confirmationDialog(Text("Leave the network?"), isPresented: $confirmLeave, titleVisibility: .visible) {
            Button("Leave", role: .destructive) {
                Task {
                    do { try await model.leave(net); error = nil } catch { self.error = error.localizedDescription }
                }
            }
        } message: {
            Text("Access is removed. You'll need a new invite to come back.")
        }
    }
}

struct DeviceRowView: View {
    let row: DeviceRow
    let ping: Double?

    var body: some View {
        HStack(spacing: 12) {
            StateDot(state: row.state)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(row.member.name).font(.body.weight(.semibold))
                    if row.member.exit == true {
                        Text("Exit node").font(.caption2.weight(.semibold)).foregroundColor(.secondary)
                            .padding(.horizontal, 5).padding(.vertical, 1)
                            .overlay(RoundedRectangle(cornerRadius: 4).stroke(Color.secondary.opacity(0.5)))
                    }
                }
                HStack(spacing: 4) {
                    Text(row.member.ip)
                    Text("·")
                    Text(row.state.label)
                    if row.state.isUp, let ping {
                        Text("·")
                        Text("\(Int(ping.rounded())) ms")
                    } else if !row.state.isUp, let seen = row.lastSeen {
                        Text("·")
                        Text(relative(seen))
                    }
                }
                .font(.footnote).foregroundColor(.secondary).lineLimit(1)
            }
        }
        .padding(.vertical, 2)
        .accessibilityElement(children: .combine)
    }
}

/// ② 端末の詳細：コピー、Safari で開く、ping、保存した組み合わせ。
struct DeviceDetailView: View {
    let row: DeviceRow
    @EnvironmentObject var model: AppModel
    @Environment(\.openURL) private var openURL
    @State private var scheme = "http"
    @State private var port = ""
    @State private var pingResult: String?
    @State private var pinging = false
    @State private var shortcuts: [WebShortcut] = []
    @State private var newShortcutName = ""
    @State private var addingShortcut = false

    var body: some View {
        Form {
            Section {
                CopyRow(title: "Name", value: row.fqdn)
                CopyRow(title: "IP", value: row.member.ip)
                LabeledRow(title: "Status", value: "")
                    .overlay(HStack { Spacer(); StateDot(state: row.state); Text(row.state.label) })
                if let ms = model.pingMs[row.id] { LabeledRow(title: "Ping", value: "\(Int(ms.rounded())) ms") }
                if let seen = row.lastSeen {
                    HStack {
                        Text("Last seen").foregroundColor(.secondary)
                        Spacer()
                        Text(relative(seen))
                    }
                }
                LabeledRow(title: "Received / Sent", value: "\(bytes(row.rx)) / \(bytes(row.tx))")
            }
            Section {
                Picker("Scheme", selection: $scheme) {
                    Text(verbatim: "http").tag("http")
                    Text(verbatim: "https").tag("https")
                }
                .pickerStyle(.segmented)
                HStack {
                    Text("Port")
                    TextField(scheme == "https" ? "443" : "80", text: $port).keyboardType(.numberPad).multilineTextAlignment(.trailing)
                }
                Button { open(scheme: scheme, port: Int(port)) } label: { Label("Open in a browser", systemImage: "safari") }
                Button { addingShortcut = true } label: { Label("Save as a shortcut", systemImage: "star") }
            } header: {
                Text("Open in a browser")
            } footer: {
                if model.roster?.ca != nil && model.caTrust != .trusted {
                    Text("For https, trust the certificate first.")
                }
            }
            if !shortcuts.isEmpty {
                Section {
                    ForEach(shortcuts) { s in
                        Button { open(scheme: s.scheme, port: s.port) } label: {
                            HStack {
                                Text(s.name)
                                Spacer()
                                Text(verbatim: "\(s.scheme) \(s.port)").foregroundColor(.secondary)
                            }
                        }
                    }
                    .onDelete { idx in
                        shortcuts.remove(atOffsets: idx)
                        ShortcutStore.save(shortcuts, for: row.id)
                    }
                } header: { Text("Shortcuts") }
            }
            Section {
                Button {
                    Task { await ping() }
                } label: {
                    HStack {
                        Label("Ping again", systemImage: "waveform.path.ecg")
                        Spacer()
                        if pinging { ProgressView() } else if let pingResult { Text(pingResult).foregroundColor(.secondary) }
                    }
                }
                .disabled(pinging || !model.running)
            }
        }
        .navigationTitle(Text(row.member.name))
        .navigationBarTitleDisplayMode(.inline)
        .onAppear { shortcuts = ShortcutStore.load(for: row.id) }
        .alert("Save as a shortcut", isPresented: $addingShortcut) {
            TextField("Name", text: $newShortcutName)
            Button("Save") { saveShortcut() }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(verbatim: "\(scheme)://\(row.fqdn)\(port.isEmpty ? "" : ":" + port)")
        }
    }

    private func bytes(_ n: Int64) -> String {
        ByteCountFormatter.string(fromByteCount: n, countStyle: .binary)
    }

    private func open(scheme: String, port: Int?) {
        var c = URLComponents()
        c.scheme = scheme
        c.host = row.fqdn
        c.port = port
        c.path = "/"
        if let url = c.url { openURL(url) }
    }

    private func saveShortcut() {
        let name = newShortcutName.trimmingCharacters(in: .whitespaces)
        guard !name.isEmpty else { return }
        shortcuts.append(WebShortcut(name: name, scheme: scheme, port: Int(port) ?? (scheme == "https" ? 443 : 80)))
        ShortcutStore.save(shortcuts, for: row.id)
        newShortcutName = ""
    }

    private func ping() async {
        pinging = true
        defer { pinging = false }
        do {
            let ms = try await model.ping(row.member.ip)
            model.pingMs[row.id] = ms
            pingResult = String(format: "%.1f ms", ms)
        } catch {
            pingResult = NSLocalizedString("No reply", comment: "") + " (" + error.localizedDescription + ")"
        }
    }
}

/// 「3日前」「3 days ago」（端末の言語で）。
func relative(_ date: Date) -> String {
    let f = RelativeDateTimeFormatter()
    f.dateTimeStyle = .named // 「たった今」「now」
    f.unitsStyle = .full
    return f.localizedString(for: date, relativeTo: Date())
}
