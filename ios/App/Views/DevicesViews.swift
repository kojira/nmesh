import SwiftUI

/// ① ホーム：VPN のスイッチと端末の一覧。
struct HomeView: View {
    @EnvironmentObject var model: AppModel
    @ObservedObject var tunnel: TunnelController

    var body: some View {
        NavigationView {
            List {
                Section {
                    vpnCard
                    if let p = tunnel.problem {
                        ErrorText(title: p, detail: tunnel.problemDetail)
                        #if DEBUG
                        Text("In Debug builds, use the Debug tab to run the mesh inside the app.")
                            .font(.footnote).foregroundColor(.secondary)
                        #endif
                    }
                }
                if model.roster?.ca != nil && model.caTrust != .trusted {
                    Section { CAGuideCard() }
                }
                Section {
                    if model.deviceRows.isEmpty {
                        Text(model.roster == nil ? "Waiting for the member list…" : "No other devices yet.")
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
            .listStyle(.insetGrouped)
            .refreshable { await model.refresh() }
            .onAppear { model.refreshCATrust() }
            .onReceive(NotificationCenter.default.publisher(for: UIApplication.willEnterForegroundNotification)) { _ in model.refreshCATrust() }
            .navigationTitle(title)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    if let d = model.roster?.domain { Text(d).font(.caption).foregroundColor(.secondary) }
                }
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
    }

    /// ネットワーク名。名前のないネットワーク（CLI で --name なし）なら「端末」。
    private var title: Text {
        if let n = model.roster?.name, !n.isEmpty { return Text(verbatim: n) }
        return Text("Devices")
    }

    private var vpnCard: some View {
        Toggle(isOn: Binding(get: { tunnel.isOn }, set: { tunnel.setOn($0) })) {
            VStack(alignment: .leading, spacing: 2) {
                Text(vpnTitle).font(.title3.bold())
                if model.running {
                    Text("Connected to \(model.connectedCount) of \(model.deviceRows.count) devices")
                        .font(.subheadline).foregroundColor(.secondary)
                }
            }
        }
        .toggleStyle(SwitchToggleStyle(tint: .green))
        .padding(.vertical, 6)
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

struct DeviceRowView: View {
    let row: DeviceRow
    let ping: Double?

    var body: some View {
        HStack(spacing: 12) {
            StateDot(state: row.state)
            VStack(alignment: .leading, spacing: 2) {
                Text(row.member.name).font(.body.weight(.semibold))
                HStack(spacing: 4) {
                    Text(row.member.ip)
                    Text("·")
                    Text(row.state.label)
                    if row.state == .direct, let ping {
                        Text("·")
                        Text("\(Int(ping.rounded())) ms")
                    } else if row.state != .direct, let seen = row.lastSeen {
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
                Button { open(scheme: scheme, port: Int(port)) } label: { Label("Open in Safari", systemImage: "safari") }
                Button { addingShortcut = true } label: { Label("Save as a shortcut", systemImage: "star") }
            } header: {
                Text("Open in Safari")
            } footer: {
                if model.roster?.ca != nil && model.caTrust != .trusted {
                    Text("For https, first trust this network's certificate: the card on the Devices screen.")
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
