import SwiftUI
import UserNotifications

/// ⑧ 鍵：本人の鍵（§17・§19、ネットワークの持ち主）と、この端末の鍵を分けて見せる。
/// 本人の鍵は取り込むだけ（nsec か ncryptsec）。nmesh は作らない・書き出さない。
struct KeysView: View {
    var embedded = false
    @EnvironmentObject var model: AppModel
    @State private var importing = false
    @State private var confirmRemove = false
    @State private var error: String?

    var body: some View {
        if embedded {
            content
        } else {
            NavigationView { content }.navigationViewStyle(.stack)
        }
    }

    private var content: some View {
        Form {
            Section {
                switch model.signer.ownerState {
                case .ready(let npub):
                    CopyRow(title: "npub", value: npub, display: shortKey(npub))
                    Text("Saved only in this iPhone's Keychain (not synced, not backed up).").font(.footnote).foregroundColor(.secondary)
                    Button("Remove the owner key", role: .destructive) { confirmRemove = true }
                case .none:
                    Text("No owner key yet. You need it to create a network and to sign as the owner.").foregroundColor(.secondary)
                    Button { importing = true } label: { Label("Import nsec or ncryptsec", systemImage: "square.and.arrow.down") }
                }
                if let error { ErrorText(title: "Couldn't change the owner key", detail: error) }
            } header: {
                Text("Owner key")
            } footer: {
                Text("Your Nostr key. nmesh doesn't create or export it: keep your own backup outside nmesh.")
            }
            Section {
                if !model.joined {
                    // ネットワークに入っていないとき：VPN は署名役だけ（経路なし）。後ろでも頼めるように VPN で動かす
                    Toggle(isOn: Binding(get: { model.tunnel.isOn }, set: { model.tunnel.setOn($0) })) {
                        Text("Signer running")
                    }
                    .disabled(model.signer.ownerState == .none)
                    if let p = model.tunnel.problem { ErrorText(title: p, detail: model.tunnel.problemDetail) }
                }
                NavigationLink(destination: ConnectionsView()) {
                    HStack {
                        Text("Signer (NIP-46)")
                        Spacer()
                        Text("Connections").foregroundColor(.secondary)
                    }
                }
            } footer: {
                Text("Like Amber: apps and websites on this iPhone can ask nmesh to sign. You allow each app once. It keeps working in the background while the VPN is on.")
            }
            // 端末の鍵はネットワークごと（§21.1）。2つ以上なら、各ネットワークの詳細に出す
            if model.networks.count == 1, let e = model.networks.first {
                Section {
                    CopyRow(title: "Device key", value: e.device_npub, display: shortKey(e.device_npub))
                } footer: {
                    Text("The key on the member list. Separate from the owner key.")
                }
            }
        }
        .navigationTitle(Text("Keys"))
        .sheet(isPresented: $importing) { OwnerImportView(done: { importing = false }) }
        .confirmationDialog(Text("Remove the owner key?"), isPresented: $confirmRemove, titleVisibility: .visible) {
            Button("Remove", role: .destructive) { Task { await model.removeOwnerKey() } }
        } message: {
            Text("Apps can't sign with it any more. Keep your own backup of the key.")
        }
    }
}

/// 本人の鍵の取り込み：nsec か ncryptsec（＋パスフレーズ）を貼り、npub を確かめてから保存する。
struct OwnerImportView: View {
    let done: () -> Void
    @EnvironmentObject var model: AppModel
    @State private var secret = ""
    @State private var passphrase = ""
    @State private var preview: String?
    @State private var error: String?
    @State private var saving = false

    private var isEncrypted: Bool { secret.trimmingCharacters(in: .whitespacesAndNewlines).hasPrefix("ncryptsec1") }

    var body: some View {
        NavigationView {
            Form {
                Section {
                    SecureField("nsec1… / ncryptsec1…", text: $secret).keyField()
                    Button { if let s = UIPasteboard.general.string { secret = s } } label: {
                        Label("Paste", systemImage: "doc.on.clipboard")
                    }
                    if isEncrypted {
                        SecureField("Passphrase", text: $passphrase)
                    }
                } footer: {
                    Text("Stored only in this iPhone's Keychain. It is never synced, logged, sent or exported.")
                }
                if let preview {
                    Section {
                        CopyRow(title: "npub", value: preview, display: shortKey(preview))
                    } header: {
                        Text("This key")
                    } footer: {
                        Text("Check that this is your npub before saving.")
                    }
                }
                if let error { Section { ErrorText(title: "Couldn't read the key", detail: error) } }
            }
            .navigationTitle(Text("Import the owner key"))
            .navigationBarTitleDisplayMode(.inline)
            .onChange(of: secret) { _ in check() }
            .onChange(of: passphrase) { _ in preview = nil }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { clear(); done() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    if preview == nil && isEncrypted {
                        Button("Decrypt") { check(decrypt: true) }.disabled(passphrase.isEmpty)
                    } else {
                        Button("Save") { save() }.disabled(preview == nil || saving)
                    }
                }
            }
        }
    }

    /// nsec はすぐ npub を出す。ncryptsec は「解く」を押したときだけ（scrypt が重い）。
    private func check(decrypt: Bool = false) {
        preview = nil
        error = nil
        let s = secret.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty, !isEncrypted || decrypt else { return }
        let pass = passphrase
        Task.detached {
            let r = Result { try Core.parseOwnerSecret(s, passphrase: pass) }
            await MainActor.run {
                switch r {
                case .success(let k): preview = Core.npub(hex: k.pubkey)
                case .failure(let e): if decrypt || s.count >= 63 { error = e.localizedDescription }
                }
            }
        }
    }

    private func save() {
        saving = true
        let s = secret, p = passphrase
        Task {
            do {
                try await model.importOwnerKey(secret: s, passphrase: p)
                clear()
                done()
            } catch {
                self.error = error.localizedDescription
            }
            saving = false
        }
    }

    private func clear() {
        secret = ""
        passphrase = ""
        preview = nil
    }
}

/// ⑩ 設定：通知、リレー、Safari で開けるようにする（CA の案内）、ログ、抜ける。
struct SettingsView: View {
    @EnvironmentObject var model: AppModel
    /// ネットワークが1つだけ（ネットワークの設定もここに出す）。
    private var single: Bool { model.networks.count == 1 }
    @State private var confirmLeave = false
    @State private var notifyDisconnected = NotificationSettings.disconnected
    @State private var notifyConnected = NotificationSettings.connected
    @State private var error: String?

    var body: some View {
        NavigationView {
            Form {
                Section {
                    Toggle("Notify when disconnected", isOn: $notifyDisconnected)
                        .onChange(of: notifyDisconnected) { on in
                            NotificationSettings.disconnected = on
                            if on { Self.askPermission() }
                        }
                    Toggle("Notify when connected", isOn: $notifyConnected)
                        .onChange(of: notifyConnected) { on in
                            NotificationSettings.connected = on
                            if on { Self.askPermission() }
                        }
                } header: {
                    Text("Notifications")
                } footer: {
                    Text("Notifies when a device has been unreachable for more than 3 minutes, and when the VPN stops by itself. Not while this iPhone has no network.")
                }
                Section {
                    // リレーと CA はネットワークごと。2つ以上なら、各ネットワークの詳細に出す
                    if single {
                        NavigationLink(destination: RelaysView(relays: model.info?.relays ?? [])) {
                            HStack {
                                Text("Relays")
                                Spacer()
                                Text("\(model.info?.relays?.count ?? 0)").foregroundColor(.secondary)
                            }
                        }
                        if model.roster?.ca != nil {
                            NavigationLink(destination: CAGuideView()) { Text("Open in Safari (certificate)") }
                        }
                    }
                    NavigationLink(destination: LogsView()) { Text("Logs") }
                }
                if single, model.selected != nil {
                    Section {
                        Button("Leave the network", role: .destructive) { confirmLeave = true }
                    } footer: {
                        if model.isAdmin {
                            Text("This device is the admin. If it leaves, nobody can manage this network any more.")
                        }
                    }
                }
                if let error { Section { ErrorText(title: "Couldn't leave the network", detail: error) } }
                Section {
                    Text(verbatim: "nmesh \(Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "") (\(Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? ""))")
                        .font(.footnote).foregroundColor(.secondary)
                }
            }
            .navigationTitle(Text("Settings"))
            .onAppear {
                notifyDisconnected = NotificationSettings.disconnected
                notifyConnected = NotificationSettings.connected
            }
            .confirmationDialog(Text("Leave the network?"), isPresented: $confirmLeave, titleVisibility: .visible) {
                Button("Leave", role: .destructive) {
                    Task {
                        do {
                            if let net = model.selected { try await model.leave(net) }
                            error = nil
                        } catch { self.error = error.localizedDescription }
                    }
                }
            } message: {
                Text("This network's keys and member list are deleted from this device. To come back, you need a new invite.")
            }
        }
        .navigationViewStyle(.stack)
    }

    /// 通知をオンにしたとき、まだ決めていなければ許可を聞く（断っていたら iOS の設定で変える）。
    private static func askPermission() {
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }
}

struct RelaysView: View {
    let relays: [String]
    var body: some View {
        List {
            Section {
                ForEach(relays, id: \.self) { Text($0).font(.system(.body, design: .monospaced)) }
            } footer: {
                Text("Relays come from the invite. Changing them comes in a later version.")
            }
        }
        .navigationTitle(Text("Relays"))
    }
}

/// ログ（アプリと拡張のもの）。共有もできる。秘密の鍵は書いていない。
struct LogsView: View {
    @State private var text = ""
    @State private var share: ShareItem?
    private let files = ["tunnel.log", "app.log", "debug.log"]

    var body: some View {
        ScrollView {
            Text(text.isEmpty ? NSLocalizedString("No logs yet.", comment: "") : text)
                .font(.system(.caption, design: .monospaced))
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding()
                .textSelection(.enabled)
        }
        .navigationTitle(Text("Logs"))
        .toolbar {
            ToolbarItem(placement: .navigationBarTrailing) {
                Button { share = ShareItem(items: [text]) } label: { Image(systemName: "square.and.arrow.up") }
                    .accessibilityLabel(Text("Share"))
                    .disabled(text.isEmpty)
            }
        }
        .sheet(item: $share) { ShareSheet(items: $0.items) }
        .onAppear(perform: load)
        .refreshable { load() }
    }

    private func load() {
        var out: [String] = []
        for f in files {
            guard let s = try? String(contentsOf: StateDirectory.logFile(f), encoding: .utf8), !s.isEmpty else { continue }
            let lines = s.split(separator: "\n").suffix(300)
            out.append("== \(f) ==\n" + lines.joined(separator: "\n"))
        }
        text = out.joined(separator: "\n\n")
    }
}
