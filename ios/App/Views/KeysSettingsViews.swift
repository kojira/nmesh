import SwiftUI
import UserNotifications

/// ⑧ 鍵：本人の鍵（§17・§19、いくつでも）と、この端末の鍵を分けて見せる。
/// 本人の鍵は取り込むだけ（nsec か ncryptsec）。nmesh は作らない・書き出さない。名前はこの iPhone の中だけ。
struct KeysView: View {
    var embedded = false
    @EnvironmentObject var model: AppModel
    @State private var importing = false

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
                ForEach(model.signer.keys) { k in
                    NavigationLink(destination: OwnerKeyDetailView(key: k)) { OwnerKeyRow(key: k) }
                }
                Button { importing = true } label: {
                    Label(model.signer.hasKeys ? "Add a key" : "Import nsec or ncryptsec", systemImage: "square.and.arrow.down")
                }
            } header: {
                Text(model.signer.keys.count > 1 ? "Nostr keys" : "Nostr key")
            } footer: {
                Text("Kept only on this iPhone. Keep your own backup.")
            }
            Section {
                if !model.joined {
                    // ネットワークに入っていないとき：VPN は署名役だけ（経路なし）。後ろでも頼めるように VPN で動かす
                    Toggle(isOn: Binding(get: { model.tunnel.isOn }, set: { model.tunnel.setOn($0) })) {
                        Text("NIP-46 signer on")
                    }
                    .disabled(!model.signer.hasKeys)
                    if let p = model.tunnel.problem { ErrorText(title: p, detail: model.tunnel.problemDetail) }
                }
                NavigationLink(destination: ConnectionsView()) {
                    HStack {
                        Text("NIP-46 signer")
                        Spacer()
                        Text("Connections").foregroundColor(.secondary)
                    }
                }
            }
            // 端末の鍵はネットワークごと（§21.1）。2つ以上なら、各ネットワークの詳細に出す
            if model.networks.count == 1, let e = model.networks.first {
                Section {
                    CopyRow(title: "This device's ID", value: e.device_npub, display: shortKey(e.device_npub))
                }
            }
        }
        .navigationTitle(Text("Keys"))
        .sheet(isPresented: $importing) { OwnerImportView(done: { importing = false }) }
    }
}

/// 本人の鍵の 1 行：名前（なければ短い npub）と、名前があれば短い npub。
struct OwnerKeyRow: View {
    let key: OwnerKeyStore.Key

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            if let l = key.label {
                Text(verbatim: l)
                Text(verbatim: shortKey(key.npub)).font(.system(.caption, design: .monospaced)).foregroundColor(.secondary)
            } else {
                Text(verbatim: shortKey(key.npub)).font(.system(.body, design: .monospaced))
            }
        }
    }
}

/// 本人の鍵の詳細：名前を変える、npub、消す（その鍵でつないだアプリも外れる）。
struct OwnerKeyDetailView: View {
    let key: OwnerKeyStore.Key
    @EnvironmentObject var model: AppModel
    @Environment(\.presentationMode) private var presentation
    @State private var label = ""
    @State private var confirmRemove = false
    @State private var error: String?

    private var clientCount: Int { ((try? Core.signerClients()) ?? []).filter { $0.owner == key.pubkey }.count }

    var body: some View {
        Form {
            Section {
                TextField(shortKey(key.npub), text: $label)
                    .onSubmit(save)
            } header: {
                Text("Name")
            } footer: {
                Text("Only shown on this iPhone.")
            }
            Section {
                CopyRow(title: "npub", value: key.npub, display: shortKey(key.npub))
            }
            if let error { Section { ErrorText(title: "Couldn't change the owner key", detail: error) } }
            Section {
                Button("Remove the key", role: .destructive) { confirmRemove = true }
            }
        }
        .navigationTitle(Text(verbatim: model.signer.label(for: key.pubkey)))
        .navigationBarTitleDisplayMode(.inline)
        .onAppear { label = key.label ?? "" }
        .onDisappear(perform: save)
        .confirmationDialog(Text("Remove the key?"), isPresented: $confirmRemove, titleVisibility: .visible) {
            Button("Remove", role: .destructive) {
                Task {
                    await model.removeOwnerKey(key.pubkey)
                    presentation.wrappedValue.dismiss()
                }
            }
        } message: {
            if clientCount > 0 {
                Text("Apps can no longer sign with it. Apps connected with this key are disconnected.")
            } else {
                Text("Apps can no longer sign with it.")
            }
        }
    }

    private func save() {
        let l = label.trimmingCharacters(in: .whitespacesAndNewlines)
        guard l != (key.label ?? ""), model.signer.keys.contains(where: { $0.pubkey == key.pubkey }) else { return }
        #if DEBUG
        if model.demo { return }
        #endif
        do { try model.signer.renameOwner(key.pubkey, label: l); error = nil } catch { self.error = error.localizedDescription }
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
                }
                if let preview {
                    Section {
                        CopyRow(title: "npub", value: preview, display: shortKey(preview))
                    } header: {
                        Text("This key")
                    } footer: {
                        Text("Check that this is your npub.")
                    }
                }
                if let error { Section { ErrorText(title: "Couldn't read the key", detail: error) } }
            }
            .navigationTitle(Text("Import your Nostr key"))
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
                            NavigationLink(destination: CAGuideView()) { Text("Certificate for browsers") }
                        }
                    }
                    NavigationLink(destination: LogsView()) { Text("Logs") }
                }
                if single, model.selected != nil {
                    Section {
                        Button("Leave the network", role: .destructive) { confirmLeave = true }
                    } footer: {
                        if model.isAdmin {
                            Text("Nobody can manage this network after you leave.")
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
                Text("Access is removed. You'll need a new invite to come back.")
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
