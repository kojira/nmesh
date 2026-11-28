import SwiftUI

/// ⑧ 鍵：本人の鍵（§17、ネットワークの持ち主）と、この端末の鍵を分けて見せる。
struct KeysView: View {
    var embedded = false
    @EnvironmentObject var model: AppModel
    @State private var importing = false
    @State private var nsecInput = ""
    @State private var error: String?
    @State private var confirmGenerate = false
    @State private var confirmDelete = false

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
                if let npub = model.ownerNpub {
                    CopyRow(title: "npub", value: npub, display: shortKey(npub))
                    Text("Saved in the Keychain (this device only)").font(.footnote).foregroundColor(.secondary)
                    Button("Delete the owner key", role: .destructive) { confirmDelete = true }
                } else {
                    Text("No owner key yet. You need it only to create a network.").foregroundColor(.secondary)
                    Button { importing = true } label: { Label("Import nsec", systemImage: "square.and.arrow.down") }
                    Button { confirmGenerate = true } label: { Label("Create new", systemImage: "sparkles") }
                }
                if let error { ErrorText(title: "Couldn't save the owner key", detail: error) }
            } header: {
                Text("Owner key")
            } footer: {
                Text("The owner key (your Nostr key) decides who owns the network and its name.")
            }
            Section {
                HStack {
                    Text("Signer (NIP-46)")
                    Spacer()
                    Text("Coming soon").foregroundColor(.secondary)
                }
                .foregroundColor(.secondary)
            } footer: {
                Text("Receive signing requests from other devices (admin certificates). Coming in a later version.")
            }
            Section {
                CopyRow(title: "Device key", value: model.deviceNpub, display: shortKey(model.deviceNpub))
            } footer: {
                Text("The key on the member list. Separate from the owner key.")
            }
        }
        .navigationTitle(Text("Keys"))
        .sheet(isPresented: $importing) { importSheet }
        .confirmationDialog(Text("Create a new owner key?"), isPresented: $confirmGenerate, titleVisibility: .visible) {
            Button("Create new") {
                do { try model.generateOwnerKey(); error = nil } catch { self.error = error.localizedDescription }
            }
        } message: {
            Text("It is saved only in this device's Keychain. Back it up in a safe place if you need it elsewhere.")
        }
        .confirmationDialog(Text("Delete the owner key?"), isPresented: $confirmDelete, titleVisibility: .visible) {
            Button("Delete", role: .destructive) { model.deleteOwnerKey() }
        } message: {
            Text("Networks you created keep working, but you can't sign for them on this device until you import the key again.")
        }
    }

    private var importSheet: some View {
        NavigationView {
            Form {
                Section {
                    SecureField("nsec1…", text: $nsecInput).keyField()
                    Button { if let s = UIPasteboard.general.string { nsecInput = s } } label: {
                        Label("Paste", systemImage: "doc.on.clipboard")
                    }
                } footer: {
                    Text("The nsec is stored only in this device's Keychain. It is never logged or sent.")
                }
                if let error { ErrorText(title: "Couldn't save the owner key", detail: error) }
            }
            .navigationTitle(Text("Import nsec"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { nsecInput = ""; importing = false }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        do {
                            try model.setOwnerKey(nsec: nsecInput)
                            error = nil
                            importing = false
                        } catch {
                            self.error = error.localizedDescription
                        }
                        nsecInput = ""
                    }
                    .disabled(nsecInput.isEmpty)
                }
            }
        }
    }
}

/// ⑩ 設定：リレー、ログ、抜ける。通知と証明書は次の版。
struct SettingsView: View {
    @EnvironmentObject var model: AppModel
    @State private var confirmLeave = false
    @State private var error: String?

    var body: some View {
        NavigationView {
            Form {
                Section {
                    Toggle("Notify when connected", isOn: .constant(false)).disabled(true)
                    Toggle("Notify when disconnected", isOn: .constant(false)).disabled(true)
                    Toggle("Notify when removed from the member list", isOn: .constant(false)).disabled(true)
                } header: {
                    Text("Notifications")
                } footer: {
                    Text("Coming in a later version.")
                }
                Section {
                    NavigationLink(destination: RelaysView(relays: model.info?.relays ?? [])) {
                        HStack {
                            Text("Relays")
                            Spacer()
                            Text("\(model.info?.relays?.count ?? 0)").foregroundColor(.secondary)
                        }
                    }
                    HStack {
                        Text("Certificate (mesh CA)")
                        Spacer()
                        Text("Coming later").foregroundColor(.secondary)
                    }
                    .foregroundColor(.secondary)
                    NavigationLink(destination: LogsView()) { Text("Logs") }
                }
                if model.joined {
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
                    Text(verbatim: "nmesh \(Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "")")
                        .font(.footnote).foregroundColor(.secondary)
                }
            }
            .navigationTitle(Text("Settings"))
            .confirmationDialog(Text("Leave the network?"), isPresented: $confirmLeave, titleVisibility: .visible) {
                Button("Leave", role: .destructive) {
                    Task {
                        do { try await model.leave(); error = nil } catch { self.error = error.localizedDescription }
                    }
                }
            } message: {
                Text("The VPN stops and the network's keys and member list are deleted from this device. This device's key stays. To come back, you need a new invite.")
            }
        }
        .navigationViewStyle(.stack)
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
