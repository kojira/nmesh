import SwiftUI

/// ⑥ 管理（この端末が管理者のときだけ）。
struct AdminView: View {
    @EnvironmentObject var model: AppModel
    @State private var removing: Member?
    @State private var error: String?

    var body: some View {
        NavigationView {
            List {
                if let r = model.roster {
                    Section {
                        LabeledRow(title: "Network", value: r.name.isEmpty ? r.network : r.name)
                        LabeledRow(title: "Domain", value: r.domain)
                        if let owner = model.ownerNpub {
                            LabeledRow(title: "Owner", value: shortKey(owner))
                        }
                        LabeledRow(title: "Roster version", value: "v\(r.version) · \(gen)")
                    }
                    Section {
                        NavigationLink(destination: AddDeviceView()) { Label("Add a device", systemImage: "plus") }
                    }
                    if r.ca != nil, let ca = try? Core.caInfo() {
                        Section {
                            LabeledRow(title: "Name", value: ca.name)
                            VStack(alignment: .leading, spacing: 4) {
                                Text("Fingerprint (SHA-256)").foregroundColor(.secondary)
                                Text(verbatim: ca.fingerprint_short).font(.system(.body, design: .monospaced))
                            }
                        } header: {
                            Text("Network certificate")
                        } footer: {
                            Text("Members check this on their iPhone before trusting the certificate.")
                        }
                    }
                    Section {
                        ForEach(r.admins, id: \.self) { hex in
                            HStack {
                                VStack(alignment: .leading) {
                                    Text(r.memberList.first { $0.pubkey == hex }?.name ?? shortKey(Core.npub(hex: hex)))
                                    if hex == model.info?.me?.pubkey {
                                        Text("This device").font(.footnote).foregroundColor(.secondary)
                                    }
                                }
                                Spacer()
                                Text(shortKey(Core.npub(hex: hex))).font(.system(.caption, design: .monospaced)).foregroundColor(.secondary)
                            }
                        }
                    } header: {
                        Text("Admin devices")
                    } footer: {
                        Text("Adding, replacing and revoking admin devices with the owner key (§17) comes in a later version.")
                    }
                    Section {
                        ForEach(r.memberList.filter { !r.admins.contains($0.pubkey) }) { m in
                            HStack {
                                VStack(alignment: .leading) {
                                    Text(m.name)
                                    Text(m.ip).font(.footnote).foregroundColor(.secondary)
                                }
                                Spacer()
                                Button("Remove", role: .destructive) { removing = m }
                                    .buttonStyle(.borderless)
                            }
                        }
                    } header: {
                        Text("Members (\(r.memberList.count))")
                    }
                    if let error { Section { ErrorText(title: "Couldn't remove the device", detail: error) } }
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle(Text("Admin"))
            .refreshable { model.reloadInfo() }
            .confirmationDialog(Text("Remove \(removing?.name ?? "")?"), isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }), titleVisibility: .visible) {
                Button("Remove", role: .destructive) {
                    if let m = removing { Task { await remove(m) } }
                }
            } message: {
                Text("The device is cut off right away and does not get the new network key.")
            }
        }
        .navigationViewStyle(.stack)
    }

    private var gen: String {
        String(format: NSLocalizedString("key generation %lld", comment: ""), Int64(model.adminRoster?.gen ?? -1))
    }

    private func remove(_ m: Member) async {
        do {
            try await model.removeDevice(m.name)
            error = nil
        } catch {
            self.error = error.localizedDescription
        }
    }
}

/// ⑦ 端末を追加：相手の端末 ID → 名前 → 招待の QR と共有。
struct AddDeviceView: View {
    @EnvironmentObject var model: AppModel
    @State var deviceID = ""
    @State var name = ""
    /// 見本の画面（Debug）用：開いたらすぐ追加する。
    var addOnAppear = false
    @State private var scanning = false
    @State private var result: AdminResult?
    @State private var error: String?
    @State private var share: ShareItem?

    var body: some View {
        Form {
            if let result, let invite = result.invite {
                let link = Core.inviteLink(invite) ?? invite
                Section {
                    QRCodeView(text: link).frame(maxWidth: 260).frame(maxWidth: .infinity)
                    if let m = result.roster.memberList.last {
                        Text(verbatim: "\(result.roster.fqdn(m.name)) · \(m.ip)").font(.footnote).foregroundColor(.secondary)
                    }
                    Button { share = ShareItem(items: [link]) } label: { Label("Share invite…", systemImage: "square.and.arrow.up") }
                } header: {
                    Text("3. Have the other device read this invite")
                } footer: {
                    Text("Pass the invite by QR, AirDrop or Messages. It is not sent through Nostr. Anyone with it can read the network until the next key change.")
                }
                Section {
                    Button("Add another device") { self.result = nil; deviceID = ""; name = "" }
                }
            } else {
                Section {
                    Button { scanning = true } label: { Label("Scan QR code", systemImage: "qrcode.viewfinder") }
                    Button { if let s = UIPasteboard.general.string { deviceID = s.trimmingCharacters(in: .whitespacesAndNewlines) } } label: {
                        Label("Paste", systemImage: "doc.on.clipboard")
                    }
                    TextField("npub1…", text: $deviceID).keyField()
                } header: { Text("1. The other device's ID") }
                Section {
                    TextField("ipad", text: $name).textInputAutocapitalization(.never).autocorrectionDisabled()
                } header: {
                    Text("2. Name")
                } footer: {
                    if let r = model.roster, !name.isEmpty { Text(verbatim: "→ \(r.fqdn(name))") }
                }
                Section {
                    Button { Task { await add() } } label: { Text("Add").bold().frame(maxWidth: .infinity) }
                        .disabled(deviceID.isEmpty || name.isEmpty)
                }
            }
            if let error { Section { ErrorText(title: "Couldn't add the device", detail: error) } }
        }
        .navigationTitle(Text("Add a device"))
        .task { if addOnAppear && result == nil { await add() } }
        .sheet(isPresented: $scanning) { QRScannerSheet { deviceID = $0.trimmingCharacters(in: .whitespacesAndNewlines) } }
        .sheet(item: $share) { ShareSheet(items: $0.items) }
    }

    private func add() async {
        do {
            result = try await model.addDevice(pubkey: deviceID, name: name.trimmingCharacters(in: .whitespaces))
            error = nil
        } catch {
            self.error = error.localizedDescription
        }
    }
}

/// ネットワークを作る（名前 → <名前>.<持ち主の npub の先頭8文字>.nostr）。
struct CreateNetworkView: View {
    @EnvironmentObject var model: AppModel
    @State private var networkName = "home"
    @State private var deviceName = UIDevice.current.userInterfaceIdiom == .pad ? "ipad" : "iphone"
    @State private var customDomain = ""
    @State private var error: String?

    var body: some View {
        Form {
            if model.ownerNpub == nil {
                Section {
                    Text("To create a network, you need the owner key (a Nostr key).")
                    NavigationLink(destination: KeysView(embedded: true)) { Label("Set up the owner key", systemImage: "key") }
                }
            }
            Section {
                TextField("home", text: $networkName).textInputAutocapitalization(.never).autocorrectionDisabled()
            } header: { Text("Network name") }
            Section {
                TextField("iphone", text: $deviceName).textInputAutocapitalization(.never).autocorrectionDisabled()
            } header: { Text("This device's name") }
            Section {
                TextField(defaultDomain ?? "home.xxxxxxxx.nostr", text: $customDomain).keyField()
            } header: {
                Text("Domain")
            } footer: {
                Text("Leave empty to use the default: <network>.<first 8 characters of the owner npub>.nostr")
            }
            Section {
                Button { create() } label: { Text("Create").bold().frame(maxWidth: .infinity) }
                    .disabled(domain == nil || deviceName.isEmpty || networkName.isEmpty)
            } footer: {
                Text("This device becomes the admin device of the network.")
            }
            if let error { Section { ErrorText(title: "Couldn't create the network", detail: error) } }
        }
        .navigationTitle(Text("Create a new network"))
        .navigationBarTitleDisplayMode(.inline)
    }

    private var defaultDomain: String? {
        guard let owner = model.ownerNpub else { return nil }
        return try? Core.defaultDomain(network: networkName, ownerNpub: owner)
    }

    private var domain: String? {
        let d = customDomain.trimmingCharacters(in: .whitespaces)
        return d.isEmpty ? defaultDomain : d
    }

    private func create() {
        guard let domain else { return }
        do {
            try model.createNetwork(networkName: networkName, deviceName: deviceName, domain: domain)
        } catch {
            self.error = error.localizedDescription
        }
    }
}
