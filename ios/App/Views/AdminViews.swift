import SwiftUI

/// ⑥ 管理（この端末が管理者のときだけ）。
struct AdminView: View {
    /// ネットワークの詳細から開いたとき（NavigationView の中）。
    var embedded = false
    @EnvironmentObject var model: AppModel
    @State private var removing: Member?
    @State private var error: String?

    var body: some View {
        if embedded {
            content
        } else {
            NavigationView { content }.navigationViewStyle(.stack)
        }
    }

    private var content: some View {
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
                    Section {
                        ForEach(r.routeList) { rt in
                            NavigationLink(destination: RouteEditView(route: rt)) {
                                VStack(alignment: .leading) {
                                    Text(verbatim: "\(rt.via) → \(rt.cidrs.joined(separator: ", "))")
                                    if let d = rt.dns, !d.isEmpty {
                                        Text("Names: \(d.map { "*." + $0 }.joined(separator: ", "))").font(.footnote).foregroundColor(.secondary)
                                    }
                                    if let u = rt.users, !u.isEmpty {
                                        Text("Used by: \(u.joined(separator: ", "))").font(.footnote).foregroundColor(.secondary)
                                    }
                                }
                            }
                        }
                        NavigationLink(destination: RouteEditView(route: nil)) { Label("Add a route", systemImage: "arrow.triangle.branch") }
                    } header: {
                        Text("Routes")
                    } footer: {
                        Text("Members reach other networks (a tailnet, a home LAN) through a device. Targets see that device's address.")
                    }
                    if r.ca != nil, let ca = try? Core.caInfo(net: model.selected) {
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
                                NavigationLink(destination: MemberReachView(member: m)) {
                                    VStack(alignment: .leading) {
                                        Text(m.name)
                                        Text(verbatim: m.ip).font(.footnote).foregroundColor(.secondary)
                                        if let reach = m.reach, !reach.isEmpty {
                                            Text("Reaches: \(reach.joined(separator: ", "))").font(.footnote).foregroundColor(.secondary)
                                        }
                                    }
                                }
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
    @State private var reach = ReachSelection(reach: nil)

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
                    Button("Add another device") { self.result = nil; deviceID = ""; name = ""; reach = ReachSelection(reach: nil) }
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
                ReachSection(selection: $reach, candidates: model.roster?.memberList.map(\.name) ?? [])
                Section {
                    Button { Task { await add() } } label: { Text("Add").bold().frame(maxWidth: .infinity) }
                        .disabled(deviceID.isEmpty || name.isEmpty || !reach.isValid)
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
            let devices = model.roster?.memberList.map(\.name) ?? []
            result = try await model.addDevice(pubkey: deviceID, name: name.trimmingCharacters(in: .whitespaces),
                                               reach: reach.coreValue(candidates: devices))
            error = nil
        } catch {
            self.error = error.localizedDescription
        }
    }
}

/// 「届いてよい端末」（名簿の reach、DESIGN §20）：すべて、または選んだ端末だけ。
struct ReachSection: View {
    @Binding var selection: ReachSelection
    let candidates: [String]

    var body: some View {
        Section {
            Toggle("All devices", isOn: $selection.all)
            if !selection.all {
                ForEach(candidates, id: \.self) { name in
                    Button { selection.toggle(name) } label: {
                        HStack {
                            Text(verbatim: name).foregroundColor(.primary)
                            Spacer()
                            if selection.contains(name) { Image(systemName: "checkmark").foregroundColor(.accentColor) }
                        }
                    }
                }
            }
        } header: {
            Text("Devices it can reach")
        } footer: {
            Text("Two devices connect only if each allows the other. Every device enforces this for itself.")
        }
    }
}

/// メンバーの詳しい画面：届いてよい端末を変える。
struct MemberReachView: View {
    @EnvironmentObject var model: AppModel
    let member: Member
    @State private var selection: ReachSelection
    @State private var error: String?
    @Environment(\.dismiss) private var dismiss

    init(member: Member) {
        self.member = member
        _selection = State(initialValue: ReachSelection(reach: member.reach))
    }

    private var candidates: [String] {
        (model.roster?.memberList ?? []).map(\.name).filter { $0.lowercased() != member.name.lowercased() }
    }

    var body: some View {
        Form {
            Section {
                LabeledRow(title: "Name", value: member.name)
                LabeledRow(title: "IP", value: member.ip)
            }
            ReachSection(selection: $selection, candidates: candidates)
            Section {
                Button { Task { await save() } } label: { Text("Save").bold().frame(maxWidth: .infinity) }
                    .disabled(!selection.isValid || selection == ReachSelection(reach: member.reach))
            }
            if let error { Section { ErrorText(title: "Couldn't change the device", detail: error) } }
        }
        .navigationTitle(Text(verbatim: member.name))
        .navigationBarTitleDisplayMode(.inline)
    }

    private func save() async {
        do {
            try await model.setReach(member.name, reach: selection.coreValue(candidates: candidates))
            error = nil
            dismiss()
        } catch {
            self.error = error.localizedDescription
        }
    }
}

/// 経路を足す・直す（§22）：通す端末、範囲、名前の末尾、使ってよい端末。
struct RouteEditView: View {
    @EnvironmentObject var model: AppModel
    let route: RosterRoute?
    @State private var form: RouteForm
    @State private var limitUsers: Bool
    @State private var error: String?
    @State private var confirmRemove = false
    @Environment(\.dismiss) private var dismiss

    init(route: RosterRoute?) {
        self.route = route
        let f = route.map { RouteForm(route: $0) } ?? RouteForm(via: "", cidrs: "", dns: "", users: [])
        _form = State(initialValue: f)
        _limitUsers = State(initialValue: !f.users.isEmpty)
    }

    private var members: [String] { (model.roster?.memberList ?? []).map(\.name) }

    var body: some View {
        Form {
            Section {
                if route == nil {
                    Picker("Device", selection: $form.via) {
                        Text("Choose…").tag("")
                        ForEach(members, id: \.self) { Text(verbatim: $0).tag($0) }
                    }
                } else {
                    LabeledRow(title: "Device", value: form.via)
                }
            } header: {
                Text("Through")
            } footer: {
                Text("The device must run nmesh on a Mac or Linux (not an iPhone) and be able to reach the network itself.")
            }
            Section {
                TextField("100.64.0.0/10, 192.168.1.0/24", text: $form.cidrs).keyField()
            } header: {
                Text("Address ranges")
            } footer: {
                Text("100.64.0.0/10 is a Tailscale tailnet.")
            }
            Section {
                TextField("ts.net", text: $form.dns).keyField()
            } header: {
                Text("Names (optional)")
            } footer: {
                Text("Names ending with these are looked up by the device (for a tailnet: ts.net).")
            }
            Section {
                Toggle("Only chosen devices", isOn: $limitUsers)
                if limitUsers {
                    ForEach(members.filter { $0.lowercased() != form.via.lowercased() }, id: \.self) { name in
                        Button {
                            if let i = form.users.firstIndex(of: name) { form.users.remove(at: i) } else { form.users.append(name) }
                        } label: {
                            HStack {
                                Text(verbatim: name).foregroundColor(.primary)
                                Spacer()
                                if form.users.contains(name) { Image(systemName: "checkmark").foregroundColor(.accentColor) }
                            }
                        }
                    }
                }
            } header: {
                Text("Who can use it")
            } footer: {
                Text("Otherwise, every device that can reach all devices. A device must also be allowed to reach the router device.")
            }
            Section {
                Button { Task { await save() } } label: { Text("Save").bold().frame(maxWidth: .infinity) }
                    .disabled(!form.isValid || (limitUsers && form.users.isEmpty))
            }
            if route != nil {
                Section {
                    Button("Remove the route", role: .destructive) { confirmRemove = true }
                }
            }
            if let error { Section { ErrorText(title: "Couldn't save the route", detail: error) } }
        }
        .navigationTitle(route == nil ? Text("Add a route") : Text(verbatim: form.via))
        .navigationBarTitleDisplayMode(.inline)
        .confirmationDialog(Text("Remove the route?"), isPresented: $confirmRemove, titleVisibility: .visible) {
            Button("Remove", role: .destructive) { Task { await remove() } }
        }
    }

    private func save() async {
        var f = form
        if !limitUsers { f.users = [] }
        do {
            try await model.saveRoute(f)
            error = nil
            dismiss()
        } catch {
            self.error = error.localizedDescription
        }
    }

    private func remove() async {
        do {
            try await model.removeRoute(via: form.via)
            error = nil
            dismiss()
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
    @State private var creating = false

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
                if let c = clash {
                    ErrorText(title: "This name is already used on this iPhone",
                              detail: String(format: NSLocalizedString("The network “%@” uses %@. Choose another name.", comment: ""), c.displayName, c.domain ?? ""))
                }
            } header: {
                Text("Domain")
            } footer: {
                Text("Leave empty to use the default: <network>.<first 8 characters of the owner npub>.nostr")
            }
            Section {
                Button { Task { await create() } } label: { Text("Create").bold().frame(maxWidth: .infinity) }
                    .disabled(domain == nil || deviceName.isEmpty || networkName.isEmpty || clash != nil || creating)
            } footer: {
                VStack(alignment: .leading, spacing: 4) {
                    Text("This device becomes the admin device of the network.")
                    Text("The address range is picked at random (a 10.x.0.0/16 that doesn't overlap your other networks or this iPhone's Wi-Fi).")
                }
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

    /// この iPhone のほかのネットワークと名前（ドメイン）がぶつかるか（§21.2）。範囲のぶつかりは core が作るときに調べる。
    private var clash: NetEntry? { domain.flatMap { NetworkLimits.domainClash($0, entries: model.networks) } }

    private func create() async {
        guard let domain else { return }
        creating = true
        defer { creating = false }
        do {
            if try await model.createNetwork(networkName: networkName, deviceName: deviceName, domain: domain) {
                model.networkError = tooManyMessage
            }
            error = nil
        } catch {
            self.error = error.localizedDescription
        }
    }
}
