import SwiftUI

// NIP-46 の署名役の画面（DESIGN.md §19.1・§19.4、§19.5 の 8）：承認、つなぎ先、メッシュの CA の手順。

/// 承認の画面。押せるのは「拒否」と「承認（Face ID）」だけ。閉じても待ちは残る（120 秒で切れる）。
struct SignerApprovalView: View {
    let item: SignerModel.Item
    @EnvironmentObject var model: AppModel
    private var req: SignerApprovalRequest { item.request }

    var body: some View {
        NavigationView {
            Form {
                if req.isNmeshKind || (req.method == "connect" && req.client_kind == "nmesh") {
                    Section {
                        Label(warning, systemImage: "exclamationmark.octagon.fill")
                            .foregroundColor(.red)
                            .font(.callout.weight(.semibold))
                    }
                }
                Section {
                    LabeledRow(title: "Device", value: req.device_name.isEmpty ? shortKey(Core.npub(hex: req.device_pubkey)) : req.device_name)
                    LabeledRow(title: "Device key", value: shortKey(Core.npub(hex: req.device_pubkey)))
                    LabeledRow(title: "Client", value: shortKey(Core.npub(hex: req.client_pubkey)))
                    LabeledRow(title: "Client type", value: req.client_kind == "nmesh" ? "nmesh" : NSLocalizedString("Other app", comment: ""))
                } header: {
                    Text("Who is asking")
                }
                Section {
                    LabeledRow(title: "Method", value: req.method)
                    if let k = req.event_kind { LabeledRow(title: "Kind", value: "\(k) · \(Self.kindName(k))") }
                    summary
                } header: {
                    Text("What")
                }
                if let d = req.admin_set { adminSetSection(d) }
                if let e = model.signer.error {
                    Section { ErrorText(title: "Couldn't sign", detail: e) }
                }
                Section {
                    Text(expiry).font(.footnote).foregroundColor(.secondary)
                }
            }
            .navigationTitle(Text(req.method == "connect" ? "Connection request" : "Signing request"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Deny", role: .destructive) { model.signer.deny(item) }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(req.method == "connect" ? "Allow" : "Approve (Face ID)") {
                        model.signer.error = nil
                        model.signer.approve(item)
                    }
                    .disabled(req.method != "connect" && !ownerReady)
                }
            }
        }
        .interactiveDismissDisabled()
    }

    private var ownerReady: Bool {
        if case .ready = model.signer.ownerState { return true }
        return false
    }

    private var warning: LocalizedStringKey {
        if req.method == "connect" {
            return "This client can change the network's admin devices. Allow it only for the nmesh command."
        }
        return "This signature decides the network's admin devices."
    }

    private var expiry: String {
        let left = max(0, Int(item.record.expires.timeIntervalSinceNow))
        return String(format: NSLocalizedString("Expires in %d seconds if not answered.", comment: ""), left)
    }

    @ViewBuilder private var summary: some View {
        switch req.method {
        case "connect":
            let perms = req.perms ?? []
            if perms.isEmpty {
                Text("No signing permissions").foregroundColor(.secondary)
            }
            ForEach(perms, id: \.self) { p in
                Text(verbatim: p).font(.system(.footnote, design: .monospaced))
                    .foregroundColor(Self.isNmeshPerm(p) ? .red : .primary)
            }
            Text("Each signature still needs your approval and Face ID.").font(.footnote).foregroundColor(.secondary)
        case "sign_event":
            if let ev = req.event { eventSummary(ev) }
        case "nip04_encrypt", "nip44_encrypt":
            LabeledRow(title: "To", value: shortKey(Core.npub(hex: req.peer ?? "")))
            if let p = req.preview { Text(verbatim: p).font(.footnote) }
        case "nip04_decrypt", "nip44_decrypt":
            LabeledRow(title: "From", value: shortKey(Core.npub(hex: req.peer ?? "")))
            Text("The decrypted message goes to the client.").font(.footnote).foregroundColor(.orange)
        default:
            EmptyView()
        }
    }

    @ViewBuilder private func eventSummary(_ ev: SignerEvent) -> some View {
        switch ev.kind {
        case 22242:
            Text("Log in to a relay").font(.headline)
            if let r = ev.tag("relay") { LabeledRow(title: "Relay", value: r) }
        case 27235:
            Text("Log in to a web service (HTTP auth)").font(.headline)
            if let u = ev.tag("u") { LabeledRow(title: "URL", value: u) }
            if let m = ev.tag("method") { LabeledRow(title: "HTTP method", value: m) }
        case 21780:
            EmptyView() // 下の差の欄
        default:
            if !ev.content.isEmpty {
                Text(verbatim: String(ev.content.prefix(200)) + (ev.content.count > 200 ? "…" : "")).font(.footnote)
            }
            if !ev.tags.isEmpty {
                Text(verbatim: ev.tags.prefix(6).map { $0.joined(separator: " ") }.joined(separator: "\n"))
                    .font(.system(.caption, design: .monospaced)).foregroundColor(.secondary)
            }
        }
    }

    @ViewBuilder private func adminSetSection(_ d: SignerApprovalRequest.AdminSetDiff) -> some View {
        Section {
            LabeledRow(title: "Network", value: model.roster?.name.isEmpty == false ? "\(model.roster!.name) · \(d.network)" : d.network)
            if let domain = model.roster?.domain { LabeledRow(title: "Domain", value: domain) }
            LabeledRow(title: "Epoch", value: "\(d.epoch)")
            if d.renew {
                LabeledRow(title: "Renewal", value: "\(Self.date(d.prev_exp ?? 0)) → \(Self.date(d.exp))")
            } else {
                LabeledRow(title: "Expires", value: Self.date(d.exp))
            }
            ForEach(d.added, id: \.pubkey) { a in
                Label("\(a.name)  \(shortKey(Core.npub(hex: a.pubkey)))", systemImage: "plus.circle.fill").foregroundColor(.green)
            }
            ForEach(d.removed, id: \.pubkey) { a in
                Label("\(a.name)  \(shortKey(Core.npub(hex: a.pubkey)))", systemImage: "minus.circle.fill").foregroundColor(.red)
            }
        } header: {
            Text("Admin devices")
        } footer: {
            if d.no_prev == true { Text("There is no current list on this iPhone, so every device is shown as added.") }
        }
    }

    static func isNmeshPerm(_ p: String) -> Bool {
        guard let k = Int(p.split(separator: ":").last ?? "") else { return false }
        return (21777...21780).contains(k)
    }

    static func kindName(_ k: Int) -> String {
        switch k {
        case 0: return NSLocalizedString("Profile", comment: "")
        case 1: return NSLocalizedString("Note", comment: "")
        case 3: return NSLocalizedString("Follow list", comment: "")
        case 4: return NSLocalizedString("Direct message (NIP-04)", comment: "")
        case 7: return NSLocalizedString("Reaction", comment: "")
        case 21777...21779: return NSLocalizedString("nmesh internal", comment: "")
        case 21780: return NSLocalizedString("nmesh admin devices", comment: "")
        case 22242: return NSLocalizedString("Relay login", comment: "")
        case 27235: return NSLocalizedString("HTTP auth", comment: "")
        default: return NSLocalizedString("Other", comment: "")
        }
    }

    static func date(_ unix: Int64) -> String {
        let f = DateFormatter()
        f.dateStyle = .medium
        f.timeStyle = .none
        return f.string(from: Date(timeIntervalSince1970: TimeInterval(unix)))
    }
}

/// つなぎ先：bunker:// を出す（QR・コピー、10 分・1 回限り）、つないだ頼む側の一覧と許可、外す。
struct ConnectionsView: View {
    @EnvironmentObject var model: AppModel
    @State private var kind = "app"
    @State private var bunker: String?
    @State private var bunkerExpires = Date()
    @State private var clients: [SignerClient] = []
    @State private var revoking: SignerClient?
    @State private var error: String?

    var body: some View {
        Form {
            if model.signer.ownerState == .none {
                Section {
                    Text("Import the owner key first (Keys).").foregroundColor(.secondary)
                }
            }
            Section {
                Picker("Client type", selection: $kind) {
                    Text("Other app (login)").tag("app")
                    Text("nmesh (manage this network)").tag("nmesh")
                }
                .onChange(of: kind) { _ in bunker = nil }
                if kind == "nmesh" {
                    Label("This client can change the network's admin devices. Use it only for the nmesh command.", systemImage: "exclamationmark.triangle.fill")
                        .foregroundColor(.red).font(.footnote)
                }
                if let bunker, bunkerExpires > Date() {
                    QRCodeView(text: bunker).frame(maxWidth: 260).frame(maxWidth: .infinity)
                    CopyRow(title: "bunker://", value: bunker, display: shortKey(bunker))
                    TimelineView(.periodic(from: .now, by: 1)) { ctx in
                        Text(String(format: NSLocalizedString("One-time. Expires in %d:%02d.", comment: ""),
                                    max(0, Int(bunkerExpires.timeIntervalSince(ctx.date))) / 60,
                                    max(0, Int(bunkerExpires.timeIntervalSince(ctx.date))) % 60))
                            .font(.footnote).foregroundColor(.secondary)
                    }
                } else {
                    Button { makeBunker() } label: { Label("Show a connection string", systemImage: "qrcode") }
                        .disabled(!model.joined)
                }
            } header: {
                Text("Add a connection")
            } footer: {
                Text("Works only from inside the mesh (VPN on). Don't send it through Nostr; show the QR or use copy and paste.")
            }
            Section {
                if clients.isEmpty {
                    Text("No connections yet.").foregroundColor(.secondary)
                }
                ForEach(clients) { c in
                    VStack(alignment: .leading, spacing: 4) {
                        HStack {
                            Text(c.device_name ?? shortKey(Core.npub(hex: c.device)))
                            Text(c.kind == "nmesh" ? "nmesh" : NSLocalizedString("Other app", comment: ""))
                                .font(.caption).padding(.horizontal, 6).padding(.vertical, 2)
                                .background(c.kind == "nmesh" ? Color.red.opacity(0.15) : Color.secondary.opacity(0.15)).cornerRadius(4)
                            Spacer()
                            Button("Revoke", role: .destructive) { revoking = c }.buttonStyle(.borderless)
                        }
                        Text(verbatim: shortKey(Core.npub(hex: c.client))).font(.system(.caption, design: .monospaced)).foregroundColor(.secondary)
                        Text(verbatim: (c.perms ?? []).joined(separator: ", ")).font(.system(.caption, design: .monospaced))
                    }
                }
            } header: {
                Text("Connected clients")
            }
            if let error { Section { ErrorText(title: "Couldn't change the connections", detail: error) } }
            Section {
                NavigationLink(destination: CAProfileView()) { Text("Use from Safari on this iPhone") }
            }
        }
        .navigationTitle(Text("Connections"))
        .onAppear(perform: load)
        .refreshable { load() }
        .confirmationDialog(Text("Revoke this connection?"), isPresented: Binding(get: { revoking != nil }, set: { if !$0 { revoking = nil } }),
                            titleVisibility: .visible) {
            Button("Revoke", role: .destructive) {
                if let c = revoking {
                    do { try Core.signerRevoke(c.client); error = nil } catch { self.error = error.localizedDescription }
                }
                revoking = nil
                load()
            }
        } message: {
            Text("It can't ask this iPhone any more. To use it again, connect again with a new string.")
        }
    }

    private func load() {
        do { clients = try Core.signerClients(); error = nil } catch { self.error = error.localizedDescription }
    }

    private func makeBunker() {
        do {
            bunker = try Core.signerBunker(kind: kind)
            bunkerExpires = Date().addingTimeInterval(600)
            error = nil
        } catch {
            self.error = error.localizedDescription
        }
    }
}

/// メッシュの CA を、この iPhone で信頼する手順（§19.7 の 1）。同じ iPhone の Safari から wss:// でつなぐときに要る。
struct CAProfileView: View {
    @EnvironmentObject var model: AppModel
    @State private var share: ShareItem?
    @State private var error: String?

    var body: some View {
        Form {
            Section {
                Text("To log in from Safari on this iPhone with the bunker:// string, this iPhone must trust the mesh's certificate authority (CA). The CA can only issue certificates for names inside this network.")
                    .font(.callout)
            }
            Section {
                step(1, "Save the profile: tap the button and choose “Save to Files”.")
                Button { export() } label: { Label("Save the CA profile", systemImage: "square.and.arrow.up") }
                step(2, "Open the Files app and tap the profile. iOS says “Profile Downloaded”.")
                step(3, "Settings › General › VPN & Device Management › nmesh CA › Install.")
                step(4, "Settings › General › About › Certificate Trust Settings › turn on full trust for the nmesh CA.")
                if let error { ErrorText(title: "Couldn't make the profile", detail: error) }
            } header: {
                Text("Steps")
            } footer: {
                Text("Safari reaches the signer only while the VPN is on and when it uses the VPN's DNS. iCloud Private Relay or another VPN may prevent it.")
            }
        }
        .navigationTitle(Text("Mesh CA"))
        .sheet(item: $share) { ShareSheet(items: $0.items) }
    }

    private func step(_ n: Int, _ text: LocalizedStringKey) -> some View {
        HStack(alignment: .top) {
            Text("\(n).").bold()
            Text(text)
        }
    }

    private func export() {
        do {
            let data = try Core.caProfile()
            let url = FileManager.default.temporaryDirectory.appendingPathComponent("nmesh-ca.mobileconfig")
            try data.write(to: url, options: .atomic)
            share = ShareItem(items: [url])
            error = nil
        } catch {
            self.error = error.localizedDescription
        }
    }
}
