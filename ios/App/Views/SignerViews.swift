import SwiftUI

// NIP-46 の署名役の画面（DESIGN.md §19.8）：承認、つなぎ先。

/// 承認の画面。connect（新しい頼む側）は決まり（自動で署名・毎回確認）を選んで「許可」。毎回確認の頼む側の依頼は「承認」。
/// 閉じても待ちは残る（120 秒で切れる）。
struct SignerApprovalView: View {
    let item: SignerModel.Item
    @EnvironmentObject var model: AppModel
    @State private var policy = "auto"
    private var req: SignerApprovalRequest { item.request }
    private var isLocal: Bool { req.device_pubkey == "local" }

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
                    if isLocal {
                        if let o = req.origin {
                            LabeledRow(title: "Website", value: o)
                        } else {
                            LabeledRow(title: "App", value: NSLocalizedString("An app on this iPhone (not a website)", comment: ""))
                        }
                        LabeledRow(title: "Client key", value: shortKey(Core.npub(hex: req.client_pubkey)))
                    } else {
                        LabeledRow(title: "Device", value: req.device_name.isEmpty ? shortKey(Core.npub(hex: req.device_pubkey)) : req.device_name)
                        LabeledRow(title: "Device key", value: shortKey(Core.npub(hex: req.device_pubkey)))
                        LabeledRow(title: "Client", value: shortKey(Core.npub(hex: req.client_pubkey)))
                        LabeledRow(title: "Client type", value: req.client_kind == "nmesh" ? "nmesh" : NSLocalizedString("Other app", comment: ""))
                    }
                } header: {
                    Text("Who is asking")
                } footer: {
                    if isLocal && req.origin != nil {
                        Text("Safari reports the website; the page can't fake it.")
                    }
                }
                Section {
                    LabeledRow(title: "Method", value: req.method)
                    if let k = req.event_kind { LabeledRow(title: "Kind", value: "\(k) · \(Self.kindName(k))") }
                    summary
                } header: {
                    Text("What")
                }
                if req.method == "connect" {
                    Section {
                        Picker("Policy", selection: $policy) {
                            Text("Sign automatically").tag("auto")
                            Text("Ask every time").tag("ask")
                        }
                        .pickerStyle(.inline)
                        .labelsHidden()
                    } header: {
                        Text("After connecting")
                    } footer: {
                        Text("You can change this or disconnect later in Connections.")
                    }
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
                    Button(req.method == "connect" ? "Allow" : "Approve") {
                        model.signer.error = nil
                        model.signer.approve(item, policy: policy)
                    }
                    .disabled(!ownerReady)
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
                Text(verbatim: Self.permLabel(p)).font(.footnote)
                    .foregroundColor(Self.isNmeshPerm(p) ? .red : .primary)
            }
            if policy == "auto" {
                Text("These are signed without asking.").font(.footnote).foregroundColor(.secondary)
            } else {
                Text("Each request asks you here first.").font(.footnote).foregroundColor(.secondary)
            }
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

    /// "sign_event:1" → 「署名：Note (1)」のように。
    static func permLabel(_ p: String) -> String {
        let parts = p.split(separator: ":", maxSplits: 1).map(String.init)
        switch parts[0] {
        case "sign_event":
            if parts.count == 2, let k = Int(parts[1]) { return String(format: NSLocalizedString("Sign: %@ (kind %d)", comment: ""), kindName(k), k) }
            return NSLocalizedString("Sign: any kind (except nmesh)", comment: "")
        case "nip04_encrypt", "nip44_encrypt": return NSLocalizedString("Encrypt messages", comment: "") + " (\(parts[0].prefix(5)))"
        case "nip04_decrypt", "nip44_decrypt": return NSLocalizedString("Decrypt messages", comment: "") + " (\(parts[0].prefix(5)))"
        default: return p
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

/// つなぎ先（Amber のように）：この iPhone の中の署名役につなぐ bunker://（ws://127.0.0.1、コピーと QR、10 分・1 回限り）、
/// 許したアプリ（web アプリは Origin ごと）の決まり・最後に使った時刻・回数、外す・種類を絞る。
struct ConnectionsView: View {
    @EnvironmentObject var model: AppModel
    @State private var bunker: String?
    @State private var bunkerExpires = Date()
    @State private var clients: [SignerClient] = []
    @State private var revoking: ClientGroup?
    @State private var error: String?

    /// 1 行：web アプリは Origin ごと（ログインし直した頼む側の鍵はまとめる）、ほかは頼む側の鍵ごと。
    struct ClientGroup: Identifiable, Hashable {
        let clients: [SignerClient]
        var first: SignerClient { clients[0] }
        var id: String { first.origin ?? first.client }
        var lastUsed: Int64 { clients.compactMap(\.last_used).max() ?? 0 }
        var count: Int64 { clients.compactMap(\.count).reduce(0, +) }
    }

    private var groups: [ClientGroup] {
        var order: [String] = []
        var by: [String: [SignerClient]] = [:]
        for c in clients {
            let k = c.origin.map { "o:" + $0 } ?? "c:" + c.client
            if by[k] == nil { order.append(k) }
            by[k, default: []].append(c)
        }
        return order.map { ClientGroup(clients: by[$0]!) }
    }

    var body: some View {
        Form {
            if model.signer.ownerState == .none {
                Section {
                    Text("Import the owner key first (Keys).").foregroundColor(.secondary)
                }
            }
            Section {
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
                        .disabled(model.signer.ownerState == .none)
                }
            } header: {
                Text("Add a connection")
            } footer: {
                Text("Use it from Safari and other apps on this iPhone. Paste it into the app's NIP-46 (bunker) login.")
            }
            Section {
                if groups.isEmpty {
                    Text("No connections yet.").foregroundColor(.secondary)
                }
                ForEach(groups) { g in
                    NavigationLink(destination: ClientDetailView(group: g, onChange: load)) { ClientRow(group: g) }
                }
            } header: {
                Text("Allowed apps")
            }
            if let error { Section { ErrorText(title: "Couldn't change the connections", detail: error) } }
        }
        .navigationTitle(Text("Connections"))
        .onAppear(perform: load)
        .refreshable { load() }
    }

    private func load() {
        do { clients = try Core.signerClients(); error = nil } catch { self.error = error.localizedDescription }
    }

    private func makeBunker() {
        do {
            bunker = try Core.localSignerBunker()
            bunkerExpires = Date().addingTimeInterval(600)
            error = nil
            Task { await model.startSigner() } // 動いていなければ始める
        } catch {
            self.error = error.localizedDescription
        }
    }
}

/// 許したアプリの 1 行：Origin（なければ自己申告の名前はないので「この iPhone のアプリ」と鍵）、決まり、最後に使った時刻と回数。
struct ClientRow: View {
    let group: ConnectionsView.ClientGroup

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(verbatim: ClientRow.title(group.first))
                Spacer()
                Text(group.first.policy == "auto" ? "Sign automatically" : "Ask every time")
                    .font(.caption).padding(.horizontal, 6).padding(.vertical, 2)
                    .background(group.first.policy == "auto" ? Color.green.opacity(0.15) : Color.secondary.opacity(0.15)).cornerRadius(4)
            }
            if group.first.origin == nil {
                Text(verbatim: shortKey(Core.npub(hex: group.first.client))).font(.system(.caption, design: .monospaced)).foregroundColor(.secondary)
            }
            Text(ClientRow.usage(group)).font(.caption).foregroundColor(.secondary)
        }
    }

    static func title(_ c: SignerClient) -> String {
        if let o = c.origin { return o.replacingOccurrences(of: "https://", with: "") }
        if c.isLocal { return NSLocalizedString("App on this iPhone", comment: "") }
        return c.device_name ?? shortKey(Core.npub(hex: c.device))
    }

    static func usage(_ g: ConnectionsView.ClientGroup) -> String {
        guard g.lastUsed > 0 else { return NSLocalizedString("Not used yet", comment: "") }
        let f = RelativeDateTimeFormatter()
        let when = f.localizedString(for: Date(timeIntervalSince1970: TimeInterval(g.lastUsed)), relativeTo: Date())
        return String(format: NSLocalizedString("Last used %@ · %lld requests", comment: ""), when, g.count)
    }
}

/// 許したアプリの詳細：決まり（自動で署名・毎回確認）、許す種類、外す。
struct ClientDetailView: View {
    let group: ConnectionsView.ClientGroup
    let onChange: () -> Void
    @Environment(\.presentationMode) private var presentation
    @State private var policy = "auto"
    @State private var perms: [String] = []
    @State private var newKind = ""
    @State private var confirmRevoke = false
    @State private var error: String?

    var body: some View {
        Form {
            Section {
                if let o = group.first.origin {
                    LabeledRow(title: "Website", value: o)
                } else {
                    LabeledRow(title: "App", value: ClientRow.title(group.first))
                }
                ForEach(group.clients) { c in
                    LabeledRow(title: "Client key", value: shortKey(Core.npub(hex: c.client)))
                }
                Text(ClientRow.usage(group)).font(.footnote).foregroundColor(.secondary)
            } footer: {
                if group.first.origin != nil {
                    Text("Safari reports the website; the page can't fake it.")
                } else {
                    Text("Not a website. The app's name isn't verified, so it is shown by its key.")
                }
            }
            Section {
                Picker("Policy", selection: $policy) {
                    Text("Sign automatically").tag("auto")
                    Text("Ask every time").tag("ask")
                }
                .pickerStyle(.inline)
                .labelsHidden()
                .onChange(of: policy) { p in
                    guard p != (group.first.policy ?? "ask") else { return }
                    run { try Core.signerSetPolicy(group.first.client, policy: p) }
                }
            } header: {
                Text("Policy")
            }
            Section {
                if perms.isEmpty { Text("Nothing (only the public key)").foregroundColor(.secondary) }
                ForEach(perms, id: \.self) { p in
                    Text(verbatim: SignerApprovalView.permLabel(p)).font(.footnote)
                }
                .onDelete { idx in
                    var next = perms
                    next.remove(atOffsets: idx)
                    setPerms(next)
                }
                if !perms.contains("sign_event") {
                    HStack {
                        TextField("Kind number", text: $newKind).keyboardType(.numberPad)
                        Button("Add") {
                            if let k = Int(newKind) { setPerms(perms + ["sign_event:\(k)"]); newKind = "" }
                        }
                        .disabled(Int(newKind) == nil)
                    }
                }
            } header: {
                Text("Allowed")
            } footer: {
                Text("Swipe to remove. Remove “any kind” to allow only the kinds you add. nmesh's own kinds are never allowed.")
            }
            if let error { Section { ErrorText(title: "Couldn't change the connections", detail: error) } }
            Section {
                Button("Disconnect", role: .destructive) { confirmRevoke = true }
            }
        }
        .navigationTitle(Text(verbatim: ClientRow.title(group.first)))
        .onAppear {
            policy = group.first.policy ?? "ask"
            perms = group.first.perms ?? []
        }
        .confirmationDialog(Text("Disconnect this app?"), isPresented: $confirmRevoke, titleVisibility: .visible) {
            Button("Disconnect", role: .destructive) {
                for c in group.clients { try? Core.signerRevoke(c.client) }
                onChange()
                presentation.wrappedValue.dismiss()
            }
        } message: {
            Text("It can't ask this iPhone any more. To use it again, connect again with a new string.")
        }
    }

    private func setPerms(_ next: [String]) {
        run { try Core.signerSetPerms(group.first.client, perms: next.joined(separator: ",")) }
        if error == nil { perms = next }
    }

    private func run(_ f: () throws -> Void) {
        do { try f(); error = nil; onChange() } catch { self.error = error.localizedDescription }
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
