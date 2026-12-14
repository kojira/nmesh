import SwiftUI

// NIP-46 の署名役の画面（DESIGN.md §19）：承認、つなぎ先。

/// 承認の画面。connect（新しい頼む側）は決まり（自動で署名・毎回確認）を選んで「許可」。毎回確認の頼む側の依頼は「承認」。
/// 閉じても待ちは残る（120 秒で切れる）。
struct SignerApprovalView: View {
    let item: SignerModel.Item
    @EnvironmentObject var model: AppModel
    @State private var policy = "auto"
    private var req: SignerApprovalRequest { item.request }

    var body: some View {
        NavigationView {
            Form {
                Section {
                    if let o = req.origin {
                        LabeledRow(title: "Website", value: o)
                    } else {
                        LabeledRow(title: "App", value: NSLocalizedString("App on this iPhone", comment: ""))
                    }
                    LabeledRow(title: "Client key", value: shortKey(Core.npub(hex: req.client_pubkey)))
                } header: {
                    Text("Who is asking")
                }
                if let owner = req.owner {
                    Section {
                        AccountRow(pubkey: owner)
                    } header: {
                        Text("Account")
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
                    }
                }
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

    /// その依頼の鍵が、まだこの iPhone にあるか（消したあとの依頼は承認できない）。
    private var ownerReady: Bool {
        guard let owner = req.owner else { return model.signer.hasKeys }
        return model.signer.keys.contains { $0.pubkey == owner }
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
            }
            if policy == "auto" {
                Text("These are signed without asking.").font(.footnote).foregroundColor(.secondary)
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
            Text("Log in to a web service").font(.headline)
            if let u = ev.tag("u") { LabeledRow(title: "URL", value: u) }
            if let m = ev.tag("method") { LabeledRow(title: "HTTP method", value: m) }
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

    static func kindName(_ k: Int) -> String {
        switch k {
        case 0: return NSLocalizedString("Profile", comment: "")
        case 1: return NSLocalizedString("Note", comment: "")
        case 3: return NSLocalizedString("Follow list", comment: "")
        case 4: return NSLocalizedString("Direct message (NIP-04)", comment: "")
        case 7: return NSLocalizedString("Reaction", comment: "")
        case 21777...21779: return NSLocalizedString("nmesh internal", comment: "")
        case 22242: return NSLocalizedString("Relay login", comment: "")
        case 27235: return NSLocalizedString("HTTP auth", comment: "")
        default: return NSLocalizedString("Other", comment: "")
        }
    }
}

/// 本人の鍵の 1 行（承認の画面、つなぎ先）：名前（なければ短い npub）と、名前があれば短い npub。
struct AccountRow: View {
    let pubkey: String
    @EnvironmentObject var model: AppModel

    var body: some View {
        HStack {
            Image(systemName: "person.crop.circle").foregroundColor(.secondary)
            Text(verbatim: model.signer.label(for: pubkey))
            Spacer()
            if model.signer.keys.first(where: { $0.pubkey == pubkey })?.label != nil {
                Text(verbatim: shortKey(Core.npub(hex: pubkey))).font(.system(.caption, design: .monospaced)).foregroundColor(.secondary)
            }
        }
    }
}

/// つなぎ先：この iPhone の中の署名役につなぐ bunker://（コピーと QR、10 分・1 回限り）を 2 つから選ぶ。
/// アプリ向けは ws://127.0.0.1:4869（証明書はいらない）、Safari の web アプリ向けは wss://127.0.0.1:4870（この iPhone だけの
/// CA。まだ信頼していなければ、その案内のカード）。
/// 許したアプリ（web アプリは Origin ごと）の決まり・最後に使った時刻・回数、外す・種類を絞る。
/// 本人の鍵が 2 つ以上なら、bunker はどの鍵のためのものかを選ぶ（つないだアプリはその鍵で署名する）。1 つなら選ばない。
struct ConnectionsView: View {
    @EnvironmentObject var model: AppModel
    @State private var owner: String?
    @State private var bunker: String?
    @State private var bunkerTLS = false
    @State private var bunkerExpires = Date()
    @State private var clients: [SignerClient] = []
    @State private var revoking: ClientGroup?
    @State private var error: String?

    /// 1 行：本人の鍵ごとに、web アプリは Origin ごと（ログインし直した頼む側の鍵はまとめる）、ほかは頼む側の鍵ごと。
    struct ClientGroup: Identifiable, Hashable {
        let clients: [SignerClient]
        var first: SignerClient { clients[0] }
        var id: String { first.owner + "/" + (first.origin ?? first.client) }
        var lastUsed: Int64 { clients.compactMap(\.last_used).max() ?? 0 }
        var count: Int64 { clients.compactMap(\.count).reduce(0, +) }
    }

    private var groups: [ClientGroup] {
        var order: [String] = []
        var by: [String: [SignerClient]] = [:]
        for c in clients {
            let k = c.owner + (c.origin.map { "/o:" + $0 } ?? "/c:" + c.client)
            if by[k] == nil { order.append(k) }
            by[k, default: []].append(c)
        }
        return order.map { ClientGroup(clients: by[$0]!) }
    }

    /// bunker を出す鍵：選んだもの、なければ最初の鍵。
    private var selectedOwner: String? {
        if let owner, model.signer.keys.contains(where: { $0.pubkey == owner }) { return owner }
        return model.signer.keys.first?.pubkey
    }

    var body: some View {
        Form {
            if !model.signer.hasKeys {
                Section {
                    Text("Import your Nostr key first.").foregroundColor(.secondary)
                }
            }
            if model.signer.keys.count > 1 {
                Section {
                    Picker("Account", selection: Binding(get: { selectedOwner ?? "" }, set: { owner = $0; bunker = nil })) {
                        ForEach(model.signer.keys) { k in
                            Text(verbatim: model.signer.label(for: k.pubkey)).tag(k.pubkey)
                        }
                    }
                } footer: {
                    Text("Apps you connect next sign with this key.")
                }
            }
            Section {
                Button { makeBunker(tls: false) } label: { Label("Use from an app", systemImage: "app.badge") }
                    .disabled(!model.signer.hasKeys)
                if !bunkerTLS { bunkerRows }
            } header: {
                Text("Add a connection")
            } footer: {
                Text("Paste it into the app's bunker login.")
            }
            Section {
                Button { makeBunker(tls: true) } label: { Label("Use from a web app in a browser", systemImage: "safari") }
                    .disabled(!model.signer.hasKeys)
                if bunkerTLS { bunkerRows }
                if model.localCATrust == .trusted {
                    Label { Text("Certificate trusted") } icon: { Image(systemName: "checkmark.circle.fill").foregroundColor(.green) }
                        .font(.footnote)
                } else if model.localCATrust != nil {
                    LocalCAGuideCard()
                }
            }
            Section {
                if groups.isEmpty {
                    Text("No connections yet.").foregroundColor(.secondary)
                }
                ForEach(groups) { g in
                    NavigationLink(destination: ClientDetailView(group: g, onChange: load)) {
                        ClientRow(group: g, account: model.signer.keys.count > 1 ? model.signer.label(for: g.first.owner) : nil)
                    }
                }
            } header: {
                Text("Allowed apps")
            }
            if let error { Section { ErrorText(title: "Couldn't change the connections", detail: error) } }
        }
        .navigationTitle(Text("Connections"))
        .onAppear {
            load()
            model.refreshLocalCATrust()
            #if DEBUG
            if model.demo, bunker == nil { makeBunker(tls: false) } // 見本（スクリーンショット）：QR を出しておく
            #endif
        }
        .onReceive(NotificationCenter.default.publisher(for: UIApplication.willEnterForegroundNotification)) { _ in model.refreshLocalCATrust() }
        .refreshable { load() }
    }

    private func load() {
        do { clients = try Core.signerClients(); error = nil } catch { self.error = error.localizedDescription }
    }

    /// 選んだ bunker:// の QR、コピー、残り時間。
    @ViewBuilder private var bunkerRows: some View {
        if let bunker, bunkerExpires > Date() {
            QRCodeView(text: bunker).frame(maxWidth: 260).frame(maxWidth: .infinity)
            CopyRow(title: "bunker://", value: bunker, display: shortKey(bunker))
            TimelineView(.periodic(from: .now, by: 1)) { ctx in
                Text(String(format: NSLocalizedString("One-time. Expires in %d:%02d.", comment: ""),
                            max(0, Int(bunkerExpires.timeIntervalSince(ctx.date))) / 60,
                            max(0, Int(bunkerExpires.timeIntervalSince(ctx.date))) % 60))
                    .font(.footnote).foregroundColor(.secondary)
            }
        }
    }

    private func makeBunker(tls: Bool) {
        guard let owner = selectedOwner else { return }
        do {
            bunker = try Core.localSignerBunker(owner: owner, tls: tls)
            bunkerTLS = tls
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
    /// どの鍵のためのものか（鍵が 2 つ以上のとき）。
    var account: String?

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
            if let account {
                Label { Text(verbatim: account) } icon: { Image(systemName: "person.crop.circle") }
                    .font(.caption).foregroundColor(.secondary)
            }
            Text(ClientRow.usage(group)).font(.caption).foregroundColor(.secondary)
        }
    }

    static func title(_ c: SignerClient) -> String {
        if let o = c.origin { return o.replacingOccurrences(of: "https://", with: "") }
        return NSLocalizedString("App on this iPhone", comment: "")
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
                AccountRow(pubkey: group.first.owner)
                Text(ClientRow.usage(group)).font(.footnote).foregroundColor(.secondary)
            } footer: {
                if group.first.origin == nil {
                    Text("The app's name isn't verified.")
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
                    run { try Core.signerSetPolicy(group.first, policy: p) }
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
                Text("Swipe to remove.")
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
                for c in group.clients { try? Core.signerRevoke(c) }
                onChange()
                presentation.wrappedValue.dismiss()
            }
        } message: {
            Text("To use it again, connect it again.")
        }
    }

    private func setPerms(_ next: [String]) {
        run { try Core.signerSetPerms(group.first, perms: next.joined(separator: ",")) }
        if error == nil { perms = next }
    }

    private func run(_ f: () throws -> Void) {
        do { try f(); error = nil; onChange() } catch { self.error = error.localizedDescription }
    }
}
