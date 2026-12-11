import SwiftUI

/// ③ 初めての起動（まだネットワークに入っていないとき）。
struct WelcomeView: View {
    @EnvironmentObject var model: AppModel
    @State private var showJoin = false
    @State private var showCreate = false

    var body: some View {
        NavigationView {
            ScrollView {
                VStack(spacing: 20) {
                    Image(systemName: "point.3.connected.trianglepath.dotted")
                        .font(.system(size: 56))
                        .foregroundColor(.accentColor)
                        .padding(.top, 24)
                        .accessibilityHidden(true)
                    Text("Welcome to nmesh").font(.largeTitle.bold()).multilineTextAlignment(.center)
                    Text("Your own private network, with no central server.")
                        .foregroundColor(.secondary).multilineTextAlignment(.center)
                    if let err = model.bootError {
                        ErrorText(title: "Couldn't create this device's ID", detail: err)
                    }
                    NavigationLink(destination: JoinView(), isActive: $showJoin) { EmptyView() }
                    NavigationLink(destination: CreateNetworkView(), isActive: $showCreate) { EmptyView() }
                    Button { showJoin = true } label: {
                        Text("Join with an invite").frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent).controlSize(.large)
                    Button { showCreate = true } label: {
                        Text("Create a new network").frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered).controlSize(.large)
                    Divider()
                    // メッシュなしで、この iPhone の中の Nostr の署名役だけを使う
                    NavigationLink(destination: KeysView(embedded: true)) {
                        Label("Use only as a NIP-46 signer", systemImage: "signature").frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered).controlSize(.large)
                }
                .padding()
            }
            .navigationBarHidden(true)
        }
        .navigationViewStyle(.stack)
        .onReceive(model.$pendingInvite) { if $0 != nil { showJoin = true } }
    }
}

/// ④ 招待で参加：自分の端末 ID（管理者が読む）と、招待の読み取り。
struct JoinView: View {
    @EnvironmentObject var model: AppModel
    @State private var scanning = false
    @State private var pasted = ""
    @State private var confirm: String?
    @State private var error: String?

    var body: some View {
        Form {
            Section {
                VStack(spacing: 12) {
                    QRCodeView(text: model.deviceNpub).frame(maxWidth: 220)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 8)
                CopyRow(title: "This device's ID", value: model.deviceNpub, display: shortKey(model.deviceNpub))
            } header: {
                Text("1. Show this to the admin")
            }
            Section {
                Button { scanning = true } label: { Label("Scan QR code", systemImage: "qrcode.viewfinder") }
                Button {
                    if let s = UIPasteboard.general.string { pasted = s; open(s) }
                } label: { Label("Paste", systemImage: "doc.on.clipboard") }
                TextField("nmesh://invite/…", text: $pasted).keyField().onSubmit { open(pasted) }
                if let error { ErrorText(title: "This is not a valid invite", detail: error) }
            } header: {
                Text("2. Enter the invite from the admin")
            }
        }
        .navigationTitle(Text("Join with an invite"))
        .sheet(isPresented: $scanning) { QRScannerSheet { open($0) } }
        // ⑤ 参加の確認はシートで出す
        .sheet(item: Binding(get: { confirm.map { InviteItem(invite: $0) } }, set: { confirm = $0?.invite })) { item in
            NavigationView {
                JoinConfirmView(invite: item.invite)
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) { Button("Cancel") { confirm = nil } }
                    }
            }
            .environmentObject(model)
        }
        .onAppear {
            model.prepareJoinID()
            takePending()
        }
        .onReceive(model.$pendingInvite) { _ in takePending() }
    }

    private func takePending() {
        if let s = model.pendingInvite {
            model.pendingInvite = nil
            // この画面へ移る途中に次の画面へ移ろうとすると無視されるので、移り終わってから開く
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.6) { open(s) }
        }
    }

    private func open(_ s: String) {
        let s = s.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty else { return }
        do {
            _ = try Core.parseInvite(s)
            error = nil
            confirm = s
        } catch {
            self.error = error.localizedDescription
        }
    }
}

private struct InviteItem: Identifiable {
    let invite: String
    var id: String { invite }
}

/// ⑤ 参加の確認。持ち主（管理者）の npub を見せて確かめてもらう。
struct JoinConfirmView: View {
    let invite: String
    @EnvironmentObject var model: AppModel
    @State private var summary: InviteSummary?
    @State private var error: String?
    @State private var joining = false

    var body: some View {
        Form {
            if let s = summary {
                Section {
                    LabeledRow(title: "Network", value: s.name.isEmpty ? s.network : s.name)
                    LabeledRow(title: "Domain", value: s.domain.isEmpty ? "—" : s.domain)
                    if let c = s.cidr, !c.isEmpty { LabeledRow(title: "Address range", value: c) }
                    CopyRow(title: "Owner", value: s.admin_npub, display: shortKey(s.admin_npub))
                    LabeledRow(title: "This device's name", value: s.device.isEmpty ? "—" : s.device)
                }
                if !s.for_this_device {
                    Section { ErrorText(title: "This invite is for a different device", detail: nil) }
                }
                if let c = s.conflict, !c.isEmpty {
                    Section { ErrorText(title: "This network can't be added to this iPhone", detail: c) }
                }
                Section {
                    Button { Task { await join() } } label: { Text("Join").bold().frame(maxWidth: .infinity) }
                        .disabled(!s.for_this_device || !(s.conflict ?? "").isEmpty || joining)
                }
            }
            if let error { Section { ErrorText(title: "Couldn't join", detail: error) } }
        }
        .navigationTitle(Text("Join with an invite"))
        .onAppear {
            do { summary = try Core.parseInvite(invite) } catch { self.error = error.localizedDescription }
        }
    }

    private func join() async {
        joining = true
        defer { joining = false }
        do {
            if try await model.join(invite) { model.networkError = tooManyMessage }
        } catch { self.error = error.localizedDescription }
    }
}

/// 左に見出し、右に値の1行。
struct LabeledRow: View {
    let title: LocalizedStringKey
    let value: String
    var body: some View {
        HStack {
            Text(title).foregroundColor(.secondary)
            Spacer()
            Text(value).multilineTextAlignment(.trailing)
        }
    }
}

/// 参加した・作ったが、オンのネットワークが多すぎてオフで足したとき（§21.7 の 4 つまで）。
var tooManyMessage: String {
    String(format: NSLocalizedString("Added but off: only %lld networks can be on at once.", comment: ""),
           Int64(NetworkLimits.maxEnabled))
}
