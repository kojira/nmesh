import SwiftUI

/// ホームのカード：ネットワークに CA があり、この iPhone がまだ信頼していなければ出す（ネットワークごと、§21.7）。
struct CAGuideCard: View {
    /// ネットワーク ID（nil なら、ネットワークが1つだけのときのそれ）。
    var net: String?
    /// 一覧に出すとき、どのネットワークの CA か。
    var networkName: String?

    var body: some View {
        NavigationLink(destination: CAGuideView(net: net)) {
            HStack(spacing: 12) {
                Image(systemName: "lock.shield").font(.title2).foregroundColor(.accentColor).accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    if let networkName { Text(verbatim: networkName).font(.footnote.weight(.semibold)).foregroundColor(.secondary) }
                    Text("Open devices in a browser").font(.body.weight(.semibold))
                    Label("Not yet", systemImage: "xmark.circle").font(.footnote).foregroundColor(.orange)
                }
            }
            .padding(.vertical, 4)
        }
    }
}

/// つなぎ先の画面のカード：この iPhone だけの CA（署名役の wss://127.0.0.1）を、まだ信頼していなければ出す。
struct LocalCAGuideCard: View {
    var body: some View {
        NavigationLink(destination: CAGuideView(kind: .localSigner)) {
            HStack(spacing: 12) {
                Image(systemName: "lock.shield").font(.title2).foregroundColor(.accentColor).accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Use from web apps in a browser").font(.body.weight(.semibold))
                    Label("Not yet", systemImage: "xmark.circle").font(.footnote).foregroundColor(.orange)
                }
            }
            .padding(.vertical, 4)
        }
    }
}

/// 案内：この iPhone で CA を信頼する。
///   - network：ネットワークの CA（管理者の端末がこのネットワークのために作ったもの、§18.2）。
///   - localSigner：この iPhone だけの CA（nmesh がこの iPhone で作った、127.0.0.1 と localhost だけのもの）。
/// プロファイルは、アプリが 127.0.0.1 で少しの間だけ出し、Safari に開かせる（iOS が「プロファイルがダウンロードされました」を出す）。
/// 1. は Safari がプロファイルを受け取ったら ✓。2.（インストール）と 3.（信頼）は iOS から見分けられないので、
/// まとめて「信頼されています」か「まだです」を出す（開いたとき・アプリに戻ったときに自動で確かめる）。
/// 設定アプリへは手で行く（openSettingsURLString は nmesh 自身の設定を開くだけ。非公開の URL は使わない）。
struct CAGuideView: View {
    enum Kind { case network, localSigner }

    var kind: Kind = .network
    /// ネットワークの CA のとき、どのネットワークか（nil なら開いているネットワーク）。
    var net: String?
    @EnvironmentObject var model: AppModel
    @State private var info: CAInfo?
    @State private var loadError: String?
    @State private var showFull = false
    @State private var stepError: String?
    @State private var share: ShareItem?
    @State private var checking = false
    @State private var result: CheckResult?
    @State private var profileURL: URL?
    @State private var downloaded = false
    @Environment(\.scenePhase) private var scenePhase
    private let poll = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    enum CheckResult: Equatable {
        case ready(String)
        case trustedButUnreachable(String)
        case trustedNoHost
        case notTrusted
        case invalid
    }

    var body: some View {
        ScrollViewReader { proxy in
            Form {
                if let info {
                    fingerprint(info)
                    steps(info)
                } else if let loadError {
                    Section { ErrorText(title: "This network has no certificate yet", detail: loadError) }
                }
            }
            .onAppear {
                if kind == .network, let net, model.selected != net { model.selected = net }
                load()
                autoCheck()
                #if DEBUG
                debugActions(proxy)
                #endif
            }
            .onChange(of: scenePhase) { if $0 == .active { pollDownload(); autoCheck() } }
            .onReceive(poll) { _ in pollDownload() }
        }
        .navigationTitle(kind == .network ? Text("Open in a browser") : Text("Web apps in a browser"))
        .navigationBarTitleDisplayMode(.inline)
        .sheet(item: $share) { ShareSheet(items: $0.items) }
    }

    #if DEBUG
    /// スクリーンショットと試験用：-nmeshCAGuide steps|check|profile で、手順へ移る・確かめる・プロファイルを開く。
    private func debugActions(_ proxy: ScrollViewProxy) {
        guard let a = UserDefaults.standard.string(forKey: "nmeshCAGuide"), let info else { return }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
            switch a {
            case "check":
                proxy.scrollTo("check", anchor: .bottom)
                Task { await check(info) }
            case "profile": openProfile()
            default: proxy.scrollTo("steps", anchor: .top)
            }
        }
    }
    #endif

    /// このネットワークの ID（一覧のカードから開いたときはそのネットワーク、ほかは開いているネットワーク）。
    private var network: String? { net ?? model.selected }

    // ---- 指紋 ----

    private func fingerprint(_ info: CAInfo) -> some View {
        Section {
            LabeledRow(title: "Name", value: info.name)
            Button { showFull.toggle() } label: {
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text("Fingerprint (SHA-256)").foregroundColor(.secondary)
                        Spacer()
                        Image(systemName: showFull ? "chevron.up" : "chevron.down").foregroundColor(.secondary).accessibilityHidden(true)
                    }
                    Text(verbatim: showFull ? info.fingerprint : info.fingerprint_short)
                        .font(.system(.body, design: .monospaced))
                        .foregroundColor(.primary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            LabeledRow(title: "Created", value: info.createdDate.formatted(date: .long, time: .omitted))
            if let d = info.admin_device { LabeledRow(title: "Made on", value: d) }
            if let d = info.dns?.first { LabeledRow(title: "Only for", value: ([d] + (info.ip_ranges ?? [])).joined(separator: " · ")) }
        } header: {
            Text("Check the fingerprint")
        } footer: {
            if kind == .network {
                Text("Check that it matches the admin's screen.")
            }
        }
    }

    // ---- 手順 ----

    private var trusted: Bool {
        switch result {
        case .ready, .trustedNoHost, .trustedButUnreachable: return true
        default: return false
        }
    }

    /// 手順の見出し（済んでいれば ✓）。
    private func stepHeader(_ title: LocalizedStringKey, done: Bool) -> some View {
        HStack(spacing: 4) {
            Text(title)
            if done { Image(systemName: "checkmark.circle.fill").foregroundColor(.green).accessibilityLabel(Text("Done")) }
        }
    }

    private func steps(_ info: CAInfo) -> some View {
        Group {
            Section {
                Text("In Safari, tap “Allow”, then come back.").font(.callout)
                Button { openProfile() } label: { Label("Download the profile", systemImage: "arrow.down.doc") }
                if downloaded || trusted {
                    Label { Text("Downloaded") } icon: { Image(systemName: "checkmark.circle.fill").foregroundColor(.green) }
                }
                if let stepError { ErrorText(title: "Couldn't open the profile", detail: stepError) }
            } header: {
                stepHeader("1. Download the profile", done: downloaded || trusted).id("steps")
            } footer: {
                Button("Save the profile to Files instead") { saveToFiles() }
                    .font(.footnote)
            }
            Section {
                Text("Settings → General → VPN & Device Management → **\(info.name)** → Install").font(.callout)
            } header: {
                stepHeader("2. Install it in Settings", done: trusted)
            }
            Section {
                Text("Settings → General → About → Certificate Trust Settings → turn on **\(info.name)**").font(.callout)
            } header: {
                stepHeader("3. Turn on trust", done: trusted)
            }
            Section {
                if let result { resultView(result) } else if checking { ProgressView() }
                Button { Task { await check(info) } } label: {
                    HStack {
                        Label("Check again", systemImage: "arrow.clockwise")
                        Spacer()
                        if checking { ProgressView() }
                    }
                }
                .disabled(checking)
                Color.clear.frame(height: 1).id("check")
            } header: {
                Text("Status")
            }
        }
    }

    @ViewBuilder private func resultView(_ r: CheckResult) -> some View {
        switch r {
        case .notTrusted:
            Label { status("Not yet", "Do steps 2 and 3.") } icon: {
                Image(systemName: "xmark.circle.fill").foregroundColor(.red)
            }
        case .invalid:
            Label { Text("The certificate can't be read.") } icon: { Image(systemName: "xmark.circle.fill").foregroundColor(.red) }
        case .ready(let host) where kind == .localSigner:
            Label { status("Trusted", "Web apps in a browser can use \(host).") } icon: { Image(systemName: "checkmark.circle.fill").foregroundColor(.green) }
        case .ready(let host):
            Label { status("Trusted", "Safari can open https://\(host)/.") } icon: { Image(systemName: "checkmark.circle.fill").foregroundColor(.green) }
        case .trustedNoHost:
            Label { Text("Trusted") } icon: { Image(systemName: "checkmark.circle.fill").foregroundColor(.green) }
        case .trustedButUnreachable where kind == .localSigner:
            Label { status("Trusted", "The NIP-46 signer didn't answer. Turn on the VPN.") } icon: {
                Image(systemName: "checkmark.circle.fill").foregroundColor(.green)
            }
        case .trustedButUnreachable(let host):
            Label { status("Trusted", "\(host) didn't answer. Turn on the VPN.") } icon: {
                Image(systemName: "checkmark.circle.fill").foregroundColor(.green)
            }
        }
    }

    private func status(_ title: LocalizedStringKey, _ detail: LocalizedStringKey) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).font(.body.weight(.semibold))
            Text(detail).font(.footnote).foregroundColor(.secondary)
        }
    }

    // ---- 動作 ----

    private func load() {
        do {
            info = try kind == .localSigner ? Core.localCAInfo() : Core.caInfo(net: network)
            loadError = nil
        } catch {
            loadError = error.localizedDescription
        }
    }

    /// プロファイルを 127.0.0.1 で 2 分だけ出し、Safari で開く。アプリが裏に回っても答えられるよう、少しの間だけ動き続ける。
    private func openProfile() {
        do {
            let url = try kind == .localSigner ? Core.serveLocalCAProfile(seconds: 120) : Core.serveCAProfile(seconds: 120, net: network)
            let app = UIApplication.shared
            var task = UIBackgroundTaskIdentifier.invalid
            task = app.beginBackgroundTask(withName: "ca-profile") { app.endBackgroundTask(task) }
            DispatchQueue.main.asyncAfter(deadline: .now() + 25) { app.endBackgroundTask(task) }
            app.open(url)
            profileURL = url
            stepError = nil
        } catch {
            stepError = error.localizedDescription
        }
    }

    private func saveToFiles() {
        do {
            let data = try kind == .localSigner ? Core.localCAProfile() : Core.caProfile(net: network)
            let name = kind == .localSigner ? "nmesh-local-ca.mobileconfig" : "nmesh-ca.mobileconfig"
            let url = FileManager.default.temporaryDirectory.appendingPathComponent(name)
            try data.write(to: url, options: .atomic)
            share = ShareItem(items: [url])
            stepError = nil
        } catch {
            stepError = error.localizedDescription
        }
    }

    /// Safari がプロファイルを受け取ったか（1. の ✓）。
    private func pollDownload() {
        if !downloaded, let profileURL, Core.profileServed(profileURL) { downloaded = true }
    }

    /// 開いたとき・アプリに戻ったときに、自動で確かめる。
    private func autoCheck() {
        guard let info, !checking else { return }
        Task { await check(info) }
    }

    /// まず、この iPhone の信頼の設定に照らす。信頼していれば、管理者の端末（serve をしていることが多い）へ HTTPS で、
    /// この iPhone だけの CA なら署名役（wss://127.0.0.1:4870）へ WebSocket でつないでみる。
    private func check(_ info: CAInfo) async {
        checking = true
        defer {
            checking = false
            if kind == .localSigner { model.refreshLocalCATrust() } else { model.refreshCATrust(); model.refreshAllCATrust() }
        }
        let der = info.der
        let local = await Task.detached { CATrust.evaluate(der: der) }.value
        switch local {
        case .invalid: result = .invalid; return
        case .notTrusted: result = .notTrusted; return
        case .trusted: break
        }
        if kind == .localSigner {
            let s = "wss://127.0.0.1:\(Core.localSignerTLSPort)"
            switch await CATrust.probeWebSocket(URL(string: s + "/")!) {
            case .ok: result = .ready(s)
            case .certificate: result = .notTrusted
            case .unreachable: result = .trustedButUnreachable(s)
            }
            return
        }
        guard let host = probeHost(info), let url = URL(string: "https://\(host)/") else {
            result = .trustedNoHost
            return
        }
        switch await CATrust.probe(url) {
        case .ok: result = .ready(host)
        case .certificate: result = .notTrusted
        case .unreachable: result = .trustedButUnreachable(host)
        }
    }

    /// つないでみる相手：CA を作った管理者の端末（自分でなければ）。
    private func probeHost(_ info: CAInfo) -> String? {
        guard let r = model.roster, let name = info.admin_device, name != model.info?.me?.name,
              r.memberList.contains(where: { $0.name == name }) else { return nil }
        return r.fqdn(name)
    }
}
