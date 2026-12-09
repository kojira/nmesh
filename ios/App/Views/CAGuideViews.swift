import SwiftUI

/// ホームのカード：ネットワークに CA があり、この iPhone がまだ信頼していなければ出す。
struct CAGuideCard: View {
    var body: some View {
        NavigationLink(destination: CAGuideView()) {
            HStack(spacing: 12) {
                Image(systemName: "lock.shield").font(.title2).foregroundColor(.accentColor).accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Make devices open in Safari (once)").font(.body.weight(.semibold))
                    Text("Trust this network's certificate so https://<device>.<domain>/ opens without warnings.")
                        .font(.footnote).foregroundColor(.secondary)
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
                    Text("Use from Safari web apps (once)").font(.body.weight(.semibold))
                    Text("To use this from web apps in Safari, install this certificate once first.")
                        .font(.footnote).foregroundColor(.secondary)
                }
            }
            .padding(.vertical, 4)
        }
    }
}

/// 案内：この iPhone で CA を信頼する。
///   - network：ネットワークの CA（管理者の端末がこのネットワークのために作ったもの、§18.2）。
///   - localSigner：この iPhone だけの CA（nmesh がこの iPhone で作った、127.0.0.1 と localhost だけのもの、§19.8）。
/// プロファイルは、アプリが 127.0.0.1 で少しの間だけ出し、Safari に開かせる（iOS が「プロファイルがダウンロードされました」を出す）。
struct CAGuideView: View {
    enum Kind { case network, localSigner }

    var kind: Kind = .network
    @EnvironmentObject var model: AppModel
    @State private var info: CAInfo?
    @State private var loadError: String?
    @State private var showFull = false
    @State private var stepError: String?
    @State private var share: ShareItem?
    @State private var checking = false
    @State private var result: CheckResult?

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
                    about(info)
                    fingerprint(info)
                    steps(info)
                } else if let loadError {
                    Section { ErrorText(title: "This network has no certificate yet", detail: loadError) }
                }
            }
            .onAppear {
                load()
                #if DEBUG
                debugActions(proxy)
                #endif
            }
        }
        .navigationTitle(kind == .network ? Text("Open in Safari") : Text("Safari web apps"))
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

    // ---- この証明書は何か ----

    @ViewBuilder private func about(_ info: CAInfo) -> some View {
        if kind == .localSigner {
            Section {
                Text("nmesh made this certificate on this iPhone. It is not built into the app and never leaves this iPhone.").font(.callout)
                Text("It only works for 127.0.0.1 and localhost (this iPhone itself). It cannot make certificates for any other site.").font(.callout)
            } header: {
                Text("What this certificate is")
            } footer: {
                Text("Web apps in Safari can then connect to the signer at wss://127.0.0.1:\(Core.localSignerPort). Apps on this iPhone use it too.")
            }
        } else {
            networkAbout(info)
        }
    }

    private func networkAbout(_ info: CAInfo) -> some View {
        Section {
            Text(madeBy(info)).font(.callout)
            Text(onlyFor(info)).font(.callout)
        } header: {
            Text("What this certificate is")
        } footer: {
            Text("Safari can then open https://<device>.\(domain(info))/ of this network, for example a Mac running Mac Window Remote.")
        }
    }

    private func madeBy(_ info: CAInfo) -> String {
        let device = info.admin_device ?? NSLocalizedString("the admin's device", comment: "")
        return String(format: NSLocalizedString("This certificate was made by the network admin's device (%@) for this network only. It is not built into the app.", comment: ""), device)
    }

    private func onlyFor(_ info: CAInfo) -> String {
        let names = (info.dns ?? []).joined(separator: ", ")
        let ips = (info.ip_ranges ?? []).joined(separator: ", ")
        if ips.isEmpty {
            return String(format: NSLocalizedString("It only works for names under %@. It cannot make certificates for any other site.", comment: ""), names)
        }
        return String(format: NSLocalizedString("It only works for names under %@ (and %@). It cannot make certificates for any other site.", comment: ""), names, ips)
    }

    private func domain(_ info: CAInfo) -> String { info.dns?.first ?? model.roster?.domain ?? "" }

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
            if kind == .localSigner {
                Text("Settings shows the same name when you install it. Tap the fingerprint to see all of it.")
            } else {
                Text("Check that it is the same as the fingerprint on the admin device's screen (on a Mac: nmesh ca show; on an iPhone: the Admin tab). Tap the fingerprint to see all of it.")
            }
        }
    }

    // ---- 手順 ----

    private func steps(_ info: CAInfo) -> some View {
        Group {
            Section {
                Text("Tap the button. Safari opens and asks about a configuration profile: tap “Allow”. iOS says “Profile Downloaded”. Tap “Close”, then come back here.")
                    .font(.callout)
                Button { openProfile() } label: { Label("Install the profile", systemImage: "arrow.down.doc") }
                if let stepError { ErrorText(title: "Couldn't open the profile", detail: stepError) }
            } header: {
                Text("1. Install the profile").id("steps")
            } footer: {
                Button("If Safari doesn't show it: save the profile to Files instead") { saveToFiles() }
                    .font(.footnote)
            }
            Section {
                Text("Settings › General › VPN & Device Management › \(info.name) › Install").font(.callout)
                Button { openSettings() } label: { Label("Open Settings", systemImage: "gear") }
            } header: {
                Text("2. Install it in Settings")
            } footer: {
                if kind == .localSigner {
                    Text("iOS asks for the passcode and shows a warning about root certificates. This certificate only covers 127.0.0.1 and localhost (see above).")
                } else {
                    Text("iOS asks for the passcode and shows a warning about root certificates. This certificate only covers this network's names (see above).")
                }
            }
            Section {
                Text("Settings › General › About › Certificate Trust Settings › turn on “\(info.name)”").font(.callout)
                Button { openSettings() } label: { Label("Open Settings", systemImage: "gear") }
            } header: {
                Text("3. Turn on trust")
            } footer: {
                Text("Certificate Trust Settings is at the very bottom of About.")
            }
            Section {
                Button { Task { await check(info) } } label: {
                    HStack {
                        Label("Check", systemImage: "checkmark.shield")
                        Spacer()
                        if checking { ProgressView() }
                    }
                }
                .disabled(checking)
                if let result { resultView(result) }
                Color.clear.frame(height: 1).id("check")
            } header: {
                Text("4. Check")
            }
        }
    }

    @ViewBuilder private func resultView(_ r: CheckResult) -> some View {
        switch r {
        case .ready(let host) where kind == .localSigner:
            Label { Text("Ready. Web apps in Safari can use \(host).") } icon: { Image(systemName: "checkmark.circle.fill").foregroundColor(.green) }
        case .trustedButUnreachable where kind == .localSigner:
            Label { Text("This iPhone trusts the certificate, but the signer didn't answer. Turn on nmesh (VPN) and check again.") } icon: {
                Image(systemName: "exclamationmark.triangle.fill").foregroundColor(.orange)
            }
        case .ready(let host):
            Label { Text("Ready. Safari can open https://\(host)/.") } icon: { Image(systemName: "checkmark.circle.fill").foregroundColor(.green) }
        case .trustedNoHost:
            Label { Text("Ready. This iPhone trusts the certificate.") } icon: { Image(systemName: "checkmark.circle.fill").foregroundColor(.green) }
        case .trustedButUnreachable(let host):
            Label { Text("This iPhone trusts the certificate, but \(host) didn't answer. Turn on the VPN and check that the device serves https.") } icon: {
                Image(systemName: "exclamationmark.triangle.fill").foregroundColor(.orange)
            }
        case .notTrusted:
            Label { Text("Not yet. Install the profile (steps 1 and 2) and turn it on in Certificate Trust Settings (step 3).") } icon: {
                Image(systemName: "xmark.circle.fill").foregroundColor(.red)
            }
        case .invalid:
            Label { Text("The network's certificate can't be read.") } icon: { Image(systemName: "xmark.circle.fill").foregroundColor(.red) }
        }
    }

    // ---- 動作 ----

    private func load() {
        do {
            info = try kind == .localSigner ? Core.localCAInfo() : Core.caInfo()
            loadError = nil
        } catch {
            loadError = error.localizedDescription
        }
    }

    /// プロファイルを 127.0.0.1 で 2 分だけ出し、Safari で開く。アプリが裏に回っても答えられるよう、少しの間だけ動き続ける。
    private func openProfile() {
        do {
            let url = try kind == .localSigner ? Core.serveLocalCAProfile(seconds: 120) : Core.serveCAProfile(seconds: 120)
            let app = UIApplication.shared
            var task = UIBackgroundTaskIdentifier.invalid
            task = app.beginBackgroundTask(withName: "ca-profile") { app.endBackgroundTask(task) }
            DispatchQueue.main.asyncAfter(deadline: .now() + 25) { app.endBackgroundTask(task) }
            app.open(url)
            stepError = nil
        } catch {
            stepError = error.localizedDescription
        }
    }

    private func saveToFiles() {
        do {
            let data = try kind == .localSigner ? Core.localCAProfile() : Core.caProfile()
            let name = kind == .localSigner ? "nmesh-local-ca.mobileconfig" : "nmesh-ca.mobileconfig"
            let url = FileManager.default.temporaryDirectory.appendingPathComponent(name)
            try data.write(to: url, options: .atomic)
            share = ShareItem(items: [url])
            stepError = nil
        } catch {
            stepError = error.localizedDescription
        }
    }

    private func openSettings() {
        if let url = URL(string: UIApplication.openSettingsURLString) { UIApplication.shared.open(url) }
    }

    /// まず、この iPhone の信頼の設定に照らす。信頼していれば、管理者の端末（serve をしていることが多い）へ HTTPS で、
    /// この iPhone だけの CA なら署名役（wss://127.0.0.1:4869）へ WebSocket でつないでみる。
    private func check(_ info: CAInfo) async {
        checking = true
        defer { checking = false }
        let der = info.der
        let local = await Task.detached { CATrust.evaluate(der: der) }.value
        switch local {
        case .invalid: result = .invalid; return
        case .notTrusted: result = .notTrusted; return
        case .trusted: break
        }
        if kind == .localSigner {
            let s = "wss://127.0.0.1:\(Core.localSignerPort)"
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
