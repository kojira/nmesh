import SwiftUI

@main
struct NMeshApp: App {
    @StateObject private var model = AppModel()

    init() { CoreLanguage.apply() }

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(model)
                .onAppear { model.bootstrap() }
                // 招待のリンク（nmesh://invite/…）
                .onOpenURL { model.handleURL($0) }
                // 署名役の承認の待ち（拡張が App Group に書いたもの）。開いたとき・通知を押したときに出す
                .sheet(item: Binding(get: { model.signer.current }, set: { _ in })) { item in
                    SignerApprovalView(item: item).environmentObject(model)
                }
                .onReceive(NotificationCenter.default.publisher(for: UIApplication.willEnterForegroundNotification)) { _ in
                    model.signer.reload()
                    model.reloadOwnerKey()
                }
        }
    }
}

/// まだネットワークに入っていなければ ③ 初めての起動、入っていればタブ（ネットワーク・管理・鍵・設定）。
/// 鍵のタブ（本人の鍵と署名役）は端末に1つで、どのネットワークにも属さない（§21.8）。
struct RootView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        Group {
            if model.joined {
                tabs
            } else {
                #if DEBUG
                // Debug のアプリ内の実行（sim-test.sh の -nmeshAuto）は、参加の前でも Debug タブを出す
                if UserDefaults.standard.bool(forKey: "nmeshAuto") { tabs } else { welcome }
                #else
                welcome
                #endif
            }
        }
    }

    @ViewBuilder private var welcome: some View {
        #if DEBUG
        if let s = model.demoScreen, let v = Demo.view(for: s) { v } else { WelcomeView() }
        #else
        WelcomeView()
        #endif
    }

    private var tabs: some View {
        TabView(selection: $model.tab) {
            tab(.devices) { HomeView(tunnel: model.tunnel) }
                .tabItem { Label("Devices", systemImage: "circle.grid.cross") }
                .tag(AppModel.Tab.devices)
            // ネットワークが1つだけなら今までどおり管理のタブ。2つ以上なら、管理は各ネットワークの詳細から
            if model.isAdmin && model.networks.count == 1 {
                tab(.admin) { AdminView() }
                    .tabItem { Label("Admin", systemImage: "person.badge.key") }
                    .tag(AppModel.Tab.admin)
            }
            tab(.keys) { KeysView() }
                .tabItem { Label("Keys", systemImage: "key") }
                .tag(AppModel.Tab.keys)
            tab(.settings) { SettingsView() }
                .tabItem { Label("Settings", systemImage: "gear") }
                .tag(AppModel.Tab.settings)
            #if DEBUG
            DebugRunView(run: model.debugRun)
                .tabItem { Label("Debug", systemImage: "ladybug") }
                .tag(AppModel.Tab.debug)
            #endif
        }
    }

    /// Debug の見本の画面（-nmeshDemo detail など）は、そのタブの中身を差し替えて開く。
    @ViewBuilder private func tab<V: View>(_ t: AppModel.Tab, @ViewBuilder _ content: () -> V) -> some View {
        #if DEBUG
        if let s = model.demoScreen, s.tab == t, let v = Demo.view(for: s) { v } else { content() }
        #else
        content()
        #endif
    }
}
