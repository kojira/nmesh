import XCTest

/// NetworkModel：1台でいくつものネットワーク（DESIGN §21.7）の一覧、トンネルの設定、オンにできる数、名前のぶつかり。
final class NetworkModelTests: XCTestCase {
    private let nodeJSON = """
    {"updated":"2026-12-13T00:00:00Z","mode":"packetflow","dns_ip":"198.18.0.53","networks":[
     {"network":"aaaa","name":"home","roster_version":3,"me":{"pubkey":"p1","name":"iphone","ip":"10.77.0.3"},
      "peers":[{"name":"mac","ip":"10.77.0.2","pubkey":"m","state":"接続中","state_code":"direct","rx_bytes":1,"tx_bytes":1},
               {"name":"pi","ip":"10.77.0.4","pubkey":"q","state":"告知待ち","state_code":"waiting","rx_bytes":0,"tx_bytes":0}],
      "cidr":"10.77.0.0/16","domain":"mesh","enabled":true,"running":true},
     {"network":"bbbb","name":"work","roster_version":1,"me":{"pubkey":"p2","name":"phone","ip":"10.91.0.5"},"peers":[],
      "cidr":"10.91.0.0/16","domain":"work.mesh","enabled":true,"running":true},
     {"network":"cccc","name":"lab","me":null,"cidr":"","enabled":true,"running":false},
     {"network":"dddd","name":"clash","me":{"pubkey":"p4","name":"x","ip":"10.77.0.9"},"cidr":"10.77.0.0/16","domain":"lab.mesh",
      "enabled":true,"running":false,"conflict":"範囲が重なります"}
    ],"mem":{"heap_alloc":1,"heap_sys":1,"sys":1,"goroutines":1}}
    """

    private func entry(_ id: String, enabled: Bool = true, domain: String? = nil, members: Int? = nil, admin: Bool = false) -> NetEntry {
        NetEntry(id: id, name: nil, domain: domain, cidr: nil, enabled: enabled, device_npub: "npub1" + id, me: nil, members: members,
                 is_admin: admin, conflict: nil, peers_connected: nil, running: nil)
    }

    func testDecodesNodeStatus() throws {
        let st = try XCTUnwrap(NodeStatusSnapshot.decode(nodeJSON))
        XCTAssertEqual(st.networkList.count, 4)
        XCTAssertTrue(st.networkList[0].ready)
        XCTAssertFalse(st.networkList[2].ready) // 名簿を待っている
        XCTAssertFalse(st.networkList[3].ready) // ぶつかって止めた
        XCTAssertNil(NodeStatusSnapshot.decode("{}")?.networks)
    }

    func testTunnelPlanCarriesAllReadyNetworks() throws {
        let plan = TunnelPlan(NodeStatusSnapshot.decode(nodeJSON))
        XCTAssertEqual(plan.addresses, ["10.77.0.3", "10.91.0.5"])
        XCTAssertEqual(plan.routes, [.init(address: "10.77.0.0", mask: "255.255.0.0"),
                                     .init(address: "10.91.0.0", mask: "255.255.0.0"),
                                     .init(address: "198.18.0.53", mask: "255.255.255.255")])
        XCTAssertEqual(plan.matchDomains, ["mesh", "work.mesh"])
        XCTAssertEqual(plan.dnsIP, "198.18.0.53")
        XCTAssertEqual(plan.networks, ["aaaa", "bbbb"])
        XCTAssertFalse(plan.signerOnly)
    }

    func testTunnelPlanSignerOnlyWhenNothingReady() {
        XCTAssertTrue(TunnelPlan(nil).signerOnly)
        let off = """
        {"dns_ip":"198.18.0.53","networks":[{"network":"aaaa","me":{"pubkey":"p","name":"i","ip":"10.77.0.3"},
         "cidr":"10.77.0.0/16","domain":"mesh","enabled":false,"running":false}]}
        """
        let plan = TunnelPlan(NodeStatusSnapshot.decode(off))
        XCTAssertTrue(plan.signerOnly)
        XCTAssertNil(plan.dnsIP)
        XCTAssertTrue(plan.routes.isEmpty)
    }

    func testTunnelPlanAddsClientRoutes() throws {
        // 経路（§22.2）：使う側の範囲を includedRoutes に、名前の末尾を matchDomains に。入れなかった範囲（skipped）と via の経路は入れない
        let json = """
        {"dns_ip":"198.18.0.53","networks":[{"network":"aaaa","me":{"pubkey":"p","name":"iphone","ip":"10.77.0.3"},
         "cidr":"10.77.0.0/16","domain":"mesh","enabled":true,"running":true,
         "routes":[{"via":"mac","cidrs":["100.64.0.0/10","192.168.50.0/24"],"dns":["ts.net"],"role":"client"},
                   {"via":"pi","cidrs":[],"dns":["lan.test"],"role":"client","skipped":["10.0.0.0/8: LAN と重なります"]},
                   {"via":"iphone","cidrs":["172.16.0.0/12"],"role":"via"}]}]}
        """
        let plan = TunnelPlan(NodeStatusSnapshot.decode(json))
        XCTAssertEqual(plan.routes, [.init(address: "10.77.0.0", mask: "255.255.0.0"),
                                     .init(address: "100.64.0.0", mask: "255.192.0.0"),
                                     .init(address: "192.168.50.0", mask: "255.255.255.0"),
                                     .init(address: "198.18.0.53", mask: "255.255.255.255")])
        XCTAssertEqual(plan.matchDomains, ["mesh", "ts.net"])
        // 前の版の core（routes なし）でも同じに読める
        XCTAssertEqual(TunnelPlan(NodeStatusSnapshot.decode(nodeJSON)).matchDomains, ["mesh", "work.mesh"])
    }

    func testTunnelPlanExit() throws {
        // 出口（§25）：使っている（active）ときだけ exit を立てる（設定は 0.0.0.0/0、IPv6 は捨てる、DNS は全部の名前）。
        // 直接つながっていなくても立てる（core が捨てるので、外へ漏れない）。使えない（problem）ときは立てない
        func json(_ exit: String) -> String {
            """
            {"dns_ip":"198.18.0.53","networks":[{"network":"aaaa","me":{"pubkey":"p","name":"iphone","ip":"10.77.0.3"},
             "cidr":"10.77.0.0/16","domain":"mesh","enabled":true,"running":true,"exits":["server"]\(exit)}]}
            """
        }
        XCTAssertNil(TunnelPlan(NodeStatusSnapshot.decode(json(""))).exit)
        XCTAssertEqual(TunnelPlan(NodeStatusSnapshot.decode(json(#","exit":{"name":"server","active":true,"connected":false}"#))).exit, "server")
        XCTAssertNil(TunnelPlan(NodeStatusSnapshot.decode(json(#","exit":{"name":"server","active":false,"connected":false,"problem":"x"}"#))).exit)
        let plan = TunnelPlan(NodeStatusSnapshot.decode(json(#","exit":{"name":"server","active":true,"connected":true}"#)))
        XCTAssertEqual(plan.matchDomains, ["mesh"])
        XCTAssertEqual(NodeStatusSnapshot.decode(json(""))?.networkList.first?.exits, ["server"])
    }

    func testRouteFormValidation() {
        XCTAssertEqual(RouteForm.split(" 100.64.0.0/10, 192.168.1.0/24 ,"), ["100.64.0.0/10", "192.168.1.0/24"])
        var f = RouteForm(via: "", cidrs: "100.64.0.0/10", dns: "", users: [])
        XCTAssertFalse(f.isValid)
        f.via = "mac"
        XCTAssertTrue(f.isValid)
        f.cidrs = " , "
        XCTAssertFalse(f.isValid)
        let r = RouteForm(route: RosterRoute(via: "mac", cidrs: ["100.64.0.0/10"], dns: ["ts.net"], users: ["iphone"]))
        XCTAssertEqual(r.cidrs, "100.64.0.0/10")
        XCTAssertEqual(r.dns, "ts.net")
        XCTAssertEqual(r.users, ["iphone"])
        XCTAssertEqual(r.coreUsers, "iphone")
    }

    func testTunnelPlanEquality() {
        // 同じ状態なら、設定をやり直さない（拡張は Equatable で比べる）
        XCTAssertEqual(TunnelPlan(NodeStatusSnapshot.decode(nodeJSON)), TunnelPlan(NodeStatusSnapshot.decode(nodeJSON)))
        XCTAssertNotEqual(TunnelPlan(NodeStatusSnapshot.decode(nodeJSON)), TunnelPlan(nil))
    }

    func testSplitCIDR() {
        XCTAssertEqual(TunnelPlan.split(cidr: "10.77.0.0/16").1, "255.255.0.0")
        XCTAssertEqual(TunnelPlan.split(cidr: "10.64.128.0/17").1, "255.255.128.0")
        XCTAssertEqual(TunnelPlan.split(cidr: "198.18.0.53/32").1, "255.255.255.255")
        XCTAssertEqual(TunnelPlan.split(cidr: "0.0.0.0/0").1, "0.0.0.0")
    }

    func testRowsMergeEntriesAndStatus() {
        let entries = [entry("aaaa", domain: "mesh", members: 3, admin: true), entry("bbbb", domain: "work.mesh", members: 4),
                       entry("dddd", domain: "lab.mesh"), entry("eeee", enabled: false, domain: "off.mesh", members: 5)]
        let rows = NetworkRow.rows(entries: entries, status: NodeStatusSnapshot.decode(nodeJSON))
        XCTAssertEqual(rows.map(\.id), ["aaaa", "bbbb", "dddd", "eeee"])
        XCTAssertEqual(rows[0].name, "home")
        XCTAssertEqual(rows[0].devices, 2)
        XCTAssertEqual(rows[0].online, 1)
        XCTAssertTrue(rows[0].isAdmin)
        XCTAssertEqual(rows[1].devices, 3) // 状態に相手がいなければ、名簿から自分を除いた数
        XCTAssertEqual(rows[2].problem, "範囲が重なります")
        XCTAssertFalse(rows[3].enabled)
        XCTAssertEqual(rows[3].name, "eeee") // 名前がなければ ID
        XCTAssertEqual(rows[3].devices, 4)
        XCTAssertFalse(rows[3].running)
    }

    func testEnableLimit() {
        var entries = (0..<4).map { entry("n\($0)") }
        XCTAssertFalse(NetworkLimits.canEnable("x", entries: entries + [entry("x", enabled: false)]))
        XCTAssertTrue(NetworkLimits.canEnable("n0", entries: entries)) // もうオンのものは数えない
        entries[0] = entry("n0", enabled: false)
        XCTAssertTrue(NetworkLimits.canEnable("x", entries: entries))
    }

    func testDomainClash() {
        let entries = [entry("a", domain: "mesh"), entry("b", domain: "home.example")]
        XCTAssertEqual(NetworkLimits.domainClash("MESH", entries: entries)?.id, "a")
        XCTAssertEqual(NetworkLimits.domainClash("home.mesh", entries: entries)?.id, "a") // 末尾
        XCTAssertEqual(NetworkLimits.domainClash("example", entries: entries)?.id, "b") // 片方がもう片方の末尾
        XCTAssertNil(NetworkLimits.domainClash("work.nostr", entries: entries))
        XCTAssertNil(NetworkLimits.domainClash("xmesh", entries: entries)) // ラベルの区切りでないものはぶつからない
        XCTAssertNil(NetworkLimits.domainClash("", entries: entries))
    }
}
