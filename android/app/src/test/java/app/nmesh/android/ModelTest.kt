package app.nmesh.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ModelTest {
    private val statusJSON = """
        {"dns_ip":"198.18.0.53","networks":[
          {"network":"aaaa","name":"home","domain":"home.test","cidr":"10.77.0.0/16","enabled":true,"running":true,
           "me":{"pubkey":"p0","name":"phone","ip":"10.77.0.5"},
           "routes":[{"via":"gw","cidrs":["192.168.50.0/24"],"role":"client"},{"via":"x","cidrs":["172.16.0.0/12"],"role":"via"},
                     {"via":"bad","cidrs":["0.0.0.0/0"],"role":"client"}],
           "peers":[{"name":"mac","ip":"10.77.0.1","pubkey":"p1","state_code":"direct"},
                    {"name":"linux","ip":"10.77.0.2","pubkey":"p2","state_code":"no_direct"},
                    {"name":"ipad","ip":"10.77.0.3","pubkey":"p3","state_code":"relayed","via":"mac"}]},
          {"network":"bbbb","name":"work","cidr":"10.88.0.0/16","enabled":true,"running":false,"me":null,"peers":[]},
          {"network":"cccc","name":"off","cidr":"10.99.0.0/16","enabled":false,"running":true,
           "me":{"pubkey":"q","name":"phone","ip":"10.99.0.2"},"peers":[]}
        ]}
    """.trimIndent()

    @Test
    fun parsesNodeStatus() {
        val st = NodeStatus.parse(statusJSON)
        assertEquals("198.18.0.53", st.dnsIP)
        assertEquals(3, st.networks.size)
        val home = st.networks[0]
        assertTrue(home.ready)
        assertEquals("10.77.0.5", home.myIP)
        assertEquals(listOf("192.168.50.0/24", "0.0.0.0/0"), home.routeCidrs)
        assertEquals(listOf("ipad", "linux", "mac"), home.peers.map { it.name })
        assertEquals(PeerState.Relayed, home.peers[0].state)
        assertEquals("mac", home.peers[0].via)
        assertEquals(PeerState.Unreachable, home.peers[1].state)
        assertFalse(st.networks[1].ready)
    }

    @Test
    fun emptyOrBrokenStatus() {
        assertEquals(NodeStatus.empty, NodeStatus.parse("{}").copy(dnsIP = ""))
        assertEquals(NodeStatus.empty, NodeStatus.parse("not json"))
        assertTrue(TunnelPlan.of(NodeStatus.parse("{}")).isEmpty)
    }

    @Test
    fun tunnelPlanUsesMeshRangesOnly() {
        val plan = TunnelPlan.of(NodeStatus.parse(statusJSON))
        // 動いていてオンのネットワークだけ。既定の経路（/0）は入れない
        assertEquals(listOf("10.77.0.5"), plan.addresses)
        // トンネルの DNS（core が答える）へは /32 の経路
        assertEquals(listOf("10.77.0.0/16", "192.168.50.0/24", "198.18.0.53/32"), plan.routes.map { it.toString() })
        assertEquals("198.18.0.53", plan.dnsIP)
        // ネットワークが動いていなければ、DNS も経路も入れない
        assertEquals(TunnelPlan(emptyList(), emptyList()), TunnelPlan.of(NodeStatus.parse("""{"dns_ip":"198.18.0.53","networks":[]}""")))
    }

    @Test
    fun tunnelPlanWithExit() {
        val json = """{"dns_ip":"198.18.0.53","networks":[
          {"network":"aaaa","cidr":"10.77.0.0/16","enabled":true,"running":true,"me":{"pubkey":"p0","name":"phone","ip":"10.77.0.5"},
           "exit":{"name":"mac","active":true,"connected":false},"exits":["mac","linux"],"peers":[]}]}"""
        val st = NodeStatus.parse(json)
        assertEquals(ExitChoice("mac", active = true, connected = false, problem = ""), st.networks[0].exit)
        assertEquals(listOf("mac", "linux"), st.networks[0].exits)
        // 出口を使う：IPv4 の既定の経路もトンネルへ（IPv6 は MeshVpnService が ::/0 を入れて core が捨てる）
        val plan = TunnelPlan.of(st)
        assertEquals("mac", plan.exit)
        assertEquals(listOf("10.77.0.0/16", "0.0.0.0/0", "198.18.0.53/32"), plan.routes.map { it.toString() })
        // 選んだが使えない（problem があり active でない）ときは既定の経路を入れない
        val notActive = TunnelPlan.of(NodeStatus.parse(json.replace(""""active":true""", """"active":false,"problem":"x"""")))
        assertEquals("", notActive.exit)
        assertEquals(listOf("10.77.0.0/16", "198.18.0.53/32"), notActive.routes.map { it.toString() })
        // 出口がなければ exit と exits は空
        assertNull(NodeStatus.parse(statusJSON).networks[0].exit)
        assertEquals(emptyList<String>(), NodeStatus.parse(statusJSON).networks[0].exits)
    }

    @Test
    fun parseCidrMasksHostBits() {
        assertEquals("10.77.0.0/16", TunnelPlan.parseCidr("10.77.3.4/16").toString())
        assertEquals("10.0.0.0/8", TunnelPlan.parseCidr(" 10.1.2.3/8 ").toString())
        assertEquals("1.2.3.4/32", TunnelPlan.parseCidr("1.2.3.4/32").toString())
        assertNull(TunnelPlan.parseCidr("fd00::/48"))
        assertNull(TunnelPlan.parseCidr("10.0.0.0/33"))
        assertNull(TunnelPlan.parseCidr("10.0.0/8"))
    }

    @Test
    fun peerStateCodes() {
        assertEquals(PeerState.Connected, PeerState.of("direct"))
        assertEquals(PeerState.Connecting, PeerState.of("trying"))
        assertEquals(PeerState.Offline, PeerState.of("waiting"))
        assertEquals(PeerState.Offline, PeerState.of(null))
        assertTrue(PeerState.Relayed.isUp)
        assertFalse(PeerState.Unreachable.isUp)
    }

    @Test
    fun deviceRowsMergeRosterAndStatus() {
        val info = NetworkInfo.parse(
            """{"me":{"pubkey":"p0","name":"phone","ip":"10.77.0.5"},
               "roster":{"members":[{"pubkey":"p0","name":"phone","ip":"10.77.0.5"},
                                    {"pubkey":"p1","name":"mac","ip":"10.77.0.1"},
                                    {"pubkey":"p9","name":"zz","ip":"10.77.0.9"}]}}"""
        )
        val rows = deviceRows(info, NodeStatus.parse(statusJSON).networks[0])
        assertEquals(listOf("ipad", "linux", "mac", "zz"), rows.map { it.name })
        assertEquals(PeerState.Connected, rows.first { it.name == "mac" }.state)
        assertEquals(PeerState.Offline, rows.first { it.name == "zz" }.state)
        // VPN がオフ：名簿だけ
        assertEquals(listOf("mac", "zz"), deviceRows(info, null).map { it.name })
    }

    @Test
    fun invites() {
        assertTrue(looksLikeInvite(" nmesh://invite/abc "))
        assertTrue(looksLikeInvite("nmesh-invite:abc"))
        assertFalse(looksLikeInvite("https://example.com"))
        val s = InviteSummary.parse("""{"network":"n","name":"home","device":"phone","admin_npub":"npub1x","for_this_device":true}""")
        assertEquals("home", s.name)
        assertTrue(s.forThisDevice)
        assertEquals("", s.conflict)
    }

    @Test
    fun interfaceAddrLinesFormat() {
        assertEquals(
            "wlan0 192.168.1.5/24\nwlan0 2001:db8::5/64",
            interfaceAddrLines(listOf("wlan0" to "192.168.1.5/24", "" to "1.2.3.4/8", "wlan0" to "2001:db8::5/64")),
        )
        assertEquals("", interfaceAddrLines(emptyList()))
    }

    @Test
    fun networkInfoDomainAndCA() {
        val info = NetworkInfo.parse("""{"me":{"pubkey":"p0","name":"phone","ip":"10.77.0.5"},
            "roster":{"domain":"home.mesh","ca":"-----BEGIN CERTIFICATE-----","members":[]}}""")
        assertEquals("mac.home.mesh", info.fqdn("mac"))
        assertTrue(info.hasCA)
        assertFalse(NetworkInfo.parse("""{"roster":{"members":[]}}""").hasCA)
        assertEquals("mac", NetworkInfo.parse("{}").fqdn("mac"))
    }

    @Test
    fun caInfoPemAndFileName() {
        val der = ByteArray(100) { it.toByte() }
        val ca = CAInfo.parse("""{"name":"nmesh home","fingerprint":"AA BB","fingerprint_short":"AA",
            "admin_device":"mac","der":"${java.util.Base64.getEncoder().encodeToString(der)}"}""")
        assertTrue(ca.der.contentEquals(der))
        val pem = ca.pem()
        assertTrue(pem.startsWith("-----BEGIN CERTIFICATE-----\n") && pem.endsWith("\n-----END CERTIFICATE-----\n"))
        assertTrue(pem.lines().all { it.length <= 64 })
        val body = pem.lines().drop(1).takeWhile { !it.startsWith("-----") }.joinToString("")
        assertTrue(java.util.Base64.getDecoder().decode(body).contentEquals(der))
        assertEquals("nmesh-home-lab-ca.crt", CAInfo.fileName("Home Lab"))
        assertEquals("nmesh-network-ca.crt", CAInfo.fileName("日本"))
    }

    @Test
    fun adminRosterParse() {
        val (r, invite) = AdminRoster.parseResult("""{"gen":1,"invite":"nmesh-invite:x","roster":{"network":"n","name":"home","domain":"home.mesh",
            "admins":["a0"],"ca":"PEM","members":[{"pubkey":"a0","name":"mac","ip":"10.77.0.1","exit":true},
            {"pubkey":"p1","name":"phone","ip":"10.77.0.2","reach":["mac"],"relay":true}],
            "routes":[{"via":"mac","cidrs":["100.64.0.0/10"],"dns":["ts.net"]}]}}""")
        assertEquals("nmesh-invite:x", invite)
        assertEquals("phone.home.mesh", r.fqdn("phone"))
        assertTrue(r.isAdmin(r.members[0]))
        assertFalse(r.isAdmin(r.members[1]))
        assertEquals(listOf("mac"), r.members[1].reach)
        assertTrue(r.members[0].exit && r.members[1].relay)
        assertEquals(RosterRoute("mac", listOf("100.64.0.0/10"), listOf("ts.net"), emptyList()), r.routes[0])
        // ca_holder がなく管理者が1人：その端末
        assertEquals("mac", r.caHolderName)
        assertTrue(r.hasCA)
    }

    @Test
    fun reachSelection() {
        val all = ReachSelection.of(emptyList())
        assertTrue(all.all && all.isValid)
        assertEquals("", all.coreValue(listOf("mac", "ipad")))
        val none = all.copy(all = false)
        assertFalse(none.isValid) // 1つも選ばなければ保存できない（core では空は全員）
        val some = none.toggle("iPad").toggle("mac")
        assertEquals("mac,ipad", some.coreValue(listOf("mac", "ipad", "linux"))) // 名簿の順
        assertEquals("mac", some.toggle("ipad").coreValue(listOf("mac", "ipad")))
        assertEquals(ReachSelection.of(listOf("Mac")), ReachSelection(false, setOf("mac")))
    }

    @Test
    fun routeForm() {
        val f = RouteForm("mac", " 100.64.0.0/10 , 192.168.1.0/24,", "ts.net, ", listOf("phone", "ipad"))
        assertTrue(f.isValid)
        assertEquals("100.64.0.0/10,192.168.1.0/24", f.coreCIDRs)
        assertEquals("ts.net", f.coreDNS)
        assertEquals("phone,ipad", f.coreUsers)
        assertFalse(f.copy(cidrs = " , ").isValid)
        assertFalse(f.copy(via = "").isValid)
        assertEquals(RouteForm("mac", "10.0.0.0/8, 10.1.0.0/16", "", emptyList()),
            RouteForm.of(RosterRoute("mac", listOf("10.0.0.0/8", "10.1.0.0/16"), emptyList(), emptyList())))
    }
}
