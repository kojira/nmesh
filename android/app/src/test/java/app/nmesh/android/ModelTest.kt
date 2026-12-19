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
        assertEquals(listOf("10.77.0.0/16", "192.168.50.0/24"), plan.routes.map { it.toString() })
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
}
