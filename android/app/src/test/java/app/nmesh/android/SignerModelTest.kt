package app.nmesh.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SignerModelTest {
    @Test
    fun signerRequestParse() {
        val r = SignerRequest.parse(
            """{"id":"r1","method":"sign_event","device_pubkey":"local","client_pubkey":"c1","client_kind":"app","owner":"o1",
               "event_kind":22242,"event":{"kind":22242,"content":"","tags":[["relay","wss://relay.example.com"],["challenge","x"]],"created_at":1}}""",
            received = 1_000,
        )!!
        assertEquals("r1", r.id)
        assertEquals("o1", r.owner)
        assertEquals(22242, r.eventKind)
        assertEquals("wss://relay.example.com", r.event?.tag("relay"))
        assertEquals(1_000 + SignerRequest.TTL_MS, r.expires)
        val c = SignerRequest.parse("""{"id":"r2","method":"connect","client_pubkey":"c2","perms":["sign_event:1","nip44_encrypt"]}""", 0)!!
        assertTrue(c.isConnect)
        assertNull(c.eventKind)
        assertEquals(listOf("sign_event:1", "nip44_encrypt"), c.perms)
        assertNull(SignerRequest.parse("""{"method":"connect"}""", 0))
        assertNull(SignerRequest.parse("not json", 0))
    }

    @Test
    fun signerClientGroups() {
        val list = SignerClient.parseList(
            """[{"owner":"o1","client":"a","perms":["sign_event"],"origin":"https://chat.example.com","policy":"auto","last_used":10,"count":2},
                {"owner":"o1","client":"b","origin":"https://chat.example.com","policy":"auto","last_used":20,"count":3},
                {"owner":"o2","client":"c","origin":"https://chat.example.com","count":0},
                {"owner":"o1","client":"d","policy":"ask"}]"""
        )
        assertEquals(4, list.size)
        assertEquals(POLICY_ASK, list[2].policy) // 決まりがなければ毎回確認
        val g = SignerClientGroup.of(list)
        assertEquals(3, g.size) // 同じ鍵・同じ Origin はまとめる、鍵がちがえば別
        assertEquals(listOf("a", "b"), g[0].clients.map { it.client })
        assertEquals(20, g[0].lastUsed)
        assertEquals(5, g[0].count)
        assertEquals("o1/d", g[2].key)
        assertEquals(emptyList<SignerClient>(), SignerClient.parseList("null"))
    }

    @Test
    fun signerPermAndKind() {
        assertEquals(SignerPerm("sign_event", 1), SignerPerm.of("sign_event:1"))
        assertEquals(SignerPerm("sign_event", null), SignerPerm.of("sign_event"))
        assertEquals(SignerPerm("nip44_encrypt", null), SignerPerm.of("nip44_encrypt"))
        assertEquals(listOf("sign_event:1", "sign_event:7"), SignerPerm.addKind(listOf("sign_event:1"), 7))
        assertEquals(listOf("sign_event:1"), SignerPerm.addKind(listOf("sign_event:1"), 1))
        assertEquals(EventKindName.Note, EventKindName.of(1))
        assertEquals(EventKindName.Nmesh, EventKindName.of(21778))
        assertEquals(EventKindName.HttpAuth, EventKindName.of(27235))
        assertEquals(EventKindName.Other, EventKindName.of(30023))
    }

    @Test
    fun ownerKeyRecords() {
        val a = OwnerKeyRecord("p1", "main", "iv1", "ct1")
        val list = OwnerKeyRecord.parseList(OwnerKeyRecord.toJSON(listOf(a, OwnerKeyRecord("p2", null, "iv2", "ct2"))))
        assertEquals(listOf("p1", "p2"), list.map { it.pubkey })
        assertNull(list[1].label)
        // 同じ鍵を取り込み直すと、暗号文は新しく、名前は残る
        val again = OwnerKeyRecord.upsert(list, OwnerKeyRecord("p1", null, "iv3", "ct3"))
        assertEquals(2, again.size)
        assertEquals(OwnerKeyRecord("p1", "main", "iv3", "ct3"), again[0])
        assertEquals(3, OwnerKeyRecord.upsert(list, OwnerKeyRecord("p3", null, "i", "c")).size)
        assertEquals(1, OwnerKeyRecord.parseList("""[{"pubkey":"x","ct":"c"},{"pubkey":"","ct":"c"},{"pubkey":"y"}]""").size)
    }
}
