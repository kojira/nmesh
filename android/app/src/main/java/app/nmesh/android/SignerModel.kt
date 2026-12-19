package app.nmesh.android

import org.json.JSONArray
import org.json.JSONObject

// NIP-46 署名（DESIGN §19・§27）の JSON を読む。形は core の SignerApprovalRequest と SignerClient の json タグ。

/** 署名する中身（sign_event の event）。 */
data class SignerEvent(val kind: Int, val content: String, val tags: List<List<String>>) {
    /** 最初の name タグの値。 */
    fun tag(name: String): String? = tags.firstOrNull { it.size > 1 && it[0] == name }?.get(1)
}

/** 承認の依頼（core.SignerApprovalRequest）。received は受け取った時刻（ミリ秒、期限を出すため）。 */
data class SignerRequest(
    val id: String,
    val method: String,
    val client: String,
    val owner: String,
    val perms: List<String>,
    val eventKind: Int?,
    val event: SignerEvent?,
    val peer: String,
    val preview: String,
    val origin: String,
    val received: Long,
) {
    val isConnect: Boolean get() = method == "connect"
    /** 答えないと切れる時刻（core の signerPendingTTL、120 秒）。 */
    val expires: Long get() = received + TTL_MS

    companion object {
        const val TTL_MS = 120_000L

        fun parse(json: String, received: Long): SignerRequest? {
            val o = runCatching { JSONObject(json) }.getOrNull() ?: return null
            val ev = o.optJSONObject("event")?.let { e ->
                SignerEvent(
                    e.optInt("kind"), e.optString("content"),
                    e.optJSONArray("tags")?.let { t -> (0 until t.length()).mapNotNull { t.optJSONArray(it) }.map { it.strings() } }.orEmpty(),
                )
            }
            return SignerRequest(
                id = o.optString("id").ifEmpty { return null },
                method = o.optString("method"),
                client = o.optString("client_pubkey"),
                owner = o.optString("owner"),
                perms = o.optJSONArray("perms")?.strings().orEmpty(),
                eventKind = if (o.has("event_kind")) o.optInt("event_kind") else null,
                event = ev,
                peer = o.optString("peer"),
                preview = o.optString("preview"),
                origin = o.optString("origin"),
                received = received,
            )
        }
    }
}

/** つないだ頼む側（core.SignerClient）。 */
data class SignerClient(
    val owner: String,
    val client: String,
    val perms: List<String>,
    val origin: String,
    val policy: String,
    val lastUsed: Long,
    val count: Long,
) {
    companion object {
        fun parseList(json: String): List<SignerClient> {
            val a = runCatching { JSONArray(json) }.getOrNull() ?: return emptyList()
            return (0 until a.length()).mapNotNull { a.optJSONObject(it) }.map {
                SignerClient(
                    it.optString("owner"), it.optString("client"), it.optJSONArray("perms")?.strings().orEmpty(),
                    it.optString("origin"), it.optString("policy").ifEmpty { POLICY_ASK }, it.optLong("last_used"), it.optLong("count"),
                )
            }
        }
    }
}

const val POLICY_AUTO = "auto"
const val POLICY_ASK = "ask"

/** 許したアプリの 1 行：本人の鍵ごとに、web アプリは Origin ごと（ログインし直した頼む側の鍵はまとめる）、ほかは頼む側の鍵ごと。 */
data class SignerClientGroup(val clients: List<SignerClient>) {
    val first: SignerClient get() = clients[0]
    val key: String get() = first.owner + "/" + first.origin.ifEmpty { first.client }
    val lastUsed: Long get() = clients.maxOf { it.lastUsed }
    val count: Long get() = clients.sumOf { it.count }

    companion object {
        fun of(clients: List<SignerClient>): List<SignerClientGroup> =
            clients.groupBy { it.owner + if (it.origin.isNotEmpty()) "/o:" + it.origin else "/c:" + it.client }
                .values.map(::SignerClientGroup)
    }
}

/** 許す種類（perms）の 1 つ："sign_event:1" → (sign_event, 1)。 */
data class SignerPerm(val method: String, val kind: Int?) {
    companion object {
        fun of(p: String): SignerPerm {
            val parts = p.split(":", limit = 2)
            return SignerPerm(parts[0], parts.getOrNull(1)?.toIntOrNull())
        }

        /** 種類を 1 つ足した perms（もうあれば足さない）。 */
        fun addKind(perms: List<String>, kind: Int): List<String> = "sign_event:$kind".let { if (it in perms) perms else perms + it }
    }
}

/** kind の名前（iOS の kindName と同じ分け方）。 */
enum class EventKindName { Profile, Note, FollowList, DirectMessage, Reaction, Nmesh, RelayLogin, HttpAuth, Other;

    companion object {
        fun of(k: Int): EventKindName = when (k) {
            0 -> Profile
            1 -> Note
            3 -> FollowList
            4 -> DirectMessage
            7 -> Reaction
            in 21777..21779 -> Nmesh
            22242 -> RelayLogin
            27235 -> HttpAuth
            else -> Other
        }
    }
}

private fun JSONArray.strings(): List<String> = (0 until length()).map { optString(it) }.filter { it.isNotEmpty() }
