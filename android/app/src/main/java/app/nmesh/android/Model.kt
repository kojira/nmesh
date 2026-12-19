package app.nmesh.android

import org.json.JSONArray
import org.json.JSONObject

// core の JSON（mobile.NodeStatus・ParseInvite）を読む。形は core の型の json タグ（core/mesh.go の Status、core/app.go）。
// Android の画面とトンネルの設定に使うところだけ。

/** 端末の状態（core の state_code）。 */
enum class PeerState { Connected, Relayed, Unreachable, Connecting, Offline;

    val isUp: Boolean get() = this == Connected || this == Relayed

    companion object {
        fun of(code: String?): PeerState = when (code) {
            "direct" -> Connected
            "relayed" -> Relayed
            "no_direct" -> Unreachable
            "trying" -> Connecting
            else -> Offline // waiting（告知待ち）と、状態がまだないもの
        }
    }
}

data class Peer(val name: String, val ip: String, val pubkey: String, val state: PeerState, val via: String)

/** この端末が選んだ出口（core.ExitStatus、DESIGN §25）。active なら外への IPv4 を出口へ送っている。 */
data class ExitChoice(val name: String, val active: Boolean, val connected: Boolean, val problem: String)

data class NetworkStatus(
    val id: String,
    val name: String,
    val domain: String,
    val cidr: String,
    val myName: String,
    val myIP: String,
    val enabled: Boolean,
    val running: Boolean,
    val conflict: String,
    val error: String,
    /** この端末が使う経路（名簿の routes のうち role が client のものの範囲、DESIGN §22）。 */
    val routeCidrs: List<String>,
    val peers: List<Peer>,
    /** この端末が選んだ出口と、使える出口の名前（§25）。 */
    val exit: ExitChoice? = null,
    val exits: List<String> = emptyList(),
) {
    /** トンネルに入れてよい（名簿に自分が載り、WireGuard まで起動し、ぶつかっていない）。iOS の ready と同じ。 */
    val ready: Boolean get() = running && myIP.isNotEmpty() && cidr.isNotEmpty() && conflict.isEmpty()
    val displayName: String get() = name.ifEmpty { id }
}

data class NodeStatus(val dnsIP: String, val networks: List<NetworkStatus>) {
    companion object {
        val empty = NodeStatus("", emptyList())

        /** mobile.NodeStatus の JSON（起動していなければ "{}"）。読めなければ空。 */
        fun parse(json: String): NodeStatus {
            val o = runCatching { JSONObject(json) }.getOrNull() ?: return empty
            val nets = o.optJSONArray("networks") ?: return NodeStatus(o.optString("dns_ip"), emptyList())
            return NodeStatus(o.optString("dns_ip"), nets.objects().map(::parseNetwork))
        }

        private fun parseNetwork(n: JSONObject): NetworkStatus {
            val me = n.optJSONObject("me")
            val routes = n.optJSONArray("routes")?.objects().orEmpty()
                .filter { it.optString("role") == "client" }
                .flatMap { it.optJSONArray("cidrs")?.strings().orEmpty() }
            val peers = n.optJSONArray("peers")?.objects().orEmpty().map {
                Peer(
                    name = it.optString("name"),
                    ip = it.optString("ip"),
                    pubkey = it.optString("pubkey"),
                    state = PeerState.of(it.optString("state_code")),
                    via = it.optString("via"),
                )
            }
            return NetworkStatus(
                id = n.optString("network"),
                name = n.optString("name"),
                domain = n.optString("domain"),
                cidr = n.optString("cidr"),
                myName = me?.optString("name").orEmpty(),
                myIP = me?.optString("ip").orEmpty(),
                enabled = n.optBoolean("enabled", true),
                running = n.optBoolean("running"),
                conflict = n.optString("conflict"),
                error = n.optString("error"),
                routeCidrs = routes,
                peers = peers.sortedBy { it.name },
                exit = n.optJSONObject("exit")?.let {
                    ExitChoice(it.optString("name"), it.optBoolean("active"), it.optBoolean("connected"), it.optString("problem"))
                },
                exits = n.optJSONArray("exits")?.strings().orEmpty(),
            )
        }
    }
}

/** 招待の要約（core.InviteSummary）。鍵は入らない。 */
data class InviteSummary(
    val network: String,
    val name: String,
    val device: String,
    val ownerNpub: String,
    val forThisDevice: Boolean,
    val conflict: String,
) {
    companion object {
        fun parse(json: String): InviteSummary {
            val o = JSONObject(json)
            return InviteSummary(
                network = o.optString("network"),
                name = o.optString("name"),
                device = o.optString("device"),
                ownerNpub = o.optString("admin_npub"),
                forThisDevice = o.optBoolean("for_this_device"),
                conflict = o.optString("conflict"),
            )
        }
    }
}

/** 名簿のメンバー（core.Member）。 */
data class Member(val name: String, val ip: String, val pubkey: String)

/** ネットワークの要約（core.NetworkInfo）。手元の名簿があれば、VPN がオフでも端末の一覧を出せる。 */
data class NetworkInfo(val me: Member?, val members: List<Member>, val domain: String = "", val hasCA: Boolean = false) {
    /** 名前（<端末>.<ドメイン>）。ドメインがなければ端末名だけ。 */
    fun fqdn(name: String): String = if (domain.isEmpty()) name else "$name.$domain"

    companion object {
        fun parse(json: String): NetworkInfo {
            val o = JSONObject(json)
            fun member(m: JSONObject) = Member(m.optString("name"), m.optString("ip"), m.optString("pubkey"))
            val roster = o.optJSONObject("roster")
            val members = roster?.optJSONArray("members")?.objects().orEmpty().map(::member)
            return NetworkInfo(o.optJSONObject("me")?.let(::member), members, roster?.optString("domain").orEmpty(),
                roster?.optString("ca").orEmpty().isNotEmpty())
        }
    }
}

/** ネットワークの CA の要約（core.CAInfo）。der はブラウザ用に書き出す証明書。 */
data class CAInfo(val name: String, val fingerprint: String, val fingerprintShort: String, val adminDevice: String, val der: ByteArray) {
    /** 書き出す .crt（PEM）。 */
    fun pem(): String = pemOf(der)

    override fun equals(other: Any?) = other is CAInfo && fingerprint == other.fingerprint
    override fun hashCode() = fingerprint.hashCode()

    companion object {
        fun parse(json: String): CAInfo {
            val o = JSONObject(json)
            return CAInfo(o.optString("name"), o.optString("fingerprint"), o.optString("fingerprint_short"),
                o.optString("admin_device"), java.util.Base64.getDecoder().decode(o.optString("der")))
        }

        fun pemOf(der: ByteArray): String =
            "-----BEGIN CERTIFICATE-----\n" +
                java.util.Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(der) +
                "\n-----END CERTIFICATE-----\n"

        /** 書き出すファイルの名前（ネットワーク名から。使えない文字は -）。 */
        fun fileName(network: String): String =
            "nmesh-" + network.lowercase().replace(Regex("[^a-z0-9._-]"), "-").trim('-').ifEmpty { "network" } + "-ca.crt"
    }
}

/** 一覧の1行：名簿のメンバーに、動いていれば状態を重ねる（自分は除く）。名前の順。 */
fun deviceRows(info: NetworkInfo?, status: NetworkStatus?): List<Peer> {
    val peers = status?.peers.orEmpty().associateBy { it.pubkey }
    val me = info?.me?.pubkey ?: ""
    val fromRoster = info?.members.orEmpty().filter { it.pubkey != me }.map { m ->
        peers[m.pubkey]?.copy(name = m.name, ip = m.ip) ?: Peer(m.name, m.ip, m.pubkey, PeerState.Offline, "")
    }
    val extra = status?.peers.orEmpty().filter { p -> fromRoster.none { it.pubkey == p.pubkey } }
    return (fromRoster + extra).sortedBy { it.name }
}

/** この端末のネットワーク（core.NetEntry、mobile.Networks の配列）。画面に使うところだけ。 */
data class NetEntry(val id: String, val name: String, val myName: String, val myIP: String, val isAdmin: Boolean) {
    companion object {
        fun parseList(json: String): List<NetEntry> {
            val a = runCatching { JSONArray(json) }.getOrNull() ?: return emptyList()
            return a.objects().map {
                val me = it.optJSONObject("me")
                NetEntry(it.optString("id"), it.optString("name"), me?.optString("name").orEmpty(),
                    me?.optString("ip").orEmpty(), it.optBoolean("is_admin"))
            }
        }
    }
}

/**
 * VpnService.Builder に渡す設定（iOS の TunnelPlan と同じ考え方。DESIGN §27）。
 * アドレスは各ネットワークでの自分の IP（/32）、経路は各ネットワークの範囲と、名簿の経路（§22）の範囲だけ。
 * 出口（§25）を使っているとき（exit）は、IPv4 の既定の経路もトンネルへ（core が出口へ送る。つながっていなければ捨てる）。
 * IPv6 も既定の経路をトンネルへ入れ、core が捨てる（出口を通らずに外へ漏らさない）。
 * DNS は core のトンネルの DNS（dnsIP、198.18.0.53）だけ。Android の VPN はドメインごとに DNS を分けられないので、
 * 全部の名前がそこへ来る。core がメッシュの名前に答え、ほかの名前は、出口を使っていれば出口の先の 1.1.1.1 へ、
 * 使っていなければ外へ出るネットワークの DNS へ渡す。
 */
data class TunnelPlan(val addresses: List<String>, val routes: List<Route>, val dnsIP: String = "", val exit: String = "") {
    data class Route(val address: String, val prefix: Int) {
        override fun toString() = "$address/$prefix"
    }

    val isEmpty: Boolean get() = addresses.isEmpty()

    companion object {
        /** 出口を使うときの IPv6 のアドレス（iOS と同じ。ULA で、core は IPv6 を全部捨てる）。 */
        const val EXIT_V6_ADDRESS = "fd00:6e6d:6573:6800::1"

        fun of(st: NodeStatus): TunnelPlan {
            val addrs = mutableListOf<String>()
            val routes = mutableListOf<Route>()
            var exit = ""
            for (n in st.networks) {
                if (!n.ready || !n.enabled) continue
                val own = parseCidr(n.cidr) ?: continue
                addrs += n.myIP
                if (own !in routes) routes += own
                for (c in n.routeCidrs) {
                    val r = parseCidr(c) ?: continue
                    if (r.prefix > 0 && r !in routes) routes += r // 既定の経路（/0）は出口のときだけ
                }
                if (exit.isEmpty() && n.exit?.active == true) exit = n.exit.name
            }
            if (addrs.isEmpty()) return TunnelPlan(emptyList(), emptyList())
            if (exit.isNotEmpty()) routes += Route("0.0.0.0", 0)
            // トンネルの DNS のアドレスへの経路（/32）。メッシュの範囲には入らない（198.18.0.0/15）
            val dns = parseCidr("${st.dnsIP}/32")
            if (dns != null && dns !in routes) routes += dns
            return TunnelPlan(addrs, routes, if (dns != null) st.dnsIP else "", exit)
        }

        /** "10.77.1.2/16" → 10.77.0.0/16（ホスト部を落とす。Builder.addRoute はホスト部があると受け付けない）。IPv4 だけ。 */
        fun parseCidr(s: String): Route? {
            val parts = s.trim().split("/")
            if (parts.size != 2) return null
            val bits = parts[1].toIntOrNull()?.takeIf { it in 0..32 } ?: return null
            val octets = parts[0].split(".").map { it.toIntOrNull() ?: return null }
            if (octets.size != 4 || octets.any { it !in 0..255 }) return null
            val v = octets.fold(0L) { acc, o -> (acc shl 8) or o.toLong() }
            val mask = if (bits == 0) 0L else (0xFFFFFFFFL shl (32 - bits)) and 0xFFFFFFFFL
            val m = v and mask
            val addr = listOf(24, 16, 8, 0).joinToString(".") { ((m shr it) and 0xFF).toString() }
            return Route(addr, bits)
        }
    }
}

/** 招待のリンク（nmesh://invite/…）か、招待の文字列（nmesh-invite:…）に見えるか。 */
fun looksLikeInvite(s: String): Boolean {
    val t = s.trim()
    return t.startsWith("nmesh://invite/") || t.startsWith("nmesh-invite:")
}

private fun JSONArray.objects(): List<JSONObject> = (0 until length()).mapNotNull { optJSONObject(it) }
private fun JSONArray.strings(): List<String> = (0 until length()).map { optString(it) }.filter { it.isNotEmpty() }

/** core に渡すインターフェースのアドレス（mobile.SetInterfaceAddrs の形："名前 アドレス/長さ" を改行で区切る）。 */
fun interfaceAddrLines(addrs: List<Pair<String, String>>): String =
    addrs.filter { it.first.isNotEmpty() && it.second.isNotEmpty() }.joinToString("\n") { "${it.first} ${it.second}" }

// ---- 管理（この端末が管理者のとき、iOS の AdminViews と同じ。DESIGN §20・§22〜§25） ----

/** 名簿のメンバー（core.Member）：管理の画面で使う項目。 */
data class RosterMember(
    val name: String,
    val ip: String,
    val pubkey: String,
    val reach: List<String>,
    val relay: Boolean,
    val exit: Boolean,
)

/** 名簿の経路（core.Route、§22）。 */
data class RosterRoute(val via: String, val cidrs: List<String>, val dns: List<String>, val users: List<String>)

/** 管理者の名簿（core.AdminResult の roster と invite）。 */
data class AdminRoster(
    val network: String,
    val name: String,
    val domain: String,
    val admins: List<String>,
    val members: List<RosterMember>,
    val routes: List<RosterRoute>,
    val hasCA: Boolean,
    val caHolder: String,
) {
    fun fqdn(device: String): String = if (domain.isEmpty()) device else "$device.$domain"
    fun isAdmin(m: RosterMember): Boolean = m.pubkey in admins

    /** CA の鍵を持つ端末の名前（ca_holder がなければ、管理者が1人ならその端末。core の caHolder と同じ）。 */
    val caHolderName: String?
        get() {
            val h = caHolder.ifEmpty { admins.singleOrNull() ?: return null }
            return members.firstOrNull { it.pubkey == h }?.name
        }

    companion object {
        /** core.AdminResult の JSON → 名簿と招待（招待は追加のときだけ）。 */
        fun parseResult(json: String): Pair<AdminRoster, String> {
            val o = JSONObject(json)
            return parse(o.optJSONObject("roster") ?: JSONObject()) to o.optString("invite")
        }

        fun parse(r: JSONObject): AdminRoster = AdminRoster(
            network = r.optString("network"),
            name = r.optString("name"),
            domain = r.optString("domain"),
            admins = r.optJSONArray("admins")?.strings().orEmpty(),
            members = r.optJSONArray("members")?.objects().orEmpty().map {
                RosterMember(it.optString("name"), it.optString("ip"), it.optString("pubkey"),
                    it.optJSONArray("reach")?.strings().orEmpty(), it.optBoolean("relay"), it.optBoolean("exit"))
            },
            routes = r.optJSONArray("routes")?.objects().orEmpty().map {
                RosterRoute(it.optString("via"), it.optJSONArray("cidrs")?.strings().orEmpty(),
                    it.optJSONArray("dns")?.strings().orEmpty(), it.optJSONArray("users")?.strings().orEmpty())
            },
            hasCA = r.optString("ca").isNotEmpty(),
            caHolder = r.optString("ca_holder"),
        )
    }
}

/**
 * 端末が話してよい相手（名簿の reach、§20）の選び方：すべて、または選んだ端末だけ（iOS の ReachSelection と同じ）。
 * core へは名前をカンマで区切って渡す（空なら全員）。名前は大文字小文字を区別しない。
 */
data class ReachSelection(val all: Boolean, val selected: Set<String>) {
    fun contains(name: String) = name.lowercase() in selected
    fun toggle(name: String): ReachSelection {
        val n = name.lowercase()
        return copy(selected = if (n in selected) selected - n else selected + n)
    }

    /** 「すべて」でなく1つも選んでいなければ保存できない（core では空は全員になる）。 */
    val isValid: Boolean get() = all || selected.isNotEmpty()

    /** core に渡す値。candidates（名簿の端末の名前）の順で、選んだものだけ。 */
    fun coreValue(candidates: List<String>): String = if (all) "" else candidates.filter { contains(it) }.joinToString(",")

    companion object {
        fun of(reach: List<String>) = ReachSelection(reach.isEmpty(), reach.map { it.lowercase() }.toSet())
    }
}

/** 経路の入力（§22、iOS の RouteForm と同じ）。範囲と名前はカンマで区切って書く。users が空なら reach が全員の端末。 */
data class RouteForm(val via: String, val cidrs: String, val dns: String, val users: List<String>) {
    val isValid: Boolean get() = via.isNotEmpty() && split(cidrs).isNotEmpty()
    val coreCIDRs: String get() = split(cidrs).joinToString(",")
    val coreDNS: String get() = split(dns).joinToString(",")
    val coreUsers: String get() = users.joinToString(",")

    companion object {
        fun of(r: RosterRoute) = RouteForm(r.via, r.cidrs.joinToString(", "), r.dns.joinToString(", "), r.users)

        /** "a, b ," → [a, b]。 */
        fun split(s: String): List<String> = s.split(",").map { it.trim() }.filter { it.isNotEmpty() }
    }
}
