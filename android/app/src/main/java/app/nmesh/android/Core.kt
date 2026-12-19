package app.nmesh.android

import android.content.Context
import android.util.Log
import app.nmesh.core.nmesh.Logger
import app.nmesh.core.nmesh.Nmesh
import java.io.File
import java.util.Locale

/**
 * Go の core（mobile パッケージ、android/build-core.sh の .aar）の入口。アプリと VpnService は同じプロセスなので、
 * core は1つだけ（DESIGN §27）。状態ディレクトリはアプリの filesDir/nmesh（ほかのアプリからは読めない）。
 */
object Core {
    private const val TAG = "nmesh"

    /** packetflow モード（iOS と同じ）。SOCKS と 127.0.0.1 の DNS は使わない。 */
    const val CONFIG_JSON = """{"dns":"","dns_install":false,"mode":"packetflow","mtu":1280,"socks":""}"""
    const val MTU = 1280

    @Volatile
    private var dir: String? = null

    fun stateDir(context: Context): String = dir ?: synchronized(this) {
        dir ?: File(context.applicationContext.filesDir, "nmesh").also { it.mkdirs() }.absolutePath.also {
            Nmesh.setLang(if (Locale.getDefault().language == "ja") "ja" else "en")
            Nmesh.setLogger(object : Logger {
                override fun log(line: String) {
                    Log.i(TAG, line)
                }
            })
            dir = it
        }
    }

    fun networks(context: Context): List<NetEntry> =
        runCatching { NetEntry.parseList(Nmesh.networks(stateDir(context))) }.getOrDefault(emptyList())

    /**
     * 管理者に見せる、この端末の ID（npub）。ネットワークがまだなければ最初の鍵（なければ作る）、
     * 入っていれば次の参加のための新しい鍵（ネットワークごとに鍵が違う、DESIGN §21.1）。iOS と同じ。
     */
    fun joinID(context: Context): String {
        val d = stateDir(context)
        if (networks(context).isEmpty()) {
            return runCatching { Nmesh.id(d) }.getOrElse { Nmesh.init(d) }
        }
        return Nmesh.newJoinID(d)
    }

    fun parseInvite(context: Context, invite: String): InviteSummary =
        InviteSummary.parse(Nmesh.parseInvite(stateDir(context), invite.trim()))

    /** 招待で参加する。動いていれば core が止めずに足す。返すのは、オンのネットワークが多すぎてオフで足したか。 */
    fun join(context: Context, invite: String): Boolean {
        val out = Nmesh.joinNetwork(stateDir(context), invite.trim())
        return runCatching { org.json.JSONObject(out).optBoolean("disabled") }.getOrDefault(false)
    }

    fun leave(context: Context, id: String) = Nmesh.leaveNetwork(stateDir(context), id)

    /** ネットワーク id の要約（手元の名簿）。読めなければ null。 */
    fun info(context: Context, id: String): NetworkInfo? =
        runCatching { NetworkInfo.parse(Nmesh.info(Nmesh.netDir(stateDir(context), id))) }.getOrNull()

    fun status(): NodeStatus = NodeStatus.parse(Nmesh.nodeStatus())

    // ---- 管理（この端末が管理者のとき）。名簿を変えたら reload で、動いている core に読み直させ、メンバーへ合図を送る ----

    private fun netDir(context: Context, id: String) = Nmesh.netDir(stateDir(context), id)

    fun adminShow(context: Context, id: String): AdminRoster = AdminRoster.parseResult(Nmesh.adminShow(netDir(context, id))).first

    /** 端末を足す。返すのは名簿と、相手に渡す招待。 */
    fun adminAdd(context: Context, id: String, pubkey: String, name: String, reach: String, asAdmin: Boolean): Pair<AdminRoster, String> {
        val d = netDir(context, id)
        val out = if (asAdmin) Nmesh.adminAddAsAdmin(d, pubkey.trim(), name.trim(), reach) else Nmesh.adminAdd(d, pubkey.trim(), name.trim(), reach)
        return AdminRoster.parseResult(out)
    }

    fun adminRemove(context: Context, id: String, name: String) { Nmesh.adminRemove(netDir(context, id), name) }
    fun adminReach(context: Context, id: String, name: String, reach: String) { Nmesh.adminReach(netDir(context, id), name, reach) }
    fun adminRelay(context: Context, id: String, name: String, on: Boolean) { Nmesh.adminRelay(netDir(context, id), name, on) }
    fun adminExit(context: Context, id: String, name: String, on: Boolean) { Nmesh.adminExit(netDir(context, id), name, on) }
    fun adminSetAdmin(context: Context, id: String, name: String, on: Boolean) {
        if (on) Nmesh.adminPromote(netDir(context, id), name) else Nmesh.adminDemote(netDir(context, id), name)
    }
    fun adminRouteAdd(context: Context, id: String, f: RouteForm) {
        Nmesh.adminRouteAdd(netDir(context, id), f.via, f.coreCIDRs, f.coreDNS, f.coreUsers)
    }
    fun adminRouteRemove(context: Context, id: String, via: String) { Nmesh.adminRouteRemove(netDir(context, id), via) }

    /** 名簿を変えたあと：動いている core に読み直させる（数秒かかることがある。IO のスレッドで）。 */
    fun reload(id: String) = Nmesh.reloadNetwork(id)

    /** 招待のリンク（nmesh://invite/…）。作れなければ招待の文字列のまま。 */
    fun inviteLink(invite: String): String = runCatching { Nmesh.inviteLink(invite) }.getOrDefault(invite)

    fun npub(hex: String): String = Nmesh.npub(hex)

    /** この端末が使う出口を決める（空ならやめる、DESIGN §25）。動いていれば core は止めずに反映する。 */
    fun setExit(context: Context, id: String, name: String) = Nmesh.setExit(stateDir(context), id, name)

    /** ネットワーク id の CA（名簿にあれば）。なければ null。 */
    fun caInfo(context: Context, id: String): CAInfo? =
        runCatching { CAInfo.parse(Nmesh.caInfo(Nmesh.netDir(stateDir(context), id))) }.getOrNull()

    /**
     * この端末が CA を信頼しているか：ユーザーが入れた CA（AndroidCAStore の user: の別名）に同じ証明書があるか。
     * Chrome などのブラウザは、ユーザーが入れた CA を信頼する。
     */
    fun caTrusted(der: ByteArray): Boolean = runCatching {
        val ks = java.security.KeyStore.getInstance("AndroidCAStore").apply { load(null) }
        ks.aliases().toList().any { a -> a.startsWith("user:") && ks.getCertificate(a)?.encoded?.contentEquals(der) == true }
    }.getOrDefault(false)
}
