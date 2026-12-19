package app.nmesh.android

import android.content.Context
import app.nmesh.core.nmesh.Nmesh
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

enum class Page { Home, CAGuide, Admin }

/** 画面の状態。core の呼び出しは IO のスレッドで（ディスクを読む・鍵を作る）。 */
class AppState(private val context: Context) {
    var loaded by mutableStateOf(false)
        private set
    var networks by mutableStateOf<List<NetEntry>>(emptyList())
        private set
    var status by mutableStateOf(NodeStatus.empty)
        private set
    var info by mutableStateOf<NetworkInfo?>(null)
        private set
    var joinID by mutableStateOf("")
        private set
    var bootError by mutableStateOf<String?>(null)
        private set
    /** 招待のリンクで開かれたとき（参加の画面で確認を出す）。 */
    var pendingInvite by mutableStateOf<String?>(null)
    var notice by mutableStateOf<String?>(null)
    /** 開いている画面（空ならホーム）。ホームから1段だけ進む。 */
    var page by mutableStateOf(Page.Home)
    /** 今のネットワークの CA（名簿にあれば）と、この端末が信頼しているか。 */
    var ca by mutableStateOf<CAInfo?>(null)
        private set
    var caTrusted by mutableStateOf(false)
        private set

    /** 今のネットワーク（この版では1つ目だけを出す）。 */
    val current: NetEntry? get() = networks.firstOrNull()
    val currentStatus: NetworkStatus? get() = current?.let { c -> status.networks.firstOrNull { it.id == c.id } }
    val rows: List<Peer> get() = deviceRows(info, currentStatus)

    suspend fun refresh() = withContext(Dispatchers.IO) {
        val nets = Core.networks(context)
        val st = Core.status()
        val inf = nets.firstOrNull()?.let { Core.info(context, it.id) }
        val c = if (inf?.hasCA == true) nets.firstOrNull()?.let { Core.caInfo(context, it.id) } else null
        val trusted = c != null && (c == ca && caTrusted || Core.caTrusted(c.der))
        withContext(Dispatchers.Main) {
            networks = nets
            status = st
            info = inf
            ca = c
            caTrusted = trusted
            loaded = true
        }
    }

    /** 設定から戻ったとき：CA を入れたか確かめ直す。 */
    suspend fun recheckCA() = withContext(Dispatchers.IO) {
        val c = ca ?: return@withContext
        val t = Core.caTrusted(c.der)
        withContext(Dispatchers.Main) { caTrusted = t }
    }

    /** 参加の画面を開いたとき：管理者に見せる ID。 */
    suspend fun prepareJoinID() = withContext(Dispatchers.IO) {
        val r = runCatching { Core.joinID(context) }
        withContext(Dispatchers.Main) {
            joinID = r.getOrDefault("")
            bootError = r.exceptionOrNull()?.let { it.message ?: it.toString() }
        }
    }

    suspend fun parseInvite(s: String): Result<InviteSummary> = withContext(Dispatchers.IO) {
        runCatching { Core.parseInvite(context, s) }
    }

    /** 参加して、VPN を入れる（動いていれば、止めずに足す）。 */
    suspend fun join(invite: String): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            val disabled = Core.join(context, invite)
            if (disabled) notice = Nmesh.MaxEnabledNetworks.toInt().let { context.resources.getQuantityString(R.plurals.added_but_off, it, it) }
        }.also { refresh() }
    }

    // ---- 管理（この端末が管理者のとき） ----

    /** 管理者の名簿（管理の画面を開いたとき・変えたあとに読む）。 */
    var adminRoster by mutableStateOf<AdminRoster?>(null)
        private set
    var adminError by mutableStateOf<String?>(null)
        private set

    suspend fun loadAdmin() = withContext(Dispatchers.IO) {
        val id = current?.id ?: return@withContext
        val r = runCatching { Core.adminShow(context, id) }
        withContext(Dispatchers.Main) {
            r.onSuccess { adminRoster = it; adminError = null }.onFailure { adminError = it.message ?: it.toString() }
        }
    }

    /** 名簿を変える操作を走らせ、動いている core に読み直させてから、名簿を読み直す。 */
    suspend fun <T> adminChange(op: (Context, String) -> T): Result<T> = withContext(Dispatchers.IO) {
        val id = current?.id ?: return@withContext Result.failure(IllegalStateException())
        runCatching { op(context, id) }.also {
            if (it.isSuccess) Core.reload(id)
            loadAdmin()
            refresh()
        }
    }

    /** 出口を使う・やめる（name が空ならやめる）。VPN の経路は MeshVpnService が次の見直しで変える（すぐ見直させる）。 */
    suspend fun useExit(id: String, name: String): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching { Core.setExit(context, id, name) }.also {
            MeshVpnService.networksChanged(context)
            refresh()
        }
    }

    suspend fun leave(id: String): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching { Core.leave(context, id) }.also {
            if (it.isSuccess && Core.networks(context).isEmpty()) MeshVpnService.stop(context)
            else MeshVpnService.networksChanged(context)
            refresh()
        }
    }
}
