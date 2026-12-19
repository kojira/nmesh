package app.nmesh.android

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.ParcelFileDescriptor
import android.util.Log
import app.nmesh.core.nmesh.Nmesh
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * メッシュの VPN（DESIGN §27）。Go の core を packetflow モードで動かし、establish() の tun の fd を core に渡す。
 * - 経路はメッシュの範囲と名簿の経路だけ。出口（§25）を使うときだけ、IPv4 と IPv6 の既定の経路もトンネルへ
 *   （IPv4 は core が出口へ送り、IPv6 は core が捨てる。出口とつながっていなければ外へは出ない）。
 * - このアプリ自身の通信は VPN を通さない（addDisallowedApplication）。core の WireGuard の UDP・Nostr のリレー・STUN は
 *   このアプリの通信なので、tun へ戻ってくることはない（ソケットごとの protect は要らない）。
 * - 名簿が届く・ネットワークが増える・減るたびに、設定が変わっていれば establish() し直す（core は止めない）。
 * - 既定のネットワークが変わったら core に知らせる（リレーと UDP ソケットをつなぎ直す）。
 */
class MeshVpnService : VpnService() {
    enum class Phase { Off, Connecting, On }

    companion object {
        private const val TAG = "nmesh"
        const val ACTION_START = "app.nmesh.android.START"
        const val ACTION_STOP = "app.nmesh.android.STOP"
        private const val CHANNEL = "vpn"
        private const val NOTIFICATION_ID = 1
        /** 起動のとき、名簿を待つ上限（来なければ、来たものだけで始め、残りは後で足す）。 */
        private const val START_WAIT_MS = 30_000L
        private const val REPLAN_MS = 5_000L

        private val phaseFlow = MutableStateFlow(Phase.Off)
        val phase: StateFlow<Phase> = phaseFlow.asStateFlow()
        private val problemFlow = MutableStateFlow<String?>(null)
        /** 起動できなかった理由（core のエラー文）。 */
        val problem: StateFlow<String?> = problemFlow.asStateFlow()

        fun start(context: Context) {
            problemFlow.value = null
            context.startForegroundService(Intent(context, MeshVpnService::class.java).setAction(ACTION_START))
        }

        fun stop(context: Context) {
            context.startService(Intent(context, MeshVpnService::class.java).setAction(ACTION_STOP))
        }

        /** 参加・抜けたあと：動いていれば、すぐ設定を見直させる。 */
        fun networksChanged(context: Context) {
            if (phaseFlow.value != Phase.Off) {
                context.startService(Intent(context, MeshVpnService::class.java).setAction(ACTION_START))
            }
        }
    }

    private lateinit var worker: HandlerThread
    private lateinit var handler: Handler
    private var tun: ParcelFileDescriptor? = null
    private var applied: TunnelPlan? = null
    /** 外へ出られるネットワーク（VPN でないもの）の LinkProperties。 */
    private val links = java.util.concurrent.ConcurrentHashMap<Network, LinkProperties>()
    private var startedAt = 0L
    private var callback: ConnectivityManager.NetworkCallback? = null
    private var lastNotified = ""

    override fun onCreate() {
        super.onCreate()
        worker = HandlerThread("nmesh-vpn").also { it.start() }
        handler = Handler(worker.looper)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // intent が null（常時接続の VPN、OS が作り直したとき）も起動とみなす
        if (intent?.action == ACTION_STOP) {
            handler.post { shutdown() }
            return START_NOT_STICKY
        }
        goForeground(getString(R.string.connecting))
        handler.post { if (phaseFlow.value == Phase.Off) begin() else replan() }
        return START_STICKY
    }

    override fun onRevoke() {
        // ほかの VPN が始まった、設定から切られた
        handler.post { shutdown() }
    }

    override fun onDestroy() {
        handler.post { shutdown() }
        worker.quitSafely()
        super.onDestroy()
    }

    // ---- 起動と停止（worker の上） ----

    private fun begin() {
        phaseFlow.value = Phase.Connecting
        val dir = Core.stateDir(this)
        if (Core.networks(this).isEmpty()) {
            fail(getString(R.string.no_network))
            return
        }
        watchNetwork()
        try {
            if (!Nmesh.running()) Nmesh.start(dir, Core.CONFIG_JSON)
        } catch (e: Exception) {
            fail(e.message ?: e.toString())
            return
        }
        startedAt = System.currentTimeMillis()
        Signer.sync(this) // VPN の間はプロセスが残るので、後ろでも署名できる
        handler.post(::tick)
    }

    /** 5秒ごと（起動の直後は0.5秒ごと）：設定が変わっていれば establish() し直し、通知を更新する。 */
    private fun tick() {
        if (phaseFlow.value == Phase.Off) return
        if (!Nmesh.running()) {
            fail(getString(R.string.couldnt_start_vpn))
            return
        }
        val st = Core.status()
        val waiting = st.networks.any { it.enabled && !it.ready && it.conflict.isEmpty() && it.error.isEmpty() }
        val early = applied == null && waiting && System.currentTimeMillis() - startedAt < START_WAIT_MS
        if (!early) replan(st)
        updateNotification(st)
        handler.postDelayed(::tick, if (applied == null || early) 500L else REPLAN_MS)
    }

    private fun replan(st: NodeStatus = Core.status()) {
        if (phaseFlow.value == Phase.Off) return
        val plan = TunnelPlan.of(st)
        if (plan == applied) return
        if (plan.isEmpty) {
            // 名簿がまだない・全部オフ：tun を作らない（メッシュへの経路がないだけで、ほかの通信は変わらない）
            if (applied != null) Log.i(TAG, "vpn: no network ready")
            closeTun()
            applied = plan
            return
        }
        val b = Builder()
            .setSession(st.networks.firstOrNull { it.ready }?.displayName ?: "nmesh")
            .setMtu(Core.MTU)
            .setBlocking(false)
            .setConfigureIntent(openAppIntent())
        plan.addresses.forEach { b.addAddress(it, 32) }
        plan.routes.forEach { b.addRoute(it.address, it.prefix) }
        if (plan.exit.isNotEmpty()) {
            b.addAddress(TunnelPlan.EXIT_V6_ADDRESS, 128)
            b.addRoute("::", 0)
        }
        // DNS は core のトンネルの DNS だけ（全部の名前が来る）。メッシュの名前（<端末>.<ドメイン>）は core が答え、
        // ほかの名前は外へ出るネットワークの DNS へ渡す（mobile.SetUpstreamDNS、DESIGN §27）
        if (plan.dnsIP.isNotEmpty()) b.addDnsServer(plan.dnsIP)
        // このアプリの通信（WireGuard・Nostr・STUN）は VPN を通さない（経路の行き来を作らない）
        b.addDisallowedApplication(packageName)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) b.setMetered(false)
        val fd = try {
            b.establish()
        } catch (e: Exception) {
            Log.w(TAG, "vpn: establish: $e")
            null
        }
        if (fd == null) {
            fail(getString(R.string.couldnt_start_vpn))
            return
        }
        try {
            Nmesh.startTunFd(fd.detachFd().toLong()) // 前の fd は Go が閉じる
        } catch (e: Exception) {
            fail(e.message ?: e.toString())
            return
        }
        tun = fd
        applied = plan
        phaseFlow.value = Phase.On
        Log.i(TAG, "vpn: settings ${plan.addresses} routes ${plan.routes} dns ${plan.dnsIP} exit ${plan.exit}")
    }

    private fun fail(why: String) {
        Log.w(TAG, "vpn: $why")
        problemFlow.value = why
        shutdown()
    }

    private fun shutdown() {
        if (phaseFlow.value == Phase.Off && applied == null) {
            stopSelfNow()
            return
        }
        handler.removeCallbacksAndMessages(null)
        unwatchNetwork()
        closeTun()
        Nmesh.stop()
        applied = null
        lastNotified = ""
        phaseFlow.value = Phase.Off
        stopSelfNow()
    }

    private fun closeTun() {
        Nmesh.stopTun()
        tun?.close()
        tun = null
    }

    private fun stopSelfNow() {
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    // ---- ネットワークの変化 ----

    /**
     * 外へ出られるネットワーク（VPN でないもの）を見て、そのアドレスを core に渡し、変化を知らせる。
     * Android 11 からはアプリが netlink を使えず、Go の net.Interfaces が失敗するため（DESIGN §27）。
     * core を起動する前に呼ぶ（登録するとすぐ今のネットワークが届く）。
     */
    private fun watchNetwork() {
        val cm = getSystemService(ConnectivityManager::class.java)
        links.clear()
        fun push() {
            Nmesh.setInterfaceAddrs(interfaceAddrs(links.values))
            Nmesh.setUpstreamDNS(underlyingDns().joinToString("\n"))
            Nmesh.networkChanged()
        }
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) {
                links[network] = lp
                push()
            }

            override fun onLost(network: Network) {
                links.remove(network)
                push()
            }
        }
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        // 起動の前に、今のネットワークのアドレスを渡しておく（コールバックは別のスレッドで少しあとに来る）
        cm.activeNetwork?.let { n -> cm.getLinkProperties(n)?.let { links[n] = it } }
        Nmesh.setInterfaceAddrs(interfaceAddrs(links.values))
        Nmesh.setUpstreamDNS(underlyingDns().joinToString("\n"))
        runCatching { cm.registerNetworkCallback(req, cb) }.onSuccess { callback = cb }
    }

    /** 外へ出るネットワークの DNS サーバー（既定のネットワークを先に。重なりは1つに）。core がメッシュの外の名前を渡す先。 */
    private fun underlyingDns(): List<String> {
        val cm = getSystemService(ConnectivityManager::class.java)
        val active = cm.activeNetwork?.let { links[it] }
        return (listOfNotNull(active) + links.values).flatMap { lp -> lp.dnsServers.mapNotNull { it.hostAddress?.substringBefore('%') } }
            .distinct()
    }

    private fun unwatchNetwork() {
        val cb = callback ?: return
        callback = null
        runCatching { getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(cb) }
    }

    // ---- 通知（フォアグラウンドのサービス） ----

    private fun goForeground(text: String) {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL, getString(R.string.notification_channel), NotificationManager.IMPORTANCE_LOW)
        )
        val n = notification(text)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, n)
        }
    }

    private fun updateNotification(st: NodeStatus) {
        val peers = st.networks.filter { it.ready }.flatMap { it.peers }
        val text = if (applied?.isEmpty != false) getString(R.string.connecting)
        else resources.getQuantityString(R.plurals.connected_count, peers.size, peers.count { it.state.isUp }, peers.size)
        if (text == lastNotified) return
        lastNotified = text
        getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, notification(text))
    }

    private fun notification(text: String): Notification {
        val stop = PendingIntent.getService(
            this, 1, Intent(this, MeshVpnService::class.java).setAction(ACTION_STOP), PendingIntent.FLAG_IMMUTABLE
        )
        return Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(getString(R.string.vpn_on))
            .setContentText(text)
            .setContentIntent(openAppIntent())
            .setOngoing(true)
            .addAction(Notification.Action.Builder(null, getString(R.string.turn_off), stop).build())
            .build()
    }

    private fun openAppIntent(): PendingIntent = PendingIntent.getActivity(
        this, 0, Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP), PendingIntent.FLAG_IMMUTABLE
    )
}

/** LinkProperties のアドレスを core に渡す形に（ループバックとリンクローカルは core が除く）。 */
private fun interfaceAddrs(links: Collection<LinkProperties>): String = interfaceAddrLines(
    links.flatMap { lp ->
        val name = lp.interfaceName.orEmpty()
        lp.linkAddresses.map { name to "${it.address.hostAddress?.substringBefore('%')}/${it.prefixLength}" }
    }
)
