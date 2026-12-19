package app.nmesh.android

import android.annotation.SuppressLint
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.app.Notification
import android.util.Log
import app.nmesh.core.nmesh.Approver
import app.nmesh.core.nmesh.Nmesh
import app.nmesh.core.nmesh.OwnerKeyring
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

/**
 * この端末の中の NIP-46 署名（DESIGN §19・§27）。core の LocalSigner を、アプリのプロセスの中で動かす
 * （ws://127.0.0.1:4869、ほかのアプリから。web アプリ向けの wss:// の口も core が開くが、Android ではまだ案内しない）。
 * 本人の鍵があれば、アプリを開いたときと VPN を入れたときに始める。プロセスが生きている間だけ動く。
 * 承認の依頼（connect と、毎回確認の頼む側の依頼）は pending に入れ、通知を出す。画面で答える。
 */
@SuppressLint("StaticFieldLeak") // app は applicationContext だけ
object Signer {
    private const val TAG = "nmesh"
    private const val CHANNEL = "signer"

    private val pendingFlow = MutableStateFlow<List<SignerRequest>>(emptyList())
    /** 答えを待っている依頼（古い順）。 */
    val pending: StateFlow<List<SignerRequest>> = pendingFlow.asStateFlow()

    // アプリの Context（applicationContext だけを入れる。Activity は持たない）
    @Volatile
    private var app: Context? = null

    /** 本人の鍵の操作：依頼の本人の鍵だけを Keystore から出して使う。 */
    private val ring = object : OwnerKeyring {
        override fun signEvent(owner: String, eventJSON: String): String = Nmesh.ownerSignEvent(sk(owner), eventJSON)
        override fun encrypt(owner: String, scheme: String, peer: String, plaintext: String): String =
            Nmesh.ownerEncrypt(sk(owner), scheme, peer, plaintext)
        override fun decrypt(owner: String, scheme: String, peer: String, ciphertext: String): String =
            Nmesh.ownerDecrypt(sk(owner), scheme, peer, ciphertext)
    }

    private val approver = object : Approver {
        // core の goroutine から呼ばれる。すぐ戻る
        override fun requestApproval(id: String, requestJSON: String) {
            val req = SignerRequest.parse(requestJSON, System.currentTimeMillis()) ?: return
            pendingFlow.update { list -> list.filter { it.expires > System.currentTimeMillis() } + req }
            app?.let { notify(it, req) }
        }
    }

    private fun sk(owner: String): String = OwnerKeyStore.secret(app ?: throw IllegalStateException("no context"), owner)

    /** 本人の鍵があれば始める（動いていれば何もしない）。なければ止める。 */
    @Synchronized
    fun sync(context: Context) {
        val c = context.applicationContext
        app = c
        val has = OwnerKeyStore.keys(c).isNotEmpty()
        try {
            if (has && !Nmesh.localSignerRunning()) Nmesh.startLocalSigner(Core.stateDir(c), approver, ring)
            if (!has && Nmesh.localSignerRunning()) Nmesh.stopLocalSigner()
        } catch (e: Exception) {
            Log.w(TAG, "signer: ${e.message}")
        }
    }

    val running: Boolean get() = Nmesh.localSignerRunning()

    /** 許す。connect は頼む側の決まり policy を付けて、ほかは本人の鍵で行う。 */
    fun approve(req: SignerRequest, policy: String) {
        try {
            if (req.isConnect) Nmesh.signerApproveConnect(req.id, policy) else Nmesh.signerApprove(req.id, ring)
        } finally {
            done(req)
        }
    }

    fun deny(req: SignerRequest) {
        try {
            Nmesh.signerDeny(req.id)
        } finally {
            done(req)
        }
    }

    /** 期限の切れた依頼を外す（core はもう待っていない）。 */
    fun dropExpired(now: Long = System.currentTimeMillis()) {
        pendingFlow.update { list -> list.filter { it.expires > now } }
    }

    private fun done(req: SignerRequest) {
        pendingFlow.update { list -> list.filter { it.id != req.id } }
        app?.getSystemService(NotificationManager::class.java)?.cancel(req.id, 0)
    }

    // ---- 本人の鍵 ----

    /** 取り込む：nsec か ncryptsec（パスフレーズ）。公開鍵（hex）を返す。貼り付けた中身が鍵なら、クリップボードも消す。 */
    fun importOwner(context: Context, secret: String, passphrase: String): String {
        val sk = Nmesh.parseOwnerSecret(secret, passphrase)
        val pub = Nmesh.ownerPubkey(sk)
        OwnerKeyStore.save(context, sk, pub)
        val cm = context.getSystemService(ClipboardManager::class.java)
        val clip = cm.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(context)?.toString()?.trim().orEmpty()
        if (clip.startsWith("nsec1") || clip.startsWith("ncryptsec1")) cm.setPrimaryClip(ClipData.newPlainText("", ""))
        sync(context)
        return pub
    }

    /** 消す：Keystore で暗号化した鍵と、その鍵に結ばれたアプリ。鍵がなくなったら止める。 */
    fun removeOwner(context: Context, pubkey: String) {
        OwnerKeyStore.remove(context, pubkey)
        runCatching { Nmesh.signerRemoveOwner(Core.stateDir(context), pubkey) }
        sync(context)
    }

    // ---- 通知（前に出ていても出す。タップでアプリを開き、承認の画面へ） ----

    private fun notify(context: Context, req: SignerRequest) {
        val nm = context.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL, context.getString(R.string.signer_requests), NotificationManager.IMPORTANCE_HIGH)
        )
        val open = PendingIntent.getActivity(
            context, 2, Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP), PendingIntent.FLAG_IMMUTABLE
        )
        val n = Notification.Builder(context, CHANNEL)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(context.getString(if (req.isConnect) R.string.connection_request else R.string.signing_request))
            .setContentText(req.origin.ifEmpty { req.method })
            .setContentIntent(open)
            .setAutoCancel(true)
            .setTimeoutAfter(SignerRequest.TTL_MS)
            .build()
        runCatching { nm.notify(req.id, 0, n) }
    }
}
