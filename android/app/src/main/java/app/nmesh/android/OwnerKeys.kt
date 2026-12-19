package app.nmesh.android

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

// 本人の Nostr の鍵（DESIGN §19・§27）。取り込むだけ（nsec か ncryptsec）。nmesh は作らない・書き出さない。
// 秘密鍵（hex）は Android Keystore の AES の鍵（端末の外へ出せない）で暗号化して、アプリの filesDir に置く。
// 名前はこの端末の中だけ。

/** 取り込んだ本人の鍵（画面に出すもの）。 */
data class OwnerKey(val pubkey: String, val label: String?) {
    val npub: String get() = Core.npub(pubkey)
}

/** owner-keys.json の 1 件：公開鍵、名前、暗号化した秘密鍵（iv と ct は Base64）。 */
data class OwnerKeyRecord(val pubkey: String, val label: String?, val iv: String, val ct: String) {
    companion object {
        fun parseList(json: String): List<OwnerKeyRecord> {
            val a = runCatching { JSONArray(json) }.getOrNull() ?: return emptyList()
            return (0 until a.length()).mapNotNull { a.optJSONObject(it) }.map {
                OwnerKeyRecord(it.optString("pubkey"), it.optString("label").ifEmpty { null }, it.optString("iv"), it.optString("ct"))
            }.filter { it.pubkey.isNotEmpty() && it.ct.isNotEmpty() }
        }

        fun toJSON(list: List<OwnerKeyRecord>): String = JSONArray(list.map {
            JSONObject().put("pubkey", it.pubkey).put("label", it.label ?: "").put("iv", it.iv).put("ct", it.ct)
        }).toString()

        /** 同じ鍵なら置き直す（名前は残す）、なければ後ろに足す。 */
        fun upsert(list: List<OwnerKeyRecord>, rec: OwnerKeyRecord): List<OwnerKeyRecord> {
            val old = list.firstOrNull { it.pubkey == rec.pubkey } ?: return list + rec
            return list.map { if (it.pubkey == rec.pubkey) rec.copy(label = rec.label ?: old.label) else it }
        }
    }
}

object OwnerKeyStore {
    private const val ALIAS = "nmesh-owner-keys"
    private const val FILE = "owner-keys.json"
    private const val TRANSFORM = "AES/GCM/NoPadding"

    private fun file(context: Context) = File(context.applicationContext.filesDir, FILE)

    @Synchronized
    private fun records(context: Context): List<OwnerKeyRecord> =
        file(context).takeIf { it.exists() }?.readText()?.let(OwnerKeyRecord::parseList).orEmpty()

    @Synchronized
    private fun write(context: Context, list: List<OwnerKeyRecord>) {
        val f = file(context)
        val tmp = File(f.parentFile, "$FILE.tmp")
        tmp.writeText(OwnerKeyRecord.toJSON(list))
        tmp.renameTo(f)
    }

    fun keys(context: Context): List<OwnerKey> = records(context).map { OwnerKey(it.pubkey, it.label) }

    /** 取り込む。sk は hex の秘密鍵（Nmesh.parseOwnerSecret の結果）。同じ鍵なら置き直す。 */
    @Synchronized
    fun save(context: Context, sk: String, pubkey: String) {
        val c = Cipher.getInstance(TRANSFORM)
        c.init(Cipher.ENCRYPT_MODE, aesKey())
        val ct = c.doFinal(sk.toByteArray())
        val enc = Base64.getEncoder()
        write(context, OwnerKeyRecord.upsert(records(context), OwnerKeyRecord(pubkey, null, enc.encodeToString(c.iv), enc.encodeToString(ct))))
    }

    @Synchronized
    fun rename(context: Context, pubkey: String, label: String) {
        write(context, records(context).map { if (it.pubkey == pubkey) it.copy(label = label.ifEmpty { null }) else it })
    }

    @Synchronized
    fun remove(context: Context, pubkey: String) {
        write(context, records(context).filter { it.pubkey != pubkey })
    }

    /** その鍵の hex の秘密鍵（1 回の操作にだけ使う）。なければ例外。 */
    fun secret(context: Context, pubkey: String): String {
        val r = records(context).firstOrNull { it.pubkey == pubkey } ?: throw IllegalStateException("no key")
        val dec = Base64.getDecoder()
        val c = Cipher.getInstance(TRANSFORM)
        c.init(Cipher.DECRYPT_MODE, aesKey(), GCMParameterSpec(128, dec.decode(r.iv)))
        return String(c.doFinal(dec.decode(r.ct)))
    }

    /** Keystore の AES の鍵（なければ作る）。端末の外へは出せない。後ろでの自動の署名のため、画面のロックの解除は求めない。 */
    @Synchronized
    private fun aesKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getEntry(ALIAS, null) as? KeyStore.SecretKeyEntry)?.let { return it.secretKey }
        val g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        g.init(
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return g.generateKey()
    }
}
