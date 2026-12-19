package app.nmesh.android

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

// ブラウザで https://<端末>.<ドメイン> を開けるように、ネットワークの CA をこの端末に入れる（DESIGN §27）。
// iOS のプロファイルの案内と同じ考え。Android 11 からアプリは CA を入れる画面を直接は開けない
// （android.credentials.INSTALL は「設定で入れて」と断る）ので、.crt をファイルに保存し、設定の「CA 証明書」で選んでもらう。
// Chrome は、ユーザーが入れた CA を信頼する。入れたかは AndroidCAStore の user: で確かめる。

/** ホームのカード：ネットワークに CA があれば出す（まだ / 信頼されています）。 */
@Composable
fun CACard(trusted: Boolean, onOpen: () -> Unit) {
    Card(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp).clickable(onClick = onOpen)) {
        Column(Modifier.padding(16.dp)) {
            Text(stringResource(R.string.open_in_browser_card), fontWeight = FontWeight.SemiBold)
            if (trusted) Text(stringResource(R.string.ca_trusted), color = Color(0xFF34C759), style = MaterialTheme.typography.bodySmall)
            else Text(stringResource(R.string.not_yet), color = Color(0xFFFF9500), style = MaterialTheme.typography.bodySmall)
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CAGuideScreen(state: AppState) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val ca = state.ca
    var showFull by remember { mutableStateOf(false) }
    var saved by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    BackHandler { state.page = Page.Home }
    // 設定から戻ったら確かめ直す
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { scope.launch { state.recheckCA() } }

    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/x-x509-ca-cert")) { uri: Uri? ->
        if (uri == null || ca == null) return@rememberLauncherForActivityResult
        scope.launch {
            val r = withContext(Dispatchers.IO) {
                runCatching { ctx.contentResolver.openOutputStream(uri)!!.use { it.write(ca.pem().toByteArray()) } }
            }
            saved = r.isSuccess
            error = r.exceptionOrNull()?.let { it.message ?: it.toString() }
        }
    }

    Scaffold(topBar = {
        TopAppBar(
            title = { Text(stringResource(R.string.open_in_browser)) },
            navigationIcon = { BackButton { state.page = Page.Home } },
        )
    }) { pad ->
        Column(
            Modifier.padding(pad).verticalScroll(rememberScrollState()).padding(horizontal = 20.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            if (ca == null) {
                Text(stringResource(R.string.no_certificate))
                return@Column
            }
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Labeled(stringResource(R.string.name), ca.name)
                    Column(Modifier.clickable { showFull = !showFull }) {
                        Text(stringResource(R.string.fingerprint), style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Text(if (showFull) ca.fingerprint else ca.fingerprintShort, fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodySmall)
                    }
                    Text(stringResource(R.string.check_fingerprint), style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            Step(stringResource(R.string.ca_step_save), done = saved || state.caTrusted) {
                Button(onClick = { save.launch(CAInfo.fileName(state.current?.name.orEmpty())) }) {
                    Text(stringResource(R.string.save_certificate))
                }
            }
            Step(stringResource(R.string.ca_step_install), done = state.caTrusted) {
                Text(stringResource(R.string.ca_install_path), style = MaterialTheme.typography.bodyMedium)
                OutlinedButton(onClick = { openInstall(ctx) }) { Text(stringResource(R.string.open_settings)) }
            }
            if (state.caTrusted) {
                Text(stringResource(R.string.ca_trusted_detail, state.info?.fqdn(ca.adminDevice.ifEmpty { "…" }) ?: ""),
                    color = Color(0xFF34C759))
            }
            error?.let { ErrorText(stringResource(R.string.couldnt_save), it) }
        }
    }
}

@Composable
private fun Step(title: String, done: Boolean, content: @Composable () -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row {
            Text(title, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary)
            if (done) Text("  ✓", color = Color(0xFF34C759))
        }
        content()
    }
}

/**
 * 設定のセキュリティの画面を開く。Android 11 からは、アプリが開く証明書のインストールの画面（android.credentials.INSTALL）は
 * CA 証明書を「設定で入れてください」と断るので、設定から入れてもらう（手順は画面の文言）。
 */
private fun openInstall(ctx: Context) {
    try {
        ctx.startActivity(Intent(Settings.ACTION_SECURITY_SETTINGS))
    } catch (_: ActivityNotFoundException) {
        runCatching { ctx.startActivity(Intent(Settings.ACTION_SETTINGS)) }
    }
}
