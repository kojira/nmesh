package app.nmesh.android

import android.text.format.DateUtils
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

// 本人の鍵と NIP-46 署名の画面（iOS の KeysView・ConnectionsView・SignerApprovalView と同じ項目。DESIGN §19・§27）。
// 鍵は取り込むだけ（作らない・書き出さない）。web アプリ向けの wss:// と、その証明書の案内は Android ではまだない。

/** 鍵の中の画面。key は作り直しのあとに戻すため（rememberSaveable）。 */
private sealed interface KeysPage {
    val key: String

    data object List : KeysPage { override val key = "list" }
    data object Import : KeysPage { override val key = "import" }
    data object Connections : KeysPage { override val key = "connections" }
    data class Key(val pubkey: String) : KeysPage { override val key get() = "key:$pubkey" }
    data class Client(val group: String) : KeysPage { override val key get() = "client:$group" }

    companion object {
        fun of(key: String): KeysPage = when {
            key == "import" -> Import
            key == "connections" -> Connections
            key.startsWith("key:") -> Key(key.removePrefix("key:"))
            key.startsWith("client:") -> Client(key.removePrefix("client:"))
            else -> List
        }
    }
}

/** ホームのカード：鍵と NIP-46 署名を開く。 */
@Composable
fun KeysCard(onOpen: () -> Unit) {
    Card(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp).clickable(onClick = onOpen)) {
        Text(stringResource(R.string.nostr_keys) + " · " + stringResource(R.string.nip46_signer), Modifier.padding(16.dp))
    }
}

@Composable
fun KeysScreen(state: AppState) {
    var pageKey by rememberSaveable { mutableStateOf(KeysPage.List.key) }
    val page = KeysPage.of(pageKey)
    fun go(p: KeysPage) { pageKey = p.key }
    // 画面を離れても続ける操作（名前の保存）は、この scope で
    val scope = rememberCoroutineScope()
    LaunchedEffect(Unit) {
        // 出ている間は2秒ごとに読み直す（つないだアプリ・使った回数は core が書く）
        while (true) {
            state.loadKeys()
            delay(2_000)
        }
    }
    val back = {
        when (page) {
            KeysPage.List -> state.page = Page.Home
            is KeysPage.Client -> go(KeysPage.Connections)
            else -> go(KeysPage.List)
        }
    }
    BackHandler(onBack = back)
    when (val p = page) {
        KeysPage.List -> KeyListScreen(state, back, open = ::go)
        KeysPage.Import -> ImportKeyScreen(state, back)
        KeysPage.Connections -> ConnectionsScreen(state, back, open = ::go)
        is KeysPage.Key -> {
            val k = state.ownerKeys.firstOrNull { it.pubkey == p.pubkey }
            if (k != null) KeyDetailScreen(state, k, onBack = { label -> if (label != k.label.orEmpty()) scope.launch { state.renameOwner(k.pubkey, label) }; back() })
            else if (state.keysLoaded) LaunchedEffect(p) { go(KeysPage.List) } // 消した
        }
        is KeysPage.Client -> {
            val g = SignerClientGroup.of(state.signerClients).firstOrNull { it.key == p.group }
            if (g != null) ClientDetailScreen(state, g, back)
            else if (state.keysLoaded) LaunchedEffect(p) { go(KeysPage.Connections) } // 外した
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun KeysScaffold(title: String, onBack: () -> Unit, content: @Composable (PaddingValues) -> Unit) {
    Scaffold(topBar = { TopAppBar(title = { Text(title) }, navigationIcon = { BackButton(onBack) }) }, content = content)
}

@Composable
private fun Footer(text: String, modifier: Modifier = Modifier) {
    Text(text, modifier, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
}

/** 本人の鍵の見せ方：名前、なければ短い npub。 */
private fun AppState.keyLabel(pubkey: String): String =
    ownerKeys.firstOrNull { it.pubkey == pubkey }?.label ?: shortKey(Core.npub(pubkey))

/** 鍵の一覧と、NIP-46 署名の入口。 */
@Composable
private fun KeyListScreen(state: AppState, onBack: () -> Unit, open: (KeysPage) -> Unit) {
    KeysScaffold(stringResource(R.string.nostr_keys), onBack) { pad ->
        LazyColumn(Modifier.padding(pad), contentPadding = PaddingValues(bottom = 24.dp)) {
            items(state.ownerKeys, key = { it.pubkey }) { k ->
                ListItem(
                    modifier = Modifier.clickable { open(KeysPage.Key(k.pubkey)) },
                    headlineContent = { Text(k.label ?: shortKey(k.npub), fontFamily = if (k.label == null) FontFamily.Monospace else null) },
                    supportingContent = k.label?.let { { Text(shortKey(k.npub), fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall) } },
                )
            }
            item {
                TextButton(onClick = { open(KeysPage.Import) }, Modifier.padding(horizontal = 8.dp)) {
                    Text(stringResource(if (state.ownerKeys.isEmpty()) R.string.import_key else R.string.add_key))
                }
                Footer(stringResource(R.string.keys_footer), Modifier.padding(horizontal = 20.dp))
                HorizontalDivider(Modifier.padding(vertical = 16.dp))
                ListItem(
                    modifier = Modifier.clickable { open(KeysPage.Connections) },
                    headlineContent = { Text(stringResource(R.string.nip46_signer)) },
                    trailingContent = { Text(stringResource(R.string.connections_title), color = MaterialTheme.colorScheme.onSurfaceVariant) },
                )
                Footer(stringResource(R.string.signer_footer), Modifier.padding(horizontal = 20.dp))
            }
        }
    }
}

/** 取り込む：nsec か ncryptsec（＋パスフレーズ）を貼り、npub を確かめてから保存する。 */
@Composable
private fun ImportKeyScreen(state: AppState, onBack: () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var secret by remember { mutableStateOf("") }
    var passphrase by remember { mutableStateOf("") }
    var preview by remember { mutableStateOf<String?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    val encrypted = secret.trim().startsWith("ncryptsec1")

    // nsec はすぐ npub を出す。ncryptsec は「解く」を押したときだけ（scrypt が重い）
    fun check(decrypt: Boolean = false) {
        preview = null
        error = null
        val s = secret.trim()
        if (s.isEmpty() || encrypted && !decrypt) return
        scope.launch {
            busy = true
            state.previewOwner(s, passphrase)
                .onSuccess { preview = it }
                .onFailure { if (decrypt || s.length >= 63) error = it.message ?: it.toString() }
            busy = false
        }
    }

    KeysScaffold(stringResource(R.string.import_title), onBack = { secret = ""; passphrase = ""; onBack() }) { pad ->
        Column(
            Modifier.padding(pad).verticalScroll(rememberScrollState()).padding(horizontal = 20.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            OutlinedTextField(
                value = secret,
                onValueChange = { secret = it.trim(); check() },
                modifier = Modifier.fillMaxWidth(),
                placeholder = { Text("nsec1… / ncryptsec1…") },
                visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false),
                singleLine = true,
            )
            OutlinedButton(onClick = { paste(ctx).takeIf { it.isNotEmpty() }?.let { secret = it; check() } }) { Text(stringResource(R.string.paste)) }
            if (encrypted) {
                OutlinedTextField(
                    value = passphrase,
                    onValueChange = { passphrase = it; preview = null },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text(stringResource(R.string.passphrase)) },
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false),
                    singleLine = true,
                )
            }
            preview?.let { npub ->
                Text(stringResource(R.string.this_key), style = MaterialTheme.typography.titleSmall)
                Text(npub, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                Footer(stringResource(R.string.check_npub))
            }
            error?.let { ErrorText(stringResource(R.string.couldnt_read_key), it) }
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                if (preview == null && encrypted) {
                    Button(onClick = { check(decrypt = true) }, enabled = passphrase.isNotEmpty() && !busy) { Text(stringResource(R.string.decrypt)) }
                } else {
                    Button(onClick = {
                        scope.launch {
                            busy = true
                            state.importOwner(secret.trim(), passphrase)
                                .onSuccess { secret = ""; passphrase = ""; onBack() }
                                .onFailure { error = it.message ?: it.toString() }
                            busy = false
                        }
                    }, enabled = preview != null && !busy) { Text(stringResource(R.string.save)) }
                }
            }
        }
    }
}

/** 鍵の詳細：名前（この端末の中だけ）、npub、消す。 */
@Composable
private fun KeyDetailScreen(state: AppState, key: OwnerKey, onBack: (label: String) -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var label by rememberSaveable(key.pubkey) { mutableStateOf(key.label.orEmpty()) }
    var confirmRemove by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    // 戻るときに名前を保存する（KeysScreen が）
    val leave = { onBack(label.trim()) }
    BackHandler(onBack = leave)
    KeysScaffold(state.keyLabel(key.pubkey), leave) { pad ->
        Column(
            Modifier.padding(pad).verticalScroll(rememberScrollState()).padding(horizontal = 20.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            OutlinedTextField(
                value = label,
                onValueChange = { label = it },
                modifier = Modifier.fillMaxWidth(),
                label = { Text(stringResource(R.string.key_name)) },
                placeholder = { Text(shortKey(key.npub)) },
                singleLine = true,
            )
            Footer(stringResource(R.string.key_name_footer))
            Labeled("npub", key.npub)
            OutlinedButton(onClick = { copy(ctx, key.npub) }) { Text(stringResource(R.string.copy)) }
            error?.let { ErrorText(stringResource(R.string.couldnt_change_key), it) }
            HorizontalDivider()
            TextButton(onClick = { confirmRemove = true }) { Text(stringResource(R.string.remove_key), color = MaterialTheme.colorScheme.error) }
        }
    }
    if (confirmRemove) {
        val hasClients = state.signerClients.any { it.owner == key.pubkey }
        AlertDialog(
            onDismissRequest = { confirmRemove = false },
            title = { Text(stringResource(R.string.remove_key_q)) },
            text = { Text(stringResource(if (hasClients) R.string.remove_key_clients else R.string.remove_key_message)) },
            confirmButton = {
                TextButton(onClick = {
                    confirmRemove = false
                    scope.launch { state.removeOwner(key.pubkey).onFailure { error = it.message ?: it.toString() } }
                }) { Text(stringResource(R.string.remove), color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = { TextButton(onClick = { confirmRemove = false }) { Text(stringResource(R.string.cancel)) } },
        )
    }
}

/** 接続先：bunker://（10 分・1 回限り）を出してコピー、許したアプリの一覧。鍵が 2 つ以上なら、どの鍵のためかを選ぶ。 */
@Composable
private fun ConnectionsScreen(state: AppState, onBack: () -> Unit, open: (KeysPage) -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var owner by rememberSaveable { mutableStateOf<String?>(null) }
    var bunker by remember { mutableStateOf<String?>(null) }
    var bunkerExpires by remember { mutableLongStateOf(0L) }
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    var error by remember { mutableStateOf<String?>(null) }
    val keys = state.ownerKeys
    val selected = owner?.takeIf { o -> keys.any { it.pubkey == o } } ?: keys.firstOrNull()?.pubkey
    LaunchedEffect(bunker) {
        while (bunker != null) {
            now = System.currentTimeMillis()
            if (now >= bunkerExpires) bunker = null
            delay(1_000)
        }
    }
    KeysScaffold(stringResource(R.string.connections_title), onBack) { pad ->
        LazyColumn(Modifier.padding(pad), contentPadding = PaddingValues(bottom = 24.dp)) {
            if (keys.isEmpty()) item { Footer(stringResource(R.string.import_key_first), Modifier.padding(20.dp)) }
            if (keys.size > 1) {
                item { SectionTitle(stringResource(R.string.account)) }
                items(keys, key = { "acct-" + it.pubkey }) { k ->
                    Row(
                        Modifier.fillMaxWidth().selectable(k.pubkey == selected, role = Role.RadioButton) { owner = k.pubkey; bunker = null }
                            .padding(horizontal = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        RadioButton(selected = k.pubkey == selected, onClick = null, modifier = Modifier.padding(12.dp))
                        Text(state.keyLabel(k.pubkey))
                    }
                }
                item { Footer(stringResource(R.string.next_apps_sign_with), Modifier.padding(horizontal = 20.dp)) }
            }
            item {
                SectionTitle(stringResource(R.string.add_connection))
                Column(Modifier.padding(horizontal = 20.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = {
                        val o = selected ?: return@Button
                        scope.launch {
                            state.makeBunker(o)
                                .onSuccess { bunker = it; bunkerExpires = System.currentTimeMillis() + 600_000; now = System.currentTimeMillis(); error = null }
                                .onFailure { error = it.message ?: it.toString() }
                        }
                    }, enabled = selected != null) { Text(stringResource(R.string.use_from_app)) }
                    bunker?.let { b ->
                        Text(b, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall, maxLines = 3)
                        OutlinedButton(onClick = { copy(ctx, b) }) { Text(stringResource(R.string.copy)) }
                        val left = ((bunkerExpires - now) / 1000).coerceAtLeast(0).toInt()
                        Footer(stringResource(R.string.bunker_expires, left / 60, left % 60))
                    }
                    Footer(stringResource(R.string.paste_into_bunker))
                }
            }
            item { SectionTitle(stringResource(R.string.allowed_apps)) }
            val groups = SignerClientGroup.of(state.signerClients)
            if (groups.isEmpty()) item { Footer(stringResource(R.string.no_connections), Modifier.padding(horizontal = 20.dp, vertical = 8.dp)) }
            items(groups, key = { it.key }) { g ->
                ListItem(
                    modifier = Modifier.clickable { open(KeysPage.Client(g.key)) },
                    headlineContent = { Text(clientTitle(g.first)) },
                    supportingContent = {
                        Column {
                            if (g.first.origin.isEmpty()) Text(shortKey(Core.npub(g.first.client)), fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                            if (keys.size > 1) Text(state.keyLabel(g.first.owner), style = MaterialTheme.typography.bodySmall)
                            Text(usage(g), style = MaterialTheme.typography.bodySmall)
                        }
                    },
                    trailingContent = { PolicyBadge(g.first.policy) },
                )
            }
            error?.let { item { ErrorText(stringResource(R.string.couldnt_change_connections), it, Modifier.padding(horizontal = 20.dp)) } }
        }
    }
}

@Composable
private fun PolicyBadge(policy: String) {
    val auto = policy == POLICY_AUTO
    Text(
        stringResource(if (auto) R.string.sign_automatically else R.string.ask_every_time),
        Modifier.background(
            if (auto) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(4.dp)
        ).padding(horizontal = 6.dp, vertical = 2.dp),
        style = MaterialTheme.typography.labelSmall,
    )
}

@Composable
private fun clientTitle(c: SignerClient): String =
    c.origin.removePrefix("https://").ifEmpty { stringResource(R.string.app_on_this_device) }

@Composable
private fun usage(g: SignerClientGroup): String {
    if (g.lastUsed <= 0) return stringResource(R.string.not_used_yet)
    val when_ = DateUtils.getRelativeTimeSpanString(g.lastUsed * 1000, System.currentTimeMillis(), DateUtils.SECOND_IN_MILLIS).toString()
    return pluralStringResource(R.plurals.last_used, g.count.toInt(), when_, g.count.toInt())
}

/** 許したアプリの詳細：決まり（自動で署名・毎回確認）、許す種類、外す。 */
@Composable
private fun ClientDetailScreen(state: AppState, g: SignerClientGroup, onBack: () -> Unit) {
    val scope = rememberCoroutineScope()
    var newKind by remember { mutableStateOf("") }
    var confirmRevoke by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    fun run(op: suspend () -> Result<Unit>) { scope.launch { error = op().exceptionOrNull()?.let { it.message ?: it.toString() } } }
    val perms = g.first.perms

    KeysScaffold(clientTitle(g.first), onBack) { pad ->
        Column(
            Modifier.padding(pad).verticalScroll(rememberScrollState()).padding(horizontal = 20.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            if (g.first.origin.isNotEmpty()) Labeled(stringResource(R.string.website), g.first.origin)
            else {
                Text(stringResource(R.string.app_on_this_device))
                Footer(stringResource(R.string.name_not_verified))
            }
            g.clients.forEach { Labeled(stringResource(R.string.client_key), shortKey(Core.npub(it.client))) }
            Labeled(stringResource(R.string.account), state.keyLabel(g.first.owner))
            Footer(usage(g))

            Text(stringResource(R.string.policy), style = MaterialTheme.typography.titleSmall)
            PolicyPicker(g.first.policy) { p -> if (p != g.first.policy) run { state.setClientPolicy(g.first, p) } }

            Text(stringResource(R.string.allowed), style = MaterialTheme.typography.titleSmall)
            if (perms.isEmpty()) Footer(stringResource(R.string.nothing_only_pubkey))
            perms.forEach { p ->
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Text(permLabel(p), Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
                    TextButton(onClick = { run { state.setClientPerms(g.first, perms - p) } }) {
                        Text(stringResource(R.string.remove), color = MaterialTheme.colorScheme.error)
                    }
                }
            }
            if ("sign_event" !in perms) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = newKind,
                        onValueChange = { newKind = it.filter(Char::isDigit) },
                        modifier = Modifier.weight(1f),
                        label = { Text(stringResource(R.string.kind_number)) },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        singleLine = true,
                    )
                    OutlinedButton(onClick = {
                        val k = newKind.toIntOrNull() ?: return@OutlinedButton
                        newKind = ""
                        run { state.setClientPerms(g.first, SignerPerm.addKind(perms, k)) }
                    }, enabled = newKind.toIntOrNull() != null) { Text(stringResource(R.string.add)) }
                }
            }
            error?.let { ErrorText(stringResource(R.string.couldnt_change_connections), it) }
            HorizontalDivider()
            TextButton(onClick = { confirmRevoke = true }) { Text(stringResource(R.string.disconnect), color = MaterialTheme.colorScheme.error) }
        }
    }
    if (confirmRevoke) {
        AlertDialog(
            onDismissRequest = { confirmRevoke = false },
            title = { Text(stringResource(R.string.disconnect_q)) },
            text = { Text(stringResource(R.string.disconnect_message)) },
            confirmButton = {
                TextButton(onClick = {
                    confirmRevoke = false
                    run { state.revokeClients(g.clients) }
                }) { Text(stringResource(R.string.disconnect), color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = { TextButton(onClick = { confirmRevoke = false }) { Text(stringResource(R.string.cancel)) } },
        )
    }
}

@Composable
private fun PolicyPicker(policy: String, onChange: (String) -> Unit) {
    Column {
        listOf(POLICY_AUTO to R.string.sign_automatically, POLICY_ASK to R.string.ask_every_time).forEach { (p, title) ->
            Row(
                Modifier.fillMaxWidth().selectable(policy == p, role = Role.RadioButton) { onChange(p) },
                verticalAlignment = Alignment.CenterVertically,
            ) {
                RadioButton(selected = policy == p, onClick = null, modifier = Modifier.padding(12.dp))
                Text(stringResource(title))
            }
        }
    }
}

/** "sign_event:1" → 「署名：投稿（kind 1）」のように。 */
@Composable
private fun permLabel(p: String): String {
    val perm = SignerPerm.of(p)
    return when (perm.method) {
        "sign_event" -> perm.kind?.let { stringResource(R.string.perm_sign_kind, kindName(it), it) } ?: stringResource(R.string.perm_sign_any)
        "nip04_encrypt", "nip44_encrypt" -> stringResource(R.string.perm_encrypt) + " (" + perm.method.take(5) + ")"
        "nip04_decrypt", "nip44_decrypt" -> stringResource(R.string.perm_decrypt) + " (" + perm.method.take(5) + ")"
        else -> p
    }
}

@Composable
private fun kindName(k: Int): String = stringResource(
    when (EventKindName.of(k)) {
        EventKindName.Profile -> R.string.kind_profile
        EventKindName.Note -> R.string.kind_note
        EventKindName.FollowList -> R.string.kind_follow_list
        EventKindName.DirectMessage -> R.string.kind_dm
        EventKindName.Reaction -> R.string.kind_reaction
        EventKindName.Nmesh -> R.string.kind_nmesh
        EventKindName.RelayLogin -> R.string.kind_relay_login
        EventKindName.HttpAuth -> R.string.kind_http_auth
        EventKindName.Other -> R.string.kind_other
    }
)

// ---- 承認（どの画面の上にも出す） ----

/** 承認の画面。connect は決まりを選んで「許可」、毎回確認の頼む側の依頼は「署名する」。閉じても待ちは残る（120 秒で切れる）。 */
@Composable
fun SignerApprovalDialog(state: AppState) {
    val pending by Signer.pending.collectAsStateWithLifecycle()
    val req = pending.firstOrNull() ?: return
    val scope = rememberCoroutineScope()
    var policy by remember(req.id) { mutableStateOf(POLICY_AUTO) }
    var error by remember(req.id) { mutableStateOf<String?>(null) }
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(req.id) {
        while (true) {
            now = System.currentTimeMillis()
            if (now >= req.expires) Signer.dropExpired(now)
            delay(1_000)
        }
    }
    LaunchedEffect(Unit) { state.loadKeys() }
    val ownerReady = req.owner.isEmpty() && state.ownerKeys.isNotEmpty() || state.ownerKeys.any { it.pubkey == req.owner }

    AlertDialog(
        onDismissRequest = {},
        title = { Text(stringResource(if (req.isConnect) R.string.connection_request else R.string.signing_request)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(stringResource(R.string.who_is_asking), style = MaterialTheme.typography.titleSmall)
                if (req.origin.isNotEmpty()) Labeled(stringResource(R.string.website), req.origin)
                else Text(stringResource(R.string.app_on_this_device))
                Labeled(stringResource(R.string.client_key), shortKey(Core.npub(req.client)))
                if (req.owner.isNotEmpty()) Labeled(stringResource(R.string.account), state.keyLabel(req.owner))
                Text(stringResource(R.string.what), style = MaterialTheme.typography.titleSmall)
                Labeled(stringResource(R.string.method), req.method)
                req.eventKind?.let { Labeled(stringResource(R.string.kind), "$it · ${kindName(it)}") }
                RequestSummary(req, policy)
                if (req.isConnect) {
                    Text(stringResource(R.string.after_connecting), style = MaterialTheme.typography.titleSmall)
                    PolicyPicker(policy) { policy = it }
                }
                error?.let { ErrorText(stringResource(R.string.couldnt_sign), it) }
                val left = ((req.expires - now) / 1000).coerceAtLeast(0).toInt()
                Footer(pluralStringResource(R.plurals.request_expires, left, left))
            }
        },
        confirmButton = {
            TextButton(onClick = {
                scope.launch { error = state.answerSigner(req, approve = true, policy = policy).exceptionOrNull()?.let { it.message ?: it.toString() } }
            }, enabled = ownerReady) { Text(stringResource(if (req.isConnect) R.string.allow else R.string.approve)) }
        },
        dismissButton = {
            TextButton(onClick = { scope.launch { state.answerSigner(req, approve = false, policy = policy) } }) {
                Text(stringResource(R.string.deny), color = MaterialTheme.colorScheme.error)
            }
        },
    )
}

@Composable
private fun RequestSummary(req: SignerRequest, policy: String) {
    val small = MaterialTheme.typography.bodySmall
    when (req.method) {
        "connect" -> {
            if (req.perms.isEmpty()) Text(stringResource(R.string.no_sign_perms), style = small)
            req.perms.forEach { Text(permLabel(it), style = small) }
            if (policy == POLICY_AUTO) Footer(stringResource(R.string.signed_without_asking))
        }
        "sign_event" -> req.event?.let { ev ->
            when (ev.kind) {
                22242 -> {
                    Text(stringResource(R.string.log_in_relay), style = MaterialTheme.typography.titleSmall)
                    ev.tag("relay")?.let { Labeled(stringResource(R.string.relay), it) }
                }
                27235 -> {
                    Text(stringResource(R.string.log_in_web), style = MaterialTheme.typography.titleSmall)
                    ev.tag("u")?.let { Labeled("URL", it) }
                    ev.tag("method")?.let { Labeled(stringResource(R.string.http_method), it) }
                }
                else -> {
                    if (ev.content.isNotEmpty()) Text(ev.content.take(200) + if (ev.content.length > 200) "…" else "", style = small)
                    if (ev.tags.isNotEmpty()) {
                        Text(ev.tags.take(6).joinToString("\n") { it.joinToString(" ") }, fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }
        "nip04_encrypt", "nip44_encrypt" -> {
            Labeled(stringResource(R.string.to), shortKey(Core.npub(req.peer)))
            if (req.preview.isNotEmpty()) Text(req.preview, style = small)
        }
        "nip04_decrypt", "nip44_decrypt" -> {
            Labeled(stringResource(R.string.from), shortKey(Core.npub(req.peer)))
            Text(stringResource(R.string.decrypted_to_client), style = small, color = MaterialTheme.colorScheme.error)
        }
    }
}
