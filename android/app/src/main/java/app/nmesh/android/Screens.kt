package app.nmesh.android

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/** 入っていなければ参加の画面、入っていればホーム（VPN のスイッチと端末の一覧）。 */
@Composable
fun AppScreen(state: AppState, onConnect: () -> Unit, onDisconnect: () -> Unit) {
    val phase by MeshVpnService.phase.collectAsStateWithLifecycle()
    LaunchedEffect(phase) {
        // 出ている間は2秒ごとに読み直す（状態は core が持つ）
        while (true) {
            state.refresh()
            delay(2_000)
        }
    }
    if (!state.loaded) {
        Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) { CircularProgressIndicator() }
        return
    }
    val pending = state.pendingInvite
    if (state.page == Page.Keys && pending == null) {
        KeysScreen(state) // ネットワークに入っていなくても使える
    } else if (state.current == null || pending != null) {
        JoinScreen(state, canCancel = state.current != null, onJoined = onConnect)
    } else when (state.page) {
        Page.CAGuide -> CAGuideScreen(state)
        Page.Admin -> AdminScreen(state)
        Page.Home, Page.Keys -> HomeScreen(state, phase, onConnect, onDisconnect)
    }
    SignerApprovalDialog(state)
}

// ---- 参加 ----

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun JoinScreen(state: AppState, canCancel: Boolean, onJoined: () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var text by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    var confirm by remember { mutableStateOf<Pair<String, InviteSummary>?>(null) }
    LaunchedEffect(Unit) { state.prepareJoinID() }

    fun open(s: String) {
        val t = s.trim()
        if (t.isEmpty()) return
        scope.launch {
            state.parseInvite(t)
                .onSuccess { error = null; confirm = t to it }
                .onFailure { error = it.message ?: it.toString() }
        }
    }
    LaunchedEffect(state.pendingInvite) {
        state.pendingInvite?.let { text = it; open(it) }
    }

    Scaffold(topBar = { TopAppBar(title = { Text(stringResource(R.string.join_with_invite)) }) }) { pad ->
        Column(
            Modifier.padding(pad).padding(horizontal = 20.dp).fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            if (!canCancel) {
                Text(stringResource(R.string.welcome), style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
                Text(stringResource(R.string.tagline), color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Text(stringResource(R.string.show_to_admin), style = MaterialTheme.typography.titleSmall)
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(stringResource(R.string.this_device_id), style = MaterialTheme.typography.labelMedium)
                    SelectionContainer {
                        Text(state.joinID.ifEmpty { "…" }, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                    }
                    OutlinedButton(onClick = { copy(ctx, state.joinID) }, enabled = state.joinID.isNotEmpty()) {
                        Text(stringResource(R.string.copy))
                    }
                    state.bootError?.let { ErrorText(stringResource(R.string.couldnt_create_id), it) }
                }
            }
            Text(stringResource(R.string.enter_invite), style = MaterialTheme.typography.titleSmall)
            OutlinedTextField(
                value = text,
                onValueChange = { text = it; error = null },
                modifier = Modifier.fillMaxWidth(),
                placeholder = { Text(stringResource(R.string.invite_hint)) },
                textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                maxLines = 4,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                OutlinedButton(onClick = {
                    val s = paste(ctx)
                    if (s.isNotEmpty()) { text = s; open(s) }
                }) { Text(stringResource(R.string.paste)) }
                Button(onClick = { open(text) }, enabled = text.isNotBlank()) { Text(stringResource(R.string.join)) }
                if (canCancel) {
                    TextButton(onClick = { state.pendingInvite = null }) { Text(stringResource(R.string.cancel)) }
                }
            }
            error?.let { ErrorText(stringResource(R.string.not_valid_invite), it) }
            if (!canCancel) {
                HorizontalDivider()
                TextButton(onClick = { state.page = Page.Keys }) {
                    Text(stringResource(R.string.nostr_keys) + " · " + stringResource(R.string.nip46_signer))
                }
            }
        }
    }

    confirm?.let { (invite, s) ->
        JoinConfirmDialog(s, onDismiss = { confirm = null }) {
            scope.launch {
                state.join(invite)
                    .onSuccess {
                        confirm = null
                        state.pendingInvite = null
                        onJoined()
                    }
                    .onFailure { e -> confirm = null; error = e.message ?: e.toString() }
            }
        }
    }
}

@Composable
private fun JoinConfirmDialog(s: InviteSummary, onDismiss: () -> Unit, onJoin: () -> Unit) {
    val blocked = when {
        !s.forThisDevice -> stringResource(R.string.for_different_device)
        s.conflict.isNotEmpty() -> stringResource(R.string.cant_add_network) + "\n" + s.conflict
        else -> null
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.join_with_invite)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Labeled(stringResource(R.string.network), s.name.ifEmpty { s.network })
                Labeled(stringResource(R.string.this_device_name), s.device.ifEmpty { "—" })
                Labeled(stringResource(R.string.owner), shortKey(s.ownerNpub))
                blocked?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            }
        },
        confirmButton = { TextButton(onClick = onJoin, enabled = blocked == null) { Text(stringResource(R.string.join)) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) } },
    )
}

// ---- ホーム ----

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HomeScreen(state: AppState, phase: MeshVpnService.Phase, onConnect: () -> Unit, onDisconnect: () -> Unit) {
    val net = state.current ?: return
    val st = state.currentStatus
    val rows = state.rows
    val scope = rememberCoroutineScope()
    val problem by MeshVpnService.problem.collectAsStateWithLifecycle()
    var confirmLeave by remember { mutableStateOf(false) }
    var leaveError by remember { mutableStateOf<String?>(null) }
    var exitError by remember { mutableStateOf<String?>(null) }

    Scaffold(topBar = { TopAppBar(title = { Text(st?.displayName ?: net.name.ifEmpty { net.id }) }) }) { pad ->
        LazyColumn(Modifier.padding(pad), contentPadding = PaddingValues(bottom = 24.dp)) {
            item {
                VpnCard(phase, rows, st?.exit, problem, onToggle = { on -> if (on) onConnect() else onDisconnect() })
            }
            if (st != null && (st.exits.isNotEmpty() || st.exit != null)) {
                item { ExitCard(st, live = phase == MeshVpnService.Phase.On) { name -> scope.launch { exitError = state.useExit(net.id, name).exceptionOrNull()?.let { it.message ?: it.toString() } } } }
                exitError?.let { item { ErrorText(stringResource(R.string.cant_use_exit), it, Modifier.padding(horizontal = 20.dp)) } }
            }
            state.notice?.let { item { Text(it, Modifier.padding(horizontal = 20.dp), color = MaterialTheme.colorScheme.error) } }
            val p = st?.conflict?.ifEmpty { st.error }.orEmpty()
            if (p.isNotEmpty()) item { Text(p, Modifier.padding(horizontal = 20.dp), color = MaterialTheme.colorScheme.error) }
            if (state.ca != null) item { CACard(state.caTrusted) { state.page = Page.CAGuide } }
            if (net.isAdmin) item { AdminCard { state.page = Page.Admin } }
            item { KeysCard { state.page = Page.Keys } }
            item {
                SectionTitle(stringResource(R.string.this_device))
                ListItem(
                    headlineContent = { Text(st?.myName?.ifEmpty { null } ?: net.myName.ifEmpty { "—" }) },
                    supportingContent = { Text(st?.myIP?.ifEmpty { null } ?: net.myIP.ifEmpty { "—" }, fontFamily = FontFamily.Monospace) },
                )
            }
            item { SectionTitle(stringResource(R.string.devices)) }
            if (rows.isEmpty()) {
                item { Text(stringResource(R.string.no_devices), Modifier.padding(horizontal = 20.dp, vertical = 8.dp)) }
            }
            items(rows, key = { it.pubkey }) { DeviceRow(it, live = phase == MeshVpnService.Phase.On) }
            item {
                HorizontalDivider(Modifier.padding(vertical = 16.dp))
                TextButton(onClick = { confirmLeave = true }, modifier = Modifier.padding(horizontal = 8.dp)) {
                    Text(stringResource(R.string.leave_network), color = MaterialTheme.colorScheme.error)
                }
                if (net.isAdmin) {
                    Text(stringResource(R.string.leave_admin_note), Modifier.padding(horizontal = 20.dp),
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                leaveError?.let { ErrorText(stringResource(R.string.couldnt_leave), it, Modifier.padding(horizontal = 20.dp)) }
            }
        }
    }

    if (confirmLeave) {
        AlertDialog(
            onDismissRequest = { confirmLeave = false },
            title = { Text(stringResource(R.string.leave_network_q)) },
            text = { Text(stringResource(R.string.leave_message)) },
            confirmButton = {
                TextButton(onClick = {
                    confirmLeave = false
                    scope.launch { state.leave(net.id).onSuccess { leaveError = null }.onFailure { leaveError = it.message } }
                }) { Text(stringResource(R.string.leave), color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = { TextButton(onClick = { confirmLeave = false }) { Text(stringResource(R.string.cancel)) } },
        )
    }
}

@Composable
private fun VpnCard(phase: MeshVpnService.Phase, rows: List<Peer>, exit: ExitChoice?, problem: String?, onToggle: (Boolean) -> Unit) {
    Card(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp)) {
        Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                val title = when (phase) {
                    MeshVpnService.Phase.On -> R.string.vpn_on
                    MeshVpnService.Phase.Connecting -> R.string.connecting
                    MeshVpnService.Phase.Off -> R.string.vpn_off
                }
                Text(stringResource(title), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                if (phase == MeshVpnService.Phase.On) {
                    Text(
                        pluralStringResource(R.plurals.connected_count, rows.size, rows.count { it.state.isUp }, rows.size),
                        style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    if (exit != null && exit.active) {
                        Text(
                            stringResource(if (exit.connected) R.string.exit_in_use else R.string.exit_in_use_not_connected, exit.name),
                            style = MaterialTheme.typography.bodyMedium,
                            color = if (exit.connected) MaterialTheme.colorScheme.onSurfaceVariant else Color(0xFFFF9500),
                        )
                    }
                }
                if (problem != null && phase == MeshVpnService.Phase.Off) {
                    ErrorText(stringResource(R.string.couldnt_start_vpn), problem)
                }
            }
            Switch(checked = phase != MeshVpnService.Phase.Off, onCheckedChange = onToggle)
        }
    }
}

/**
 * 出口（§25、iOS の ExitSection と同じ）：使える出口から1つ選ぶ（なし ＝ 使わない）。
 * 選ぶと、この端末のインターネットへの IPv4 は出口を通る（IPv6 は止める）。つながるまで外へは出ない。
 */
@Composable
private fun ExitCard(st: NetworkStatus, live: Boolean, onChoose: (String) -> Unit) {
    var picking by remember { mutableStateOf(false) }
    val chosen = st.exit
    Card(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp).clickable { picking = true }) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(stringResource(R.string.exit_node), Modifier.weight(1f), style = MaterialTheme.typography.titleMedium)
                Text(chosen?.name ?: stringResource(R.string.none), color = MaterialTheme.colorScheme.primary)
            }
            when {
                chosen != null && chosen.problem.isNotEmpty() -> ErrorText(stringResource(R.string.cant_use_exit), chosen.problem)
                chosen != null && live && !chosen.connected -> Text(stringResource(R.string.exit_not_connected, chosen.name),
                    style = MaterialTheme.typography.bodySmall, color = Color(0xFFFF9500))
                else -> Text(stringResource(R.string.exit_footer), style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
    if (picking) {
        val names = buildList {
            add("")
            addAll(st.exits)
            chosen?.name?.let { if (it !in st.exits) add(it) }
        }
        AlertDialog(
            onDismissRequest = { picking = false },
            title = { Text(stringResource(R.string.exit_node)) },
            text = {
                Column {
                    names.forEach { n ->
                        Row(
                            Modifier.fillMaxWidth().selectable(selected = (chosen?.name ?: "") == n, role = Role.RadioButton) {
                                picking = false
                                if ((chosen?.name ?: "") != n) onChoose(n)
                            }.padding(vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            RadioButton(selected = (chosen?.name ?: "") == n, onClick = null)
                            Text(n.ifEmpty { stringResource(R.string.none) }, Modifier.padding(start = 12.dp))
                        }
                    }
                }
            },
            confirmButton = { TextButton(onClick = { picking = false }) { Text(stringResource(R.string.cancel)) } },
        )
    }
}

@Composable
private fun DeviceRow(p: Peer, live: Boolean) {
    val state = if (live) p.state else PeerState.Offline
    ListItem(
        leadingContent = { Box(Modifier.size(10.dp).background(state.color(), CircleShape)) },
        headlineContent = { Text(p.name) },
        supportingContent = { Text(p.ip, fontFamily = FontFamily.Monospace) },
        trailingContent = { Text(state.label(p.via), style = MaterialTheme.typography.bodySmall) },
    )
}

@Composable
private fun PeerState.label(via: String): String = when (this) {
    PeerState.Connected -> stringResource(R.string.state_direct)
    PeerState.Relayed -> stringResource(R.string.state_relayed, via)
    PeerState.Unreachable -> stringResource(R.string.state_unreachable)
    PeerState.Connecting -> stringResource(R.string.state_connecting)
    PeerState.Offline -> stringResource(R.string.state_offline)
}

private fun PeerState.color(): Color = when (this) {
    PeerState.Connected, PeerState.Relayed -> Color(0xFF34C759)
    PeerState.Unreachable -> Color(0xFFFF9500)
    PeerState.Connecting -> Color(0xFFFFCC00)
    PeerState.Offline -> Color(0xFF8E8E93)
}

// ---- 部品 ----

@Composable
fun BackButton(onClick: () -> Unit) {
    IconButton(onClick = onClick) {
        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = stringResource(R.string.back))
    }
}

@Composable
fun SectionTitle(text: String) {
    Text(
        text, Modifier.padding(start = 20.dp, top = 16.dp, bottom = 4.dp),
        style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary,
    )
}

@Composable
fun Labeled(title: String, value: String) {
    Column {
        Text(title, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(value)
    }
}

@Composable
fun ErrorText(title: String, detail: String?, modifier: Modifier = Modifier) {
    Column(modifier.widthIn(max = 600.dp)) {
        Text(title, color = MaterialTheme.colorScheme.error)
        if (!detail.isNullOrEmpty()) {
            Spacer(Modifier.height(2.dp))
            Text(detail, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

/** npub1abcd…wxyz（画面に出す短い形）。 */
fun shortKey(s: String): String = if (s.length > 20) s.take(12) + "…" + s.takeLast(6) else s

fun copy(ctx: Context, s: String) {
    ctx.getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText("nmesh", s))
    Toast.makeText(ctx, ctx.getString(R.string.copied), Toast.LENGTH_SHORT).show()
}

fun paste(ctx: Context): String =
    ctx.getSystemService(ClipboardManager::class.java).primaryClip?.takeIf { it.itemCount > 0 }
        ?.getItemAt(0)?.coerceToText(ctx)?.toString()?.trim().orEmpty()
