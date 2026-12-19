package app.nmesh.android

import android.content.Intent
import androidx.activity.compose.BackHandler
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
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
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
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch

// 管理の画面（この端末が管理者のときだけ、iOS の AdminViews と同じ。DESIGN §20・§22〜§25・§27）。
// 名簿を変える操作は core（mobile の Admin…）がして、動いている core に読み直させる（AppState.adminChange）。

/** 管理の中の画面。key は作り直しのあとに戻すため（rememberSaveable）。 */
private sealed interface AdminPage {
    val key: String

    data object List : AdminPage { override val key = "list" }
    data object Add : AdminPage { override val key = "add" }
    data class Member(val name: String) : AdminPage { override val key get() = "member:$name" }
    /** 経路を直す（via）か、足す（null）。 */
    data class Route(val via: String?) : AdminPage { override val key get() = "route:" + (via ?: "") }

    companion object {
        fun of(key: String): AdminPage = when {
            key == "add" -> Add
            key.startsWith("member:") -> Member(key.removePrefix("member:"))
            key == "route:" -> Route(null)
            key.startsWith("route:") -> Route(key.removePrefix("route:"))
            else -> List
        }
    }
}

/** ホームのカード：管理を開く。 */
@Composable
fun AdminCard(onOpen: () -> Unit) {
    Card(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp).clickable(onClick = onOpen)) {
        Text(stringResource(R.string.admin), Modifier.padding(16.dp), fontWeight = FontWeight.SemiBold)
    }
}

@Composable
fun AdminScreen(state: AppState) {
    var pageKey by rememberSaveable { mutableStateOf(AdminPage.List.key) }
    val page = AdminPage.of(pageKey)
    fun go(p: AdminPage) { pageKey = p.key }
    LaunchedEffect(Unit) { state.loadAdmin() }
    val back = { if (page == AdminPage.List) state.page = Page.Home else go(AdminPage.List) }
    BackHandler(onBack = back)
    val r = state.adminRoster
    when (val p = page) {
        AdminPage.List -> AdminListScreen(state, r, back, open = ::go)
        AdminPage.Add -> AddDeviceScreen(state, r, back)
        is AdminPage.Member -> {
            val m = r?.members?.firstOrNull { it.name == p.name }
            if (r != null && m != null) MemberScreen(state, r, m, back)
            else if (r != null) LaunchedEffect(p) { go(AdminPage.List) } // 外された
        }
        // 名簿を読んでから（直す経路の値を入れるため）
        is AdminPage.Route -> if (r != null) RouteScreen(state, r, r.routes.firstOrNull { it.via == p.via }, back)
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AdminScaffold(title: String, onBack: () -> Unit, content: @Composable (PaddingValues) -> Unit) {
    Scaffold(topBar = { TopAppBar(title = { Text(title) }, navigationIcon = { BackButton(onBack) }) }, content = content)
}

@Composable
private fun AdminListScreen(state: AppState, r: AdminRoster?, onBack: () -> Unit, open: (AdminPage) -> Unit) {
    val scope = rememberCoroutineScope()
    var removing by remember { mutableStateOf<RosterMember?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    val me = state.info?.me?.pubkey
    AdminScaffold(stringResource(R.string.admin), onBack) { pad ->
        LazyColumn(Modifier.padding(pad), contentPadding = PaddingValues(bottom = 24.dp)) {
            state.adminError?.let { item { ErrorText(it, null, Modifier.padding(horizontal = 20.dp)) } }
            if (r == null) return@LazyColumn
            item {
                Column(Modifier.padding(horizontal = 20.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Labeled(stringResource(R.string.network), r.name.ifEmpty { r.network })
                    if (r.domain.isNotEmpty()) Labeled(stringResource(R.string.domain), r.domain)
                }
                Button(onClick = { open(AdminPage.Add) }, Modifier.padding(horizontal = 20.dp, vertical = 8.dp)) {
                    Text(stringResource(R.string.add_device))
                }
            }
            item { SectionTitle(stringResource(R.string.routes)) }
            items(r.routes, key = { "route-" + it.via }) { rt ->
                ListItem(
                    modifier = Modifier.clickable { open(AdminPage.Route(rt.via)) },
                    headlineContent = { Text("${rt.via} → ${rt.cidrs.joinToString(", ")}") },
                    supportingContent = {
                        Column {
                            if (rt.dns.isNotEmpty()) Text(stringResource(R.string.route_names, rt.dns.joinToString(", ") { "*.$it" }))
                            if (rt.users.isNotEmpty()) Text(stringResource(R.string.route_used_by, rt.users.joinToString(", ")))
                        }
                    },
                )
            }
            item {
                TextButton(onClick = { open(AdminPage.Route(null)) }, Modifier.padding(horizontal = 8.dp)) { Text(stringResource(R.string.add_route)) }
                Text(stringResource(R.string.routes_footer), Modifier.padding(horizontal = 20.dp),
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            if (r.hasCA && state.ca != null) item {
                SectionTitle(stringResource(R.string.network_certificate))
                Column(Modifier.padding(horizontal = 20.dp, vertical = 4.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Labeled(stringResource(R.string.name), state.ca!!.name)
                    Text(stringResource(R.string.fingerprint), style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Text(state.ca!!.fingerprintShort, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                    val holder = r.caHolderName
                    if (holder != null && r.caHolder.ifEmpty { r.admins.singleOrNull() } != me) {
                        Text(stringResource(R.string.ca_key_holder, holder), style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
            item { SectionTitle(stringResource(R.string.admin_devices)) }
            items(r.admins, key = { "admin-$it" }) { hex ->
                val m = r.members.firstOrNull { it.pubkey == hex }
                ListItem(
                    modifier = if (m != null) Modifier.clickable { open(AdminPage.Member(m.name)) } else Modifier,
                    headlineContent = { Text(m?.name ?: shortKey(Core.npub(hex))) },
                    supportingContent = { if (hex == me) Text(stringResource(R.string.this_device)) },
                    trailingContent = { Text(shortKey(Core.npub(hex)), fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall) },
                )
            }
            val members = r.members.filter { !r.isAdmin(it) }
            item { SectionTitle(stringResource(R.string.members_count, r.members.size)) }
            items(members, key = { "member-" + it.pubkey }) { m ->
                ListItem(
                    modifier = Modifier.clickable { open(AdminPage.Member(m.name)) },
                    headlineContent = { Text(m.name) },
                    supportingContent = {
                        Column {
                            Text(m.ip, fontFamily = FontFamily.Monospace)
                            if (m.reach.isNotEmpty()) Text(stringResource(R.string.can_reach, m.reach.joinToString(", ")))
                            if (m.relay) Text(stringResource(R.string.relays_for_others))
                            if (m.exit) Text(stringResource(R.string.exit_node))
                        }
                    },
                    trailingContent = {
                        TextButton(onClick = { removing = m }) { Text(stringResource(R.string.remove), color = MaterialTheme.colorScheme.error) }
                    },
                )
            }
            error?.let { item { ErrorText(stringResource(R.string.couldnt_remove), it, Modifier.padding(horizontal = 20.dp)) } }
        }
    }
    removing?.let { m ->
        AlertDialog(
            onDismissRequest = { removing = null },
            title = { Text(stringResource(R.string.remove_q, m.name)) },
            text = { Text(stringResource(R.string.remove_message)) },
            confirmButton = {
                TextButton(onClick = {
                    removing = null
                    scope.launch { error = state.adminChange { c, id -> Core.adminRemove(c, id, m.name) }.exceptionOrNull()?.let { it.message ?: it.toString() } }
                }) { Text(stringResource(R.string.remove), color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = { TextButton(onClick = { removing = null }) { Text(stringResource(R.string.cancel)) } },
        )
    }
}

/** 端末を追加：相手の端末 ID → 名前 → 届いてよい端末 → 招待（コピー・共有）。 */
@Composable
private fun AddDeviceScreen(state: AppState, r: AdminRoster?, onBack: () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var deviceID by remember { mutableStateOf("") }
    var name by remember { mutableStateOf("") }
    var reach by remember { mutableStateOf(ReachSelection.of(emptyList())) }
    var asAdmin by remember { mutableStateOf(false) }
    var invite by remember { mutableStateOf<Pair<String, String>?>(null) } // リンクと、名前・IP の行
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    val candidates = r?.members.orEmpty().map { it.name }

    AdminScaffold(stringResource(R.string.add_device), onBack) { pad ->
        Column(
            Modifier.padding(pad).verticalScroll(rememberScrollState()).padding(horizontal = 20.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            val done = invite
            if (done != null) {
                Text(stringResource(R.string.invite_step), style = MaterialTheme.typography.titleSmall)
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        SelectionContainer { Text(done.first, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall, maxLines = 4) }
                        Text(done.second, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                            OutlinedButton(onClick = { copy(ctx, done.first) }) { Text(stringResource(R.string.copy)) }
                            Button(onClick = {
                                val send = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, done.first)
                                ctx.startActivity(Intent.createChooser(send, null))
                            }) { Text(stringResource(R.string.share_invite)) }
                        }
                    }
                }
                Text(stringResource(R.string.invite_private), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                TextButton(onClick = {
                    invite = null; deviceID = ""; name = ""; reach = ReachSelection.of(emptyList()); asAdmin = false
                }) { Text(stringResource(R.string.add_another)) }
                return@Column
            }
            Text(stringResource(R.string.other_device_id), style = MaterialTheme.typography.titleSmall)
            OutlinedTextField(deviceID, { deviceID = it.trim() }, Modifier.fillMaxWidth(), placeholder = { Text("npub1…") },
                textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace), maxLines = 3)
            OutlinedButton(onClick = { paste(ctx).takeIf { it.isNotEmpty() }?.let { deviceID = it } }) { Text(stringResource(R.string.paste)) }
            Text(stringResource(R.string.name_step), style = MaterialTheme.typography.titleSmall)
            OutlinedTextField(name, { name = it.trim() }, Modifier.fillMaxWidth(), placeholder = { Text("phone") }, singleLine = true,
                supportingText = { if (r != null && name.isNotEmpty()) Text("→ " + r.fqdn(name)) })
            ReachPicker(reach, candidates) { reach = it }
            SwitchRow(stringResource(R.string.invite_as_admin), asAdmin, footer = stringResource(R.string.admin_footer)) { asAdmin = it }
            Button(
                onClick = {
                    busy = true
                    scope.launch {
                        state.adminChange { c, id -> Core.adminAdd(c, id, deviceID, name, reach.coreValue(candidates), asAdmin) }
                            .onSuccess { (roster, inv) ->
                                val m = roster.members.lastOrNull { it.name.equals(name, ignoreCase = true) }
                                invite = Core.inviteLink(inv) to (m?.let { "${roster.fqdn(it.name)} · ${it.ip}" } ?: "")
                                error = null
                            }
                            .onFailure { error = it.message ?: it.toString() }
                        busy = false
                    }
                },
                enabled = !busy && deviceID.isNotEmpty() && name.isNotEmpty() && reach.isValid,
                modifier = Modifier.fillMaxWidth(),
            ) { Text(stringResource(R.string.add)) }
            error?.let { ErrorText(stringResource(R.string.couldnt_add), it) }
        }
    }
}

/** メンバー：届いてよい端末、中継、出口、管理者。 */
@Composable
private fun MemberScreen(state: AppState, r: AdminRoster, m: RosterMember, onBack: () -> Unit) {
    val scope = rememberCoroutineScope()
    val isAdmin = r.isAdmin(m)
    val lastAdmin = isAdmin && r.admins.size <= 1
    val candidates = r.members.map { it.name }.filter { !it.equals(m.name, ignoreCase = true) }
    var reach by remember(m) { mutableStateOf(ReachSelection.of(m.reach)) }
    var relay by remember(m) { mutableStateOf(m.relay) }
    var exit by remember(m) { mutableStateOf(m.exit) }
    var admin by remember(m) { mutableStateOf(isAdmin) }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    val changed = reach != ReachSelection.of(m.reach) || relay != m.relay || exit != m.exit || admin != isAdmin

    AdminScaffold(m.name, onBack) { pad ->
        Column(
            Modifier.padding(pad).verticalScroll(rememberScrollState()).padding(horizontal = 20.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Labeled(stringResource(R.string.name), r.fqdn(m.name))
            Labeled("IP", m.ip)
            ReachPicker(reach, candidates) { reach = it }
            SwitchRow(stringResource(R.string.relay_for_others), relay, footer = stringResource(R.string.relay_footer)) { relay = it }
            // この端末（Android）は出口にならない。ほかの端末が出口になれるかは core が決める
            if (m.pubkey != state.info?.me?.pubkey) {
                SwitchRow(stringResource(R.string.make_exit_node), exit, footer = stringResource(R.string.make_exit_footer)) { exit = it }
            }
            SwitchRow(stringResource(R.string.make_admin), admin, enabled = !lastAdmin,
                footer = stringResource(if (lastAdmin) R.string.last_admin else R.string.admin_footer)) { admin = it }
            Button(
                onClick = {
                    busy = true
                    scope.launch {
                        state.adminChange { c, id ->
                            if (reach != ReachSelection.of(m.reach)) Core.adminReach(c, id, m.name, reach.coreValue(candidates))
                            if (relay != m.relay) Core.adminRelay(c, id, m.name, relay)
                            if (exit != m.exit) Core.adminExit(c, id, m.name, exit)
                            if (admin != isAdmin) Core.adminSetAdmin(c, id, m.name, admin)
                        }.onSuccess { error = null; onBack() }.onFailure { error = it.message ?: it.toString() }
                        busy = false
                    }
                },
                enabled = !busy && changed && reach.isValid,
                modifier = Modifier.fillMaxWidth(),
            ) { Text(stringResource(R.string.save)) }
            error?.let { ErrorText(stringResource(R.string.couldnt_change), it) }
        }
    }
}

/** 経路を足す・直す（§22）：通す端末、範囲、名前の末尾、使ってよい端末。 */
@Composable
private fun RouteScreen(state: AppState, r: AdminRoster, route: RosterRoute?, onBack: () -> Unit) {
    val scope = rememberCoroutineScope()
    var form by remember { mutableStateOf(route?.let { RouteForm.of(it) } ?: RouteForm("", "", "", emptyList())) }
    var limit by remember { mutableStateOf(form.users.isNotEmpty()) }
    var picking by remember { mutableStateOf(false) }
    var confirmRemove by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    val members = r.members.map { it.name }

    AdminScaffold(route?.via ?: stringResource(R.string.add_route), onBack) { pad ->
        Column(
            Modifier.padding(pad).verticalScroll(rememberScrollState()).padding(horizontal = 20.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(stringResource(R.string.route_through), style = MaterialTheme.typography.titleSmall)
            if (route == null) {
                Column {
                    OutlinedButton(onClick = { picking = true }) { Text(form.via.ifEmpty { stringResource(R.string.choose) }) }
                    DropdownMenu(expanded = picking, onDismissRequest = { picking = false }) {
                        members.forEach { n -> DropdownMenuItem(text = { Text(n) }, onClick = { form = form.copy(via = n); picking = false }) }
                    }
                }
            } else {
                Text(form.via)
            }
            Text(stringResource(R.string.route_through_footer), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            OutlinedTextField(form.cidrs, { form = form.copy(cidrs = it) }, Modifier.fillMaxWidth(), singleLine = true,
                label = { Text(stringResource(R.string.address_ranges)) }, placeholder = { Text("100.64.0.0/10, 192.168.1.0/24") })
            OutlinedTextField(form.dns, { form = form.copy(dns = it) }, Modifier.fillMaxWidth(), singleLine = true,
                label = { Text(stringResource(R.string.names_optional)) }, placeholder = { Text("ts.net") })
            Text(stringResource(R.string.who_can_use), style = MaterialTheme.typography.titleSmall)
            SwitchRow(stringResource(R.string.only_chosen), limit) { limit = it }
            if (limit) {
                members.filter { !it.equals(form.via, ignoreCase = true) }.forEach { n ->
                    CheckRow(n, n in form.users) { on -> form = form.copy(users = if (on) form.users + n else form.users - n) }
                }
            }
            Button(
                onClick = {
                    busy = true
                    val f = if (limit) form else form.copy(users = emptyList())
                    scope.launch {
                        state.adminChange { c, id -> Core.adminRouteAdd(c, id, f) }
                            .onSuccess { error = null; onBack() }.onFailure { error = it.message ?: it.toString() }
                        busy = false
                    }
                },
                enabled = !busy && form.isValid && !(limit && form.users.isEmpty()),
                modifier = Modifier.fillMaxWidth(),
            ) { Text(stringResource(R.string.save)) }
            if (route != null) {
                TextButton(onClick = { confirmRemove = true }) { Text(stringResource(R.string.remove_route), color = MaterialTheme.colorScheme.error) }
            }
            error?.let { ErrorText(stringResource(R.string.couldnt_save_route), it) }
        }
    }
    if (confirmRemove) {
        AlertDialog(
            onDismissRequest = { confirmRemove = false },
            title = { Text(stringResource(R.string.remove_route_q)) },
            confirmButton = {
                TextButton(onClick = {
                    confirmRemove = false
                    scope.launch {
                        state.adminChange { c, id -> Core.adminRouteRemove(c, id, form.via) }
                            .onSuccess { onBack() }.onFailure { error = it.message ?: it.toString() }
                    }
                }) { Text(stringResource(R.string.remove), color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = { TextButton(onClick = { confirmRemove = false }) { Text(stringResource(R.string.cancel)) } },
        )
    }
}

/** 届いてよい端末（§20）：すべて、または選んだ端末だけ。 */
@Composable
private fun ReachPicker(sel: ReachSelection, candidates: List<String>, onChange: (ReachSelection) -> Unit) {
    Column {
        Text(stringResource(R.string.devices_it_can_reach), style = MaterialTheme.typography.titleSmall)
        SwitchRow(stringResource(R.string.all_devices), sel.all) { onChange(sel.copy(all = it)) }
        if (!sel.all) candidates.forEach { n -> CheckRow(n, sel.contains(n)) { onChange(sel.toggle(n)) } }
    }
}

@Composable
private fun SwitchRow(title: String, on: Boolean, enabled: Boolean = true, footer: String? = null, onChange: (Boolean) -> Unit) {
    Column {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Text(title, Modifier.weight(1f))
            Switch(checked = on, onCheckedChange = onChange, enabled = enabled)
        }
        footer?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
        HorizontalDivider(Modifier.padding(top = 8.dp))
    }
}

@Composable
private fun CheckRow(title: String, on: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth().clickable { onChange(!on) }, verticalAlignment = Alignment.CenterVertically) {
        Checkbox(checked = on, onCheckedChange = onChange)
        Text(title)
    }
}
