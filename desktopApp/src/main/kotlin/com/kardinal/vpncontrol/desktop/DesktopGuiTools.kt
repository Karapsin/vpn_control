package com.kardinal.vpncontrol.desktop

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.kardinal.vpncontrol.AppUpdatePhase
import com.kardinal.vpncontrol.AppUpdateState
import com.kardinal.vpncontrol.control.ControlOperationRegistry
import com.kardinal.vpncontrol.model.AppMode
import com.kardinal.vpncontrol.model.ControlCode
import com.kardinal.vpncontrol.model.ControlOperation
import com.kardinal.vpncontrol.model.ControlOperationId
import com.kardinal.vpncontrol.model.ControlOperationId.*
import com.kardinal.vpncontrol.model.ControlOperationPhase
import com.kardinal.vpncontrol.model.ControlPlatform
import com.kardinal.vpncontrol.model.ControlValue
import com.kardinal.vpncontrol.shared.ui.LocalAppStrings
import com.kardinal.vpncontrol.shared.ui.UiText
import com.kardinal.vpncontrol.shared.ui.VpnControlColors
import kotlinx.coroutines.launch

internal enum class DesktopGuiTool(val tag: String, val label: UiText) {
    UPDATE_STATUS("settings-update-status", UiText.UPDATE_STATUS),
    OPERATIONS("settings-operations", UiText.OPERATIONS),
    CAPABILITIES("settings-capabilities", UiText.CAPABILITIES),
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun EditorFileButtons(prefix: String, allowQr: Boolean, enabled: Boolean, onPick: (Boolean) -> Unit) {
    val strings = LocalAppStrings.current
    val color = if (enabled) VpnControlColors.Accent else VpnControlColors.TextMuted
    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedButton({ onPick(false) }, Modifier.heightIn(min = 48.dp).testTag("$prefix-file"), enabled) {
            Text("${strings.get(UiText.IMPORT)} · ${strings.get(UiText.FILE)}", color = color)
        }
        if (allowQr) OutlinedButton({ onPick(true) }, Modifier.heightIn(min = 48.dp).testTag("$prefix-qr"), enabled) {
            Text("${strings.get(UiText.IMPORT)} · ${strings.get(UiText.QR)}", color = color)
        }
    }
}

@Composable
internal fun DesktopConnectedActions(mode: AppMode?, configured: AppMode, enabled: Boolean, restart: () -> Unit) {
    val strings = LocalAppStrings.current
    fun label(value: AppMode) = strings.get(if (value == AppMode.VPN) UiText.SETTINGS_VPN_MODE else UiText.SETTINGS_PROXY_ONLY)
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
        if (mode != null) {
            val active = strings.format(UiText.ACTIVE_MODE, label(mode))
            val arrow = if (LocalLayoutDirection.current == LayoutDirection.Rtl) " ← " else " → "
            Text(if (configured == mode) active else active + arrow + label(configured),
                modifier = Modifier.weight(1f).testTag("active-mode"), color = VpnControlColors.TextSecondary)
        }
        OutlinedButton(restart, Modifier.heightIn(min = 48.dp).testTag("main-restart"), enabled) {
            Text(strings.get(UiText.RESTART_NOW), color = if (enabled) VpnControlColors.Accent else VpnControlColors.TextMuted)
        }
    }
}

@Composable
internal fun DesktopGuiToolDialog(
    tool: DesktopGuiTool,
    frontend: DesktopFrontendClient,
    update: AppUpdateState,
    documents: DesktopGuiDocuments,
    onInstall: () -> Unit,
    onQuitController: (DesktopPresentationSnapshot) -> Unit,
    onClose: () -> Unit,
) {
    if (tool == DesktopGuiTool.UPDATE_STATUS) {
        DesktopUpdateStatusDialog(frontend, update, onInstall, onClose)
        return
    }
    val strings = LocalAppStrings.current
    var confirmation by remember { mutableStateOf<DesktopPresentationSnapshot?>(null) }
    val confirmed = confirmation
    if (confirmed != null) {
        AlertDialog(
            onDismissRequest = { confirmation = null },
            containerColor = VpnControlColors.Surface,
            title = { Text(strings.get(UiText.TUI_SHUTDOWN)) },
            confirmButton = {
                TextButton({ onClose(); onQuitController(confirmed) }, Modifier.heightIn(min = 48.dp).testTag("shutdown-confirm")) {
                    Text(strings.get(UiText.TUI_CONFIRM), color = VpnControlColors.Error)
                }
            },
            dismissButton = {
                TextButton({ confirmation = null }, Modifier.heightIn(min = 48.dp).testTag("shutdown-cancel")) {
                    Text(strings.get(UiText.CANCEL), color = VpnControlColors.Accent)
                }
            },
        )
        return
    }
    AlertDialog(
        onDismissRequest = onClose,
        containerColor = VpnControlColors.Surface,
        title = { Text(strings.get(tool.label)) },
        text = {
            if (tool == DesktopGuiTool.CAPABILITIES) CapabilityList(frontend)
            else OperationList(frontend, update, documents)
        },
        confirmButton = {
            TextButton(onClose, Modifier.heightIn(min = 48.dp).testTag("dialog-close")) {
                Text(strings.get(UiText.CLOSE), color = VpnControlColors.Accent)
            }
        },
        dismissButton = {
            if (tool == DesktopGuiTool.OPERATIONS) {
                TextButton({ confirmation = frontend.presentations.value }, Modifier.heightIn(min = 48.dp).testTag("operation-shutdown")) {
                    Text(strings.get(UiText.TUI_SHUTDOWN), color = VpnControlColors.Error)
                }
            }
        },
    )
}

private data class OperationFeedback(val code: ControlCode, val final: Boolean, val phase: ControlOperationPhase)

/** Never render request contents, operation result data or unrestricted owner messages. */
@Composable
private fun OperationList(frontend: DesktopFrontendClient, update: AppUpdateState, documents: DesktopGuiDocuments) {
    val strings = LocalAppStrings.current
    val scope = rememberCoroutineScope()
    val snapshot by frontend.session.snapshots.collectAsState()
    val failure by frontend.failure.collectAsState()
    val active = remember { mutableStateMapOf<Pair<String, ControlOperationId>, Boolean>() }
    val cancellationRequested = remember { mutableStateMapOf<String, Boolean>() }
    val feedback = remember { mutableStateMapOf<String, OperationFeedback>() }
    // These are the owner's live, bounded operations, including other clients' and scheduled work.
    val rows = snapshot.operations.asReversed().sortedBy { it.phase.terminal }

    fun act(row: ControlOperation, operation: ControlOperationId, save: Boolean = false) {
        val key = row.id to operation
        if (operation == OPERATIONS_CANCEL && row.id in cancellationRequested) return
        if (failure != null || active.put(key, true) == true) return
        feedback.remove(row.id)
        scope.launch {
            try {
                val result = frontend.read(operation, mapOf("id" to ControlValue.Text(row.id)))
                // A successful cancellation reply only acknowledges a request. The live phase decides completion.
                if (operation == OPERATIONS_CANCEL && result.ok && result.data["id"] == ControlValue.Text(row.id)) {
                    cancellationRequested[row.id] = true
                    return@launch
                }
                val code = when {
                    result.ok && result.operationId != row.id -> ControlCode.INCOMPATIBLE_PROTOCOL
                    !save || !result.ok || !result.final -> result.code
                    else -> {
                        val content = (result.data["content"] as? ControlValue.Text)?.value
                        if (content == null) ControlCode.INCOMPATIBLE_PROTOCOL
                        else documents.save(strings.get(UiText.EXPORT_DIAGNOSTICS),
                            DesktopDiagnosticsExporter.suggestedFileName(), content).code.also {
                            if (it == ControlCode.CANCELLED) return@launch
                        }
                    }
                }
                feedback[row.id] = OperationFeedback(code, result.final, row.phase)
            } finally {
                active.remove(key)
            }
        }
    }
    if (rows.isEmpty()) {
        Text(failure?.let(strings::controlFeedback) ?: strings.get(UiText.NO_RECENT_EVENTS))
        return
    }
    LazyColumn(Modifier.fillMaxWidth().heightIn(max = 548.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        failure?.let { item { Text(strings.controlFeedback(it), color = VpnControlColors.Error) } }
        items(rows, key = { it.id }) { row ->
            OperationCard(row, update, feedback[row.id]?.takeIf { it.phase == row.phase },
                enabled = { operation -> failure == null && (row.id to operation) !in active &&
                    (operation != OPERATIONS_CANCEL || row.id !in cancellationRequested) },
                act = { operation, save -> act(row, operation, save) })
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun OperationCard(
    row: ControlOperation,
    update: AppUpdateState,
    feedback: OperationFeedback?,
    enabled: (ControlOperationId) -> Boolean,
    act: (ControlOperationId, Boolean) -> Unit,
) {
    val strings = LocalAppStrings.current
    Card(colors = CardDefaults.cardColors(containerColor = VpnControlColors.SurfaceElevated)) {
        Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(row.operation.wireName, fontWeight = FontWeight.SemiBold, color = VpnControlColors.Accent)
            SelectionContainer { Text(row.id, color = VpnControlColors.TextSecondary, fontSize = 12.sp) }
            Text(strings.operationPhase(row.phase, row.result?.code), color = if (row.phase == ControlOperationPhase.FAILED)
                VpnControlColors.Error else VpnControlColors.TextPrimary)
            if (!row.phase.terminal) {
                val download = update.takeIf { row.operation == UPDATES_DOWNLOAD && it.phase == AppUpdatePhase.DOWNLOADING }
                val done = row.completedUnits ?: download?.downloadedBytes
                val total = row.totalUnits ?: download?.totalBytes
                val bar = Modifier.fillMaxWidth().testTag("operation-progress")
                if (done != null && total != null && total > 0L) {
                    LinearProgressIndicator(progress = { (done.toFloat() / total).coerceIn(0f, 1f) }, modifier = bar)
                    Text("$done / $total", color = VpnControlColors.TextSecondary)
                } else LinearProgressIndicator(modifier = bar)
            }
            if (feedback != null) {
                val message = when {
                    feedback.code == ControlCode.ACCEPTED -> strings.get(UiText.OPERATION_RUNNING)
                    feedback.code == ControlCode.OK && feedback.final -> strings.get(UiText.OPERATION_SUCCEEDED)
                    else -> strings.controlFeedback(feedback.code)
                }
                Text(message, color = VpnControlColors.TextSecondary, modifier = Modifier.testTag("operation-feedback"))
            }
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OperationButton("operation-status", UiText.STATUS, enabled(OPERATIONS_STATUS)) { act(OPERATIONS_STATUS, false) }
                if (!row.phase.terminal) {
                    OperationButton("operation-wait", UiText.OPERATION_WAIT, enabled(OPERATIONS_WAIT)) { act(OPERATIONS_WAIT, false) }
                    if (row.cancellable && row.phase != ControlOperationPhase.CANCELLING) {
                        OperationButton("operation-cancel", UiText.CANCEL, enabled(OPERATIONS_CANCEL)) { act(OPERATIONS_CANCEL, false) }
                    }
                } else if (row.operation == DIAGNOSTICS_EXPORT && row.phase == ControlOperationPhase.SUCCEEDED) {
                    OperationButton("operation-export", UiText.EXPORT_DIAGNOSTICS, enabled(OPERATIONS_WAIT)) {
                        act(OPERATIONS_WAIT, true)
                    }
                }
            }
        }
    }
}

@Composable
private fun OperationButton(tag: String, label: UiText, enabled: Boolean, click: () -> Unit) {
    OutlinedButton(click, Modifier.heightIn(min = 48.dp).testTag(tag), enabled) {
        Text(LocalAppStrings.current.get(label), color = if (enabled) VpnControlColors.Accent else VpnControlColors.TextMuted)
    }
}

/** Render public capability identifiers and known option names, never arbitrary response text. */
internal fun desktopCapabilityLines(data: Map<String, ControlValue>): List<String> {
    fun Map<String, ControlValue>.flag(key: String) = (getValue(key) as ControlValue.BooleanValue).value
    fun Map<String, ControlValue>.texts(key: String) =
        (getValue(key) as ControlValue.ArrayValue).values.map { (it as ControlValue.Text).value }
    require(!data.flag("runtimeReadinessChecked"))
    val platform = ControlPlatform.entries.single { it.name.lowercase() == (data["platform"] as? ControlValue.Text)?.value }
    val flags = (data.getValue("platformCapabilities") as ControlValue.ObjectValue).values
    val guarded = data.texts("revisionGuardOperations")
    val streams = data.texts("streamingOperations")
    val client = data.texts("clientOperations")
    return buildList {
        add(platform.name)
        for (key in listOf("mode.vpn", "mode.proxy-only", "autostart", "routing.apps")) {
            add((if (flags.flag(key)) "✓ " else "— ") + key)
        }
        for (value in (data.getValue("jsonOperations") as ControlValue.ArrayValue).values) {
            val item = (value as ControlValue.ObjectValue).values
            val id = ControlOperationId.entries.single { it.wireName == (item["id"] as? ControlValue.Text)?.value }
            val supported = item.flag("supported") || id.wireName in client
            val details = buildList {
                if (supported) {
                    if (item.flag("asynchronous")) add("--async")
                    if (item.flag("cancellable")) add(OPERATIONS_CANCEL.wireName)
                    if (id.wireName in guarded) add("--if-revision")
                    if (id.wireName in streams) add(if (id == LOGS) "--follow" else "--watch")
                    addAll(item.texts("flags").filter { it in ControlOperationRegistry[id].arguments.flags && it !in this })
                    if (id == UPDATES_INSTALL) addAll(item.texts("packageTypes").filter {
                        it in setOf("deb", "rpm", "arch-bundle", "msi", "dmg")
                    })
                } else {
                    val reason = (item["reasonCode"] as? ControlValue.Text)?.value
                    if (reason in setOf("UNSUPPORTED", "NOT_IMPLEMENTED")) add(requireNotNull(reason))
                }
            }
            add((if (supported) "✓ " else "— ") + (listOf(id.wireName) + details).joinToString(" · "))
        }
    }
}

@Composable
private fun CapabilityList(frontend: DesktopFrontendClient) {
    val strings = LocalAppStrings.current
    var lines by remember { mutableStateOf<List<String>?>(null) }
    var failure by remember { mutableStateOf<ControlCode?>(null) }
    LaunchedEffect(frontend) {
        val result = frontend.read(CAPABILITIES)
        if (!result.ok) failure = result.code
        else runCatching { desktopCapabilityLines(result.data) }
            .onSuccess { lines = it }.onFailure { failure = ControlCode.INCOMPATIBLE_PROTOCOL }
    }
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Text(strings.get(UiText.CAPABILITIES_STATIC), modifier = Modifier.testTag("capabilities-description"))
        val content = lines
        when {
            failure != null -> Text(strings.controlFeedback(checkNotNull(failure)), color = VpnControlColors.Error)
            content == null -> LinearProgressIndicator(Modifier.fillMaxWidth())
            else -> LazyColumn(Modifier.fillMaxWidth().heightIn(max = 440.dp).testTag("capabilities-list"),
                verticalArrangement = Arrangement.spacedBy(10.dp)) {
                items(content) { Text(it, color = VpnControlColors.TextSecondary) }
            }
        }
    }
}
