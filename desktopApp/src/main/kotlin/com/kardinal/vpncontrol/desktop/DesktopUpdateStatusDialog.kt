package com.kardinal.vpncontrol.desktop

import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import com.kardinal.vpncontrol.AppUpdatePhase
import com.kardinal.vpncontrol.AppUpdateState
import com.kardinal.vpncontrol.model.ControlCode
import com.kardinal.vpncontrol.model.ControlOperationId
import com.kardinal.vpncontrol.model.ControlOperationId.*
import com.kardinal.vpncontrol.model.ControlValue
import com.kardinal.vpncontrol.shared.ui.AppUpdateDialog
import com.kardinal.vpncontrol.shared.ui.LocalAppStrings
import com.kardinal.vpncontrol.shared.ui.UpdateInspectionActions
import kotlinx.coroutines.launch

/** Closing this inspector preserves the checked manifest and package. Dismiss explicitly discards them. */
@Composable
internal fun DesktopUpdateStatusDialog(
    frontend: DesktopFrontendClient,
    update: AppUpdateState,
    onInstall: () -> Unit,
    onClose: () -> Unit,
) {
    val strings = LocalAppStrings.current
    val scope = rememberCoroutineScope()
    var pending by remember { mutableStateOf<ControlOperationId?>(null) }
    var cancelling by remember { mutableStateOf(false) }
    var refresh by remember { mutableStateOf(0) }
    var failure by remember { mutableStateOf<ControlCode?>(null) }
    var checked by remember(update.phase, update.availableVersion, refresh) { mutableStateOf(false) }
    var available by remember(update.phase, update.availableVersion, refresh) { mutableStateOf<String?>(null) }
    var observed by remember(update.phase, update.availableVersion, refresh) { mutableStateOf<AppUpdatePhase?>(null) }
    var receipts by remember(frontend, update.phase, update.availableVersion, refresh) {
        mutableStateOf(emptyList<DesktopUpdateReceipt>())
    }
    LaunchedEffect(frontend, update.phase, update.availableVersion, refresh) {
        val result = frontend.read(UPDATES_STATUS)
        if (!result.ok) {
            failure = result.code
            observed = null
            return@LaunchedEffect
        }
        receipts = try {
            require(result.controllerId == frontend.session.snapshots.value.controllerId)
            DesktopUpdateReceipt.read(result)
        } catch (_: IllegalArgumentException) {
            failure = ControlCode.INCOMPATIBLE_PROTOCOL
            observed = null
            return@LaunchedEffect
        }
        val phase = (result.data["phase"] as? ControlValue.Text)?.value
        val version = (result.data["availableVersion"] as? ControlValue.Text)?.value
        checked = result.data["checked"] == ControlValue.BooleanValue(true)
        available = version?.takeIf {
            it.isNotBlank() && phase in setOf("available", "failed") && checked &&
                result.data["available"] == ControlValue.BooleanValue(true) &&
                result.data["compatible"] == ControlValue.BooleanValue(true)
        }
        observed = if (phase == "available" && available != null) AppUpdatePhase.IDLE
            else AppUpdatePhase.entries.singleOrNull { it.name.lowercase() == phase }
        if (observed == null) failure = ControlCode.INCOMPATIBLE_PROTOCOL
    }

    fun perform(operation: ControlOperationId) {
        if (cancelling) return
        if (operation == UPDATES_CANCEL) cancelling = true
        else {
            if (pending != null) return
            pending = operation
        }
        failure = null
        scope.launch {
            try {
                val result = frontend.read(operation)
                if (!result.ok && !(cancelling && result.code == ControlCode.CANCELLED)) failure = result.code
                if (result.ok && result.final && operation == UPDATES_CANCEL) onClose()
            } finally {
                if (operation == UPDATES_CANCEL) cancelling = false else pending = null
                refresh++
            }
        }
    }

    val phase = when (pending) {
        UPDATES_CHECK -> AppUpdatePhase.CHECKING
        UPDATES_DOWNLOAD -> if (update.phase == AppUpdatePhase.VERIFYING) update.phase else AppUpdatePhase.DOWNLOADING
        else -> observed ?: update.phase
    }
    val transfer = phase in setOf(AppUpdatePhase.CHECKING, AppUpdatePhase.DOWNLOADING, AppUpdatePhase.VERIFYING)
    val display = update.copy(showDialog = true, phase = phase, availableVersion = available ?: update.availableVersion,
        message = failure?.let(strings::controlFeedback) ?: strings.statusMessage(update.message))
    AppUpdateDialog(
        state = display,
        onDismiss = onClose,
        onRetry = { perform(UPDATES_CHECK) },
        onInstall = onInstall,
        onOpenReleaseNotes = { runCatching { java.awt.Desktop.getDesktop().browse(java.net.URI(display.releaseNotesUrl)) } },
        inspection = UpdateInspectionActions(
            onCheck = { perform(UPDATES_CHECK) },
            onDownload = if (available != null) ({ perform(UPDATES_DOWNLOAD) }) else null,
            onDiscard = if (checked || phase == AppUpdatePhase.FAILED) ({ perform(UPDATES_DISMISS) }) else null,
            onCancel = if (transfer) ({ perform(UPDATES_CANCEL) }) else null,
            enabled = !cancelling && (transfer || pending == null && observed != null),
            installationHistory = receipts.map { it.label(strings) },
            hasActiveInstallation = receipts.any { it.active },
        ),
    )
}
