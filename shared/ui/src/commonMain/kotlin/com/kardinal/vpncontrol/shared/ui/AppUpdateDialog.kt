package com.kardinal.vpncontrol.shared.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.kardinal.vpncontrol.AppUpdatePhase
import com.kardinal.vpncontrol.AppUpdateState
import com.kardinal.vpncontrol.AppInstallSessionPhase

/** An independently opened status view can be closed without cancelling the owner's work. */
class UpdateInspectionActions(
    val onCheck: () -> Unit,
    val onDownload: (() -> Unit)?,
    val onDiscard: (() -> Unit)?,
    val onCancel: (() -> Unit)?,
    val enabled: Boolean,
    val installationHistory: List<String> = emptyList(),
    val hasActiveInstallation: Boolean = false,
)

@Composable
fun AppUpdateDialog(
    state: AppUpdateState,
    onDismiss: () -> Unit,
    onRetry: () -> Unit,
    onInstall: () -> Unit,
    onOpenReleaseNotes: () -> Unit,
    inspection: UpdateInspectionActions? = null,
    onCancelTransfer: () -> Unit = onDismiss,
) {
    if (!state.showDialog) return
    val strings = LocalAppStrings.current
    val actionsEnabled = inspection?.enabled != false
    val onDownload = inspection?.onDownload
    val busy = (state.phase != AppUpdatePhase.INSTALLING || state.installSession == null) && state.phase in setOf(
        AppUpdatePhase.CHECKING,
        AppUpdatePhase.DOWNLOADING,
        AppUpdatePhase.VERIFYING,
        AppUpdatePhase.INSTALLING,
    )
    AlertDialog(
        onDismissRequest = { if (inspection != null || !busy) onDismiss() },
        containerColor = VpnControlColors.Surface,
        title = { Text(strings.get(UiText.UPDATE_DIALOG_TITLE)) },
        text = {
            Column(
                modifier = if (inspection == null) Modifier.fillMaxWidth()
                    else Modifier.fillMaxWidth().verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(
                    if (state.phase == AppUpdatePhase.INSTALLING &&
                        (state.installSession != null || inspection?.hasActiveInstallation == true))
                        strings.format(UiText.SETTINGS_CURRENT_VERSION, state.currentVersion)
                    else if (state.phase == AppUpdatePhase.IDLE && onDownload != null)
                        strings.format(UiText.UPDATE_AVAILABLE, state.availableVersion)
                    else updatePhaseText(state, strings),
                    modifier = Modifier.testTag(if (busy) "update-progress" else "update-message"),
                )
                state.installSession?.let { session ->
                    Text(strings.get(installSessionText(session.phase)), Modifier.testTag("update-install-session"))
                }
                if (state.phase == AppUpdatePhase.DOWNLOADING) {
                    state.progress?.let { progress ->
                        LinearProgressIndicator(
                            progress = { progress },
                            modifier = Modifier.fillMaxWidth(),
                        )
                    } ?: LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                    Text("${formatUpdateBytes(state.downloadedBytes)} / ${formatUpdateBytes(state.totalBytes)}")
                }
                if (state.phase == AppUpdatePhase.READY) {
                    Text(strings.get(UiText.UPDATE_INSTALL_WARNING))
                }
                if (state.phase == AppUpdatePhase.FAILED && onDownload != null) {
                    Text(strings.format(UiText.UPDATE_AVAILABLE, state.availableVersion))
                }
                if (state.message.isNotBlank()) {
                    Text(updateDetailText(state.message, strings))
                }
                if (state.releaseNotesUrl.isNotBlank()) {
                    OutlinedButton(
                        onClick = onOpenReleaseNotes,
                        modifier = Modifier.heightIn(min = 48.dp).testTag("update-release-notes"),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = VpnControlColors.Accent),
                    ) {
                        Text(strings.get(UiText.UPDATE_RELEASE_NOTES))
                    }
                }
                if (!busy && inspection != null && (onDownload != null ||
                        state.phase !in setOf(AppUpdatePhase.FAILED, AppUpdatePhase.UNSUPPORTED))) {
                    OutlinedButton(onClick = inspection.onCheck, enabled = actionsEnabled,
                        modifier = Modifier.heightIn(min = 48.dp).testTag("update-check"),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = VpnControlColors.Accent)) {
                        Text(strings.get(UiText.UPDATE_CHECK))
                    }
                }
                if (!busy && inspection?.onDiscard != null) {
                    OutlinedButton(onClick = inspection.onDiscard, enabled = actionsEnabled,
                        modifier = Modifier.heightIn(min = 48.dp).testTag("update-dismiss"),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = VpnControlColors.Accent)) {
                        Text(strings.get(UiText.UPDATE_DISMISS))
                    }
                }
                if (inspection != null && inspection.installationHistory.isNotEmpty()) {
                    Text(strings.get(UiText.UPDATE_INSTALL_HISTORY), color = VpnControlColors.Accent)
                    inspection.installationHistory.forEachIndexed { index, receipt ->
                        Text(receipt, modifier = Modifier.testTag("update-receipt-$index"))
                    }
                }
            }
        },
        confirmButton = {
            if (busy && inspection != null) {
                inspection.onCancel?.let { cancel ->
                    OutlinedButton(onClick = cancel, enabled = actionsEnabled,
                        modifier = Modifier.heightIn(min = 48.dp).testTag("update-cancel"),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = VpnControlColors.Accent)) {
                        Text(strings.get(UiText.CANCEL))
                    }
                }
            } else if (state.installSession?.resumable == true) Button(onClick = onInstall,
                modifier = Modifier.heightIn(min = 48.dp).testTag("update-install"), colors = darkButtonColors()) {
                Text(strings.get(UiText.UPDATE_INSTALL))
            } else if (onDownload != null && state.phase in setOf(AppUpdatePhase.IDLE, AppUpdatePhase.FAILED)) {
                Button(onClick = onDownload, enabled = actionsEnabled,
                    modifier = Modifier.heightIn(min = 48.dp).testTag("update-download"), colors = darkButtonColors()) {
                    Text(strings.get(UiText.UPDATE_DOWNLOAD))
                }
            } else when (state.phase) {
                AppUpdatePhase.READY -> Button(
                    onClick = onInstall,
                    enabled = actionsEnabled,
                    modifier = Modifier.heightIn(min = 48.dp).testTag("update-install"),
                    colors = darkButtonColors(),
                ) {
                    Text(strings.get(UiText.UPDATE_INSTALL))
                }
                AppUpdatePhase.FAILED,
                AppUpdatePhase.UNSUPPORTED,
                -> Button(
                    onClick = onRetry,
                    enabled = actionsEnabled,
                    modifier = Modifier.heightIn(min = 48.dp).testTag("update-retry"),
                    colors = darkButtonColors(),
                ) {
                    Text(strings.get(UiText.UPDATE_RETRY))
                }
                else -> Unit
            }
        },
        dismissButton = {
            val cancel = busy && inspection == null
            OutlinedButton(
                onClick = if (cancel) onCancelTransfer else onDismiss,
                enabled = inspection != null || state.phase != AppUpdatePhase.INSTALLING || state.installSession != null,
                modifier = Modifier
                    .padding(end = 4.dp)
                    .heightIn(min = 48.dp)
                    .testTag(if (cancel) "update-cancel" else "update-close"),
                colors = ButtonDefaults.outlinedButtonColors(
                    contentColor = VpnControlColors.Accent,
                    disabledContentColor = VpnControlColors.TextMuted,
                ),
            ) {
                Text(strings.get(if (cancel) UiText.CANCEL else UiText.CLOSE))
            }
        },
    )
}

internal fun installSessionText(phase: AppInstallSessionPhase): UiText = when (phase) {
    AppInstallSessionPhase.PREPARING, AppInstallSessionPhase.STAGED, AppInstallSessionPhase.COMMITTING -> UiText.UPDATE_INSTALLING
    AppInstallSessionPhase.AWAITING_CONFIRMATION, AppInstallSessionPhase.HANDED_OFF -> UiText.UPDATE_INSTALL_CONFIRMATION
    AppInstallSessionPhase.INSTALLED -> UiText.UPDATE_INSTALL_COMPLETED
    AppInstallSessionPhase.FAILED -> UiText.UPDATE_FAILED
    AppInstallSessionPhase.UNKNOWN -> UiText.UPDATE_INSTALL_UNKNOWN
    AppInstallSessionPhase.CANCELLED -> UiText.UPDATE_INSTALL_CANCELLED
}

internal fun updateDetailText(message: String, strings: AppStrings): String = when (message) {
    "CANCELLED" -> strings.get(UiText.UPDATE_INSTALL_CANCELLED)
    "OUTCOME_UNKNOWN" -> strings.get(UiText.UPDATE_INSTALL_UNKNOWN)
    "INTERACTION_REQUIRED" -> strings.get(UiText.UPDATE_INSTALL_INTERACTION_REQUIRED)
    "PERMISSION_DENIED" -> strings.get(UiText.UPDATE_INSTALL_PERMISSION_DENIED)
    else -> message
}

private fun updatePhaseText(state: AppUpdateState, strings: AppStrings): String {
    return when (state.phase) {
        AppUpdatePhase.IDLE -> strings.format(UiText.SETTINGS_CURRENT_VERSION, state.currentVersion)
        AppUpdatePhase.CHECKING -> strings.get(UiText.UPDATE_CHECKING)
        AppUpdatePhase.DOWNLOADING -> strings.format(UiText.UPDATE_DOWNLOADING, state.availableVersion)
        AppUpdatePhase.VERIFYING -> strings.get(UiText.UPDATE_VERIFYING)
        AppUpdatePhase.READY -> strings.format(UiText.UPDATE_READY, state.availableVersion)
        AppUpdatePhase.UP_TO_DATE -> strings.format(UiText.UPDATE_UP_TO_DATE, state.currentVersion)
        AppUpdatePhase.INSTALLING -> strings.get(UiText.UPDATE_INSTALLING)
        AppUpdatePhase.UNSUPPORTED -> strings.get(UiText.UPDATE_UNSUPPORTED)
        AppUpdatePhase.FAILED -> strings.get(UiText.UPDATE_FAILED)
    }
}

private fun formatUpdateBytes(bytes: Long): String {
    if (bytes <= 0L) return "0 B"
    val mebibytes = bytes / (1024.0 * 1024.0)
    return if (mebibytes >= 1.0) {
        "${(mebibytes * 10).toLong() / 10.0} MiB"
    } else {
        "${bytes / 1024} KiB"
    }
}
