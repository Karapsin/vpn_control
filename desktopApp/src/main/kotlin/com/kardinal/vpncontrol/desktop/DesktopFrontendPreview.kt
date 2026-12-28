package com.kardinal.vpncontrol.desktop

import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.awt.ComposeWindow
import com.kardinal.vpncontrol.AppUpdatePhase
import com.kardinal.vpncontrol.control.ControlReadLogic
import com.kardinal.vpncontrol.control.ControlSession
import com.kardinal.vpncontrol.control.toControlValues
import com.kardinal.vpncontrol.model.*
import kotlinx.coroutines.flow.MutableStateFlow

// Preview-backed parity tests also bind a real workspace owner on Windows.
internal val DESKTOP_PREVIEW_CONTROLLER_ID = java.util.UUID.nameUUIDFromBytes("visual-preview".toByteArray()).toString()

internal fun visualPreviewFrame(service: DesktopAppService, owner: String, activeMode: AppMode? = null):
    Pair<ControlSnapshot, DesktopPresentationSnapshot> {
    val realRuntime = service.controlSnapshot(owner)
    val visualState = service.state
    // Visual scenes simulate connection state without starting sing-box. Keep the fixture's
    // runtime and statistics fields consistent so the normal strict frontend decoder applies.
    val previewRuntime = realRuntime.copy(
        runtimeRunning = visualState.isVpnRunning,
        activeMode = (activeMode ?: visualState.appMode).takeIf { visualState.isVpnRunning },
        restartRequired = visualState.isVpnRunning && activeMode != null && activeMode != visualState.appMode,
        activeLocationId = realRuntime.selectedLocationId.takeIf { visualState.isVpnRunning },
        runtimeStartedAt = visualState.sessionStartedAtEpochMillis.takeIf { visualState.isVpnRunning && it > 0 },
    )
    val frame = service.controlPresentationSnapshot(owner)
    val activity = (frame.values.getValue("activity") as ControlValue.ObjectValue).values
    val details = DesktopRuntimePresentation.decode(activity.getValue("runtimeDetails"))
    val activeDetails = details.copy(mode = previewRuntime.activeMode ?: details.mode)
    val previewLocations = (frame.values.getValue("locations") as ControlValue.ArrayValue).values.map { row ->
        val values = (row as ControlValue.ObjectValue).values
        val id = (values["id"] as? ControlValue.Text)?.value
        ControlValue.ObjectValue(values + ("active" to ControlValue.BooleanValue(
            id != null && id == previewRuntime.activeLocationId,
        )))
    }
    val previewFrame = frame.copy(restartRequired = previewRuntime.restartRequired, values = frame.values + mapOf(
        "runtime" to ControlValue.ObjectValue(previewRuntime.toControlValues()),
        "activity" to ControlValue.ObjectValue(activity + ("runtimeDetails" to activeDetails.values())),
        "statistics" to ControlValue.ObjectValue(ControlReadLogic.read(
            visualState, ControlCommand(ControlOperationId.STATS), System.currentTimeMillis()).getOrThrow()),
        "locations" to ControlValue.ArrayValue(previewLocations),
    ))
    return previewRuntime to previewFrame
}

/** Explicit visual-fixture adapter only. Never used by normal startup and never executes effects. */
@Composable
internal fun DesktopVpnControlApp(windowProvider: () -> ComposeWindow, service: DesktopAppService,
    onCheckAndDownloadUpdate: () -> Unit, onDismissOrCancelUpdate: () -> Unit, onInstallUpdate: () -> Unit,
    previewOperations: List<ControlOperation> = emptyList(), activeMode: AppMode? = null) {
    val client = remember(service, previewOperations, activeMode) {
        visualPreviewClient(service, previewOperations, activeMode)
    }
    DesktopVpnControlApp(windowProvider, client, onCheckAndDownloadUpdate, { onDismissOrCancelUpdate() }, { onInstallUpdate() },
        previewState = service.state)
}

internal fun visualPreviewClient(service: DesktopAppService, previewOperations: List<ControlOperation>,
    activeMode: AppMode? = null): DesktopFrontendClient {
    val owner = DESKTOP_PREVIEW_CONTROLLER_ID
    val (runtimeSnapshot, snapshot) = visualPreviewFrame(service, owner, activeMode)
    val session = object : ControlSession {
        override val snapshots = MutableStateFlow(runtimeSnapshot.copy(operations = previewOperations))
        override suspend fun submit(request: ControlRequest): ControlResult {
            if (request.command.operation == ControlOperationId.STATUS) {
                return ControlResult(owner, request.requestId, ControlCode.OK, snapshot.configurationRevision,
                    data = runtimeSnapshot.toControlValues())
            }
            if (request.command.operation == ControlOperationId.CAPABILITIES) {
                val platform = checkNotNull(currentDesktopControlPlatform())
                return ControlResult(owner, request.requestId, ControlCode.OK, snapshot.configurationRevision,
                    data = DesktopControlSupport.describe(platform))
            }
            if (request.command.operation == ControlOperationId.UPDATES_STATUS) {
                val update = service.state.appUpdate
                val available = update.availableVersion.isNotBlank() && update.phase !in setOf(
                    AppUpdatePhase.CHECKING, AppUpdatePhase.UP_TO_DATE, AppUpdatePhase.UNSUPPORTED)
                val phase = if (available && update.phase == AppUpdatePhase.IDLE) "available" else update.phase.name.lowercase()
                return ControlResult(owner, request.requestId, ControlCode.OK, snapshot.configurationRevision,
                    data = mapOf(
                        "phase" to ControlValue.Text(phase),
                        "availableVersion" to ControlValue.Text(update.availableVersion),
                        "checked" to ControlValue.BooleanValue(available),
                        "available" to ControlValue.BooleanValue(available),
                        "compatible" to ControlValue.BooleanValue(available),
                    ))
            }
            if (request.command.operation == ControlOperationId.SETTINGS_SHOW) {
                val key = (request.command.arguments["key"] as? ControlValue.Text)?.value
                val read = service.controlSettingsSnapshot(key)
                val code = if (key == null || key in read.values) ControlCode.OK else ControlCode.NOT_FOUND
                return ControlResult(owner, request.requestId, code, read.metadata.configurationRevision, data = read.values)
            }
            if (request.command.operation in DesktopControlInspection.operations) {
                val read = service.controlReadSnapshot(request.command)
                return ControlResult(owner, request.requestId, read.code, read.metadata.configurationRevision,
                    data = read.values.getOrDefault(emptyMap()))
            }
            return ControlResult(owner, request.requestId, ControlCode.UNSUPPORTED, snapshot.configurationRevision)
        }
        override suspend fun operation(id: String): ControlOperation? = null
        override suspend fun cancelOperation(id: String) = ControlResult(owner, "preview-cancel", ControlCode.UNSUPPORTED, snapshot.configurationRevision)
    }
    return DesktopFrontendClient(session, MutableStateFlow(snapshot), MutableStateFlow(null))
}
