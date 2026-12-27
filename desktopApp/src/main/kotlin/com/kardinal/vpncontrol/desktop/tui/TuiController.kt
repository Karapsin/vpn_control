package com.kardinal.vpncontrol.desktop.tui

import com.kardinal.vpncontrol.control.ControlDocumentCodec
import com.kardinal.vpncontrol.control.ControlProtocolException
import com.kardinal.vpncontrol.desktop.*
import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.model.ControlOperationId.*
import com.kardinal.vpncontrol.shared.ui.UiText
import kotlinx.coroutines.*
import java.util.UUID

/** An attachment never takes the GUI lease. Bootstrap is allowed only for the first unpinned read. */
internal suspend fun connectTerminal(
    scope: CoroutineScope,
    request: suspend (DesktopCliCommand) -> DesktopCliResponse = { command ->
        withContext(Dispatchers.IO) {
            DesktopActivationServer.requestCliCommand(
                if (command is DesktopCliCommand.ControlSubmit) command.copy(clientTimeoutSeconds = 20) else command)
        }
    },
    bootstrap: suspend (DesktopCliCommand) -> DesktopCliResponse = { query ->
        withContext(Dispatchers.IO) {
            DesktopHeadlessController.startForCliCommand(query, startProcess = DesktopHeadlessController::startTerminalOwner)
        }
    },
): DesktopRemoteControlSession {
    val session = DesktopRemoteControlSession.connect(scope, request = { query ->
        val result = request(query)
        if (query is DesktopCliCommand.ControlSnapshotRead && query.controllerId == null && result.isDesktopAppNotRunning) {
            bootstrap(query)
        } else result
    }, pollPresentation = true).getOrThrow()
    try {
        val snapshot = session.presentation().getOrThrow()
        val attach = DesktopCliCommand.ControlServe(UUID.randomUUID().toString(), snapshot.controllerId, restoreIntent = false)
        val answer = request(attach)
        val result = ControlDocumentCodec.decodeResult(answer.message)
        if (result.controllerId != attach.controllerId || result.requestId != attach.requestId ||
            !result.final || answer.success != result.ok || answer.exitCode != result.exitCode) {
            throw ControlProtocolException(ControlCode.INCOMPATIBLE_PROTOCOL)
        }
        if (!result.ok) throw ControlProtocolException(result.code)
        if (result.data["persistent"] != ControlValue.BooleanValue(true)) {
            throw ControlProtocolException(ControlCode.INCOMPATIBLE_PROTOCOL)
        }
        return session
    } catch (failure: Throwable) {
        session.close()
        throw failure
    }
}

internal fun tuiCommand(id: ControlOperationId, vararg arguments: Pair<String, String>) =
    ControlCommand(id, arguments.associate { it.first to ControlValue.Text(it.second) })

/** The guard belongs to the frame that opened an editor, picker, or confirmation. */
internal data class TuiGuard(val owner: String, val revision: Long) {
    fun request(command: ControlCommand, async: Boolean = command.operation in DesktopControlSupport.asynchronousOperations) =
        ControlRequest(UUID.randomUUID().toString(), command, owner,
            ifRevision = revision.takeIf { command.operation in DesktopControlSupport.revisionGuardOperations },
            asynchronous = async && command.operation != UPDATES_INSTALL && command.operation != DIAGNOSTICS_EXPORT)
}

internal val TuiApp.guard: TuiGuard get() = TuiGuard(presentation.controllerId, presentation.configurationRevision)

internal class TuiWork(
    val request: ControlRequest,
    val pane: TuiPane,
    val output: TuiOutput?,
    val freezeDraft: Boolean,
    val committed: ((ControlRequest, ControlResult) -> Unit)?,
    val success: (ControlResult) -> Unit,
) {
    fun error(code: ControlCode) = ControlResult(null, request.requestId, code, 0,
        final = code !in setOf(ControlCode.OUTCOME_UNKNOWN, ControlCode.TIMEOUT))
}

internal fun TuiApp.send(
    operation: ControlOperationId,
    vararg arguments: Pair<String, String>,
    opening: TuiGuard = guard,
    output: TuiOutput? = null,
    success: (ControlResult) -> Unit = { notice = operationFeedback(operation, it) },
) = submit(opening.request(tuiCommand(operation, *arguments)), output, success = success)

internal fun TuiApp.submit(
    request: ControlRequest,
    output: TuiOutput? = null,
    freezeDraft: Boolean = false,
    committed: ((ControlRequest, ControlResult) -> Unit)? = null,
    success: (ControlResult) -> Unit = { notice = outcome(it) },
) {
    val code = failure ?: when {
        pending != null -> ControlCode.BUSY
        request.controllerId != presentation.controllerId -> ControlCode.CONFLICT
        request.ifRevision != null && request.ifRevision != presentation.configurationRevision -> ControlCode.CONFLICT
        else -> null
    }
    if (code != null) {
        pane.error = problem(code)
        if (code == ControlCode.CONFLICT) pane.blocked = true
        return
    }
    pending = TuiWork(request, pane, output, freezeDraft, committed, success)
    notice = TuiItem(strings.get(UiText.OPERATION_RUNNING), tone = TuiTone.ACCENT)
    redraw = true
}

internal fun TuiApp.complete(work: TuiWork, result: ControlResult) {
    check(work === pending)
    pending = null
    redraw = true
    notice = null
    val code = when {
        result.requestId != work.request.requestId || result.ok && result.controllerId != work.request.controllerId ->
            ControlCode.OUTCOME_UNKNOWN
        !result.ok -> result.code
        result.final && result.code == ControlCode.OK -> null
        result.code == ControlCode.ACCEPTED && !result.final && result.operationId != null -> null
        else -> ControlCode.OUTCOME_UNKNOWN
    }
    if (code != null) {
        if (code in setOf(ControlCode.TIMEOUT, ControlCode.OUTCOME_UNKNOWN, ControlCode.CONFLICT) ||
            !result.final || result.code == ControlCode.INCOMPATIBLE_PROTOCOL) work.pane.blocked = true
        val feedback = if (result.requestId == work.request.requestId && result.code == code)
            operationFeedback(work.request.command.operation, result, work.output?.qr == true) else problem(code)
        if (work.pane === pane) pane.error = feedback else notice = feedback
        return
    }
    // A surviving parent draft may need its own commit receipt even after Back.
    // Only the visible initiating pane can run navigation and completion actions.
    if (result.final) work.committed?.invoke(work.request, result)
    if (work.request.command.operation == QUIT && result.final ||
        work.request.command.operation == UPDATES_INSTALL && desktopInstallHandoffIsFinal(result)) {
        done = true
    } else if (work.pane === pane || work.request.command.operation == OPERATIONS_CANCEL) {
        // A cancellation reply only acknowledges its target, even after leaving its detail view.
        try {
            work.success(result)
        } catch (_: IllegalArgumentException) {
            pane.error = problem(ControlCode.INCOMPATIBLE_PROTOCOL)
        } catch (_: NoSuchElementException) {
            pane.error = problem(ControlCode.INCOMPATIBLE_PROTOCOL)
        }
    } else notice = operationFeedback(work.request.command.operation, result, work.output?.qr == true)
}

/** Both immediate replies and completed jobs use the same public, typed feedback.
 * Never echo the owner's free text, configuration, or unvalidated status arguments. */
internal fun TuiApp.operationFeedback(operation: ControlOperationId, result: ControlResult, qr: Boolean = false): TuiItem {
    if (operation == ROUTING_IMPORT && result.controllerId == presentation.controllerId && result.skippedAppAssignments())
        return TuiItem(strings.get(UiText.ROUTING_ASSIGNMENTS_SKIPPED), tone = TuiTone.WARNING)
    if (result.ok || !result.final || result.controllerId != presentation.controllerId) return outcome(result)
    val status = when (result.code) {
        ControlCode.READ_ONLY_SOURCE -> when (operation) {
            LOCATIONS_ADD, LOCATIONS_UPDATE -> LocationStatusMessages.subscriptionLocationSaveReadOnly()
            LOCATIONS_DELETE -> LocationStatusMessages.subscriptionLocationDeleteReadOnly()
            LOCATIONS_IMPORT -> LocationStatusMessages.importLocationsBlocked()
            else -> null
        }
        ControlCode.NOT_FOUND -> if (operation == LOCATIONS_EXPORT) LocationStatusMessages.noLocationsToExport() else null
        ControlCode.INVALID_ARGUMENT -> when (operation) {
            LOCATIONS_ADD, LOCATIONS_UPDATE -> {
                val duplicate = result.messageArgs.singleOrNull()?.takeIf {
                    operation == LOCATIONS_ADD && result.messageKey == StatusMessageKey.LOCATION_ALREADY_SAVED.name &&
                        it.matches(Regex("#[1-9][0-9]{0,9}"))
                }
                if (duplicate != null) LocationStatusMessages.locationAlreadySaved(duplicate)
                else LocationStatusMessages.invalidLocationConfig()
            }
            SUBSCRIPTIONS_ADD, SUBSCRIPTIONS_UPDATE -> SubscriptionStatusMessages.invalidSubscriptionUrl()
            LOCATIONS_IMPORT -> LocationStatusMessages.importLocationsFailed()
            ROUTING_IMPORT -> RoutingStatusMessages.routingRulesImportFailed()
            LOCATIONS_EXPORT, ROUTING_EXPORT -> {
                if (qr && result.message == "QR_TOO_LARGE")
                    return TuiItem(strings.get(UiText.QR_EXPORT_TOO_LARGE), tone = TuiTone.WARNING)
                null
            }
            else -> null
        }
        else -> null
    }
    return if (status != null) TuiItem(strings.statusMessage(status), tone = TuiTone.DANGER) else problem(result.code)
}

internal fun TuiApp.backgroundRequest(operation: ControlOperationId): ControlRequest? {
    if (failure != null || done || reconnect) return null
    return when (operation) {
        STATUS -> guard.request(tuiCommand(STATUS))
        LOGS -> if (tab == 3) guard.request(ControlCommand(LOGS, desktopLogArguments)) else null
        else -> error("Unexpected background request")
    }
}
