package com.kardinal.vpncontrol.desktop.tui

import com.kardinal.vpncontrol.AppUpdatePhase.*
import com.kardinal.vpncontrol.desktop.*
import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.model.ControlOperationId.*
import com.kardinal.vpncontrol.shared.ui.UiText
import com.kardinal.vpncontrol.shared.ui.UiText.*

/** The menu keeps its own search/focus state. A modal never exposes commands from its covered page. */
internal fun TuiApp.palette() {
    if (pane.modal) return
    val opening = guard
    val menu = TuiPane("actions", TUI_ACTIONS, searchable = true, modal = true) {
        var count = 0
        fun action(id: String, key: UiText, enabled: Boolean = true, execute: () -> Unit) {
            if (matches(label(key))) {
                count++
                row(button(id, key, enabled) { app.pop(); execute() })
            }
        }
        val current = app.state
        val running = current.runtime.runtimeRunning
        val ready = !current.activity.busy && !current.activity.starting && app.pending == null
        action("connection", if (running) DISCONNECT else CONNECT, ready) { app.send(if (running) OFF else ON) }
        action("restart", RESTART_NOW, running && ready) { app.send(RESTART) }
        action("best", UiText.FIND_BEST, ready) { app.send(ControlOperationId.FIND_BEST) }
        tabKeys.forEachIndexed { index, key -> action("go.$index", key) { app.switch(index) } }
        action("settings", ADDITIONAL_SETTINGS) { app.settings() }
        action("operations", OPERATIONS) { app.history() }
        action("updates", SETTINGS_UPDATE) { app.updates() }
        action("capabilities", UiText.CAPABILITIES) { app.capabilities() }
        action("diagnostics", EXPORT_DIAGNOSTICS) { app.exportDiagnostics() }
        action("gui.show", SHOW_WINDOW) { app.send(GUI_SHOW) }
        action("gui.hide", HIDE_WINDOW) { app.send(GUI_HIDE) }
        action("shutdown", TUI_SHUTDOWN) {
            app.confirm(TUI_SHUTDOWN) { app.send(QUIT, opening = opening) }
        }
        if (count == 0) line(TUI_EMPTY, TuiTone.MUTED)
    }
    menu.searching = true
    push(menu)
}

internal fun TuiApp.capabilities() {
    send(ControlOperationId.CAPABILITIES) { response ->
        val entries = desktopCapabilityLines(response.data)
        push(TuiPane("capabilities", UiText.CAPABILITIES, modal = true, searchable = true) {
            line(CAPABILITIES_STATIC, TuiTone.MUTED)
            val filtered = entries.filter(::matches)
            if (filtered.isEmpty()) line(TUI_EMPTY)
            filtered.forEach { line(it) }
        })
    }
}

internal fun TuiApp.updates() {
    var receipts = emptyList<DesktopUpdateReceipt>()
    var inspectedPhase = state.update.phase
    fun inspect() {
        val busyAtRequest = state.update.phase in activeUpdatePhases
        receipts = emptyList()
        send(UPDATES_STATUS) { response ->
            receipts = DesktopUpdateReceipt.read(response)
            inspectedPhase = state.update.phase
            // A successful status lookup is not the result of the transfer or installation.
            if (receipts.isEmpty() && !busyAtRequest && inspectedPhase !in activeUpdatePhases) {
                notice = outcome(response)
            }
        }
    }
    push(TuiPane("updates", UPDATE_STATUS, modal = true) {
        val current = app.state.update
        val history = receipts.filter { !it.active || current.phase == inspectedPhase || current.phase == INSTALLING }
        val opening = app.guard
        val available = current.availableVersion
        line(strings.format(SETTINGS_CURRENT_VERSION, current.currentVersion.ifBlank { DesktopBuildInfo.current().displayVersion }),
            TuiTone.TITLE)
        val status = when (current.phase) {
            IDLE -> if (available.isNotBlank()) strings.format(UPDATE_AVAILABLE, available) else ""
            CHECKING -> label(UPDATE_CHECKING)
            DOWNLOADING -> strings.format(UPDATE_DOWNLOADING, available)
            VERIFYING -> label(UPDATE_VERIFYING)
            READY -> strings.format(UPDATE_READY, available)
            UP_TO_DATE -> strings.format(UPDATE_UP_TO_DATE, current.currentVersion)
            INSTALLING -> if (history.any { it.active }) "" else label(UPDATE_INSTALLING)
            UNSUPPORTED -> label(UPDATE_UNSUPPORTED)
            FAILED -> label(UPDATE_FAILED)
        }
        if (status.isNotEmpty()) line(status, if (current.phase == FAILED) TuiTone.DANGER else TuiTone.ACCENT)
        current.message?.let { strings.statusMessage(it.encoded()) }?.takeUnless { it == status }?.let { line(it) }
        if (current.phase in setOf(DOWNLOADING, VERIFYING)) {
            progress(current.downloadedBytes, current.totalBytes.takeIf { it > 0 })
        }
        current.releaseNotesUrl?.let { line(label(UPDATE_RELEASE_NOTES) + "  " + it, TuiTone.MUTED) }
        val busy = current.phase in activeUpdatePhases
        row(button("check", UPDATE_CHECK, !busy) { app.send(UPDATES_CHECK) },
            button("status", UPDATE_STATUS) { inspect() })
        if (available.isNotBlank() && current.phase in setOf(IDLE, FAILED)) {
            row(button("download", UPDATE_DOWNLOAD, tone = TuiTone.ACCENT) { app.send(UPDATES_DOWNLOAD) })
        }
        if (current.phase == READY) {
            val prepared = current.preparedAssetId
            line(UPDATE_INSTALL_WARNING, TuiTone.WARNING)
            if (prepared == null) row(app.problem(ControlCode.INCOMPATIBLE_PROTOCOL))
            row(button("install", UPDATE_INSTALL, !pane.blocked && prepared != null, TuiTone.ACCENT) {
                if (app.guard != opening || !current.stillPrepared(app.state.update)) {
                    pane.error = app.problem(ControlCode.CONFLICT)
                } else app.confirm(UPDATE_INSTALL, "$status\n${label(UPDATE_INSTALL_WARNING)}") {
                    app.send(UPDATES_INSTALL, "if-prepared" to requireNotNull(prepared), opening = opening)
                }
            })
        }
        if (busy) row(button("cancel", CANCEL, current.phase != INSTALLING) { app.send(UPDATES_CANCEL) })
        else if (available.isNotBlank() || current.phase != IDLE) {
            row(button("dismiss", UPDATE_DISMISS) { app.send(UPDATES_DISMISS) })
        }
        app.operations.filter { !it.phase.terminal && it.operation in updateJobs }.forEach { operationRow(it) }
        if (history.isNotEmpty()) {
            line(UPDATE_INSTALL_HISTORY, TuiTone.TITLE)
            history.forEach { line(it.label(strings)) }
        }
    })
    // The generic INSTALLING phase also represents lost receipts. Resolve it on entry.
    if (state.update.phase == INSTALLING && pending == null) inspect()
}

private val activeUpdatePhases = setOf(CHECKING, DOWNLOADING, VERIFYING, INSTALLING)
private val updateJobs = setOf(UPDATES_CHECK, UPDATES_DOWNLOAD, UPDATES_INSTALL)

private fun TuiBuilder.progress(completed: Long, total: Long?) {
    val fraction = total?.takeIf { it > 0 }?.let { (100.0 * completed / it).toInt().coerceIn(0, 100) }
    line(if (fraction == null) "$completed" else "${fraction}%    $completed / $total", TuiTone.ACCENT)
}

internal fun TuiApp.history() {
    push(TuiPane("operations", OPERATIONS, modal = true, searchable = true) {
        val jobs = app.operations.filter { matches(it.id) || matches(it.operation.wireName) ||
            matches(strings.operationPhase(it.phase, it.result?.code)) }
        if (jobs.isEmpty()) line(TUI_EMPTY, TuiTone.MUTED)
        jobs.forEach { operationRow(it) }
    })
}

internal fun TuiBuilder.operationRow(job: ControlOperation) {
    val title = job.operation.wireName + "    " + strings.operationPhase(job.phase, job.result?.code)
    row(button("job.${job.id}", title + "    " + job.id) { app.operationDetails(job) })
    job.completedUnits?.let { progress(it, job.totalUnits) }
}

private fun TuiApp.operationDetails(job: ControlOperation) {
    val id = job.id
    var cancellationRequested = false
    push(TuiPane("operation", OPERATIONS, modal = true) {
        val current = app.operations.singleOrNull { it.id == id } ?: job
        line(current.operation.wireName, TuiTone.TITLE)
        line(id, TuiTone.MUTED)
        val phase = if (cancellationRequested && !current.phase.terminal) ControlOperationPhase.CANCELLING else current.phase
        line(strings.operationPhase(phase, current.result?.code), TuiTone.ACCENT)
        current.completedUnits?.let { progress(it, current.totalUnits) }
        row(button("status", UiText.STATUS) { app.send(OPERATIONS_STATUS, "id" to id) },
            button("wait", if (current.phase.terminal) OPERATION_RESULT else OPERATION_WAIT, pane.waitingFor == null) {
                if (current.phase.terminal) app.send(OPERATIONS_WAIT, "id" to id)
                else pane.waitingFor = id
            })
        if (current.cancellable) row(button("cancel", CANCEL,
            enabled = phase != ControlOperationPhase.CANCELLING && app.pending?.request?.command?.operation != OPERATIONS_CANCEL,
            tone = TuiTone.WARNING) {
            app.confirm(CANCEL, current.operation.wireName) {
                app.send(OPERATIONS_CANCEL, "id" to id) { result ->
                    // This acknowledges only the request. The live job decides how it ends.
                    if (result.final && result.data["id"] == ControlValue.Text(id)) cancellationRequested = true
                    else app.notice = app.problem(ControlCode.INCOMPATIBLE_PROTOCOL)
                }
            }
        })
        if (current.operation == DIAGNOSTICS_EXPORT && current.phase == ControlOperationPhase.SUCCEEDED) {
            row(button("export", EXPORT_DIAGNOSTICS) { app.saveFile(OPERATIONS_WAIT, operationId = id) })
        }
    })
}
