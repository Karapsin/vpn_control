package com.kardinal.vpncontrol.desktop.tui

import com.kardinal.vpncontrol.control.ControlDocumentCodec
import com.kardinal.vpncontrol.control.ControlProtocolException
import com.kardinal.vpncontrol.desktop.*
import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.model.ControlOperationId.*
import com.kardinal.vpncontrol.shared.ui.AppStrings
import com.kardinal.vpncontrol.shared.ui.UiText.*
import kotlinx.coroutines.*
import java.io.IOException
import java.util.Locale

internal object DesktopTui {
    fun handleArgs(
        args: Array<String>,
        linux: Boolean = currentDesktopControlPlatform() == ControlPlatform.LINUX,
        print: (String) -> Unit = ::desktopCliPrintLine,
        error: (String) -> Unit = { writeDesktopCliLine(System.err, it) },
        run: () -> Int = ::interactive,
    ): Int? {
        if (args.firstOrNull() != "tui" || !linux || args.size > 1 && args.toList() != listOf("tui", "--help")) return null
        val strings = AppStrings(AppLanguage.SYSTEM.effective(Locale.getDefault().language))
        if (args.size == 2) {
            print(help(strings))
            return 0
        }
        return try {
            run()
        } catch (failure: Exception) {
            val code = (failure as? ControlProtocolException)?.code ?: ControlCode.UNAVAILABLE
            error(if (failure is IOException && failure.message == "TTY_REQUIRED") strings.get(TUI_TERMINAL)
                else strings.format(OPERATION_FAILED, code.wireName))
            code.exitCode
        }
    }

    private fun help(strings: AppStrings) = with(strings) {
        listOf("vpn-control [--state-dir PATH] tui [--help]",
            "1–5  " + tabKeys.joinToString(" · ") { get(it) },
            "Tab / Shift+Tab / ↑ ↓ ← → / PgUp / PgDn  " + get(TUI_NAVIGATE),
            "Enter / Space  " + get(TUI_ACTIVATE),
            "/  " + get(TUI_SEARCH), "Ctrl+P  " + get(TUI_ACTIONS),
            "?  " + get(TUI_HELP), "Esc  " + get(TUI_BACK), "q / Ctrl+C  " + get(EXIT),
            get(TUI_DETACH)).joinToString("\n")
    }

    private fun interactive(): Int = LinuxTerminal().use { terminal ->
        terminal.open()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        try {
            do {
                val pending = scope.async { connectTerminal(scope) }
                val session = awaitAttachment(pending, terminal::size, terminal::write,
                    { terminal.read(80) }, terminal::suspendProcess) ?: break
                val again = session.use { runLoop(terminal, scope, it) }
            } while (again)
            0
        } finally {
            scope.cancel()
        }
    }

    /** Attachment may involve a cold JVM start or a busy owner. Even this first frame is detachable. */
    internal fun <T> awaitAttachment(
        pending: Deferred<T>, size: () -> TuiSize, write: (String) -> Unit,
        read: () -> List<TuiEvent>, suspendProcess: () -> Unit,
    ): T? {
        val strings = AppStrings(AppLanguage.SYSTEM.effective(Locale.getDefault().language))
        val page = TuiPage(strings.get(APP_TITLE),
            listOf(listOf(TuiItem(strings.get(OPERATION_RUNNING), tone = TuiTone.ACCENT))),
            header = listOf(TuiItem(strings.get(EXIT), "exit")))
        var previous: String? = null
        while (!pending.isCompleted) {
            val current = size()
            val frame = TuiLayout.render(page, current, "exit", 0, true)
            if (previous != frame.ansi) write(frame.ansi)
            previous = frame.ansi
            for (event in read()) {
                if (event == TuiEvent.Key(TuiKey.SUSPEND)) {
                    suspendProcess()
                    previous = null
                    break
                }
                val exit = when (event) {
                    TuiEvent.End -> true
                    is TuiEvent.Text -> !event.paste && event.text == "q"
                    is TuiEvent.Key -> event.key == TuiKey.INTERRUPT || event.key == TuiKey.ESCAPE
                    is TuiEvent.Click -> current == size() && frame.targets.any {
                        it.id == "exit" && it.y == event.y && event.x in it.x until it.x + it.width
                    }
                    else -> false
                }
                if (exit) {
                    pending.cancel()
                    return null
                }
            }
        }
        return runBlocking { pending.await() }
    }

    private fun runLoop(terminal: LinuxTerminal, scope: CoroutineScope, session: DesktopRemoteControlSession): Boolean {
        val app = TuiApp(requireNotNull(session.presentations.value), fileIO = TuiFileIO(scope))
        var previous: String? = null
        var pending: Deferred<ControlResult>? = null
        var logRead: Deferred<ControlResult>? = null
        var lastLog = Long.MIN_VALUE
        var lastStatus = Long.MIN_VALUE
        var status: Deferred<ControlResult>? = null
        val start = System.nanoTime()
        fun read(operation: ControlOperationId): Deferred<ControlResult>? {
            val request = app.backgroundRequest(operation) ?: return null
            return scope.async { session.submit(request) }
        }
        var shown: TuiPane? = null
        var shownSize = terminal.size()
        fun paint() {
            val size = terminal.size()
            if (shown !== app.pane || size != shownSize) terminal.discardPendingPointer()
            shown = app.pane
            shownSize = size
            val ansi = app.render(size).ansi
            if (previous != ansi) terminal.write(ansi)
            previous = ansi
        }
        try {
            while (!app.done && !app.reconnect) {
                val time = (System.nanoTime() - start) / 1_000_000
                app.observe(session.presentations.value, session.snapshots.value.operations,
                    session.connectionFailure.value ?: session.presentationFailure.value)
                if (status?.isCompleted == true) {
                    val result = runBlocking { status.await() }
                    if (result.ok) {
                        app.unreadable = "UNREADABLE_WORKSPACE_KEPT" in result.warnings
                        app.redraw = true
                    }
                    status = null
                }
                if (status == null && time >= lastStatus && app.failure == null) {
                    status = read(ControlOperationId.STATUS)
                    lastStatus = time + 5_000
                }
                if (logRead?.isCompleted == true) {
                    val result = runBlocking { logRead.await() }
                    if (result.ok) {
                        app.logs = desktopFrontendLogs(result)
                        app.redraw = true
                    }
                    logRead = null
                }
                if (logRead == null && time >= lastLog && app.failure == null && app.tab == 3) {
                    logRead = read(LOGS)
                    lastLog = time + 1_000
                }

                val work = app.pending
                if (work != null) {
                    if (work.request.command.operation == UPDATES_INSTALL) {
                        // pkttyagent owns /dev/tty through the exact protected handoff.
                        val result = terminal.withRestoredTerminal {
                            val response = DesktopLinuxInstallClient().execute(DesktopCliCommand.ControlSubmit(work.request))
                            ControlDocumentCodec.decodeResult(desktopCliJsonResponse(work.request, response).message)
                        }
                        previous = null
                        app.complete(work, result)
                    } else if (pending == null) {
                        pending = scope.async {
                            try {
                                val result = work.output?.export(work.request, session) ?: session.submit(work.request)
                                if (result.ok && work.request.command.operation != QUIT) {
                                    session.refresh()
                                    session.presentation()
                                }
                                result
                            } catch (cancelled: CancellationException) { throw cancelled }
                            catch (_: Exception) { work.error(ControlCode.OUTCOME_UNKNOWN) }
                        }
                    } else if (pending.isCompleted) {
                        val completed = pending
                        pending = null
                        app.complete(work, runBlocking { completed.await() })
                    }
                }
                if (app.done) break
                // Other terminals may still hold an installed-image lease during someone else's upgrade.
                if (app.failure != null && installationPending()) break
                paint()
                val batch = terminal.read(80)
                app.dispatchInput(batch, shownSize, terminal::size, { app.render(shownSize) }) {
                    terminal.suspendProcess()
                    previous = null
                }
            }
        } finally {
            logRead?.cancel()
            status?.cancel()
            pending?.cancel()
        }
        return app.reconnect && !app.done
    }

    private fun installationPending(): Boolean = runCatching {
        var pending = false
        DesktopLinuxInstallAdmission.enter(allowPendingControl = true, onPendingControl = { pending = true }).close()
        pending
    }.getOrDefault(false)
}

internal fun TuiApp.dispatchInput(
    batch: List<TuiEvent>, sizeAtRead: TuiSize, currentSize: () -> TuiSize,
    paint: () -> Unit, suspendProcess: () -> Unit,
) {
    if (batch.isEmpty()) return
    val original = pane
    val shownTargets = render(sizeAtRead).targets
    val existingWork = pending
    var stalePointer = false
    for (input in batch) {
        if (input == TuiEvent.Key(TuiKey.SUSPEND)) {
            suspendProcess()
            redraw = true
            break
        }
        if (input is TuiEvent.Click && (stalePointer || currentSize() != sizeAtRead ||
                render(sizeAtRead).targets != shownTargets)) {
            redraw = true
            continue
        }
        if (redraw) paint()
        event(input)
        // All reports in one read refer to the same visible frame. A disabled
        // control leaves that frame intact. Scrolling and navigation invalidate it.
        if (input is TuiEvent.Scroll || pane !== original) stalePointer = true
        // Hand off a confirmed action before reading any shortcut that could detach.
        if (done || reconnect || pending !== existingWork) break
    }
}
