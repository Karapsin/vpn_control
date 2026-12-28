package com.kardinal.vpncontrol.desktop.tui

import androidx.compose.ui.unit.LayoutDirection
import com.kardinal.vpncontrol.desktop.*
import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.shared.ui.AppStrings
import com.kardinal.vpncontrol.shared.ui.UiText
import com.kardinal.vpncontrol.shared.ui.UiText.*
import com.kardinal.vpncontrol.shared.ui.appLayoutDirection
import java.nio.file.Path
import java.util.Locale

/** All navigation, drafts, focus, geometry and completion handlers are confined to the terminal loop. */
internal class TuiApp(
    initial: DesktopPresentationSnapshot,
    val workingDirectory: Path = Path.of("").toAbsolutePath(),
    val fileIO: TuiFileIO = TuiFileIO(),
    private val now: () -> Long = { System.nanoTime() / 1_000_000 },
) {
    var presentation = initial
        private set
    var state = initial.frontend
        private set
    var strings = stringsFor(state.settings.language)
        private set
    val rtl: Boolean get() = appLayoutDirection(strings.language) == LayoutDirection.Rtl
    var operations = emptyList<ControlOperation>()
        private set
    var logs = emptyList<ConnectionLogEntry>()
    var logFailure: ControlCode? = null
    var statusFailure: ControlCode? = null
    var failure: ControlCode? = null
        private set
    var unreadable = false
    var notice: TuiItem? = null
    val failureNotice: TuiItem?
        get() = failure?.let {
            if (it == ControlCode.UNAVAILABLE) TuiItem(strings.get(TUI_CONTROLLER_UNAVAILABLE), tone = TuiTone.DANGER)
            else problem(it)
        }
    var tab = 0
        private set
    var done = false
    var reconnect = false
    var pending: TuiWork? = null
    var redraw = true
    val stack = ArrayDeque<TuiPane>()
    val pane: TuiPane get() = stack.last()
    private var actions: Map<String, TuiBinding> = emptyMap()
    private var frame: TuiFrame? = null
    private var size: TuiSize? = null
    private var lastClick: TuiEvent.Click? = null
    private var clickedAt = 0L
    private var tracking: String? = null

    init { switch(0) }

    fun observe(next: DesktopPresentationSnapshot?, jobs: List<ControlOperation>, code: ControlCode?) {
        if (next != null && (next.controllerId != presentation.controllerId ||
                next.configurationRevision < presentation.configurationRevision)) {
            failure = ControlCode.CONFLICT
            redraw = true
            return
        }
        if (failure != code || jobs != operations) redraw = true
        failure = code
        operations = jobs
        if (code == null && next != null && next !== presentation && next != presentation) {
            val previous = state.update
            val revisionChanged = presentation.configurationRevision != next.configurationRevision
            presentation = next
            state = next.frontend
            // Help may cover the question while a different client replaces the
            // package. Returning to the original bytes cannot revive that prompt.
            if (previous.preparedAssetId != null && (revisionChanged || !previous.stillPrepared(state.update))) {
                stack.firstOrNull { it.name == "confirm" && it.title == UPDATE_INSTALL }?.blocked = true
            }
            strings = stringsFor(state.settings.language)
            redraw = true
        }
        // The live view keeps polling while the user can inspect or cancel the job.
        // Once terminal, fetch the exact result once. Leaving the view drops the wait.
        fileIO.drain(this)
        pane.waitingFor?.let { id ->
            if (failure == null && pending == null && jobs.none { it.id == id && !it.phase.terminal }) {
                pane.waitingFor = null
                send(ControlOperationId.OPERATIONS_WAIT, "id" to id)
            }
        }
        tracking?.let { id ->
            val op = jobs.singleOrNull { it.id == id } ?: return@let
            if (op.phase.terminal) {
                tracking = null
                notice = operationFeedback(op.operation, requireNotNull(op.result))
                redraw = true
            }
        }
    }

    fun render(newSize: TuiSize): TuiFrame {
        if (!redraw && size == newSize) return checkNotNull(frame)
        val builder = TuiBuilder(this, pane)
        var page = builder.compose()
        actions = builder.actions
        if (pane.focus !in actions) {
            val first = actions.keys.firstOrNull()
            pane.focus(if (pane.modal && first in setOf("help", "exit")) "back" else first)
            // A field that receives the initial focus must show its caret in this frame.
            if (actions[pane.focus]?.field != null) page = TuiBuilder(this, pane).compose()
        }
        val next = TuiLayout.render(page, newSize, pane.focus, pane.offset, pane.reveal || size != newSize)
        pane.offset = next.offset
        pane.reveal = false
        frame = next
        size = newSize
        redraw = false
        return next
    }

    fun advance(steps: Int) {
        if (actions.isEmpty()) return
        val index = actions.keys.indexOf(pane.focus)
        pane.focus(actions.keys.elementAt(Math.floorMod(index + steps, actions.size)))
        redraw = true
    }

    private fun scroll(lines: Int) {
        val display = frame ?: return
        pane.offset = (pane.offset + lines).coerceIn(0, display.maxOffset)
        pane.reveal = false
        redraw = true
    }

    /** Only dispatch IDs in the frame the user saw. The caller redraws between decoded events. */
    fun event(event: TuiEvent) {
        if (done || reconnect) return
        val focused = actions[pane.focus]
        val field = focused?.field
        val hit = (event as? TuiEvent.Click)?.let(::target)
        // A pending save freezes the draft. Back and Exit may be in the scrollable
        // rows on a small terminal, so viewport movement must remain available.
        val frozen = pending?.let { it.pane === pane && it.freezeDraft } == true
        if (frozen) {
            when (event) {
                TuiEvent.End, is TuiEvent.Scroll -> Unit
                is TuiEvent.Key -> if (event.key !in pendingNavigation) return
                is TuiEvent.Text -> if (field != null || event != TuiEvent.Text("q")) return
                is TuiEvent.Click -> when (hit) {
                    "exit" -> return exit()
                    "back" -> return back()
                    "scroll.up", "scroll.down" -> Unit
                    else -> return
                }
            }
        }
        redraw = true
        when (event) {
            TuiEvent.End -> done = true
            is TuiEvent.Scroll -> scroll(event.lines)
            is TuiEvent.Click -> {
                val id = hit ?: return
                when (id) {
                    "scroll.up" -> scroll(-1)
                    "scroll.down" -> scroll(1)
                    else -> {
                        val control = actions[id] ?: return
                        val at = now()
                        if (lastClick == event && at - clickedAt in 0 until 260) return
                        lastClick = event
                        clickedAt = at
                        pane.focus(id)
                        if (control.field == null) activate(control)
                    }
                }
            }
            is TuiEvent.Text -> {
                if (field != null) {
                    field.insert(event.text)
                    pane.reveal = true
                    return
                }
                if (event.paste) return
                when (event.text) {
                    "1", "2", "3", "4", "5" -> if (!pane.modal) switch(event.text.toInt() - 1)
                    "/" -> search()
                    "?" -> help()
                    "q" -> exit()
                    " " -> activate(focused)
                }
            }
            is TuiEvent.Key -> {
                if (field?.key(event.key) == true) { pane.reveal = true; return }
                when (event.key) {
                    TuiKey.ENTER -> activate(focused)
                    TuiKey.ESCAPE -> back()
                    TuiKey.INTERRUPT -> exit()
                    TuiKey.TAB, TuiKey.DOWN -> advance(1)
                    TuiKey.BACK_TAB, TuiKey.UP -> advance(-1)
                    TuiKey.LEFT, TuiKey.RIGHT -> {
                        val delta = if ((event.key == TuiKey.LEFT) != rtl) -1 else 1
                        if (focused?.adjust != null) {
                            if (!revealHiddenFocus()) focused.adjust.invoke(delta)
                        } else advance(delta)
                    }
                    TuiKey.HOME -> { pane.focus(actions.keys.firstOrNull()); pane.offset = 0 }
                    TuiKey.END -> { pane.focus(actions.keys.lastOrNull()); pane.offset = frame?.maxOffset ?: 0 }
                    TuiKey.PAGE_UP, TuiKey.PAGE_DOWN -> {
                        val direction = if (event.key == TuiKey.PAGE_UP) -1 else 1
                        scroll(direction * ((frame?.viewportHeight ?: 1) - 1).coerceAtLeast(1))
                        if (frozen) return
                        // Keep keyboard activation visible, also on pages consisting largely of prose.
                        val visible = render(checkNotNull(size)).targets.map { it.id }.filter { it in actions }
                        val body = visible.filterNot { it.startsWith("tab.") || it in chrome }
                        (if (direction > 0) body.firstOrNull() else body.lastOrNull())?.let { pane.focus = it }
                        redraw = true
                    }
                    TuiKey.ACTIONS -> palette()
                    else -> Unit
                }
            }
        }
    }

    private fun target(event: TuiEvent.Click) =
        frame?.targets?.singleOrNull { it.y == event.y && event.x in it.x until it.x + it.width }?.id

    // Mouse scrolling preserves logical focus. Require a visible target before acting on it.
    private fun revealHiddenFocus(): Boolean {
        if (frame?.targets?.any { it.id == pane.focus } == true) return false
        pane.reveal = true
        redraw = true
        return true
    }

    private fun activate(control: TuiBinding?) {
        if (control == null || revealHiddenFocus()) return
        notice = null
        pane.error = null
        control.invoke()
    }

    fun push(child: TuiPane) {
        stack.addLast(child)
        redraw = true
    }

    fun pop() {
        if (stack.size > 1) stack.removeLast()
        redraw = true
    }

    fun switch(index: Int) {
        if (stack.any { it.dirty() }) {
            confirm(TUI_DISCARD) { stack.clear(); switch(index) }
            return
        }
        tab = index
        stack.clear()
        push(primary(index))
    }

    fun exit() {
        if (stack.none { it.dirty() }) {
            done = true
            return
        }
        // Exit supersedes a pending question. Cancel must return to the unsaved draft.
        if (pane.name == "confirm") pop()
        confirm(TUI_DISCARD) { done = true }
    }

    fun back() {
        when {
            pane.searching && pane.name != "actions" -> {
                pane.searching = false
                pane.search.replace("")
                pane.focus(null)
            }
            pane.dirty() -> confirm(TUI_DISCARD) { pop() }
            stack.size > 1 -> pop()
            tab != 0 -> switch(0)
            else -> exit()
        }
    }

    fun search() {
        if (!pane.searchable) return
        pane.searching = true
        pane.focus("filter")
        pane.offset = 0
    }

    fun confirm(key: UiText, detail: String = "", action: () -> Unit) {
        if (pane.name == "confirm") return
        val modal = TuiPane("confirm", key, modal = true) {
            line(key, TuiTone.WARNING)
            if (detail.isNotBlank()) line(detail)
            if (pane.blocked) row(app.problem(ControlCode.CONFLICT))
            buttons += button("confirm", TUI_CONFIRM, !pane.blocked, TuiTone.DANGER) {
                if (!pane.blocked) { pop(); action() }
            }
        }
        modal.focus("back")
        push(modal)
    }

    fun help() {
        if (pane.name == "help") return
        val source = pane
        val context = source.title
        push(TuiPane("help", TUI_HELP, modal = true) {
            line(context, TuiTone.TITLE)
            when (context) {
                TAB_PROFILE -> line(PROFILE_DESCRIPTION)
                ADD_NEW_SUBSCRIPTION, EDIT_SUBSCRIPTION -> line(DESKTOP_SUBSCRIPTION_URL_HELP)
                TAB_LOCATIONS, ADD_LOCATION, EDIT_LOCATION -> line(LOCATION_CONFIG_HELP)
                TAB_RULES, BYPASS_DOMAINS -> line(BYPASS_DOMAINS_DESCRIPTION)
                TAB_STATS -> line(STATS_DESCRIPTION)
                SETTINGS_HOME_SSH_ROUTE -> line(HOME_SSH_DESCRIPTION)
                SETTINGS_CUSTOM_DNS -> line(DNS_APPLIES_NEW_DESKTOP_SESSIONS)
                SETTINGS_UPDATE, UPDATE_STATUS -> line(UPDATE_INSTALL_WARNING)
                SETTINGS_SUBSCRIPTION_REFRESH -> line(CUSTOM_INTERVAL_HELP)
                SETTINGS_LANGUAGE -> line(SETTINGS_LANGUAGE_DIALOG_DESCRIPTION)
                SETTINGS_VPN_PROXY_MODE -> line(APP_MODE_DESKTOP_CHANGE_WARNING)
                else -> Unit
            }
            if (!source.modal) rows += tabKeys.mapIndexed { index, key ->
                TuiItem("${index + 1} ${label(key)}", tone = TuiTone.ACCENT)
            }
            fun shortcut(keys: String, text: UiText) {
                line("$keys   ${label(text)}", TuiTone.ACCENT)
            }
            shortcut("Tab / Shift+Tab • ↑ ↓ ← → • PgUp / PgDn", TUI_NAVIGATE)
            shortcut("Enter / Space", TUI_ACTIVATE)
            if (!source.modal) shortcut("Ctrl+P", TUI_ACTIONS)
            if (source.searchable) shortcut("/", TUI_SEARCH)
            shortcut("?", TUI_HELP)
            shortcut("Ctrl+U", TUI_CLEAR)
            shortcut("Esc", TUI_BACK)
            shortcut("q / Ctrl+C", EXIT)
            line(TUI_DETACH)
        })
    }

    private companion object {
        val pendingNavigation = setOf(TuiKey.INTERRUPT, TuiKey.ESCAPE, TuiKey.PAGE_UP, TuiKey.PAGE_DOWN)
        val chrome = setOf("help", "exit", "back", "actions", "search", "diagnostics", "filter", "clear-filter", "confirm", "save")
        fun stringsFor(code: String): AppStrings {
            val language = AppLanguage.entries.singleOrNull { it.code == code } ?: AppLanguage.SYSTEM
            return AppStrings(language.effective(Locale.getDefault().language))
        }
    }

    fun problem(code: ControlCode) = TuiItem(when (code) {
        ControlCode.CONFLICT -> strings.get(TUI_STALE)
        ControlCode.TIMEOUT, ControlCode.OUTCOME_UNKNOWN -> strings.get(TUI_UNKNOWN)
        ControlCode.CANCELLED -> strings.get(OPERATION_CANCELLED)
        else -> strings.format(OPERATION_FAILED, code.wireName)
    }, tone = if (code == ControlCode.CANCELLED) TuiTone.WARNING else TuiTone.DANGER)

    fun outcome(result: ControlResult): TuiItem = when {
        !result.ok -> problem(result.code)
        !result.final -> {
            tracking = result.operationId
            TuiItem(strings.get(OPERATION_RUNNING) + "  " + result.operationId.orEmpty(), tone = TuiTone.ACCENT)
        }
        else -> TuiItem(strings.get(OPERATION_SUCCEEDED), tone = TuiTone.SUCCESS)
    }
}
