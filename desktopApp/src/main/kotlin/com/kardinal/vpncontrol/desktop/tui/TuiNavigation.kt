package com.kardinal.vpncontrol.desktop.tui

import com.kardinal.vpncontrol.shared.ui.AppStrings
import com.kardinal.vpncontrol.shared.ui.UiText
import com.kardinal.vpncontrol.shared.ui.UiText.*

/** Edits use UTF-16 offsets only at character boundaries. No printable key is a shortcut here. */
internal class TuiField(
    initial: String = "",
    val secret: Boolean = false,
    private val multiline: Boolean = false,
) {
    private val buffer = StringBuilder(initial)
    private var cursor = initial.length
    var reveal = false
    val value: String get() = buffer.toString()
    val dirty: Boolean get() = buffer.length != original.length || !original.contentEquals(buffer)
    private val original = initial
    fun replace(text: String) {
        buffer.clear().append(text)
        cursor = text.length
    }

    fun insert(text: String) {
        val safe = text.replace("\r\n", "\n").replace('\r', '\n')
            .filter { !it.isISOControl() || it == '\n' || it == '\t' }
        val content = if (multiline) safe else safe.trimEnd('\n').replace('\n', ' ').replace('\t', ' ')
        buffer.insert(cursor, content)
        cursor += content.length
    }

    fun key(key: TuiKey): Boolean {
        if (key !in editKeys) return false
        fun boundary(previous: Boolean): Int {
            // JDK 17's character BreakIterator splits emoji and some spacing marks.
            // Use the exact same grapheme segmentation as cell wrapping.
            val clusters = TuiCells.grapheme.matcher(buffer)
            while (clusters.find()) {
                if (previous && clusters.end() >= cursor) return clusters.start()
                if (!previous && clusters.end() > cursor) return clusters.end()
            }
            return cursor
        }
        when (key) {
            TuiKey.HOME -> cursor = 0
            TuiKey.END -> cursor = buffer.length
            TuiKey.LEFT -> cursor = boundary(true)
            TuiKey.RIGHT -> cursor = boundary(false)
            TuiKey.CLEAR -> replace("")
            TuiKey.BACKSPACE -> {
                val start = boundary(true)
                buffer.delete(start, cursor)
                cursor = start
            }
            TuiKey.DELETE -> buffer.delete(cursor, boundary(false))
            else -> return false
        }
        return true
    }

    /** Only an explicitly revealed editor may put private material into a frame. */
    var caretIndex: Int? = null
        private set

    fun display(focused: Boolean): String {
        val caret = if (focused) "│" else ""
        if (secret && !reveal) {
            val mask = if (buffer.isEmpty()) "" else "••••••••"
            caretIndex = mask.length.takeIf { focused }
            return mask + caret
        }
        // A large pasted configuration must not displace the editor controls.
        val start = (cursor - 100).coerceAtLeast(0).let {
            if (it > 0 && it < buffer.length && buffer[it].isLowSurrogate()) it - 1 else it
        }
        val end = (cursor + 100).coerceAtMost(buffer.length).let {
            if (it < buffer.length && buffer[it].isLowSurrogate()) it + 1 else it
        }
        caretIndex = (cursor - start + if (start > 0) 1 else 0).takeIf { focused }
        return ((if (start > 0) "…" else "") + buffer.substring(start, cursor) + caret +
            buffer.substring(cursor, end) + (if (end < buffer.length) "…" else "")).replace('\n', '↵')
    }

    private companion object {
        val editKeys = setOf(TuiKey.HOME, TuiKey.END, TuiKey.LEFT, TuiKey.RIGHT,
            TuiKey.CLEAR, TuiKey.BACKSPACE, TuiKey.DELETE)
    }
}

/** Retain one cursor and list position per page, including a temporarily covered parent. */
internal class TuiPane(
    val name: String,
    val title: UiText,
    val modal: Boolean = false,
    val searchable: Boolean = false,
    val dirty: () -> Boolean = { false },
    val build: TuiBuilder.() -> Unit,
) {
    var focus: String? = null
    var offset = 0
    var reveal = true
    val search = TuiField()
    var searching = false
    var blocked = false
    var waitingFor: String? = null
    var error: TuiItem? = null
    fun focus(id: String?) {
        focus = id
        reveal = true
    }
}

internal class TuiBinding(
    val field: TuiField? = null,
    val adjust: ((Int) -> Unit)? = null,
    val invoke: () -> Unit,
)

/** Bind controls during composition. Hidden, filtered and disabled items never enter the dispatch table. */
internal class TuiBuilder(val app: TuiApp, val pane: TuiPane) {
    val strings: AppStrings get() = app.strings
    val rows = mutableListOf<List<TuiItem>>()
    val buttons = mutableListOf<TuiItem>()
    val actions = linkedMapOf<String, TuiBinding>()
    fun label(key: UiText) = strings.get(key)
    fun line(text: String, tone: TuiTone = TuiTone.NORMAL) { rows += listOf(TuiItem(text, tone = tone)) }
    fun line(text: UiText, tone: TuiTone = TuiTone.NORMAL) = line(label(text), tone)
    fun row(vararg items: TuiItem) { if (items.isNotEmpty()) rows.add(items.toList()) }
    fun matches(text: String) = !pane.searching || text.contains(pane.search.value.trim(), ignoreCase = true)
    fun button(id: String, text: String, enabled: Boolean = true, tone: TuiTone = TuiTone.NORMAL,
        selected: Boolean = false, adjust: ((Int) -> Unit)? = null, action: () -> Unit): TuiItem {
        if (enabled) check(actions.put(id, TuiBinding(adjust = adjust, invoke = action)) == null)
        return TuiItem(text, id, enabled, tone, selected)
    }
    fun button(id: String, key: UiText, enabled: Boolean = true, tone: TuiTone = TuiTone.NORMAL,
        selected: Boolean = false, action: () -> Unit) = button(id, label(key), enabled, tone, selected, action = action)

    fun field(id: String, key: UiText, value: TuiField, enter: () -> Unit = { app.advance(1) }) {
        check(actions.put(id, TuiBinding(field = value, invoke = enter)) == null)
        val prefix = label(key) + "  "
        row(TuiItem(prefix + value.display(pane.focus == id), id, tone = TuiTone.ACCENT,
            caret = value.caretIndex?.plus(prefix.length)))
        if (value.secret) row(button("$id.reveal", if (value.reveal) TUI_HIDE else TUI_REVEAL,
            tone = TuiTone.WARNING) { value.reveal = !value.reveal },
            button("$id.clear", TUI_CLEAR) { value.replace(""); pane.focus(id) })
    }

    fun toggle(id: String, key: UiText, checked: Boolean, enabled: Boolean = true, change: (Boolean) -> Unit) {
        row(button(id, (if (checked) "☑ " else "☐ ") + label(key), enabled, selected = checked,
            adjust = { change(it > 0) }) { change(!checked) })
    }

    fun save(action: () -> Unit) {
        buttons += button("save", SAVE, !pane.blocked, TuiTone.ACCENT, action = action)
    }

    fun compose(): TuiPage {
        if (pane.searching) {
            field("filter", TUI_SEARCH, pane.search)
            row(button("clear-filter", TUI_CLEAR) { pane.searching = false; pane.search.replace(""); pane.focus(null) })
        }
        pane.build(this)
        val tabs = if (pane.modal) emptyList() else tabKeys.mapIndexed { index, key ->
            button("tab.$index", "${index + 1} " + label(key), selected = app.tab == index) { app.switch(index) }
        }
        val header = buildList {
            if (pane.name != "help") add(button("help", TUI_HELP) { app.help() })
            add(button("exit", EXIT) { app.exit() })
        }
        val footer = buildList {
            if (!pane.modal) add(button("actions", TUI_ACTIONS) { app.palette() })
            if (pane.searchable) add(button("search", TUI_SEARCH) { app.search() })
            addAll(buttons)
            add(button("back", when {
                pane.title == CANCEL -> TUI_BACK
                buttons.any { it.id == "save" || it.id == "confirm" } -> CANCEL
                pane.modal -> CLOSE
                else -> TUI_BACK
            }) { app.back() })
            if (!pane.modal) add(button("diagnostics", EXPORT_DIAGNOSTICS) { app.exportDiagnostics() })
        }
        val title = if (pane.modal) label(pane.title) else label(APP_TITLE) + "  ·  " + label(pane.title)
        return TuiPage(title, rows, tabs, header, footer, pane.modal, app.rtl,
            app.failureNotice ?: pane.error ?: app.notice)
    }
}

internal val tabKeys = listOf(TAB_MAIN, TAB_PROFILE, TAB_LOCATIONS, TAB_STATS, TAB_RULES)
