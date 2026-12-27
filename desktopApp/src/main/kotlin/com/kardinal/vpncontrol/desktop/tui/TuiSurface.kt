package com.kardinal.vpncontrol.desktop.tui

/** Presentation only. No terminal escape sequences, controller credentials or raw private inputs. */
internal enum class TuiTone { NORMAL, TITLE, MUTED, ACCENT, SUCCESS, WARNING, DANGER }

internal data class TuiItem(
    val label: String,
    val id: String? = null,
    val enabled: Boolean = true,
    val tone: TuiTone = TuiTone.NORMAL,
    val selected: Boolean = false,
    val caret: Int? = null,
)

internal data class TuiPage(
    val title: String,
    val rows: List<List<TuiItem>>,
    val tabs: List<TuiItem> = emptyList(),
    val header: List<TuiItem> = emptyList(),
    val footer: List<TuiItem> = emptyList(),
    val modal: Boolean = false,
    val rtl: Boolean = false,
    val notice: TuiItem? = null,
)

/** All coordinates are zero-based terminal cells. One target per visible fragment. */
internal data class TuiTarget(val id: String, val x: Int, val y: Int, val width: Int)
internal data class TuiSize(val columns: Int, val rows: Int)
internal data class TuiFrame(
    val ansi: String,
    val targets: List<TuiTarget>,
    val offset: Int,
    val maxOffset: Int,
    val viewportHeight: Int,
)

internal enum class TuiKey {
    UP, DOWN, LEFT, RIGHT, PAGE_UP, PAGE_DOWN, HOME, END, TAB, BACK_TAB,
    ENTER, ESCAPE, BACKSPACE, DELETE, ACTIONS, INTERRUPT, SUSPEND, CLEAR,
}

internal sealed interface TuiEvent {
    data class Key(val key: TuiKey) : TuiEvent
    /** Printable input including space. A paste must never invoke shortcuts. */
    data class Text(val text: String, val paste: Boolean = false) : TuiEvent {
        override fun toString() = "Text(<redacted>)"
    }
    data class Click(val x: Int, val y: Int) : TuiEvent
    data class Scroll(val lines: Int) : TuiEvent
    data object End : TuiEvent
}
