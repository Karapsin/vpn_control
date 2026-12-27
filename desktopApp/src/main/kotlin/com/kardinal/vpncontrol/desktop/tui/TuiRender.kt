package com.kardinal.vpncontrol.desktop.tui

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.graphics.lerp
import com.kardinal.vpncontrol.shared.ui.VpnControlColors as Palette

/** Absolute cursor positions also stop differences in glyph shaping from shifting adjacent buttons. */
internal object TuiRender {
    private const val CSI = "\u001b["

    fun paint(screen: List<TuiLine>, columns: Int, inset: Int, modal: Boolean, focus: String?): String = buildString {
        for ((y, line) in screen.withIndex()) {
            val position = 2f * y / screen.lastIndex.coerceAtLeast(1)
            val background = when {
                line.band != TuiBand.BODY || modal -> Palette.Surface
                position <= 1f -> lerp(Palette.Navy950, Palette.Navy800, position)
                else -> lerp(Palette.Navy800, Palette.Navy700, position - 1f)
            }
            move(0, y)
            style(Palette.TextMuted, background)
            append(CSI).append("2K")
            if (inset > 0) {
                val corners = when {
                    y == 0 && line.band == TuiBand.TITLE -> "╭╮"
                    y == screen.lastIndex && line.band == TuiBand.FOOTER -> "╰╯"
                    line.band == TuiBand.DIVIDER -> "├┤"
                    else -> null
                }
                if (corners != null) {
                    val rule = CharArray(columns) { '─' }
                    for (span in line.spans) {
                        rule[span.x - 1] = ' '
                        rule[span.x + span.width] = ' '
                    }
                    rule[0] = corners[0]
                    rule[columns - 1] = corners[1]
                    append(rule)
                } else {
                    append('│')
                    move(columns - 1, y)
                    append('│')
                }
            }
            for (span in line.spans) {
                if (span.width == 0) continue
                move(span.x, y)
                val item = span.item
                val focused = item.enabled && item.id != null && item.id == focus
                val semantic = when (item.tone) {
                    TuiTone.SUCCESS -> Palette.Success
                    TuiTone.WARNING -> Palette.Warning
                    TuiTone.DANGER -> Palette.Error
                    else -> null
                }
                val foreground = when {
                    !item.enabled -> Palette.TextMuted
                    focused && item.tone == TuiTone.SUCCESS -> Palette.OnSuccess
                    focused -> Palette.Navy950
                    item.tone == TuiTone.SUCCESS -> Palette.OnSuccess
                    semantic != null -> semantic
                    item.selected || item.tone == TuiTone.TITLE -> Palette.TextPrimary
                    item.tone == TuiTone.MUTED && (position < 1.5f || modal) -> Palette.TextMuted
                    item.id != null || item.tone == TuiTone.ACCENT -> Palette.Accent
                    else -> Palette.TextSecondary
                }
                val fill = when {
                    !item.enabled -> Palette.SurfaceElevated
                    focused -> semantic ?: Palette.Accent
                    item.tone == TuiTone.SUCCESS -> Palette.Success
                    item.selected -> Palette.Navy700
                    item.id != null -> Palette.SurfaceElevated
                    else -> background
                }
                style(foreground, fill, item.selected || focused || item.tone == TuiTone.TITLE, focused)
                append(span.text)
            }
        }
        append(CSI).append("0m")
        move(0, 0)
    }

    private fun StringBuilder.move(x: Int, y: Int) {
        append(CSI).append(y + 1).append(';').append(x + 1).append('H')
    }

    private fun StringBuilder.style(foreground: Color, background: Color, bold: Boolean = false, underline: Boolean = false) {
        append(CSI).append('0')
        if (bold) append(";1")
        if (underline) append(";4")
        append(";38;2")
        rgb(foreground)
        append(";48;2")
        rgb(background)
        append('m')
    }

    private fun StringBuilder.rgb(color: Color) {
        val argb = color.toArgb()
        append(';').append(argb ushr 16 and 255)
        append(';').append(argb ushr 8 and 255)
        append(';').append(argb and 255)
    }
}
