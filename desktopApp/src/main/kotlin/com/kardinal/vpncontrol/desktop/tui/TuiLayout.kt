package com.kardinal.vpncontrol.desktop.tui

internal enum class TuiBand { TITLE, TABS, NOTICE, BODY, SCROLL, FOOTER, DIVIDER }

internal data class TuiSpan(
    val item: TuiItem,
    val text: String,
    val x: Int,
    val width: Int,
    val hasCaret: Boolean = false,
)
internal data class TuiLine(val band: TuiBand, val spans: List<TuiSpan> = emptyList())

/** Flow the complete page before clipping. Hit testing and the ANSI painter share these exact spans. */
internal object TuiLayout {
    fun render(page: TuiPage, size: TuiSize, focus: String?, offset: Int, reveal: Boolean): TuiFrame {
        val columns = size.columns.coerceIn(1, 4096)
        val rows = size.rows.coerceIn(1, 1024)
        val inset = if (columns >= 12 && rows >= 4) 2 else 0
        val inlineScroll = rows == 1 && columns >= 3
        val width = columns - inset * 2 - if (inlineScroll) 2 else 0
        val flow = Flow(width, page.rtl)
        val title = flow.lines(TuiBand.TITLE, listOf(TuiItem(page.title, tone = TuiTone.TITLE)) + page.header)
        val tabs = flow.lines(TuiBand.TABS, page.tabs)
        val footer = flow.lines(TuiBand.FOOTER, page.footer)
        val notice = flow.lines(TuiBand.NOTICE, listOfNotNull(page.notice))
        val body = page.rows.flatMap { row ->
            if (row.isEmpty()) listOf(TuiLine(TuiBand.BODY)) else flow.lines(TuiBand.BODY, row)
        }

        val total = title.size + tabs.size + notice.size + body.size + footer.size
        val scrollRows = when {
            total <= rows || rows == 1 -> 0
            columns > 1 -> 1
            rows >= 3 -> 2
            else -> 0
        }
        // If a translated header or footer is taller than the terminal, it joins the
        // scrollable rows. The up/down controls stay outside that viewport.
        val available = rows - scrollRows
        val minimum = minOf(3, body.size.coerceAtLeast(1), (available / 2).coerceAtLeast(1))
        var spare = available - minimum
        fun pin(group: List<TuiLine>): Boolean {
            if (group.size > spare) return false
            spare -= group.size
            return true
        }
        val pinTitle = pin(title)
        val pinFooter = pin(footer)
        val pinTabs = pinTitle && pin(tabs)
        val pinNotice = pinTabs && pin(notice)
        val divider = pinTabs && inset > 0 && spare > 0 && (total < rows || total > rows && rows >= 10)
        val head = buildList {
            if (pinTitle) addAll(title)
            if (pinTabs) addAll(tabs)
            if (divider) add(TuiLine(TuiBand.DIVIDER))
            if (pinNotice) addAll(notice)
        }
        val scrollable = buildList {
            if (!pinTitle) addAll(title)
            if (!pinTabs) addAll(tabs)
            if (!pinNotice) addAll(notice)
            addAll(body)
            if (!pinFooter) addAll(footer)
        }
        val height = available - head.size - if (pinFooter) footer.size else 0
        val maximum = (scrollable.size - height).coerceAtLeast(0)
        val current = if (reveal && focus != null) {
            showFocus(scrollable, focus, height, offset.coerceIn(0, maximum)).coerceIn(0, maximum)
        } else {
            offset.coerceIn(0, maximum)
        }

        val screen = buildList {
            addAll(head)
            repeat(height) { row -> add(scrollable.getOrNull(current + row) ?: TuiLine(TuiBand.BODY)) }
            if (maximum > 0) {
                val controls = scrollControls(current, maximum, height, width, inlineScroll)
                when {
                    inlineScroll -> set(0, first().copy(spans = first().spans + controls))
                    scrollRows == 1 -> add(TuiLine(TuiBand.SCROLL, controls))
                    scrollRows == 2 -> controls.forEach { add(TuiLine(TuiBand.SCROLL, listOf(it))) }
                }
            }
            if (pinFooter) addAll(footer)
        }.map { line ->
            line.copy(spans = line.spans.map { span ->
                val x = inset + span.x
                span.copy(x = if (page.rtl) columns - x - span.width else x)
            })
        }

        val targets = buildList {
            screen.forEachIndexed { y, line ->
                for (span in line.spans) {
                    val id = span.item.id ?: continue
                    if (span.item.enabled) add(TuiTarget(id, span.x, y, span.width))
                }
            }
        }
        val ansi = TuiRender.paint(screen, columns, inset, page.modal, focus)
        return TuiFrame(ansi, targets, current, maximum, height)
    }

    private fun showFocus(lines: List<TuiLine>, id: String, height: Int, offset: Int): Int {
        fun TuiLine.matches() = spans.any { it.item.enabled && it.item.id == id }
        val start = lines.indexOfFirst { it.matches() }
        if (start < 0) return offset
        var end = start + 1
        while (end < lines.size && lines[end].matches()) end++
        if (end - start > height) {
            val caret = (start until end).firstOrNull { y ->
                lines[y].spans.any { it.item.id == id && it.hasCaret }
            } ?: return start
            return offset.coerceIn(caret - height + 1, caret)
        }
        return when {
            start < offset -> start
            end > offset + height -> end - height
            else -> offset
        }
    }

    private fun scrollControls(offset: Int, maximum: Int, height: Int, width: Int, inline: Boolean): List<TuiSpan> {
        val size = when {
            inline || width < 6 -> 1
            width < 14 -> 3
            else -> 5
        }
        fun arrow(id: String, glyph: String, enabled: Boolean, x: Int): TuiSpan {
            val padding = " ".repeat(size / 2)
            return TuiSpan(TuiItem(glyph, id, enabled, TuiTone.ACCENT), padding + glyph + padding, x, size)
        }
        return buildList {
            add(arrow("scroll.up", "▲", offset > 0, if (inline) width else 0))
            val progress = "${offset + 1}–${offset + height} / ${maximum + height}"
            if (!inline && progress.length + 2 * size + 2 <= width) {
                add(TuiSpan(TuiItem(progress, tone = TuiTone.MUTED), progress, (width - progress.length) / 2, progress.length))
            }
            add(arrow("scroll.down", "▼", offset < maximum, if (inline) width + 1 else (width - size).coerceAtLeast(0)))
        }
    }

    /** Positions are logical until the final pass, so RTL mirrors the controls but never reverses a label. */
    private class Flow(val width: Int, val rtl: Boolean) {
        fun lines(band: TuiBand, items: List<TuiItem>): List<TuiLine> {
            val result = ArrayList<TuiLine>()
            val row = ArrayList<TuiSpan>()
            var next = 0

            fun finish() {
                if (row.isEmpty()) return
                val gap = width - next + 1
                val paired = band == TuiBand.BODY && row.size == 2 && width >= 36 &&
                    row.all { it.item.id == null && it.width <= width / 2 } && row[1].x <= width / 2
                val split = when {
                    band == TuiBand.TITLE && result.isEmpty() -> 1
                    band == TuiBand.FOOTER && row.size > 1 -> row.lastIndex
                    else -> row.size
                }
                result.add(TuiLine(band, row.mapIndexed { i, span ->
                    when {
                        paired && i == 1 -> span.copy(x = width / 2)
                        i >= split -> span.copy(x = span.x + gap)
                        else -> span
                    }
                }))
                row.clear()
                next = 0
            }

            for (item in items) {
                val border = when {
                    item.id == null || width < 4 -> 0
                    width >= 40 && band == TuiBand.BODY -> 2
                    else -> 1
                }
                val marker = if (item.selected && width >= 8) "● " else ""
                val available = width - 2 * border - marker.length
                val pieces = TuiCells.wrap(item.label, available, item.caret)
                for ((index, piece) in pieces.withIndex()) {
                    val empty = item.id != null && piece.text.isBlank()
                    val text = if (empty) "…" else piece.text
                    val cells = (if (empty) 1 else piece.width) + marker.length + 2 * border
                    val outlined = pieces.size > 1 && border > 0
                    val mark = if (index == 0) marker else " ".repeat(marker.length)
                    val decorated = if (rtl) text + mark.reversed() else mark + text
                    val label = when {
                        outlined -> {
                            val sides = when (index) {
                                0 -> "╭╮"
                                pieces.lastIndex -> "╰╯"
                                else -> "││"
                            }
                            val pad = " ".repeat(border - 1)
                            val fill = " ".repeat(width - cells)
                            val inner = if (rtl) fill + decorated else decorated + fill
                            sides[0] + pad + inner + pad + sides[1]
                        }
                        border == 2 -> "[ $decorated ]"
                        border == 1 -> "[$decorated]"
                        else -> decorated
                    }
                    if (pieces.size > 1 || next + cells > width) finish()
                    row.add(TuiSpan(item, label, next, if (outlined) width else cells, piece.hasCaret))
                    next += cells + 1
                    if (pieces.size > 1) finish()
                }
            }
            finish()
            return result
        }
    }
}
