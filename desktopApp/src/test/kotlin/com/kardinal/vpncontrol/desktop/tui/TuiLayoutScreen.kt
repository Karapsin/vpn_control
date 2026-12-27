package com.kardinal.vpncontrol.desktop.tui

/** Minimal independent terminal for the fixture glyphs and the renderer's deliberately small CSI vocabulary. */
internal class TuiLayoutScreen(private val size: TuiSize) {
    private val cells = Array(size.rows) { Array(size.columns) { "?" } }
    private val styles = Array(size.rows) { Array(size.columns) { "" } }
    private val origins = Array(size.rows) { IntArray(size.columns) }
    private val escape = Regex("""\x1b\[([0-9;]*)([HKm])""")
    private val cluster = Regex("""\X""")

    fun draw(frame: TuiFrame): TuiLayoutScreen {
        var x = 0
        var y = 0
        var i = 0
        var style = ""
        val cleared = mutableSetOf<Int>()
        val ansi = frame.ansi
        while (i < ansi.length) {
            if (ansi[i] == '\u001b') {
                val match = requireNotNull(escape.matchAt(ansi, i)) { "Unexpected terminal instruction at $i" }
                val (args, op) = match.destructured
                when (op) {
                    "H" -> {
                        val (row, column) = args.split(';').map { it.toInt() - 1 }
                        y = row
                        x = column
                        check(y in cells.indices && x in cells[y].indices)
                    }
                    "K" -> {
                        check(args == "2")
                        cells[y].fill(" ")
                        styles[y].fill(style)
                        origins[y].fill(-1)
                        cleared.add(y)
                    }
                    "m" -> style = args
                }
                i = match.range.last + 1
                continue
            }
            val next = ansi.indexOf('\u001b', i).let { if (it < 0) ansi.length else it }
            for (glyph in cluster.findAll(ansi.substring(i, next))) {
                val text = glyph.value
                check(text.none { it.isISOControl() })
                val width = when (text.codePointAt(0)) {
                    in 0x4e00..0x9fff, in 0x1f300..0x1faff -> 2
                    else -> 1
                }
                check(x + width <= size.columns) { "Unexpected autowrap on row $y" }
                origins[y].fill(i, x, x + width)
                cells[y][x] = text
                styles[y][x++] = style
                if (width == 2) {
                    cells[y][x] = ""
                    styles[y][x++] = style
                }
            }
            i = next
        }
        check(cleared.size == size.rows && style == "0")
        return this
    }

    fun style(at: TuiTarget) = styles[at.y][at.x]
    fun text(at: TuiTarget) = cells[at.y].sliceArray(at.x until at.x + at.width).joinToString("")

    /** A cursor move is a hard boundary even when foreground and background are unchanged. */
    fun runs(y: Int): List<TuiTarget> = buildList {
        val row = origins[y]
        var x = 0
        while (x < row.size) {
            val start = x++
            while (x < row.size && row[x] == row[start]) x++
            add(TuiTarget("", start, y, x - start))
        }
    }

    override fun toString() = cells.joinToString("\n") { it.joinToString("") }
}
