package com.kardinal.vpncontrol.desktop.tui

import java.util.regex.Pattern

/** Measure once in terminal cells. UTF-16 offsets are never used as screen coordinates. */
internal object TuiCells {
    data class Piece(val text: String, val width: Int, val hasCaret: Boolean = false)

    val grapheme: Pattern = Pattern.compile("\\X")

    fun wrap(label: String, columns: Int, caret: Int? = null): List<Piece> {
        require(columns > 0)
        val cursor = caret?.takeIf { it in label.indices }
        if (label.length <= columns && label.all { it in ' '..'~' }) {
            return listOf(Piece(label, label.length, cursor != null))
        }
        val text = printable(label)
        val caretOffset = cursor?.let { printable(label.substring(0, it)).length } ?: -1
        var caretInLine = -1
        val matcher = grapheme.matcher(text)
        val pieces = ArrayList<Piece>()
        val line = StringBuilder()
        var width = 0
        var space = -1
        var beforeSpace = 0

        fun emit(end: Int = line.length, cells: Int = width) {
            pieces.add(Piece(line.substring(0, end), cells, caretInLine in 0 until end))
            val consumedSpace = if (end < line.length) 1 else 0
            line.delete(0, end + consumedSpace)
            if (caretInLine >= 0) caretInLine -= end + consumedSpace
            width -= cells + consumedSpace
            space = -1
        }

        while (matcher.find()) {
            val start = matcher.start()
            val end = matcher.end()
            val blank = text[start] == ' ' && end == start + 1
            val advance = clusterWidth(text, start, end)
            // Both the dotted base for an orphan mark and the replacement occupy one cell.
            val cells = if (advance in 1..columns) advance else 1
            if (width > 0 && width + cells > columns) {
                when {
                    blank -> {
                        emit()
                        continue
                    }
                    space > 0 -> emit(space, beforeSpace)
                    else -> emit()
                }
                // A space followed by a full line of narrow glyphs and then a wide glyph.
                if (width > 0 && width + cells > columns) emit()
            }
            if (blank) {
                space = line.length
                beforeSpace = width
            }
            if (caretOffset in start until end) caretInLine = line.length
            when {
                advance > columns -> line.append('\ufffd')
                advance == 0 -> line.append('◌').append(text, start, end)
                else -> line.append(text, start, end)
            }
            width += cells
        }
        if (line.isNotEmpty() || pieces.isEmpty()) emit()
        return pieces
    }

    /** Keep text in logical order for terminal bidi/shaping. Never allow labels to control the display. */
    private fun printable(raw: String): String = buildString(raw.length) {
        var i = 0
        while (i < raw.length) {
            val cp = raw.codePointAt(i)
            i += Character.charCount(cp)
            when {
                cp in 9..13 || cp == 0x2028 || cp == 0x2029 -> append(' ')
                Character.isISOControl(cp) || cp in 0xd800..0xdfff -> append('\ufffd')
                cp == 0x200c || cp == 0x200d -> if (isNotEmpty()) appendCodePoint(cp)
                Character.getType(cp) == Character.FORMAT.toInt() -> Unit
                else -> appendCodePoint(cp)
            }
        }
    }

    // A grapheme is indivisible for wrapping, but Linux still advances over its spacing
    // vowel signs, halfwidth kana modifiers and each leading Hangul consonant.
    private fun clusterWidth(text: String, start: Int, end: Int): Int {
        val first = text.codePointAt(start)
        if (first in 0x1f1e6..0x1f1ff) return 2 // Regional indicator flag.
        var width = 0
        var i = start
        while (i < end) {
            val cp = text.codePointAt(i)
            i += Character.charCount(cp)
            // Keycaps, emoji presentation, skin tones and joined pictographs share two cells.
            if (cp == 0x20e3 && text[start] in "#*0123456789") return 2
            if (width > 0 && (cp == 0xfe0f || cp == 0x200d && i < end || cp in 0x1f3fb..0x1f3ff) &&
                (first in 0x1f000..0x1faff || first in 0x203c..0x3299 || first == 0xa9 || first == 0xae)) return 2
            width += when {
                cp < 0x0300 -> 1
                cp == 0x200c || cp == 0x200d || cp == 0x3164 || cp == 0xffa0 -> 0
                cp in 0x1160..0x11ff || cp in 0xd7b0..0xd7c6 || cp in 0xd7cb..0xd7fb -> 0
                Character.getType(cp) == Character.NON_SPACING_MARK.toInt() ||
                    Character.getType(cp) == Character.ENCLOSING_MARK.toInt() -> 0
                isWide(cp) -> 2
                else -> 1
            }
        }
        return width
    }

    private fun isWide(cp: Int): Boolean {
        if (cp < 0x1100) return false
        val bound = wideBounds.binarySearch(cp)
        return (if (bound >= 0) bound + 1 else bound.inv()) % 2 == 1
    }

    // Unicode 16 East_Asian_Width, assigned W/F ranges plus the supplementary CJK planes.
    // Half-open pairs, with ambiguous characters narrow as on UTF-8 Linux terminals.
    private val wideBounds = intArrayOf(
        0x1100, 0x1160, 0x231a, 0x231c, 0x2329, 0x232b, 0x23e9, 0x23ed, 0x23f0, 0x23f1,
        0x23f3, 0x23f4, 0x25fd, 0x25ff, 0x2614, 0x2616, 0x2630, 0x2638, 0x2648, 0x2654,
        0x267f, 0x2680, 0x268a, 0x2690, 0x2693, 0x2694, 0x26a1, 0x26a2, 0x26aa, 0x26ac,
        0x26bd, 0x26bf, 0x26c4, 0x26c6, 0x26ce, 0x26cf, 0x26d4, 0x26d5, 0x26ea, 0x26eb,
        0x26f2, 0x26f4, 0x26f5, 0x26f6, 0x26fa, 0x26fb, 0x26fd, 0x26fe, 0x2705, 0x2706,
        0x270a, 0x270c, 0x2728, 0x2729, 0x274c, 0x274d, 0x274e, 0x274f, 0x2753, 0x2756,
        0x2757, 0x2758, 0x2795, 0x2798, 0x27b0, 0x27b1, 0x27bf, 0x27c0, 0x2b1b, 0x2b1d,
        0x2b50, 0x2b51, 0x2b55, 0x2b56, 0x2e80, 0x2e9a, 0x2e9b, 0x2ef4, 0x2f00, 0x2fd6,
        0x2ff0, 0x303f, 0x3041, 0x3097, 0x3099, 0x3100, 0x3105, 0x3130, 0x3131, 0x318f,
        0x3190, 0x31e6, 0x31ef, 0x321f, 0x3220, 0x3248, 0x3250, 0xa48d, 0xa490, 0xa4c7,
        0xa960, 0xa97d, 0xac00, 0xd7a4, 0xf900, 0xfa6e, 0xfa70, 0xfada, 0xfe10, 0xfe1a,
        0xfe30, 0xfe53, 0xfe54, 0xfe67, 0xfe68, 0xfe6c, 0xff01, 0xff61, 0xffe0, 0xffe7,
        0x16fe0, 0x16fe5, 0x16ff0, 0x16ff2, 0x17000, 0x187f8, 0x18800, 0x18cd6, 0x18cff, 0x18d09,
        0x1aff0, 0x1aff4, 0x1aff5, 0x1affc, 0x1affd, 0x1afff, 0x1b000, 0x1b123, 0x1b132, 0x1b133,
        0x1b150, 0x1b153, 0x1b155, 0x1b156, 0x1b164, 0x1b168, 0x1b170, 0x1b2fc, 0x1d300, 0x1d357,
        0x1d360, 0x1d377, 0x1f004, 0x1f005, 0x1f0cf, 0x1f0d0, 0x1f18e, 0x1f18f, 0x1f191, 0x1f19b,
        0x1f200, 0x1f203, 0x1f210, 0x1f23c, 0x1f240, 0x1f249, 0x1f250, 0x1f252, 0x1f260, 0x1f266,
        0x1f300, 0x1f321, 0x1f32d, 0x1f336, 0x1f337, 0x1f37d, 0x1f37e, 0x1f394, 0x1f3a0, 0x1f3cb,
        0x1f3cf, 0x1f3d4, 0x1f3e0, 0x1f3f1, 0x1f3f4, 0x1f3f5, 0x1f3f8, 0x1f43f, 0x1f440, 0x1f441,
        0x1f442, 0x1f4fd, 0x1f4ff, 0x1f53e, 0x1f54b, 0x1f54f, 0x1f550, 0x1f568, 0x1f57a, 0x1f57b,
        0x1f595, 0x1f597, 0x1f5a4, 0x1f5a5, 0x1f5fb, 0x1f650, 0x1f680, 0x1f6c6, 0x1f6cc, 0x1f6cd,
        0x1f6d0, 0x1f6d3, 0x1f6d5, 0x1f6d8, 0x1f6dc, 0x1f6e0, 0x1f6eb, 0x1f6ed, 0x1f6f4, 0x1f6fd,
        0x1f7e0, 0x1f7ec, 0x1f7f0, 0x1f7f1, 0x1f90c, 0x1f93b, 0x1f93c, 0x1f946, 0x1f947, 0x1fa00,
        0x1fa70, 0x1fa7d, 0x1fa80, 0x1fa8a, 0x1fa8f, 0x1fac7, 0x1face, 0x1fadd, 0x1fadf, 0x1faea,
        0x1faf0, 0x1faf9, 0x20000, 0x3fffe,
    )
}
