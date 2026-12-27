package com.kardinal.vpncontrol.desktop.tui

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class TuiCellsTest {
    @Test fun countsGraphemesInTerminalCellsAndWrapsOnlyAtTheirBoundaries() {
        val latin = "e\u0301"
        val family = "👩🏽‍💻"
        val flag = "🇩🇪"
        val key = "1️⃣"
        val heart = "❤️"
        val glyphs = listOf("漢", "語", "Ａ", "한", "𠀀", family, flag, key, heart)
        for (glyph in glyphs) {
            val pieces = TuiCells.wrap("A$glyph$latin", 2)
            assertEquals(listOf("A", glyph, latin), pieces.map { it.text }, glyph)
            assertEquals(listOf(1, 2, 1), pieces.map { it.width }, glyph)
        }
        assertEquals(listOf(TuiCells.Piece("مَرْحَبًا", 5)), TuiCells.wrap("مَرْحَبًا", 5))
        assertEquals(listOf(TuiCells.Piece("◌\u0301", 1)), TuiCells.wrap("\u0301", 4))
        assertEquals(listOf(TuiCells.Piece("�", 1)), TuiCells.wrap("漢", 1))
    }

    @Test fun prefersWordBoundariesThenHardWrapsLongTechnicalNames() {
        assertEquals(listOf("VPN", "Control"), TuiCells.wrap("VPN Control", 9).map { it.text })
        assertEquals(listOf("one", "two", "abc", "def"), TuiCells.wrap("one two abcdef", 3).map { it.text })
        assertEquals(listOf("DNS", "設定", "一覧"), TuiCells.wrap("DNS 設定一覧", 5).map { it.text })
        val token = "Donaudampfschifffahrtsgesellschaft".repeat(100)
        for (columns in 1..32) {
            val pieces = TuiCells.wrap(token, columns)
            assertTrue(pieces.all { it.width in 1..columns && it.width == it.text.length })
            assertEquals(token, pieces.joinToString("") { it.text })
        }
    }

    @Test fun terminalControlsInvalidScalarsAndDirectionalOverridesCannotReachThePainter() {
        val unsafe = "\u001b[2J\u009b31m\u0007\u001b]52;;abc\u007f\u0000\r\n\t\u2028\u2029\u202eab\u2066cd\u2069\ud800"
        val printable = TuiCells.wrap(unsafe, 100).single().text
        assertEquals("�[2J�31m��]52;;abc��     abcd�", printable)
        assertTrue(printable.none { it.isISOControl() || it.isSurrogate() })
        assertEquals("می\u200cروم", TuiCells.wrap("می\u200cروم", 20).single().text)
    }
}
