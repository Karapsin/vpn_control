package com.kardinal.vpncontrol.desktop.tui

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class TuiInputDecoderTest {
    @Test
    fun keyboardWorksWithoutMouseReportsAcrossEveryByteBoundary() {
        val input = "1/?q \t\u001b[Z\u001b[A\u001bOB\u001b[1;5C\u001bOD\u001b[5~\u001b[6~" +
            "\u001b[H\u001bOF\u001b[1~\u001b[4~\u001b[3~\u007f\b\r\n\u0010\u0015\u001a\u0003"
        val expected = "1/?q ".map { TuiEvent.Text(it.toString()) } + listOf(
            TuiKey.TAB, TuiKey.BACK_TAB, TuiKey.UP, TuiKey.DOWN, TuiKey.RIGHT, TuiKey.LEFT,
            TuiKey.PAGE_UP, TuiKey.PAGE_DOWN, TuiKey.HOME, TuiKey.END, TuiKey.HOME, TuiKey.END,
            TuiKey.DELETE, TuiKey.BACKSPACE, TuiKey.BACKSPACE, TuiKey.ENTER, TuiKey.ENTER,
            TuiKey.ACTIONS, TuiKey.CLEAR, TuiKey.SUSPEND, TuiKey.INTERRUPT,
        ).map(TuiEvent::Key)
        assertAtEverySplit(input, expected)
    }

    @Test
    fun escapeHasAShortDeadlineButSplitReportsAndPasteMayTakeLonger() {
        val decoder = TuiInputDecoder()
        assertTrue(decoder.feed(byteArrayOf(27), nowMillis = 100).isEmpty())
        assertEquals(15, decoder.pollTimeout(500, nowMillis = 160))
        assertTrue(decoder.idle(174).isEmpty())
        assertEquals(listOf<TuiEvent>(TuiEvent.Key(TuiKey.ESCAPE)), decoder.idle(175))
        assertTrue(decoder.idle(200).isEmpty())
        assertTrue(decoder.feed("\u001b[<0;".encodeToByteArray(), nowMillis = 201).isEmpty())
        assertTrue(decoder.idle(500).isEmpty())
        assertEquals(
            listOf<TuiEvent>(TuiEvent.Click(1, 2)),
            decoder.feed("2;3M".encodeToByteArray(), nowMillis = 510),
        )
        assertTrue(decoder.feed("\u001b[".encodeToByteArray(), nowMillis = 600).isEmpty())
        assertTrue(decoder.idle(1_600).isEmpty())
        assertEquals(listOf<TuiEvent>(TuiEvent.Text("q")), decoder.feed(byteArrayOf(113), nowMillis = 1_610))
    }

    @Test
    fun pressOnlyOnceAndScrollInBothDirections() {
        val reports = "\u001b[<0;1;1M\u001b[<0;1;1m\u001b[<32;1;1M\u001b[<3;1;1M\u001b[<2;5;4M" +
            "\u001b[<64;7;3M\u001b[<65;7;3M\u001b[<65;7;3m\u001b[<4;281;42M\u001b[<128;1;1M"
        assertAtEverySplit(
            reports,
            listOf(TuiEvent.Click(0, 0), TuiEvent.Scroll(-3), TuiEvent.Scroll(3), TuiEvent.Click(280, 41)),
        )
        // A legacy xterm position byte may itself look like a UTF-8 lead byte.
        val x10 = byteArrayOf(27, 91, 77, 32, 232.toByte(), 42, 27, 91, 77, 35, 232.toByte(), 42)
        val decoder = TuiInputDecoder()
        assertEquals(
            listOf<TuiEvent>(TuiEvent.Click(199, 9)),
            x10.flatMap { decoder.feed(byteArrayOf(it), nowMillis = 0) },
        )
    }

    @Test
    fun paneChangesDiscardOnlyAPartiallyReceivedPointer() {
        fun assertAcrossPaneChange(input: String, expected: List<TuiEvent>) {
            val bytes = input.encodeToByteArray()
            val click = "\u001b[<0;7;9M".encodeToByteArray()
            for (split in 1 until bytes.size) {
                val decoder = TuiInputDecoder()
                val prefix = decoder.feed(bytes, count = split, nowMillis = 0)
                decoder.discardPendingPointer()
                val rest = decoder.feed(bytes.copyOfRange(split, bytes.size) + click, nowMillis = 10)
                assertEquals(expected + TuiEvent.Click(6, 8), prefix + rest, "input split at byte $split")
            }
        }
        assertAcrossPaneChange("\u001b[<0;10;20M", emptyList())
        assertAcrossPaneChange("\u001b[<65;10;20M", emptyList())
        assertAcrossPaneChange("\u001b[M *4", emptyList())
        assertAcrossPaneChange("\u001b[1;5A", listOf(TuiEvent.Key(TuiKey.UP)))
        assertAcrossPaneChange("🌍", listOf(TuiEvent.Text("🌍")))
        assertAcrossPaneChange("\u001b[200~q1\u001b[201~", listOf(TuiEvent.Text("q1", paste = true)))
    }

    @Test
    fun malformedOrUnknownReportsCannotInvokeActions() {
        val input = "\u001b[<0;0;1M\u001b[<0;3;0M\u001b[<0;1;65536M\u001b[<0;3;4;5M" +
            "\u001b[<0;99999999999999;4M\u001b[<0;" + "9".repeat(200) + ";42M\u001b[Z" +
            "\u001b]0;q1\u0007\u001bPq\u001b\\\u001b[?25h\u001b[17~"
        assertAtEverySplit(input, listOf(TuiEvent.Key(TuiKey.BACK_TAB)))
    }

    @Test
    fun unicodeInputSurvivesSplitSequencesAndMalformedBytesDoNotEatTheNextKey() {
        val text = listOf("ü", "🌍", "ع", "こ", "e", "\u0301", "Ж")
        assertAtEverySplit(text.joinToString(""), text.map { TuiEvent.Text(it) })
        val decoder = TuiInputDecoder()
        assertEquals(
            listOf(TuiEvent.Text("\ufffd"), TuiEvent.Key(TuiKey.ENTER)),
            decoder.feed(byteArrayOf(0xe2.toByte(), 13), nowMillis = 0),
        )
    }

    @Test
    fun pasteNeverExecutesShortcutsIncludingControlCharactersAndMouseReports() {
        val input = "\u001b[200~q1\t\r\n👋\rمرحبا\u0003\u001a\u0010\u001b[<0;1;1M\u001b[20!\u001b[201~\r"
        assertAtEverySplit(
            input,
            listOf(
                TuiEvent.Text("q1\t\n👋\nمرحبا[<0;1;1M[20!", paste = true),
                TuiEvent.Key(TuiKey.ENTER),
            ),
        )
    }

    @Test
    fun isolatedInterruptRecoversFromAMissingPasteTerminatorAfterIdle() {
        val decoder = TuiInputDecoder()
        assertTrue(decoder.feed("\u001b[200~private\u001b[20".encodeToByteArray(), nowMillis = 0).isEmpty())
        assertTrue(decoder.idle(10_000).isEmpty())
        val interrupted = decoder.feed(byteArrayOf(3), nowMillis = 10_001) + decoder.idle(10_500)
        assertEquals(listOf<TuiEvent>(TuiEvent.Key(TuiKey.INTERRUPT)), interrupted)
        assertEquals(listOf<TuiEvent>(TuiEvent.Key(TuiKey.TAB)), decoder.feed(byteArrayOf(9), nowMillis = 10_510))
    }

    @Test
    fun interruptAbortsAnUnfinishedTerminalReportWithoutTriggeringOtherKeys() {
        val prefixes = listOf("\u001b[M", "\u001b]0;title", "\u001b[<0;2", "\u001b", "\u001bO")
        for (prefix in prefixes.map { it.encodeToByteArray() } + listOf(byteArrayOf(0xe2.toByte()))) {
            val decoder = TuiInputDecoder()
            assertTrue(decoder.feed(prefix, nowMillis = 0).isEmpty())
            assertEquals(
                listOf<TuiEvent>(TuiEvent.Key(TuiKey.INTERRUPT)),
                decoder.feed(byteArrayOf(3), nowMillis = 10),
            )
        }
    }

    @Test
    fun delayedPasteWithControlBytesAndShortcutsRemainsText() {
        val decoder = TuiInputDecoder()
        assertTrue(decoder.feed("\u001b[200~q".encodeToByteArray(), nowMillis = 0).isEmpty())
        assertTrue(decoder.idle(10_000).isEmpty())
        assertTrue(decoder.feed(byteArrayOf(3), nowMillis = 10_001).isEmpty())
        assertTrue(decoder.feed("1\u0010".encodeToByteArray(), nowMillis = 10_020).isEmpty())
        assertTrue(decoder.idle(20_000).isEmpty())
        val rest = decoder.feed("\u0003q\r\u001b[201~".encodeToByteArray(), nowMillis = 20_001)
        assertEquals(listOf<TuiEvent>(TuiEvent.Text("q1q\n", paste = true)), rest)
    }

    @Test
    fun largeSlowPasteIsStreamedInBoundedWholeCharacterChunksAndResetDropsPendingBytes() {
        val decoder = TuiInputDecoder()
        val text = "x".repeat(65_535) + "🌍" + "qЖ\n".repeat(100_000)
        val bytes = "\u001b[200~$text\u001b[201~".encodeToByteArray()
        val events = mutableListOf<TuiEvent>()
        var time = 0L
        for (start in bytes.indices step 1007) {
            events += decoder.feed(bytes.copyOfRange(start, minOf(bytes.size, start + 1007)), nowMillis = time)
            time += 10_000
            assertTrue(decoder.idle(time).isEmpty())
        }
        assertTrue(events.size >= 5)
        assertTrue(events.all { it is TuiEvent.Text && it.paste && it.text.length <= 65_537 && !it.text.last().isHighSurrogate() })
        assertEquals(text, events.joinToString("") { (it as TuiEvent.Text).text })
        assertTrue(decoder.feed("\u001b[200~secret".encodeToByteArray(), nowMillis = time).isEmpty())
        decoder.reset()
        assertEquals(listOf<TuiEvent>(TuiEvent.Text("q")), decoder.feed(byteArrayOf(113), nowMillis = time))
    }

    private fun assertAtEverySplit(input: String, expected: List<TuiEvent>) {
        val bytes = input.encodeToByteArray()
        for (split in 0..bytes.size) {
            val decoder = TuiInputDecoder()
            val first = decoder.feed(bytes, count = split, nowMillis = 0)
            val rest = decoder.feed(bytes.copyOfRange(split, bytes.size), nowMillis = 20)
            assertEquals(expected, first + rest, "input split at byte $split")
        }
    }
}
