package com.kardinal.vpncontrol.desktop.tui

/** Incremental decoder. A read can end inside any key, mouse report, paste marker or UTF-8 character. */
internal class TuiInputDecoder {
    private enum class State { TEXT, ESCAPE, CSI, SS3, LEGACY_MOUSE, STRING, PASTE }

    private var state = State.TEXT
    private var lastByteAt = 0L
    private val parameters = StringBuilder()
    private val unicode = ByteArray(4)
    private var unicodeBytes = 0
    private var unicodeLength = 0
    private var paste = StringBuilder()
    private var markerLength = 0
    private var afterReturn = false
    private var afterEscape = false
    private var stalePointer = false
    private var pasteInterrupt = false
    var pressedAt: Long? = null
        private set

    /** Finish consuming the old report, including its coordinates, without activating anything. */
    fun discardPendingPointer() {
        stalePointer = true
    }

    fun reset() {
        state = State.TEXT
        parameters.clear()
        unicode.fill(0)
        unicodeBytes = 0
        paste = StringBuilder()
        markerLength = 0
        afterReturn = false
        afterEscape = false
        stalePointer = false
        pasteInterrupt = false
        pressedAt = null
    }

    /** Bound the poll even when the frontend has no redraw scheduled soon. */
    fun pollTimeout(timeoutMillis: Int, nowMillis: Long): Int {
        val timeout = when (state) {
            State.ESCAPE -> ESCAPE_MILLIS
            State.PASTE -> if (pasteInterrupt) ESCAPE_MILLIS else return timeoutMillis
            State.TEXT -> return timeoutMillis
            else -> SEQUENCE_MILLIS
        }
        return (lastByteAt + timeout - nowMillis).coerceIn(0L, timeoutMillis.toLong()).toInt()
    }

    fun idle(nowMillis: Long): List<TuiEvent> {
        if (pollTimeout(1, nowMillis) != 0) return emptyList()
        val key = when {
            state == State.ESCAPE -> TuiKey.ESCAPE
            pasteInterrupt -> TuiKey.INTERRUPT
            else -> null
        }
        reset()
        return if (key == null) emptyList() else listOf(TuiEvent.Key(key))
    }

    fun feed(bytes: ByteArray, count: Int = bytes.size, nowMillis: Long): List<TuiEvent> {
        if (count == 0) return emptyList()
        // A lost end marker must not trap the user. Recognize only an isolated Ctrl+C after
        // a stall, and wait one more inter-key interval in case a split paste is continuing.
        // Timeout alone never ends a paste or turns delayed content into commands.
        pasteInterrupt = state == State.PASTE && count == 1 && bytes[0] == 3.toByte() &&
            nowMillis - lastByteAt >= PASTE_STALL_MILLIS
        lastByteAt = nowMillis
        if (pasteInterrupt) return emptyList()
        val events = mutableListOf<TuiEvent>()
        for (i in 0 until count) {
            val byte = bytes[i].toInt() and 0xff
            // Even a truncated X10 mouse or terminal reply must leave Ctrl+C available.
            if (byte == 3 && state != State.PASTE) reset()
            if (state == State.LEGACY_MOUSE) {
                // A terminal supporting mode 1000 but not 1006 sends three raw bytes, even above 127.
                parameters.append(byte.toChar())
                if (parameters.length == 3) {
                    mouse(parameters[0].code - 32, parameters[1].code - 32, parameters[2].code - 32, events)
                    state = State.TEXT
                }
                continue
            }
            if (unicodeBytes != 0) {
                if (byte in 0x80..0xbf) {
                    unicode[unicodeBytes++] = bytes[i]
                    if (unicodeBytes == unicodeLength) {
                        val character = unicode.decodeToString(0, unicodeBytes)
                        unicodeBytes = 0
                        accept(character.codePointAt(0), events)
                    }
                    continue
                }
                // A broken character must not swallow the next ASCII key or escape sequence.
                unicodeBytes = 0
                accept(REPLACEMENT, events)
            }
            when (byte) {
                in 0..127 -> accept(byte, events)
                in 0xc2..0xf4 -> {
                    unicodeLength = if (byte < 0xe0) 2 else if (byte < 0xf0) 3 else 4
                    unicode[unicodeBytes++] = bytes[i]
                }
                else -> accept(REPLACEMENT, events)
            }
        }
        return events
    }

    private fun accept(code: Int, events: MutableList<TuiEvent>) {
        when (state) {
            State.PASTE -> paste(code, events)
            State.STRING -> {
                // Consume unsolicited OSC/DCS replies without treating payload text as shortcuts.
                if (code == 7 || (afterEscape && code == '\\'.code)) state = State.TEXT
                afterEscape = code == ESC
            }
            State.ESCAPE -> when (code) {
                '['.code, 'O'.code -> {
                    state = if (code == '['.code) State.CSI else State.SS3
                    parameters.clear()
                }
                ']'.code, 'P'.code, '_'.code, '^'.code -> {
                    state = State.STRING
                    afterEscape = false
                }
                else -> {
                    events += TuiEvent.Key(TuiKey.ESCAPE)
                    state = State.TEXT
                    key(code, events)
                }
            }
            State.CSI, State.SS3 -> when (code) {
                in 0x20..0x3f -> if (parameters.length <= MAX_PARAMETERS) parameters.append(code.toChar())
                in 0x40..0x7e -> {
                    val csi = state == State.CSI
                    state = State.TEXT
                    if (parameters.length <= MAX_PARAMETERS) sequence(code.toChar(), csi, events)
                }
                else -> {
                    state = State.TEXT
                    if (code < 32) key(code, events)
                }
            }
            State.TEXT -> key(code, events)
            State.LEGACY_MOUSE -> error("Unexpected decoded mouse byte")
        }
    }

    private fun key(code: Int, events: MutableList<TuiEvent>) {
        val key = when (code) {
            1 -> TuiKey.HOME
            3 -> TuiKey.INTERRUPT
            5 -> TuiKey.END
            8, 127 -> TuiKey.BACKSPACE
            9 -> TuiKey.TAB
            10, 13 -> TuiKey.ENTER
            16 -> TuiKey.ACTIONS
            21 -> TuiKey.CLEAR
            26 -> TuiKey.SUSPEND
            ESC -> {
                stalePointer = false
                state = State.ESCAPE
                return
            }
            else -> {
                if (!Character.isISOControl(code)) events += TuiEvent.Text(Character.toString(code))
                return
            }
        }
        events += TuiEvent.Key(key)
    }

    private fun sequence(final: Char, csi: Boolean, events: MutableList<TuiEvent>) {
        val args = parameters.toString()
        if (csi && (final == 'M' || final == 'm')) {
            when {
                args.isEmpty() && final == 'M' -> state = State.LEGACY_MOUSE
                args.startsWith('<') -> {
                    val fields = args.drop(1).split(';')
                    if (fields.size == 3) mouse(
                        fields[0].toIntOrNull() ?: return,
                        fields[1].toIntOrNull() ?: return,
                        fields[2].toIntOrNull() ?: return,
                        events,
                        release = final == 'm',
                    )
                }
            }
            return
        }
        // Focus reports, terminal replies and unknown keys are inert.
        if (args.any { it !in '0'..'9' && it != ';' }) return
        val key = when (final) {
            'A' -> TuiKey.UP
            'B' -> TuiKey.DOWN
            'C' -> TuiKey.RIGHT
            'D' -> TuiKey.LEFT
            'H' -> TuiKey.HOME
            'F' -> TuiKey.END
            'Z' -> TuiKey.BACK_TAB
            '~' -> when (args.substringBefore(';')) {
                "1", "7" -> TuiKey.HOME
                "3" -> TuiKey.DELETE
                "4", "8" -> TuiKey.END
                "5" -> TuiKey.PAGE_UP
                "6" -> TuiKey.PAGE_DOWN
                "200" -> {
                    if (csi && args == "200") state = State.PASTE
                    return
                }
                else -> return
            }
            else -> return
        }
        events += TuiEvent.Key(key)
    }

    private fun mouse(button: Int, column: Int, row: Int, events: MutableList<TuiEvent>, release: Boolean = false) {
        if (column !in 1..65535 || row !in 1..65535) return
        // Track the physical button even across a pane change. Legacy xterm uses
        // button 3 for release. Neither releases nor motion activate controls.
        val action = button and (4 or 8 or 16).inv()
        if (action == 0) pressedAt = if (release) null else lastByteAt
        if (action == 3) pressedAt = null
        if (stalePointer || release) return
        when (action) {
            0 -> events += TuiEvent.Click(column - 1, row - 1)
            64 -> events += TuiEvent.Scroll(-3)
            65 -> events += TuiEvent.Scroll(3)
        }
    }

    private fun paste(code: Int, events: MutableList<TuiEvent>) {
        if (code == PASTE_END[markerLength].code) {
            if (++markerLength == PASTE_END.length) {
                flushPaste(events)
                markerLength = 0
                afterReturn = false
                state = State.TEXT
            }
            return
        }
        // A partial terminator belongs to the pasted text. Keep it as text, never dispatch it.
        if (markerLength > 0) {
            paste.append(PASTE_END, 1, markerLength)
            markerLength = 0
        }
        when (code) {
            ESC -> markerLength = 1
            9 -> paste.append('\t')
            10 -> if (!afterReturn) paste.append('\n')
            13 -> paste.append('\n')
            else -> if (!Character.isISOControl(code)) paste.appendCodePoint(code)
        }
        afterReturn = code == 13
        if (paste.length >= PASTE_CHUNK) flushPaste(events)
    }

    private fun flushPaste(events: MutableList<TuiEvent>) {
        if (paste.isNotEmpty()) events += TuiEvent.Text(paste.toString(), paste = true)
        paste = StringBuilder()
    }

    private companion object {
        const val ESC = 27
        const val ESCAPE_MILLIS = 75
        const val SEQUENCE_MILLIS = 1_000
        const val PASTE_STALL_MILLIS = 2_000
        const val MAX_PARAMETERS = 64
        const val REPLACEMENT = 0xfffd
        const val PASTE_END = "\u001B[201~"
        const val PASTE_CHUNK = 64 * 1024
    }
}
