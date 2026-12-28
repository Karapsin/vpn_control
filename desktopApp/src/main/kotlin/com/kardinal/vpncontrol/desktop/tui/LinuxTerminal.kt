package com.kardinal.vpncontrol.desktop.tui

import com.sun.jna.Library
import com.sun.jna.Memory
import com.sun.jna.Native
import com.sun.jna.Platform
import com.sun.jna.Pointer
import java.io.IOException
import java.util.concurrent.atomic.AtomicBoolean
import sun.misc.Signal
import sun.misc.SignalHandler

/** One foreground Linux terminal. Never open /dev/tty behind redirected stdin or stdout. */
internal class LinuxTerminal : AutoCloseable {
    private val readLock = Any()
    private val decoder = TuiInputDecoder()
    private val input = ByteArray(8192)
    private val suspendRequested = AtomicBoolean()
    private val shutdown = Thread({ runCatching { close() } }, "tui-restore")
    private var registered = false
    private var original: Memory? = null
    private var previousHandler: SignalHandler? = null
    private var inputSize: TuiSize? = null

    @Synchronized
    fun open() {
        check(!registered)
        if (!Platform.isLinux() || libc.isatty(STDIN) != 1 || libc.isatty(STDOUT) != 1) {
            throw IOException("TTY_REQUIRED")
        }
        Runtime.getRuntime().addShutdownHook(shutdown)
        registered = true
        enter(resuming = false)
    }

    private fun enter(resuming: Boolean) {
        try {
            // JVM signal dispatch only requests a stop. The input loop restores the terminal first.
            previousHandler = Signal.handle(stopSignal) { suspendRequested.set(true) }
            original = Memory(TERMIOS_BYTES).also { checked { libc.tcgetattr(STDIN, it) } }
            Memory(TERMIOS_BYTES).use { raw ->
                checked { libc.tcgetattr(STDIN, raw) }
                libc.cfmakeraw(raw)
                // Discard any remaining authorization or shell input atomically on reentry.
                checked { libc.tcsetattr(STDIN, if (resuming) TCSAFLUSH else TCSANOW, raw) }
            }
            output(ENTER)
        } catch (failure: Throwable) {
            runCatching { close() }.onFailure(failure::addSuppressed)
            throw failure
        }
    }

    @Synchronized
    fun size(): TuiSize = Memory(8).use { size ->
        if (libc.ioctl(STDOUT, TIOCGWINSZ, size) == 0) {
            val rows = size.getShort(0).toInt() and 0xffff
            val columns = size.getShort(2).toInt() and 0xffff
            if (columns > 0 && rows > 0) return TuiSize(columns, rows)
        }
        TuiSize(80, 24)
    }

    fun read(timeoutMillis: Int): List<TuiEvent> = synchronized(readLock) {
        val session: Memory
        val timeout = synchronized(this) {
            session = original ?: return listOf(TuiEvent.End)
            if (Thread.currentThread().isInterrupted) return listOf(TuiEvent.End)
            if (suspendRequested.getAndSet(false)) return listOf(TuiEvent.Key(TuiKey.SUSPEND))
            decoder.pollTimeout(timeoutMillis.coerceIn(0, 250), now())
        }
        // Serialize readers, but let the shutdown hook restore the terminal during an idle poll.
        val ready = poll(STDIN, POLLIN, timeout)
        synchronized(this) {
            // The terminal may have been closed or handed to an authorization prompt meanwhile.
            when {
                original !== session || ready < 0 -> listOf(TuiEvent.End)
                ready == 0 -> decoder.idle(now())
                else -> readInput()
            }
        }
    }

    private fun readInput(): List<TuiEvent> {
        val count = libc.read(STDIN, input, input.size.toLong()).toInt()
        if (count < 0 && Native.getLastError() in transientErrors) return emptyList()
        if (count <= 0) return listOf(TuiEvent.End)
        return try {
            val current = size()
            if (inputSize != current) discardPendingPointer()
            inputSize = current
            decoder.feed(input, count, now())
        } finally {
            input.fill(0, 0, count)
        }
    }

    /** Invalidate a split mouse report when the previous pane is replaced between reads. */
    @Synchronized
    fun discardPendingPointer() = decoder.discardPendingPointer()

    @Synchronized
    fun write(ansi: String) {
        check(original != null)
        output(ansi)
    }

    /** SIGSTOP applies only to this client and returns after the shell's fg / SIGCONT. */
    fun suspendProcess() = withRestoredTerminal {
        checked { libc.raise(SIGSTOP) }
    }

    fun <T> withRestoredTerminal(block: () -> T): T {
        synchronized(this) {
            check(original != null)
            leave()
        }
        // Don't hold the shutdown hook's lock while waiting for the installer or the shell.
        return try {
            block()
        } finally {
            synchronized(this) { if (registered) enter(resuming = true) }
        }
    }

    @Synchronized
    override fun close() {
        if (!registered) return
        try {
            leave()
        } finally {
            registered = false
            // Removal is illegal once JVM shutdown has started.
            runCatching { Runtime.getRuntime().removeShutdownHook(shutdown) }
        }
    }

    private fun leave() {
        try {
            original?.use { saved ->
                original = null
                try {
                    try {
                        // Keep raw mode, echo off and the alternate screen until
                        // the emulator has stopped sending input to this client.
                        output(DISABLE_INPUT)
                        drainPendingRelease()
                    } finally {
                        // Drop queued private input atomically with restoration,
                        // even if disabling reports or reading the PTY failed.
                        checked { libc.tcsetattr(STDIN, TCSAFLUSH, saved) }
                    }
                } finally {
                    output(LEAVE)
                }
            }
        } finally {
            previousHandler?.let { Signal.handle(stopSignal, it) }
            previousHandler = null
            suspendRequested.set(false)
            decoder.reset()
        }
    }

    private fun drainPendingRelease() {
        // A release can already be in flight through a PTY relay. Press-only
        // terminals may never send one. New input cannot extend this deadline.
        val deadline = (decoder.pressedAt ?: return) + RELEASE_MILLIS
        while (decoder.pressedAt != null && !Thread.currentThread().isInterrupted) {
            val remaining = deadline - now()
            if (remaining <= 0) return
            when (poll(STDIN, POLLIN, remaining.toInt())) {
                -1 -> return
                1 -> if (TuiEvent.End in readInput()) return
            }
        }
    }

    private fun output(ansi: String) {
        if (ansi.isEmpty()) return
        val bytes = ansi.encodeToByteArray()
        Memory(bytes.size.toLong()).use { buffer ->
            buffer.write(0, bytes, 0, bytes.size)
            var offset = 0L
            while (offset < bytes.size) {
                if (poll(STDOUT, POLLOUT, 2_000) != 1) throw IOException("TTY_IO")
                val count = libc.write(STDOUT, buffer.share(offset), minOf(4096L, bytes.size - offset))
                if (count < 0 && Native.getLastError() in transientErrors) continue
                if (count <= 0) throw IOException("TTY_IO")
                offset += count
            }
        }
    }

    private fun poll(fd: Int, events: Int, timeout: Int): Int = Memory(8).use { descriptor ->
        // Linux struct pollfd { int fd; short events, revents; }.
        descriptor.setInt(0, fd)
        descriptor.setShort(4, events.toShort())
        when (libc.poll(descriptor, 1L, timeout)) {
            0 -> 0
            -1 -> if (Native.getLastError() == EINTR) 0 else -1
            else -> if (descriptor.getShort(6).toInt() and events != 0) 1 else -1
        }
    }

    private inline fun checked(call: () -> Int) {
        while (call() < 0) if (Native.getLastError() != EINTR) throw IOException("TTY_IO")
    }

    private fun now(): Long = System.nanoTime() / 1_000_000L

    private interface LibC : Library {
        fun isatty(fd: Int): Int
        fun tcgetattr(fd: Int, data: Pointer): Int
        fun cfmakeraw(data: Pointer)
        fun tcsetattr(fd: Int, action: Int, data: Pointer): Int
        fun ioctl(fd: Int, request: Long, result: Pointer): Int
        fun poll(descriptors: Pointer, count: Long, timeout: Int): Int
        fun read(fd: Int, data: ByteArray, count: Long): Long
        fun write(fd: Int, data: Pointer, count: Long): Long
        fun raise(signal: Int): Int
    }

    private companion object {
        val libc: LibC by lazy { Native.load("c", LibC::class.java) }
        val stopSignal by lazy { Signal("TSTP") }
        const val STDIN = 0
        const val STDOUT = 1
        const val TCSANOW = 0
        const val TCSAFLUSH = 2
        const val RELEASE_MILLIS = 250L
        // Opaque storage for libc's termios. Only libc reads and modifies the architecture-specific fields.
        const val TERMIOS_BYTES = 256L
        const val TIOCGWINSZ = 0x5413L
        const val POLLIN = 1
        const val POLLOUT = 4
        const val SIGSTOP = 19
        const val EINTR = 4
        val transientErrors = setOf(EINTR, 11) // EINTR, EAGAIN
        const val ENTER = "\u001b[?1049h\u001b[?25l\u001b[?7l\u001b[?2004h\u001b[?1000h\u001b[?1006h"
        const val DISABLE_INPUT = "\u001b[?1000l\u001b[?1006l\u001b[?2004l"
        const val LEAVE = "\u001b[?7h\u001b[0m\u001b[?25h\u001b[?1049l"
    }
}
