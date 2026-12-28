package com.kardinal.vpncontrol.desktop.tui

import com.sun.jna.Library
import com.sun.jna.Memory
import com.sun.jna.Native
import com.sun.jna.Platform
import com.sun.jna.Pointer
import java.io.File
import java.io.IOException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.test.fail
import org.junit.Assume.assumeTrue

/** Real Linux line discipline in a private PTY. Only the small probe JVM receives signals. */
class LinuxTerminalTest {
    @Test
    fun rawModeSuppressesEchoAndRestoresForAuthorizationAndExit() = withPty {
        assertEntered(awaitOutput("#ready#"))
        send("sensitive!")
        assertEquals("#ack#", awaitOutput("#ack#"))
        resize(123, 36)
        send("w")
        assertEquals("#123x36#", awaitOutput("#123x36#"))
        send("p")
        assertRestored(awaitOutput("#prompt#"))
        send("permit\n")
        val resumed = awaitOutput("#resumed#")
        assertTrue("permit" in resumed)
        assertEntered(resumed)
        send("\u0003")
        assertRestored(awaitOutput(EXIT_SCREEN))
        assertEquals(0, exitCode())
    }

    @Test
    fun delayedReleaseCannotPrefixTheNextShellCommand() {
        val reports = listOf(
            "\u001b[<0;7;9M" to "\u001b[<0;7;9m",
            "\u001b[M ')" to "\u001b[M#')", // Legacy report, same button and coordinates.
        )
        for ((press, release) in reports) withPty {
            assertEntered(awaitOutput("#ready#"))
            send(press)
            // Model a release already in flight through a PTY relay. Send it only
            // after the client has told the emulator to stop reporting clicks.
            val disabled = awaitOutput(MOUSE_OFF)
            send(release)
            assertRestored(awaitOutput("#shell#", disabled))
            send("next\n")
            assertEquals(0, exitCode(), "Mouse release reached the next command")
        }
    }

    @Test
    fun splitReleaseCannotPrefixAuthorizationOrLeakIntoResumedInput() = withPty {
        assertEntered(awaitOutput("#ready#"))
        send("\u001b[<0;8;9M\u001b[<0;")
        val disabled = awaitOutput(MOUSE_OFF)
        send("8;9m")
        assertRestored(awaitOutput("#prompt#", disabled))
        send("permit\n")
        assertEntered(awaitOutput("#resumed#"))
        send("!")
        assertEquals("#ack#", awaitOutput("#ack#"))
        send("\u0003")
        assertRestored(awaitOutput(EXIT_SCREEN))
        assertEquals(0, exitCode())
    }

    @Test
    fun pressOnlyTerminalStillHandsBackTheFirstShellCommand() = withPty {
        assertEntered(awaitOutput("#ready#"))
        send("\u001b[<0;7;9M")
        assertRestored(awaitOutput("#shell#"))
        send("next\n")
        assertEquals(0, exitCode())
    }

    @Test
    fun unfinishedMouseReportCannotActivateResizedScreen() = withPty {
        assertEntered(awaitOutput("#ready#"))
        send("!\u001b[<0;2;")
        assertEquals("#ack#", awaitOutput("#ack#"))
        resize(124, 37)
        send("1M!")
        assertEquals("#ack#", awaitOutput("#ack#"))
        send("\u001b[<0;2;1M!")
        assertEquals("#click##ack#", awaitOutput("#ack#"))
        send("\u0003")
        assertRestored(awaitOutput(EXIT_SCREEN))
        assertEquals(0, exitCode())
    }

    @Test
    fun leftoverInputFromAuthorizationCannotRunAsTuiCommands() = withPty {
        assertEntered(awaitOutput("#ready#"))
        send("p")
        assertRestored(awaitOutput("#prompt#"))
        // The prompt consumes one line. The final 'w' is still queued in the kernel.
        send("permit\nw")
        val resumed = awaitOutput("#resumed#")
        assertEntered(resumed)
        send("!")
        assertEquals("#ack#", resumed.substringAfter("#resumed#") + awaitOutput("#ack#"))
        send("\u0003")
        assertRestored(awaitOutput(EXIT_SCREEN))
        assertEquals(0, exitCode())
    }

    @Test
    fun bothCtrlZAndJobControlStopOnlyAfterRestorationAndReenterOnContinue() = withPty {
        assertEntered(awaitOutput("#ready#"))
        for (keyboard in listOf(true, false)) {
            if (keyboard) send("\u001a") else signal(20) // SIGTSTP
            assertRestored(awaitOutput(EXIT_SCREEN))
            waitForStop()
            signal(18) // SIGCONT
            assertEntered(awaitOutput("#continued#"))
        }
        send("\u0003")
        assertRestored(awaitOutput(EXIT_SCREEN))
        assertEquals(0, exitCode())
    }

    @Test
    fun concurrentCloseRestoresTheTerminalAndEndsThePollingLoop() = withPty {
        assertEntered(awaitOutput("#ready#"))
        send("c")
        assertRestored(awaitOutput(EXIT_SCREEN))
        assertEquals(0, exitCode(), "Polling must return End on close")
    }

    @Test
    fun shutdownHookRestoresOnHangupInterruptAndTermination() {
        for (signal in listOf(1, 2, 15)) withPty {
            assertEntered(awaitOutput("#ready#"))
            signal(signal)
            assertRestored(awaitOutput(EXIT_SCREEN))
            assertTrue(exitCode() != 0)
        }
    }

    @Test
    fun failedFrontendRestoresAndRedirectedInputNeverChangesTheTerminal() {
        withPty {
            assertEntered(awaitOutput("#ready#"))
            send("f")
            assertRestored(awaitOutput(EXIT_SCREEN))
            assertTrue(exitCode() != 0)
        }
        withPty(redirected = true) {
            assertEquals(0, exitCode())
            assertContentEquals(original, attributes())
            assertEquals("", output())
        }
    }

    private fun withPty(redirected: Boolean = false, block: Pty.() -> Unit) {
        assumeTrue(Platform.isLinux())
        val lib = Native.load("c", PtyLibC::class.java)
        // O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC. Keep a slave open to inspect state after exit.
        val master = lib.posix_openpt(0x80902)
        check(master >= 0)
        var slave = -1
        var process: Process? = null
        try {
            check(lib.grantpt(master) == 0 && lib.unlockpt(master) == 0)
            val path = Memory(256).use { name ->
                check(lib.ptsname_r(master, name, name.size()) == 0)
                name.getString(0)
            }
            slave = lib.open(path, 0x80102)
            check(slave >= 0)
            val original = ByteArray(256).also { check(lib.tcgetattr(slave, it) == 0) }
            val classpath = listOf(LinuxTerminalProbe::class.java, LinuxTerminal::class.java, Unit::class.java, Native::class.java)
                .map { File(it.protectionDomain.codeSource.location.toURI()) }.distinct().joinToString(File.pathSeparator)
            process = ProcessBuilder(
                File(System.getProperty("java.home"), "bin/java").path,
                "-Djava.awt.headless=true", "-cp", classpath, LinuxTerminalProbe::class.java.name,
                if (redirected) "redirected" else "interactive",
            ).apply {
                environment().remove("DISPLAY")
                environment().remove("WAYLAND_DISPLAY")
                if (!redirected) redirectInput(File(path))
                redirectOutput(File(path))
            }.start()
            Pty(lib, master, slave, process, original).block()
        } finally {
            process?.destroyForcibly()?.waitFor(5, TimeUnit.SECONDS)
            if (slave >= 0) lib.close(slave)
            lib.close(master)
        }
    }

    private class Pty(
        private val lib: PtyLibC, private val master: Int, private val slave: Int,
        private val process: Process, val original: ByteArray,
    ) {
        fun attributes() = ByteArray(256).also { check(lib.tcgetattr(slave, it) == 0) }

        fun assertEntered(text: String) {
            assertFalse(original.contentEquals(attributes()))
            for (mode in listOf("1049h", "25l", "7l", "2004h", "1000h", "1006h")) assertTrue("\u001b[?$mode" in text)
        }

        fun assertRestored(text: String) {
            assertContentEquals(original, attributes())
            for (mode in listOf("1006l", "1000l", "2004l", "7h", "25h", "1049l")) assertTrue("\u001b[?$mode" in text)
        }

        fun send(text: String) {
            val bytes = text.encodeToByteArray()
            assertEquals(bytes.size.toLong(), lib.write(master, bytes, bytes.size.toLong()))
        }

        fun resize(columns: Int, rows: Int) = Memory(8).use { size ->
            size.clear()
            size.setShort(0, rows.toShort())
            size.setShort(2, columns.toShort())
            check(lib.ioctl(slave, 0x5414L, size) == 0) // TIOCSWINSZ
        }

        fun signal(signal: Int) {
            check(process.isAlive && lib.kill(process.pid().toInt(), signal) == 0)
        }

        fun waitForStop() = eventually("job control stop") {
            File("/proc/${process.pid()}/status").readLines().any { it.startsWith("State:\tT") }
        }

        fun output(): String {
            val bytes = ByteArray(1024)
            val count = lib.read(master, bytes, bytes.size.toLong()).toInt()
            return if (count > 0) bytes.decodeToString(0, count) else ""
        }

        fun awaitOutput(marker: String, prefix: String = ""): String {
            val text = StringBuilder(prefix)
            eventually(marker) { marker in text.append(output()) }
            return text.toString()
        }

        private fun eventually(label: String, condition: () -> Boolean) {
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
            while (!condition()) {
                if (!process.isAlive && !condition()) fail("Probe exited before $label: " + process.errorStream.bufferedReader().readText())
                if (System.nanoTime() > deadline) fail("Timed out waiting for $label")
                Thread.sleep(5)
            }
        }

        fun exitCode(): Int {
            assertTrue(process.waitFor(10, TimeUnit.SECONDS))
            return process.exitValue()
        }
    }

    private interface PtyLibC : Library {
        fun posix_openpt(flags: Int): Int
        fun grantpt(fd: Int): Int
        fun unlockpt(fd: Int): Int
        fun ptsname_r(fd: Int, name: Pointer, length: Long): Int
        fun open(path: String, flags: Int): Int
        fun close(fd: Int): Int
        fun tcgetattr(fd: Int, data: ByteArray): Int
        fun ioctl(fd: Int, request: Long, data: Pointer): Int
        fun write(fd: Int, bytes: ByteArray, size: Long): Long
        fun read(fd: Int, bytes: ByteArray, size: Long): Long
        fun kill(pid: Int, signal: Int): Int
    }

    private companion object {
        const val MOUSE_OFF = "\u001b[?1000l"
        const val EXIT_SCREEN = "\u001b[?1049l"
    }
}

internal object LinuxTerminalProbe {
    @JvmStatic
    fun main(args: Array<String>) {
        LinuxTerminal().use { terminal ->
            if (args.single() == "redirected") {
                try {
                    terminal.open()
                    error("Expected redirected input rejection")
                } catch (failure: IOException) {
                    check(failure.message == "TTY_REQUIRED")
                }
                return
            }
            terminal.open()
            terminal.write("#ready#")
            while (true) for (event in terminal.read(100)) {
                when (event) {
                    TuiEvent.End, TuiEvent.Key(TuiKey.INTERRUPT) -> return
                    TuiEvent.Key(TuiKey.SUSPEND) -> {
                        terminal.suspendProcess()
                        terminal.write("#continued#")
                    }
                    TuiEvent.Text("!") -> terminal.write("#ack#")
                    TuiEvent.Click(6, 8) -> return@use
                    TuiEvent.Text("w") -> terminal.size().let { terminal.write("#${it.columns}x${it.rows}#") }
                    TuiEvent.Click(7, 8), TuiEvent.Text("p") -> {
                        terminal.withRestoredTerminal {
                            println("#prompt#")
                            check(readln() == "permit") { "Unexpected input before authorization" }
                        }
                        terminal.write("#resumed#")
                    }
                    is TuiEvent.Click -> terminal.write("#click#")
                    TuiEvent.Text("c") -> {
                        // Model the shutdown hook racing a frontend that immediately polls again.
                        val started = CountDownLatch(1)
                        val reader = FutureTask {
                            while (TuiEvent.End !in terminal.read(100)) started.countDown()
                        }
                        Thread(reader, "polling-client").start()
                        started.await()
                        terminal.close()
                        reader.get()
                        return
                    }
                    TuiEvent.Text("f") -> error("Simulated failure")
                    else -> Unit
                }
            }
        }
        // Only the simulated Exit click returns here after the terminal closes.
        println("#shell#")
        check(readln() == "next") { "Unexpected input before shell command" }
    }
}
