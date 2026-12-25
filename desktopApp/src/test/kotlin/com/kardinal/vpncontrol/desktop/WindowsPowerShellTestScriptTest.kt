package com.kardinal.vpncontrol.desktop

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.util.concurrent.TimeUnit
import kotlin.test.*

class WindowsPowerShellTestScriptTest {
    @Test fun filePreservesCapturedTextAndArgvContainsOnlyTheOwnedPath() {
        for (lineEnd in listOf("\n", "\r\n")) {
            val script = listOf("Write-Output '東京 owner's 😀 fixture'", "\$value=\"a`\$b\"", "# end").joinToString(lineEnd)
            val child = FixtureProcess(false)
            WindowsPowerShellTestScript(script, noLogo = true, launch = { builder ->
                assertTrue(builder.redirectErrorStream())
                child
            }).use { fixture ->
                assertContentEquals(("\uFEFF" + script).toByteArray(StandardCharsets.UTF_8), Files.readAllBytes(fixture.scriptFile))
                assertEquals(listOf("powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", fixture.scriptFile.toString()), fixture.command)
                assertTrue(fixture.scriptFile.toString().contains(' '))
                assertFalse(fixture.command.contains(script))
                assertSame(child, fixture.start())
                assertFailsWith<IllegalStateException> { fixture.start() }
            }
        }
    }

    @Test fun largeScriptUsesShortFileArgvAndUnusedFixtureCloses() {
        val fixture = WindowsPowerShellTestScript("#".repeat(30000))
        val file = fixture.scriptFile
        assertEquals("-NoProfile", fixture.command[1])
        assertTrue(fixture.command.sumOf { it.length + 1 } < 1000)
        fixture.close()
        fixture.close()
        assertFalse(Files.exists(file))
        assertFalse(Files.exists(file.parent))
        assertFailsWith<IllegalStateException> { fixture.start() }
    }

    @Test fun thrownAssertionAfterTerminalChildStillClosesOwnedFiles() {
        val fixture = WindowsPowerShellTestScript("# inert", launch = { FixtureProcess(false) })
        val file = fixture.scriptFile
        assertFailsWith<AssertionError> {
            fixture.use {
                it.start()
                throw AssertionError("original assertion failed")
            }
        }
        assertFalse(Files.exists(file))
        assertFalse(Files.exists(file.parent))
    }

    @Test fun liveChildPreservesSourceUntilPositiveTerminalClose() {
        val child = FixtureProcess(true)
        val fixture = WindowsPowerShellTestScript("# inert", launch = { child })
        val file = fixture.scriptFile
        fixture.start()
        fixture.close()
        assertTrue(Files.exists(file))
        assertEquals(0, child.destroyCalls)
        child.alive = false
        fixture.close()
        assertFalse(Files.exists(file))
        assertFalse(Files.exists(file.parent))
    }

    @Test fun unknownStartRetainsSourceAndCannotBeRepeated() {
        val fixture = WindowsPowerShellTestScript("# inert", launch = { throw IllegalStateException("unknown start") })
        val file = fixture.scriptFile
        try {
            assertFailsWith<IllegalStateException> { fixture.start() }
            fixture.close()
            assertTrue(Files.exists(file))
            assertFailsWith<IllegalStateException> { fixture.start() }
        } finally {
            // This injected launch never created an OS child; remove only this test's owned fixture.
            Files.delete(file)
            Files.delete(file.parent)
        }
    }

    @Test fun receiptPublisherCanFinishAfterThirtySeconds() {
        // Model a 31-second completion without making every portable run sleep.
        val child = object : FixtureProcess(true) {
            private var remaining = TimeUnit.SECONDS.toNanos(31)
            override fun waitFor(timeout: Long, unit: TimeUnit): Boolean {
                remaining -= unit.toNanos(timeout)
                if (remaining <= 0) alive = false
                return !alive
            }

            override fun getInputStream() = ByteArrayInputStream("FIXED_NATIVE_RECEIPT_OK".toByteArray())
        }
        WindowsPowerShellTestScript("# inert", launch = { child }).use(::verifyReceiptPublisher)
        assertEquals(0, child.destroyCalls)
    }

    @Test fun receiptPublisherDrainsOutputBeforeExit() {
        // Use an OS pipe and more data than a child can write to it before the parent reads.
        val output = "diagnostic\n".repeat(16000) + "FIXED_NATIVE_RECEIPT_OK\n"
        val fixture = WindowsPowerShellTestScript(output, launch = { builder ->
            val file = java.nio.file.Path.of(builder.command().last())
            val command = if (System.getProperty("os.name").startsWith("Windows", true)) {
                listOf("cmd.exe", "/d", "/c", "type", "fixture.ps1")
            } else {
                listOf("head", "-n", "20000", "fixture.ps1")
            }
            builder.command(command).directory(file.parent.toFile()).start()
        })
        fixture.use(::verifyReceiptPublisher)
        assertFalse(Files.exists(fixture.scriptFile.parent))
    }

    @Test fun receiptPublisherStillRequiresTimelyExitAndPositiveEvidence() {
        for ((status, output) in listOf(
            1 to "FIXED_NATIVE_RECEIPT_OK",
            0 to "Missing marker",
            0 to "FIXED_NATIVE_RECEIPT_OK" + "x".repeat(256 * 1024),
        )) {
            val child = object : FixtureProcess(false) {
                override fun getInputStream() = ByteArrayInputStream(output.toByteArray())
                override fun exitValue() = status
            }
            assertFailsWith<AssertionError> {
                WindowsPowerShellTestScript("# inert", launch = { child }).use(::verifyReceiptPublisher)
            }
        }
        val stalled = object : FixtureProcess(true) {
            override fun waitFor(timeout: Long, unit: TimeUnit) = !alive
        }
        val timeout = assertFailsWith<AssertionError> {
            WindowsPowerShellTestScript("# inert", launch = { stalled }).use(::verifyReceiptPublisher)
        }
        assertContains(timeout.message.orEmpty(), "timed out")
        assertEquals(1, stalled.destroyCalls)
        assertFalse(stalled.isAlive)
    }

    private open class FixtureProcess(var alive: Boolean) : Process() {
        var destroyCalls = 0
        override fun getOutputStream() = ByteArrayOutputStream()
        override fun getInputStream() = ByteArrayInputStream(byteArrayOf())
        override fun getErrorStream() = ByteArrayInputStream(byteArrayOf())
        override fun waitFor(): Int { alive = false; return 0 }
        override fun exitValue(): Int { check(!alive); return 0 }
        override fun destroy() { destroyCalls++; alive = false }
        override fun isAlive() = alive
    }
}
