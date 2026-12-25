package com.kardinal.vpncontrol.desktop

import java.io.ByteArrayOutputStream
import java.io.OutputStream
import java.util.Base64
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.zip.GZIPOutputStream
import kotlin.concurrent.thread
import org.junit.Assume.assumeTrue
import kotlin.test.*

/** Ordinary-user Windows CI exercises the captured helper's real IO with a scoped test SID policy. */
class DesktopWindowsInstallReceiptNativeTest {
    @Test fun fixedPublisherKeepsDirectoryPinsAndRetainedReadersAcrossAtomicReplacement() {
        assumeTrue(System.getProperty("os.name").startsWith("Windows", true))
        val native = javaClass.getResourceAsStream("/windows-install-native.cs")!!.use { it.readBytes() }
        val compressed = ByteArrayOutputStream()
        GZIPOutputStream(compressed).use { it.write(native) }
        val template = javaClass.getResourceAsStream("/windows-install-receipt-native.ps1")!!.bufferedReader().use { it.readText() }
        val script = template.replace("__CAPTURED_NATIVE_GZIP__", Base64.getEncoder().encodeToString(compressed.toByteArray()))
        assertTrue(script.length < 30000 && script.all { it.code < 128 })
        WindowsPowerShellTestScript(script, noLogo = true).use(::verifyReceiptPublisher)
    }
}

internal fun verifyReceiptPublisher(fixture: WindowsPowerShellTestScript) {
    val process = fixture.start()
    val limit = 256 * 1024
    // PowerShell can block on its merged output pipe before exiting. Drain even excess diagnostics.
    val capture = FutureTask {
        process.inputStream.use { input ->
            val bytes = input.readNBytes(limit + 1)
            if (bytes.size > limit) input.transferTo(OutputStream.nullOutputStream())
            bytes
        }
    }
    try {
        thread(name = "receipt-publisher-output", isDaemon = true, block = capture::run)
        // Include PowerShell startup and native Add-Type compilation on hosted Windows runners.
        assertTrue(process.waitFor(90, TimeUnit.SECONDS), "Fixed native receipt fixture timed out")
        val bytes = capture.get(5, TimeUnit.SECONDS)
        assertTrue(bytes.size <= limit, "Excessive native receipt fixture output")
        val output = bytes.decodeToString()
        assertEquals(0, process.exitValue(), output.take(4096))
        assertContains(output, "FIXED_NATIVE_RECEIPT_OK")
    } finally {
        if (process.isAlive) process.destroyForcibly().waitFor(5, TimeUnit.SECONDS)
    }
}
