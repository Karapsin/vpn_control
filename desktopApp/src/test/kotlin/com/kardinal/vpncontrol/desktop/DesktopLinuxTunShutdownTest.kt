package com.kardinal.vpncontrol.desktop

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class DesktopLinuxTunShutdownTest {
    @Test
    fun escalationDoesNotPublishStopWhileTheDnsHelperStillHoldsTheInheritedDescriptor() {
        if (!System.getProperty("os.name").startsWith("Linux")) return
        val directory = Files.createTempDirectory("linux-tun-shutdown")
        val owned = directory.resolve("owned-descriptor")

        // The helper inherits the same open file description. A flock, like a
        // nonpersistent TUN, is released only when the last copy is closed.
        fun available(): Boolean = ProcessBuilder("flock", "-n", owned.toString(), "true").start().waitFor() == 0
        val helper = directory.resolve("resolvectl")
        Files.copy(Path.of("/bin/sleep"), helper, StandardCopyOption.COPY_ATTRIBUTES)
        val child = ProcessBuilder(
            "/bin/bash", "-ceu",
            """
            trap '' TERM
            exec 7<>owned-descriptor
            flock -n 7
            ./resolvectl 3.25 &
            echo $! > child
            wait
            """.trimIndent(),
        ).directory(directory.toFile()).start()
        val process = DesktopLocalRuntimeProcess(child)
        try {
            val pid = directory.resolve("child")
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3)
            while (System.nanoTime() < deadline && (!Files.exists(pid) ||
                    child.children().use { children ->
                        children.noneMatch { it.info().command().orElse("") == helper.toString() }
                    })) Thread.sleep(5)
            assertTrue(child.isAlive)
            assertFalse(available())
            val resolver = ProcessHandle.of(Files.readString(pid).trim().toLong()).orElseThrow()
            assertEquals(child.pid(), resolver.parent().orElseThrow().pid())
            process.destroy()
            assertFalse(process.waitFor(40, TimeUnit.MILLISECONDS))
            process.destroyForcibly()
            assertTrue(process.waitFor(3, TimeUnit.SECONDS))
            process.close()
            assertTrue(available(), "A DNS helper still owns the previous runtime's descriptor")
        } finally {
            if (child.isAlive) child.destroyForcibly().waitFor(3, TimeUnit.SECONDS)
            directory.toFile().deleteRecursively()
        }
    }
}
