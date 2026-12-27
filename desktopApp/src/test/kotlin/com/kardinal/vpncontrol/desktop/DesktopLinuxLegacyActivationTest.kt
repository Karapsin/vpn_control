package com.kardinal.vpncontrol.desktop

import com.sun.jna.Platform
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption.WRITE
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class DesktopLinuxLegacyActivationTest {
    private fun withLegacyWorkspace(test: (Path, Path, Path) -> Unit) {
        if (!Platform.isLinux()) return
        val directory = Files.createTempDirectory("vpn-control-upgrade")
        try {
            val exited = ProcessBuilder("/usr/bin/true").start()
            assertEquals(0, exited.waitFor())
            val lock = Files.writeString(directory.resolve("vpn-control.lock"), exited.pid().toString())
            val endpoint = Files.writeString(directory.resolve("activation.port"), "39999")
            for (path in listOf(lock, endpoint)) {
                Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-r--r--"))
            }
            test(directory, lock, endpoint)
        } finally {
            directory.toFile().deleteRecursively()
        }
    }

    private fun openFrontend(directory: Path) {
        assertNotNull(DesktopFrontendInstance.start(directory, DesktopFrontendVisibility({ it() }))).close()
    }

    @Test fun upgradeFromNumericPortAllowsColdStartAfterOldOwnerExited() = withLegacyWorkspace { directory, lock, endpoint ->
        val originalPid = Files.readString(lock)
        val workspace = Files.writeString(directory.resolve("workspace.json"), "untouched")
        val query = DesktopCliCommand.ControlSnapshotRead(null)
        assertEquals("INCOMPATIBLE_PROTOCOL", DesktopActivationServer.requestCliCommand(query, endpoint).message)
        assertEquals("39999", Files.readString(endpoint))
        openFrontend(directory)
        assertTrue(DesktopActivationServer.requestCliCommand(query, endpoint).isDesktopAppNotRunning)
        assertFalse(Files.exists(endpoint))
        val backup = Files.newDirectoryStream(directory, "activation.port.legacy-*").use { it.single() }
        assertEquals("39999", Files.readString(backup))
        assertEquals(originalPid, Files.readString(lock))
        assertEquals("untouched", Files.readString(workspace))
    }

    @Test fun activeOrUncertainOwnerKeepsItsPort() = withLegacyWorkspace { directory, lock, endpoint ->
        FileChannel.open(lock, WRITE).use { channel ->
            channel.lock().use {
                openFrontend(directory)
                assertEquals("39999", Files.readString(endpoint))
            }
        }
        for (pid in listOf(ProcessHandle.current().pid().toString(), "", "12x", "0", "047", "4294967297")) {
            Files.writeString(lock, pid)
            openFrontend(directory)
            assertEquals("39999", Files.readString(endpoint))
        }
        Files.delete(lock)
        openFrontend(directory)
        assertEquals("39999", Files.readString(endpoint))
    }

    @Test fun pinnedFrontendAndUntrustedLockCannotMigrate() = withLegacyWorkspace { directory, lock, endpoint ->
        assertNotNull(DesktopFrontendInstance.start(
            directory, DesktopFrontendVisibility({ it() }), expectedOwnerId = "expected-controller",
        )).close()
        assertEquals("39999", Files.readString(endpoint))
        Files.setPosixFilePermissions(lock, PosixFilePermissions.fromString("rw-rw-r--"))
        openFrontend(directory)
        assertEquals("39999", Files.readString(endpoint))
        Files.setPosixFilePermissions(lock, PosixFilePermissions.fromString("rw-r--r--"))
        val target = Files.move(lock, directory.resolve("other.lock"))
        Files.createSymbolicLink(lock, target)
        openFrontend(directory)
        assertEquals("39999", Files.readString(endpoint))
        assertTrue(Files.isSymbolicLink(lock))
    }

    @Test fun neverRetireCurrentMalformedOrUntrustedMetadata() = withLegacyWorkspace { directory, _, endpoint ->
        for (value in listOf("0", " 39999", "03999", "39999\n", "65536", "{}", "39999x")) {
            Files.writeString(endpoint, value)
            openFrontend(directory)
            assertEquals(value, Files.readString(endpoint))
        }
        Files.writeString(endpoint, "39999")
        Files.setPosixFilePermissions(endpoint, PosixFilePermissions.fromString("rw-rw-r--"))
        openFrontend(directory)
        assertEquals("39999", Files.readString(endpoint))
        Files.delete(endpoint)
        val target = Files.writeString(directory.resolve("other"), "39999")
        Files.createSymbolicLink(endpoint, target)
        openFrontend(directory)
        assertTrue(Files.isSymbolicLink(endpoint))
        Files.delete(endpoint)
        Files.createLink(endpoint, target)
        openFrontend(directory)
        assertTrue(Files.isSameFile(target, endpoint))
        Files.delete(endpoint)
        val current = DesktopControlEndpoint.create(39999)
        current.publish(endpoint)
        openFrontend(directory)
        assertTrue(current.token == DesktopControlEndpoint.read(endpoint).token)
    }
}
