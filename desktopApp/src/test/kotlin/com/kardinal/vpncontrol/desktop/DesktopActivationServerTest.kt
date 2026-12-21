package com.kardinal.vpncontrol.desktop

import com.sun.jna.Platform
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class DesktopActivationServerTest {
    @Test
    fun closeRetriesWhenEndpointDeletionIsTemporarilyDenied() {
        val directory = Files.createTempDirectory("vpn-control-activation-busy")
        val path = directory.resolve("activation.port")
        try {
            val server = assertNotNull(DesktopActivationServer.start({ DesktopActivationShowResult.HEADLESS }, portFile = path))
            val blocker = if (Platform.isWindows()) {
                val native = JnaWindowsInstallNative()
                val handle = native.open(path.toString(), WindowsInstallNative.INSPECT, shareDelete = false)
                AutoCloseable { native.close(handle) }
            } else {
                val permissions = Files.getPosixFilePermissions(directory)
                Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString("r-x------"))
                AutoCloseable { Files.setPosixFilePermissions(directory, permissions) }
            }
            val closer = blocker.use {
                val worker = thread { server.close() }
                // Release only after a failed delete, never during the acceptor join.
                val deadline = System.nanoTime() + 5_000_000_000L
                while (worker.isAlive && System.nanoTime() < deadline) {
                    if (worker.stackTrace.any { it.className == "java.lang.Thread" && it.methodName.startsWith("sleep") }) break
                    worker.join(5)
                }
                worker
            }
            closer.join(5000)
            assertFalse(closer.isAlive)
            assertFalse(Files.exists(path), "A transient sharing violation left the controller endpoint behind")
        } finally {
            directory.toFile().deleteRecursively()
        }
    }

    @Test
    fun closePreservesRepublishedEndpointWithNewCredential() {
        val directory = Files.createTempDirectory("vpn-control-activation-replaced")
        val path = directory.resolve("activation.port")
        try {
            val server = assertNotNull(DesktopActivationServer.start({ DesktopActivationShowResult.HEADLESS }, portFile = path))
            val original = DesktopControlEndpoint.read(path)
            val successor = DesktopControlEndpoint.create(original.port, original.controllerId)
            server.use { successor.publish(path) }
            assertTrue(DesktopControlEndpoint.read(path).token == successor.token)
        } finally {
            directory.toFile().deleteRecursively()
        }
    }

    @Test
    fun requestShowInvokesHandler() {
        val tempDir = Files.createTempDirectory("vpn-control-activation-show")
        try {
            var showRequests = 0
            val portFile = tempDir.resolve("activation.port")
            val server = DesktopActivationServer.start(
                onShowWindow = {
                    showRequests += 1
                    DesktopActivationShowResult.SHOWN
                },
                portFile = portFile,
            )
            assertNotNull(server)
            server.use {
                assertEquals(
                    DesktopActivationShowResult.SHOWN,
                    DesktopActivationServer.requestShow(portFile = portFile),
                )
                assertEquals(1, showRequests)
            }
        } finally {
            tempDir.toFile().deleteRecursively()
        }
    }

    @Test
    fun requestShowReportsHeadlessController() {
        val tempDir = Files.createTempDirectory("vpn-control-activation-headless-show")
        try {
            val portFile = tempDir.resolve("activation.port")
            val server = DesktopActivationServer.start(
                onShowWindow = { DesktopActivationShowResult.HEADLESS },
                portFile = portFile,
            )
            assertNotNull(server)
            server.use {
                assertEquals(
                    DesktopActivationShowResult.HEADLESS,
                    DesktopActivationServer.requestShow(portFile = portFile),
                )
            }
        } finally {
            tempDir.toFile().deleteRecursively()
        }
    }

    @Test
    fun cliCommandRoundTripsThroughActivationServer() {
        val tempDir = Files.createTempDirectory("vpn-control-activation-cli")
        try {
            var command: DesktopCliCommand? = null
            val portFile = tempDir.resolve("activation.port")
            val server = DesktopActivationServer.start(
                onShowWindow = { DesktopActivationShowResult.SHOWN },
                onCliCommand = {
                    command = it
                    DesktopCliResponse.success("Selected location: New York")
                },
                portFile = portFile,
            )
            assertNotNull(server)
            server.use {
                val response = DesktopActivationServer.requestCliCommand(
                    command = DesktopCliCommand.Select("New York"),
                    portFile = portFile,
                )

                assertTrue(response.success)
                assertEquals(0, response.exitCode)
                assertEquals("Selected location: New York", response.message)
                assertEquals(DesktopCliCommand.Select("New York"), command)
            }
        } finally {
            tempDir.toFile().deleteRecursively()
        }
    }

    @Test
    fun missingActivationServerReturnsNotRunningResponse() {
        val tempDir = Files.createTempDirectory("vpn-control-activation-missing")
        try {
            val response = DesktopActivationServer.requestCliCommand(
                command = DesktopCliCommand.Off,
                portFile = tempDir.resolve("activation.port"),
            )

            assertFalse(response.success)
            assertEquals(2, response.exitCode)
            assertEquals("VPN Control desktop app is not running.", response.message)
        } finally {
            tempDir.toFile().deleteRecursively()
        }
    }
}
