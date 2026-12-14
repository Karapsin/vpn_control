package com.kardinal.vpncontrol.desktop

import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Real startup dispatch, with every integration request refused before any runtime or route work. */
class DesktopVpnIntegrationStartupTest {
    @Test
    fun internalProbeReachesItsDisposableRunnerGuardBeforePublicCliParsing() {
        val result = runMain(integrationArgs())

        assertEquals(2, result.exitCode, result.output)
        assertTrue(result.output.contains("VPN integration test refused:"), result.output)
        assertTrue(result.output.contains(DesktopVpnIntegrationTest.ALLOW_ENV), result.output)
        assertFalse(result.output.contains("INVALID_ARGUMENT"), result.output)
        assertNoState(result)
    }

    @Test
    fun optedInMalformedProbeFailsBeforeRuntimeWork() {
        val result = runMain(integrationArgs(port = "0"), allowIntegration = true)

        assertEquals(2, result.exitCode, result.output)
        assertTrue(result.output.contains("VPN integration test configuration failed:"), result.output)
        assertFalse(result.output.contains("INVALID_ARGUMENT"), result.output)
        assertNoState(result)
    }

    @Test
    fun unknownPublicOptionStillFailsAsInvalidArgument() {
        for (arguments in listOf(
            listOf("--unknown-public-startup-option"),
            listOf("--unknown-public-startup-option", DesktopVpnIntegrationTest.ARG),
        )) {
            val result = runMain(arguments)

            assertEquals(1, result.exitCode, result.output)
            assertTrue(result.output.contains("INVALID_ARGUMENT"), result.output)
            assertFalse(result.output.contains("VPN integration test refused:"), result.output)
            assertNoState(result)
        }
    }

    @Test
    fun privateProbeTokenRemainsAValidLiteralPublicSelector() {
        val arguments = listOf("--json", "--controller-id", "7817bfdc-7f91-4551-b82b-9eca27a8befa",
            "locations", "show", "--", DesktopVpnIntegrationTest.ARG)
        val parsed = kotlin.test.assertIs<com.kardinal.vpncontrol.control.ControlCliParseResult.Invocation>(
            com.kardinal.vpncontrol.control.ControlCliParser.parse(arguments))
        assertEquals(listOf(DesktopVpnIntegrationTest.ARG), parsed.positional)

        val result = runMain(arguments)

        assertEquals(com.kardinal.vpncontrol.model.ControlCode.UNAVAILABLE.exitCode, result.exitCode, result.output)
        assertFalse(result.output.contains("VPN integration test refused:"), result.output)
        assertEquals(com.kardinal.vpncontrol.model.ControlCode.UNAVAILABLE,
            com.kardinal.vpncontrol.control.ControlProtocolCodec.decodeResult(result.output.trim()).code)
        assertNoState(result)
    }

    @Test
    fun noArgumentsStillReachTheGraphicalStartupBoundary() {
        val result = runMain(emptyList())

        assertEquals(com.kardinal.vpncontrol.model.ControlCode.UNAVAILABLE.exitCode, result.exitCode, result.output)
        assertTrue(result.output.contains("VPN Control needs a graphical desktop session"), result.output)
        assertFalse(result.output.contains("INVALID_ARGUMENT"), result.output)
        assertFalse(result.output.contains("VPN integration test refused:"), result.output)
        assertNoState(result)
    }

    private fun assertNoState(result: StartupResult) {
        assertFalse(result.workspaceCreated, "Refused startup must not initialize a workspace: ${result.output}")
        assertFalse(result.integrationStateCreated, "Refused startup must not create runtime state: ${result.output}")
    }

    private fun integrationArgs(port: String = "18081") = listOf(
        DesktopVpnIntegrationTest.ARG,
        "--integration-socks-port", port,
        "--integration-target-url", "http://198.18.0.1/probe",
        "--integration-expected-body", "vpn-control-full-vpn-ok",
    )

    private data class StartupResult(
        val exitCode: Int,
        val output: String,
        val workspaceCreated: Boolean,
        val integrationStateCreated: Boolean,
    )

    private fun runMain(arguments: List<String>, allowIntegration: Boolean = false): StartupResult {
        val directory = Files.createTempDirectory("vpn-integration-startup-")
        val home = Files.createDirectory(directory.resolve("home"))
        val workspace = home.resolve(".vpn-control-desktop")
        val integrationState = directory.resolve("integration-state")
        val output = directory.resolve("output.log")
        val javaName = if (System.getProperty("os.name").startsWith("Windows")) "java.exe" else "java"
        val java = Path.of(System.getProperty("java.home"), "bin", javaName).toString()
        val classpath = DesktopJvmCliTestBootstrap.classpath(requireNotNull(System.getProperty("vpnControl.test.mainClasspath")))
        val actualArguments = arguments +
            if (arguments.firstOrNull() == DesktopVpnIntegrationTest.ARG) listOf("--integration-state-dir", integrationState.toString()) else emptyList()
        val builder = ProcessBuilder(listOf(java, "-Djava.awt.headless=true", "-Duser.home=$home", "-cp", classpath,
            DesktopJvmCliTestBootstrap::class.java.name) + DesktopJvmCliTestBootstrap.encode(actualArguments))
            .redirectErrorStream(true).redirectOutput(output.toFile())
        // The positive route test must hit the guard even when its parent is an opted-in disposable runner.
        builder.environment().remove(DesktopVpnIntegrationTest.ALLOW_ENV)
        if (allowIntegration) builder.environment()[DesktopVpnIntegrationTest.ALLOW_ENV] = "1"
        builder.environment().remove("DISPLAY")
        builder.environment().remove("WAYLAND_DISPLAY")
        var process: Process? = null
        try {
            process = builder.start()
            process.outputStream.close()
            assertTrue(process.waitFor(30, TimeUnit.SECONDS), "Startup did not finish: ${Files.readString(output)}")
            return StartupResult(process.exitValue(), Files.readString(output),
                Files.exists(workspace), Files.exists(integrationState))
        } finally {
            process?.let {
                if (it.isAlive) {
                    it.destroy()
                    if (!it.waitFor(5, TimeUnit.SECONDS)) {
                        it.destroyForcibly()
                        assertTrue(it.waitFor(5, TimeUnit.SECONDS), "Owned startup child did not close")
                    }
                }
            }
            directory.toFile().deleteRecursively()
        }
    }
}
