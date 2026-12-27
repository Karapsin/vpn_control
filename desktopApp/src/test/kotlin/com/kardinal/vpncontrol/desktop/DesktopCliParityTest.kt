package com.kardinal.vpncontrol.desktop

import com.kardinal.vpncontrol.control.ControlDocumentCodec
import com.kardinal.vpncontrol.control.ControlOperationRegistry
import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.model.ControlOperationId.*
import kotlin.test.*

private const val LOCATION = "socks://127.0.0.7:1080#Example"
private const val SOURCE = "https://new.example.invalid/subscription"
private const val SETTINGS = """{"mode":"proxy-only","validation.batch-size":12}"""
private const val CORRELATION = "00000000-0000-4000-a000-000000000001"
private const val OWNER = "cli-fixture"
private const val OUTPUT = "export 東京/report.json"

private class CliProbe(val id: ControlOperationId, val argv: String, vararg expected: Pair<String, String>) {
    val command = ControlCommand(id, expected.associate { it.first to ControlValue.Text(it.second) })
}

// Spell out public argument vectors independently of the parser and registry.
private val cliProbes = listOf(
    CliProbe(ON, "on"),
    CliProbe(OFF, "off"),
    CliProbe(RESTART, "restart"),
    CliProbe(FIND_BEST, "find-best"),
    CliProbe(STATUS, "status"),
    CliProbe(SOURCE_SHOW, "source show"),
    CliProbe(SOURCE_SET, "source set subscription sub", "source" to "subscription", "subscription-id" to "sub"),
    CliProbe(SUBSCRIPTIONS_LIST, "subscriptions list"),
    CliProbe(SUBSCRIPTIONS_SHOW, "subscriptions show sub", "id" to "sub"),
    CliProbe(SUBSCRIPTIONS_ADD, "subscriptions add --qr-image code.png --name Work", "input" to SOURCE, "name" to "Work"),
    CliProbe(SUBSCRIPTIONS_UPDATE, "subscriptions update sub --source $SOURCE", "id" to "sub", "source" to SOURCE),
    CliProbe(SUBSCRIPTIONS_DELETE, "subscriptions delete sub", "id" to "sub"),
    CliProbe(SUBSCRIPTIONS_REFRESH, "subscriptions refresh all", "id" to "all"),
    CliProbe(LOCATIONS_LIST, "locations list"),
    CliProbe(LOCATIONS_SHOW, "locations show Example", "selector" to "Example"),
    CliProbe(LOCATIONS_ADD, "locations add --input link", "input" to LOCATION),
    CliProbe(LOCATIONS_UPDATE, "locations update Example --input link", "selector" to "Example", "input" to LOCATION),
    CliProbe(LOCATIONS_DELETE, "locations delete Example", "selector" to "Example"),
    CliProbe(LOCATIONS_SELECT, "locations select Example", "selector" to "Example"),
    CliProbe(LOCATIONS_BENCHMARK, "locations benchmark Example", "selector" to "Example"),
    CliProbe(LOCATIONS_IMPORT, "locations import --input locations", "input" to "locations-content"),
    CliProbe(LOCATIONS_EXPORT, "locations export"),
    CliProbe(ROUTING_SHOW, "routing show"),
    CliProbe(ROUTING_SET, "routing set block-quic-udp443 true", "key" to "block-quic-udp443", "value" to "true"),
    CliProbe(ROUTING_IMPORT, "routing import --input rules", "input" to "rules-content"),
    CliProbe(ROUTING_EXPORT, "routing export"),
    CliProbe(SETTINGS_SHOW, "settings show mode", "key" to "mode"),
    CliProbe(SETTINGS_SET, "settings set mode proxy-only", "key" to "mode", "value" to "proxy-only"),
    CliProbe(SETTINGS_APPLY, "settings apply --input settings", "input" to SETTINGS),
    CliProbe(SETTINGS_LANGUAGES, "settings languages"),
    CliProbe(SSH_KEY_STATUS, "ssh key status"),
    CliProbe(SSH_KEY_IMPORT, "ssh key import --input key", "input" to "key-content"),
    CliProbe(STATS, "stats"),
    CliProbe(LOGS, "logs --limit 3", "limit" to "3"),
    CliProbe(DIAGNOSTICS_EXPORT, "diagnostics export"),
    CliProbe(OPERATIONS_LIST, "operations list"),
    CliProbe(OPERATIONS_STATUS, "operations status job", "id" to "job"),
    CliProbe(OPERATIONS_WAIT, "operations wait job", "id" to "job"),
    CliProbe(OPERATIONS_CANCEL, "operations cancel job", "id" to "job"),
    CliProbe(UPDATES_STATUS, "updates status"),
    CliProbe(UPDATES_CHECK, "updates check"),
    CliProbe(UPDATES_DOWNLOAD, "updates download"),
    CliProbe(UPDATES_INSTALL, "updates install"),
    CliProbe(UPDATES_CANCEL, "updates cancel"),
    CliProbe(UPDATES_DISMISS, "updates dismiss"),
    CliProbe(UPDATES_TRANSPORT_PROBE, "updates transport-probe $CORRELATION", "correlation-id" to CORRELATION),
    CliProbe(GUI_SHOW, "gui show"),
    CliProbe(GUI_HIDE, "gui hide"),
    CliProbe(QUIT, "quit"),
    CliProbe(CAPABILITIES, "capabilities"),
    CliProbe(SERVE, "serve"),
)

internal val desktopCliOperationBindings: Map<ControlOperationId, String> =
    cliProbes.associate { it.id to (ControlOperationRegistry[it.id].guiAction ?: it.id.wireName) }

class DesktopCliParityTest {
    @Test fun everyLinuxOperationHasAWorkingPublicCommand() {
        val available = ControlOperationRegistry.operations.filter { row ->
            row.requiredCapability?.let { ControlOperationRegistry.platformSupports(it, ControlPlatform.LINUX) } != false
        }.map { it.id }.toSet()
        assertEquals(available, DesktopControlSupport.jsonOperations + SERVE)
        assertEquals(available, desktopCliOperationBindings.keys)
        assertEquals(available.size, cliProbes.size)
        for (probe in cliProbes) {
            if (probe.id == SERVE) {
                // Main routes this process mode before the request client. Do not start a daemon.
                val invocation = DesktopWorkspacePaths.parse(listOf(probe.argv)).getOrThrow()
                assertEquals(HeadlessControllerMode.SERVICE,
                    DesktopHeadlessController.modeForArgs(invocation.arguments.toTypedArray()))
                continue
            }
            execute(probe, json = false)
            execute(probe, json = true)
            if (probe.id in DesktopControlSupport.asynchronousOperations) execute(probe, json = true, async = true)
        }
    }

    @Test fun subscriptionUpdateAcceptsQrInput() {
        val probe = CliProbe(SUBSCRIPTIONS_UPDATE, "subscriptions update sub --qr-image code.png --name Work",
            "id" to "sub", "input" to SOURCE, "name" to "Work")
        execute(probe, json = false)
        execute(probe, json = true, async = true)
    }

    @Test fun locationUpdateAcceptsQrInput() {
        val probe = CliProbe(LOCATIONS_UPDATE, "locations update Example --qr-image code.png",
            "selector" to "Example", "input" to LOCATION)
        execute(probe, json = false)
        execute(probe, json = true)
    }

    private fun execute(probe: CliProbe, json: Boolean, async: Boolean = false) {
        val command = probe.command
        val owner = OWNER.takeUnless { probe.id == CAPABILITIES }
        val revision = 7L.takeIf { probe.id in DesktopControlSupport.revisionGuardOperations }
        val export = !async && probe.id in setOf(LOCATIONS_EXPORT, ROUTING_EXPORT, DIAGNOSTICS_EXPORT, OPERATIONS_WAIT)
        val args = buildList {
            if (json) add("--json")
            if (async) add("--async")
            if (owner != null) addAll(listOf("--controller-id", owner, "--timeout-seconds", "9"))
            if (revision != null) addAll(listOf("--if-revision", revision.toString()))
            addAll(probe.argv.split(' '))
            if (export) addAll(listOf("--output", OUTPUT))
        }
        val stdout = mutableListOf<String>()
        val stderr = mutableListOf<String>()
        val requests = mutableListOf<String>()
        fun submit(raw: DesktopCliCommand, destination: String? = null): DesktopCliResponse {
            assertEquals(if (export) OUTPUT else null, destination, probe.argv)
            val submit = assertIs<DesktopCliCommand.ControlSubmit>(raw)
            assertEquals(9L, submit.clientTimeoutSeconds)
            val request = submit.request
            assertEquals(command, request.command, probe.argv)
            assertEquals(owner, request.controllerId)
            assertEquals(revision, request.ifRevision)
            assertEquals(async, request.asynchronous)
            assertFalse(request.interactive)
            requests.add(request.requestId)
            val result = ControlResult(OWNER, request.requestId, if (async) ControlCode.ACCEPTED else ControlCode.OK,
                configurationRevision = 7, final = !async, operationId = "job".takeIf { async },
                data = if (export) mapOf("exportBytes" to ControlValue.IntegerValue(123)) else emptyMap())
            return DesktopCliResponse.success(ControlDocumentCodec.encodeResult(result))
        }
        val exit = DesktopCli.handleArgs(args.toTypedArray(), printLine = stdout::add, printProgress = stderr::add,
            requestCommand = { submit(it) }, requestExport = ::submit,
            readInput = { Result.success(when (it) { "link" -> LOCATION; "settings" -> SETTINGS; else -> "$it-content" }) },
            readQrImage = {
                assertEquals("code.png", it)
                Result.success(if (probe.id == LOCATIONS_UPDATE) LOCATION else SOURCE)
            },
            startHeadlessController = { error("Unexpected bootstrap") },
            startHeadlessExport = { _, _ -> error("Unexpected export bootstrap") },
            androidRequest = { _, _, _ -> error("Unexpected Android dispatch") },
            writeOutput = { _, _ -> error("Unexpected file output") },
            writeBinaryOutput = { _, _ -> error("Unexpected binary output") })
        assertEquals(0, exit, probe.argv)
        assertTrue(stderr.isEmpty(), probe.argv)
        assertEquals(if (owner == null) 0 else 1, requests.size, probe.argv)
        val line = stdout.single()
        if (!json) {
            assertTrue("OK" in line, probe.argv)
            if (owner != null) assertContains(line, requests.single())
            return
        }
        val response = ControlDocumentCodec.decodeResult(line)
        assertEquals(owner, response.controllerId)
        assertEquals(if (async) ControlCode.ACCEPTED else ControlCode.OK, response.code)
        assertEquals(!async, response.final)
        if (owner == null) {
            assertEquals(DesktopControlSupport.describe(assertNotNull(currentDesktopControlPlatform())), response.data)
        } else assertEquals(requests.single(), response.requestId)
        if (async) assertEquals("job", response.operationId)
        if (export) assertEquals(ControlValue.IntegerValue(123), response.data["bytes"])
    }
}
