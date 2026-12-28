package com.kardinal.vpncontrol.desktop

import com.kardinal.vpncontrol.model.*
import java.nio.file.Files
import java.nio.file.Path
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.withTimeout
import com.kardinal.vpncontrol.control.ControlProtocolCodec
import com.kardinal.vpncontrol.shared.ui.AppStrings
import com.kardinal.vpncontrol.shared.ui.UiText
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class DesktopPendingConnectionCliTest {
    @Test
    fun presentationRemainsReadableBetweenRetiringAndPublishingAProxy() = runBlocking {
        val directory = Files.createTempDirectory("vpn-control-replacing-proxy")
        val records = listOf("socks://127.0.0.1:1080#A", "socks://127.0.0.2:1080#B").toDesktopLocationRecords(1)
        val retired = CompletableDeferred<Unit>()
        val publish = CompletableDeferred<Unit>()
        lateinit var runtime: RecordingRuntime
        runtime = RecordingRuntime {
            if (runtime.starts == 2) {
                // DesktopRuntimeTransition publishes no process while the new child becomes ready.
                runtime.stop().getOrThrow()
                retired.complete(Unit)
                publish.await()
            }
        }
        val service = DesktopAppServiceFactory.createForTesting(
            store = DesktopStateStore(directory), runtimeController = runtime,
            initialWorkspace = DesktopWorkspace(PersistedState(
                appMode = AppMode.PROXY_ONLY, profileSourceMode = ProfileSourceMode.CURRENT_LOCATIONS,
                subscriptionRefreshCustomHours = 1.0,
                currentLocations = records.map { it.rawLink }, selectedProfileRawLink = records.first().rawLink,
                selectedProfileName = records.first().name, selectedProfileServer = records.first().server,
            ), records),
        )
        val owner = DesktopControllerOwner(service)
        val client = DesktopRemoteControlSession.connect(this, { owner.session.execute(it) }, 60_000).getOrThrow()
        fun assertCliStats(frame: DesktopFrontendPresentation) {
            val lines = mutableListOf<String>()
            assertEquals(0, DesktopCli.handleArgs(arrayOf("--json", "--controller-id", owner.controllerId, "stats"),
                printLine = lines::add, requestCommand = { runBlocking { owner.execute(it) } },
                startHeadlessController = { error("Existing owner required") }))
            val result = ControlProtocolCodec.decodeResult(lines.single())
            assertEquals(ControlCode.OK, result.code)
            assertEquals(frame.runtime.controllerId, result.controllerId)
            assertEquals(frame.runtime.configurationRevision, result.configurationRevision)
            val stats = frame.statistics
            assertEquals(ControlValue.BooleanValue(stats.running), result.data["running"])
            val elapsed = result.data["elapsedMillis"]
            if (stats.elapsedMillis == null) assertEquals(ControlValue.Null, elapsed)
            else assertTrue(elapsed is ControlValue.IntegerValue && elapsed.value >= 0)
            assertEquals(ControlValue.IntegerValue(assertNotNull(stats.startedAtEpochMillis)), result.data["startedAtEpochMillis"])
            assertEquals(ControlValue.Null, result.data["stoppedAtEpochMillis"])
            assertEquals(ControlValue.IntegerValue(stats.successfulStarts), result.data["successfulStarts"])
            assertEquals(ControlValue.IntegerValue(stats.successfulStops), result.data["successfulStops"])
            assertEquals(frame.runtime.restartRequired, result.restartRequired)
        }
        try {
            service.startSelectedLocationProxy().getOrThrow()
            service.setControlRouting("direct-domains", "pending.example").getOrThrow()
            val before = client.presentation().getOrThrow().frontend
            assertTrue(before.statistics.running)
            assertTrue(before.runtime.restartRequired)
            assertCliStats(before)
            assertEquals(1.0, before.settings.refreshCustomHours)
            assertNotNull(before.runtime.activeLocationId)
            val restart = async { service.restartConnection().getOrThrow() }
            val during = try {
                withTimeout(5_000) { retired.await() }
                assertTrue(service.state.isVpnRunning)
                assertFalse(client.refresh().getOrThrow().runtimeRunning)
                client.presentation().getOrThrow().frontend.also {
                    assertFalse(it.runtime.restartRequired)
                    assertCliStats(it)
                }
            } finally {
                publish.complete(Unit)
                restart.await()
            }
            assertFalse(during.statistics.running)
            assertNull(during.statistics.elapsedMillis)
            assertEquals(before.statistics.successfulStarts, during.statistics.successfulStarts)
            assertEquals(before.runtime.selectedLocationId, during.runtime.selectedLocationId)
            assertTrue(during.locations.none { it.active })
            val after = client.presentation().getOrThrow().frontend
            assertTrue(after.statistics.running)
            assertFalse(after.runtime.restartRequired)
            assertCliStats(after)
            assertEquals(before.statistics.successfulStarts + 1, after.statistics.successfulStarts)
            assertEquals(before.runtime.activeLocationId, after.runtime.activeLocationId)
        } finally {
            client.close()
            owner.close()
            directory.toFile().deleteRecursively()
        }
    }

    @Test
    fun asyncConnectRetrySharesOneRuntimeStartAndRemainsQueryable() = runBlocking {
        val directory = Files.createTempDirectory("vpn-control-async-connect")
        val entered = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        val records = listOf("socks://127.0.0.1:1080#First").toDesktopLocationRecords(1)
        val runtime = RecordingRuntime { entered.complete(Unit); release.await() }
        val service = DesktopAppServiceFactory.createForTesting(
            store = DesktopStateStore(directory), runtimeController = runtime,
            initialWorkspace = DesktopWorkspace(PersistedState(
                appMode = AppMode.PROXY_ONLY, profileSourceMode = ProfileSourceMode.CURRENT_LOCATIONS,
                savedLocations = records.map { it.rawLink }, currentLocations = records.map { it.rawLink },
                selectedProfileRawLink = records[0].rawLink, selectedProfileName = records[0].name,
                selectedProfileServer = records[0].server,
            ), records),
        )
        val owner = DesktopControllerOwner(service)
        val endpoint = directory.resolve("activation.port")
        val server = assertNotNull(DesktopActivationServer.start(
            onShowWindow = { DesktopActivationShowResult.HEADLESS },
            onCliCommand = { runBlocking { owner.session.execute(it) } },
            portFile = endpoint, controllerId = owner.controllerId,
        ))
        fun submit(request: ControlRequest): ControlResult = ControlProtocolCodec.decodeResult(
            DesktopActivationServer.requestCliCommand(DesktopCliCommand.ControlSubmit(request), endpoint).message)
        try {
            var sent: ControlRequest? = null
            val lines = mutableListOf<String>()
            assertEquals(0, DesktopCli.handleArgs(arrayOf("--json", "--async", "on"), lines::add,
                requestCommand = {
                    sent = (it as DesktopCliCommand.ControlSubmit).request
                    DesktopActivationServer.requestCliCommand(it, endpoint)
                }, startHeadlessController = { error("Existing controller required") }))
            val request = requireNotNull(sent).copy(controllerId = owner.controllerId)
            val accepted = ControlProtocolCodec.decodeResult(lines.single())
            assertEquals(ControlCode.ACCEPTED, accepted.code)
            assertFalse(accepted.final)
            withTimeout(5_000) { entered.await() }
            val retry = submit(request)
            assertEquals(accepted.operationId, retry.operationId)
            assertFalse(retry.final)
            assertEquals(ControlCode.BUSY, submit(request.copy(requestId = "another-connect")).code)
            assertEquals(ControlCode.CONFLICT, submit(request.copy(command = ControlCommand(ControlOperationId.OFF))).code)
            assertEquals(ControlCode.OK, submit(ControlRequest("status", ControlCommand(ControlOperationId.STATUS),
                controllerId = owner.controllerId)).code)
            assertEquals(1, runtime.starts)
            release.complete(Unit)
            val completed = submit(request.copy(asynchronous = false))
            assertEquals(ControlCode.OK, completed.code)
            assertTrue(completed.final)
            assertEquals(accepted.operationId, completed.operationId)
            assertEquals(completed, submit(request))
            assertEquals(1, runtime.starts)
            assertEquals(1, owner.session.operationSnapshot().size)
            assertEquals(0, runtime.stops)
            assertTrue(service.shouldResumeConnectionOnLaunch())
        } finally {
            release.complete(Unit)
            server.close()
            owner.close()
            directory.toFile().deleteRecursively()
        }
    }

    @Test
    fun selectionIsPendingUntilExplicitRestartAndOnNeverRestarts() {
        val directory = Files.createTempDirectory("vpn-control-pending-cli")
        val records = listOf("socks://127.0.0.1:1080#First", "socks://127.0.0.2:1080#Second")
            .toDesktopLocationRecords(1)
        val runtime = RecordingRuntime()
        val service = DesktopAppServiceFactory.createForTesting(
            store = DesktopStateStore(directory), runtimeController = runtime,
            initialWorkspace = DesktopWorkspace(PersistedState(
                appMode = AppMode.PROXY_ONLY, profileSourceMode = ProfileSourceMode.CURRENT_LOCATIONS,
                savedLocations = records.map { it.rawLink }, currentLocations = records.map { it.rawLink },
                selectedProfileRawLink = records[0].rawLink, selectedProfileName = records[0].name,
                selectedProfileServer = records[0].server,
            ), records),
        )
        val endpoint = directory.resolve("activation.port")
        val scope = kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.Default)
        val session = DesktopHeadlessSession(scope, { service.state }, service::executeCliCommand, {},
            metadataProvider = service::controlMetadata, inspectStatus = service::controlSnapshot)
        val server = assertNotNull(DesktopActivationServer.start(
            onShowWindow = { DesktopActivationShowResult.HEADLESS },
            onCliCommand = { runBlocking { session.execute(it) } }, portFile = endpoint, controllerId = session.controllerId,
        ))
        try {
            fun invoke(vararg args: String): Pair<Int?, String> {
                val lines = mutableListOf<String>()
                return DesktopCli.handleArgs(arrayOf(*args), lines::add,
                    requestCommand = { DesktopActivationServer.requestCliCommand(it, endpoint) },
                    startHeadlessController = { error("Existing controller required") }) to lines.joinToString("\n")
            }
            assertEquals(1, invoke("restart").first)
            assertEquals(0, invoke("on").first)
            assertEquals(listOf("First"), runtime.names)
            assertEquals(ControlOperationId.ON, session.operationSnapshot().last().operation)
            fun jsonStatus(): ControlResult {
                val response = invoke("--json", "status")
                assertEquals(0, response.first, response.second)
                return com.kardinal.vpncontrol.control.ControlProtocolCodec.decodeResult(response.second)
            }
            val started = jsonStatus()
            assertEquals(started.data["selectedLocationId"], started.data["activeLocationId"])
            assertTrue(started.data["runtimeId"] is ControlValue.Text)
            assertTrue(started.data["runtimeStartedAt"] is ControlValue.IntegerValue)
            assertEquals(0, invoke("select", "Second").first)
            val pending = jsonStatus()
            assertTrue(pending.restartRequired)
            assertTrue(pending.data["selectedLocationId"] != pending.data["activeLocationId"])
            assertEquals(started.data["runtimeId"], pending.data["runtimeId"])
            assertEquals(started.data["runtimeStartedAt"], pending.data["runtimeStartedAt"])
            val activeId = (started.data.getValue("activeLocationId") as ControlValue.Text).value
            assertTrue(invoke("status").second.contains("activeLocationId: $activeId"))
            assertTrue(invoke("status").second.contains("Restart required: yes"))
            runtime.startFailure = DesktopWindowsRuntimeFailure("CANCELLED")
            val denied = invoke("--json", "restart")
            assertEquals(130, denied.first, denied.second)
            val cancellation = ControlProtocolCodec.decodeResult(denied.second)
            assertEquals(ControlCode.CANCELLED, cancellation.code)
            assertTrue(cancellation.final)
            assertTrue(cancellation.restartRequired)
            assertNotNull(cancellation.operationId)
            assertTrue(service.state.isVpnRunning)
            assertTrue(service.shouldResumeConnectionOnLaunch())
            assertEquals(started.data["runtimeId"], jsonStatus().data["runtimeId"])
            assertEquals(started.data["activeLocationId"], jsonStatus().data["activeLocationId"])
            assertEquals(pending.configurationRevision, jsonStatus().configurationRevision)
            assertEquals(0, runtime.stops)
            runtime.startFailure = null
            assertEquals(0, invoke("on").first)
            assertEquals(listOf("First"), runtime.names)
            assertEquals(started.data["runtimeId"], jsonStatus().data["runtimeId"])
            assertEquals(0, invoke("select", "First").first)
            assertTrue(invoke("status").second.contains("Restart required: no"))
            assertEquals(0, invoke("select", "Second").first)
            // Routing controls auto-save; DNS dialog text remains an uncommitted draft.
            service.setRoutingDirectDomainsDraft("committed.example")
            service.toggleDnsDialog()
            service.setDnsModeDraft(DnsMode.CUSTOM_DOH)
            service.setCustomDnsDraft("https://unsaved.example/dns-query")
            val committedDns = service.state.dnsSettings
            val jsonRestart = invoke("--json", "restart")
            assertEquals(0, jsonRestart.first, jsonRestart.second)
            assertEquals(ControlCode.OK, com.kardinal.vpncontrol.control.ControlProtocolCodec.decodeResult(jsonRestart.second).code)
            assertEquals(listOf("First", "Second"), runtime.names)
            val restarted = jsonStatus()
            assertTrue(started.data["runtimeId"] != restarted.data["runtimeId"])
            assertEquals(restarted.data["selectedLocationId"], restarted.data["activeLocationId"])
            assertFalse(restarted.restartRequired)
            assertTrue(runtime.rules.last().directDomainSuffixes.contains("committed.example"))
            assertEquals(committedDns, runtime.dns.last())
            assertTrue(invoke("status").second.contains("Restart required: no"))
            val jsonOff = invoke("--json", "off")
            assertEquals(0, jsonOff.first, jsonOff.second)
            assertEquals(ControlCode.OK, com.kardinal.vpncontrol.control.ControlProtocolCodec.decodeResult(jsonOff.second).code)
            assertEquals(1, runtime.stops)
            assertEquals(null, service.activeDesktopLocation())
            assertEquals(ControlValue.Null, jsonStatus().data["runtimeId"])
            assertFalse(service.shouldResumeConnectionOnLaunch())
        } finally {
            server.close()
            session.close()
            scope.coroutineContext[kotlinx.coroutines.Job]?.cancel()
            directory.toFile().deleteRecursively()
        }
    }

    /**
     * STATE-005 for the mode setting, and the sentence the VPN / Proxy Mode dialog shows beside
     * its switch. The copy used to say that changing mode "stops the current session first".
     */
    @Test
    fun liveModeSaveKeepsTheSessionAndTheWarningSaysSo() {
        val directory = Files.createTempDirectory("vpn-control-pending-mode")
        val records = listOf("socks://127.0.0.1:1080#First").toDesktopLocationRecords(1)
        val runtime = RecordingRuntime()
        val service = DesktopAppServiceFactory.createForTesting(
            store = DesktopStateStore(directory), runtimeController = runtime, controlPlatform = ControlPlatform.LINUX,
            initialWorkspace = DesktopWorkspace(PersistedState(
                appMode = AppMode.PROXY_ONLY, profileSourceMode = ProfileSourceMode.CURRENT_LOCATIONS,
                savedLocations = records.map { it.rawLink }, currentLocations = records.map { it.rawLink },
                selectedProfileRawLink = records[0].rawLink, selectedProfileName = records[0].name,
                selectedProfileServer = records[0].server,
            ), records),
        )
        val endpoint = directory.resolve("activation.port")
        val owner = DesktopControllerOwner(service)
        val server = assertNotNull(DesktopActivationServer.start(
            onShowWindow = { DesktopActivationShowResult.HEADLESS },
            onCliCommand = { runBlocking { owner.execute(it) } }, portFile = endpoint, controllerId = owner.controllerId,
        ))
        try {
            fun invoke(vararg args: String): Pair<Int?, String> {
                val lines = mutableListOf<String>()
                return DesktopCli.handleArgs(arrayOf(*args), lines::add,
                    requestCommand = { DesktopActivationServer.requestCliCommand(it, endpoint) },
                    startHeadlessController = { error("Existing controller required") }) to lines.joinToString("\n")
            }
            fun jsonStatus(): ControlResult {
                val response = invoke("--json", "status")
                assertEquals(0, response.first, response.second)
                return ControlProtocolCodec.decodeResult(response.second)
            }
            assertEquals(0, invoke("on").first)
            val started = jsonStatus()
            assertFalse(started.restartRequired)
            assertEquals(AppMode.PROXY_ONLY, runtime.currentMode())

            val saved = invoke("settings", "set", "mode", "vpn")
            assertEquals(0, saved.first, saved.second)
            val pending = jsonStatus()
            assertEquals(AppMode.VPN, service.state.appMode)
            assertEquals(AppMode.PROXY_ONLY, runtime.currentMode())
            assertEquals(1, runtime.starts)
            assertEquals(0, runtime.stops)
            assertTrue(service.state.isVpnRunning)
            assertEquals(started.data["runtimeId"], pending.data["runtimeId"])
            assertEquals(started.data["runtimeStartedAt"], pending.data["runtimeStartedAt"])
            assertTrue(pending.restartRequired)

            val warning = AppStrings(AppLanguage.ENGLISH).get(UiText.APP_MODE_DESKTOP_CHANGE_WARNING)
            assertFalse(warning.contains("stops the current session"), warning)
            assertTrue(warning.contains("does not stop the current session"), warning)
            assertTrue(warning.contains("Restart the connection"), warning)

            val restart = invoke("restart")
            assertEquals(0, restart.first, restart.second)
            assertEquals(AppMode.VPN, runtime.currentMode())
            assertEquals(2, runtime.starts)
            assertFalse(jsonStatus().restartRequired)
        } finally {
            server.close()
            owner.close()
            directory.toFile().deleteRecursively()
        }
    }
}

private class RecordingRuntime(private val beforeStart: suspend () -> Unit = {}) : DesktopRuntimeController {
    var startFailure: Throwable? = null
    @Volatile var starts = 0
    val names = mutableListOf<String>()
    val rules = mutableListOf<RoutingRules>()
    val dns = mutableListOf<DnsSettings>()
    var stops = 0
    private var mode: AppMode? = null
    override suspend fun start(profile: ProxyProfile, routingRules: RoutingRules, dnsSettings: DnsSettings,
        appMode: AppMode, activeVerificationPort: Int?, homeSshRouteSettings: HomeSshRouteSettings): Result<DesktopRuntimeSession> {
        startFailure?.let { return Result.failure(it) }
        starts++
        beforeStart()
        names += profile.remarks
        rules += routingRules
        dns += dnsSettings
        mode = appMode
        return Result.success(DesktopRuntimeSession(appMode = appMode, listenPort = 1080, interfaceName = null,
            configJson = "{}", logFile = Path.of("synthetic.log"), processId = 1L))
    }
    override suspend fun stop(): Result<Unit> { stops++; mode = null; return Result.success(Unit) }
    override fun isRunning(): Boolean = mode != null
    override fun currentMode(): AppMode? = mode
    override fun currentPort(): Int? = 1080.takeIf { isRunning() }
}
