@file:OptIn(androidx.compose.ui.test.ExperimentalTestApi::class)

package com.kardinal.vpncontrol.desktop

import androidx.compose.ui.test.*
import com.kardinal.vpncontrol.control.ControlSession
import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.model.ControlOperationId.*
import com.kardinal.vpncontrol.shared.ui.VpnControlTheme
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.*
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking

/** Exercise the real GUI callbacks, owner ledger and workspace with no native connections or probes. */
class DesktopGuiLocationActionsTest {
    private class Runtime : DesktopRuntimeController {
        var starts = 0
        var stops = 0
        override suspend fun start(profile: ProxyProfile, routingRules: RoutingRules, dnsSettings: DnsSettings,
            appMode: AppMode, activeVerificationPort: Int?, homeSshRouteSettings: HomeSshRouteSettings): Result<DesktopRuntimeSession> {
            starts++
            return Result.success(DesktopRuntimeSession(appMode = appMode, listenPort = 1080, interfaceName = null,
                configJson = "{}", logFile = Path.of("synthetic.log"), processId = 1L))
        }
        override suspend fun stop(): Result<Unit> { stops++; return Result.success(Unit) }
        override fun isRunning() = starts > stops
        override fun currentMode() = AppMode.PROXY_ONLY.takeIf { isRunning() }
        override fun currentPort() = 1080.takeIf { isRunning() }
    }

    private class Fixture(directory: Path, connected: Boolean) : AutoCloseable {
        val store = DesktopStateStore(directory)
        val runtime = Runtime()
        val probes = AtomicInteger()
        private val rows = listOf("socks://127.0.0.1:1080#A", "socks://127.0.0.2:1080#B")
            .take(if (connected) 2 else 1).toDesktopLocationRecords(1)
        private val sources = listOf(SubscriptionSource("first", "https://one.example.invalid/private-source-a"),
            SubscriptionSource("second", "https://two.example.invalid/private-source-b"))
        val service = DesktopAppServiceFactory.createForTesting(store,
            initialWorkspace = DesktopWorkspace(PersistedState(
                appLanguage = AppLanguage.ENGLISH, appMode = AppMode.PROXY_ONLY,
                subscriptions = sources, activeSubscriptionId = sources.first().id,
                profileSourceMode = ProfileSourceMode.CURRENT_LOCATIONS,
                savedLocations = rows.map { it.rawLink }, currentLocations = rows.map { it.rawLink },
                selectedProfileRawLink = rows.first().rawLink, selectedProfileName = rows.first().name,
                selectedProfileServer = rows.first().server,
            ), rows), runtimeController = runtime, locationBenchmarker = { profile, _, _, _ ->
                val round = probes.incrementAndGet()
                val status = if (round == 2) "timeout" else "ok"
                Result.success(ProfileBenchmark(profile = profile, primaryStatus = "ok", secondaryStatus = status,
                    primaryTotal = round.toDouble(), secondaryTotal = null, score = round.toDouble(),
                    detail = "tcp=${round}ms test=$status"))
            })
        val owner = DesktopControllerOwner(service)
        init { if (connected) runBlocking { service.startSelectedLocationProxy().getOrThrow() } }
        fun snapshot() = service.controlPresentationSnapshot(owner.controllerId)
        val presentation = MutableStateFlow<DesktopPresentationSnapshot?>(snapshot())
        val requests = CopyOnWriteArrayList<ControlRequest>()
        val replies = CopyOnWriteArrayList<ControlResult>()
        val release = CompletableDeferred<Unit>()
        var loseFirstReply = false
        private val session = object : ControlSession by owner {
            override suspend fun submit(request: ControlRequest): ControlResult {
                requests += request
                val lose = loseFirstReply && requests.size == 1
                if (lose) release.await()
                val actual = owner.submit(request)
                presentation.value = snapshot()
                val response = if (lose) ControlResult(null, request.requestId, ControlCode.OUTCOME_UNKNOWN,
                    actual.configurationRevision, final = false) else actual
                replies += response
                return response
            }
        }
        val frontend = DesktopFrontendClient(session, presentation, MutableStateFlow(null))
        override fun close() { release.complete(Unit); owner.close() }
    }

    private fun withGui(connected: Boolean = false, check: ComposeUiTest.(Fixture) -> Unit) {
        val directory = Files.createTempDirectory("gui-location-actions")
        try {
            Fixture(directory, connected).use { fixture ->
                runDesktopComposeUiTest(width = 480, height = 1180) {
                    setContent {
                        VpnControlTheme {
                            DesktopVpnControlApp({ error("No native picker") }, fixture.frontend, {}, {}, {})
                        }
                    }
                    check(fixture)
                }
            }
        } finally { directory.toFile().deleteRecursively() }
    }

    private fun ComposeUiTest.click(tag: String) {
        onNodeWithTag(tag).assertIsEnabled().performClick()
        waitForIdle()
    }

    private fun ComposeUiTest.expectReply(fixture: Fixture, number: Int, code: ControlCode) {
        waitUntil(timeoutMillis = 10_000) { fixture.replies.size >= number }
        waitForIdle()
        assertEquals(code, fixture.replies[number - 1].code)
    }

    @Test fun deliberateRechecksAfterSuccessAndFailedTestReachTheOwnerAtTheSameRevision() = withGui { f ->
        val opening = f.snapshot()
        click("tab-locations")
        click("location-check-0")
        expectReply(f, 1, ControlCode.OK)
        click("location-check-0")
        expectReply(f, 2, ControlCode.RUNTIME_FAILED)
        assertFalse(f.snapshot().locations.single().valid)
        onNodeWithText("Close").performClick()
        click("location-check-0")
        expectReply(f, 3, ControlCode.OK)
        assertTrue(f.store.loadWorkspace(defaultDesktopWorkspace()).locations.single().isValid)
        assertEquals(3, f.probes.get())
        assertEquals(3, f.requests.map { it.requestId }.distinct().size)
        assertEquals(3, f.replies.map { assertNotNull(it.operationId) }.distinct().size)
        assertEquals(listOf(1.0, 2.0, 3.0), f.replies.map { (it.data["primaryTotalMs"] as ControlValue.DecimalValue).value })
        f.requests.forEach {
            assertEquals(LOCATIONS_BENCHMARK, it.command.operation)
            assertEquals(opening.controllerId, it.controllerId)
            assertEquals(opening.configurationRevision, it.ifRevision)
            assertEquals(ControlValue.Text(assertNotNull(opening.locations.single().id)), it.command.arguments["id"])
        }
    }

    @Test fun unfinishedClicksCoalesceAndALostReplyReusesTheOwnerRequestOnlyUntilResolved() = withGui { f ->
        f.loseFirstReply = true
        click("tab-locations")
        click("location-check-0")
        try {
            click("location-check-0")
            assertEquals(1, f.requests.size)
        } finally { f.release.complete(Unit) }
        expectReply(f, 1, ControlCode.OUTCOME_UNKNOWN)
        onNodeWithText("Close").performClick()
        click("location-check-0")
        expectReply(f, 2, ControlCode.OK)
        assertEquals(f.requests[0], f.requests[1])
        assertEquals(1, f.probes.get())
        click("location-check-0")
        expectReply(f, 3, ControlCode.RUNTIME_FAILED)
        assertNotEquals(f.requests[1].requestId, f.requests[2].requestId)
        assertEquals(2, f.probes.get())
    }

    @Test fun revertingPendingSelectionLeavesActiveRuntimeAndStopControlIntact() = withGui(connected = true) { f ->
        val initial = f.snapshot().frontend.runtime
        assertNotNull(initial.runtimeId)
        click("tab-locations")
        onNodeWithTag("location-toggle").assertExists()
        onNodeWithTag("location-select-0").assertDoesNotExist()
        click("location-select-1")
        expectReply(f, 1, ControlCode.OK)
        val pending = f.snapshot()
        assertTrue(pending.restartRequired)
        assertTrue(pending.locations[0].active && !pending.locations[0].selected)
        assertTrue(pending.locations[1].selected && !pending.locations[1].active)
        onNodeWithTag("location-toggle").assertIsEnabled()
        onNodeWithTag("location-select-0").performScrollTo().assertIsDisplayed()
        click("location-select-0")
        expectReply(f, 2, ControlCode.OK)
        assertEquals(listOf(LOCATIONS_SELECT, LOCATIONS_SELECT), f.requests.map { it.command.operation })
        assertEquals(pending.controllerId, f.requests.last().controllerId)
        assertEquals(pending.configurationRevision, f.requests.last().ifRevision)
        assertEquals(ControlValue.Text(assertNotNull(initial.activeLocationId)), f.requests.last().command.arguments["id"])
        val reverted = f.snapshot().frontend.runtime
        assertFalse(reverted.restartRequired)
        assertEquals(initial.runtimeId, reverted.runtimeId)
        assertEquals(initial.activeLocationId, reverted.selectedLocationId)
        assertEquals(initial.activeLocationId, reverted.activeLocationId)
        assertEquals(1, f.runtime.starts)
        assertEquals(0, f.runtime.stops)
        onNodeWithTag("location-select-0").assertDoesNotExist()
        onNodeWithTag("location-toggle").assertIsEnabled()
    }

    @Test fun unnamedSubscriptionRowsAndDeletionConfirmationsKeepTheOriginalGuard() = withGui { f ->
        val opening = f.snapshot()
        click("tab-profile")
        onNodeWithText("Subscription 1", useUnmergedTree = true).assertExists()
        onNodeWithText("Subscription 2", useUnmergedTree = true).assertExists()
        onNodeWithTag("profile-delete").performScrollTo().performClick()
        onNodeWithTag("profile-delete-target").assertTextEquals("Subscription 1")
        click("profile-delete-cancel")
        assertTrue(f.requests.isEmpty())
        onNodeWithTag("profile-delete-1").performScrollTo().performClick()
        onNodeWithTag("profile-delete-target").assertTextEquals("Subscription 2")
        onAllNodesWithText("private-source", substring = true, useUnmergedTree = true).assertCountEquals(0)
        assertTrue(f.requests.isEmpty())
        // Simulate a concurrent edit and a fresh presentation while the confirmation remains open.
        f.service.setRoutingDirectDomainsDraft("changed.example")
        assertTrue(f.snapshot().configurationRevision > opening.configurationRevision)
        runOnIdle { f.presentation.value = f.snapshot() }
        click("profile-delete-confirm")
        expectReply(f, 1, ControlCode.CONFLICT)
        val request = f.requests.single()
        assertEquals(SUBSCRIPTIONS_DELETE, request.command.operation)
        assertEquals(opening.controllerId, request.controllerId)
        assertEquals(opening.configurationRevision, request.ifRevision)
        assertEquals(ControlValue.Text("second"), request.command.arguments["id"])
        assertEquals(listOf("first", "second"), f.snapshot().frontend.subscriptions.map { it.id })
    }
}
