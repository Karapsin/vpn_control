package com.kardinal.vpncontrol.desktop.tui

import com.kardinal.vpncontrol.desktop.*
import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.model.ControlOperationId.*
import com.kardinal.vpncontrol.shared.ui.UiText
import java.nio.file.Files
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.runBlocking
import kotlin.test.*

class TuiLiveDetailsTest {
    private fun TuiTestDriver.labels() = TuiBuilder(app, app.pane).compose().rows.flatten().map { it.label }

    private fun afterTimeout(action: String, finishInline: Boolean = false) = runBlocking {
        for (method in listOf("keyboard", "mixed", "mouse")) {
            val root = Files.createTempDirectory("manual-location-")
            try {
                val store = DesktopStateStore(root)
                val links = listOf("socks://127.0.0.1:1080#Tokyo")
                val rows = links.toDesktopLocationRecords(1)
                var probes = 0
                val releaseRetry = CompletableDeferred<Unit>()
                val service = DesktopAppServiceFactory.createForTesting(store,
                    initialWorkspace = DesktopWorkspace(PersistedState(appLanguage = AppLanguage.ENGLISH,
                        profileSourceMode = ProfileSourceMode.CURRENT_LOCATIONS,
                        currentLocations = links, savedLocations = links), rows),
                    locationBenchmarker = { profile, _, _, _ ->
                        val status = if (++probes == 1) "timeout" else {
                            if (!finishInline) releaseRetry.await()
                            "ok"
                        }
                        Result.success(ProfileBenchmark(profile, "ok", status, 1.0, null, 1.0, "tcp=1ms test=$status"))
                    })
                // Run the probe up to its first suspension before the owner reads its ledger.
                val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
                DesktopControllerOwner(service, scope = scope).use { owner ->
                    with(TuiTestDriver(root, store, owner)) {
                        val id = assertNotNull(snapshot().locations.single().id)
                        val initial = app.guard.request(tuiCommand(LOCATIONS_BENCHMARK, "id" to id), async = false)
                        assertEquals(ControlCode.RUNTIME_FAILED, owner.submit(initial).code)
                        observe()
                        assertFalse(app.state.locations.single().valid)
                        if (method == "mouse") click("tab.2") else event(TuiEvent.Text("3"))
                        val row = "location.1.$id"
                        if (method == "keyboard") press(row) else click(row)
                        if (method == "mouse") click(action) else press(action)
                        val request = assertNotNull(app.pending).request
                        assertEquals(initial.ifRevision, request.ifRevision)
                        assertEquals(initial.controllerId, request.controllerId)
                        assertEquals(initial.command.arguments, request.command.arguments)
                        assertNotEquals(initial.requestId, request.requestId)
                        if (action == "select") {
                            settle(LOCATIONS_SELECT)
                            assertTrue(snapshot().locations.single().selected)
                            assertEquals(1, probes)
                        } else {
                            val reply = settleAsync(LOCATIONS_BENCHMARK)
                            assertEquals(finishInline, reply.final)
                            releaseRetry.complete(Unit)
                            val result = owner.submit(app.guard.request(
                                tuiCommand(OPERATIONS_WAIT, "id" to assertNotNull(reply.operationId))))
                            assertEquals(ControlCode.OK, result.code)
                            assertTrue(result.final)
                            assertEquals(reply.operationId, result.operationId)
                            assertEquals(2, probes)
                            assertTrue(snapshot().locations.single().valid)
                        }
                        assertTrue(labels().none { app.strings.get(UiText.INVALID_LOCATION_CONFIG) in it })
                    }
                }
            } finally {
                root.toFile().deleteRecursively()
            }
        }
    }

    @Test fun failedAutomaticCheckDoesNotPreventExplicitManualSelection() = afterTimeout("select")
    @Test fun failedAutomaticCheckCanBeMeasuredAgainUnderEveryInputMethod() {
        afterTimeout("benchmark", finishInline = true)
        afterTimeout("benchmark", finishInline = false)
    }

    private fun TuiTestDriver.sources(vararg sources: SubscriptionSource) {
        service.replaceStateForVisualCapture(service.state.copy(appLanguage = AppLanguage.ENGLISH,
            subscriptions = sources.toList()), emptyList())
        observe()
        frame()
    }

    private val first = SubscriptionSource("one", "https://one.invalid/private", "First")
    private val second = SubscriptionSource("two", "https://two.invalid/private", "Other")

    @Test fun refreshLabelsDistinguishTheOpenSubscriptionFromTheActiveOne() = withTerminal {
        service.replaceStateForVisualCapture(service.state.copy(appLanguage = AppLanguage.ENGLISH,
            activeSubscriptionId = first.id, subscriptions = listOf(first, second)), emptyList())
        observe()
        click("tab.1")
        assertContains(labels(), "Refresh Active")
        assertTrue(app.state.subscriptions.single { it.id == first.id }.selected)
        click("subscription.two")
        assertFalse("Refresh Active" in labels())
        assertContains(labels(), "Refresh subscription")
        click("refresh")
        val request = assertNotNull(app.pending).request
        assertEquals(SUBSCRIPTIONS_REFRESH, request.command.operation)
        assertEquals(ControlValue.Text(second.id), request.command.arguments["id"])
    }

    @Test fun selectingASubscriptionNeedsNoTouchInput() = withTerminal {
        sources(first, second)
        press("tab.1")
        press("subscription.two")
        assertContains(labels(), "Use this source")
        press("use")
        val request = assertNotNull(app.pending).request
        assertEquals(SOURCE_SET, request.command.operation)
        assertEquals(ControlValue.Text(second.id), request.command.arguments["subscription-id"])
    }

    @Test fun lostControllerExplainsWhatToReconnectTo() = withTerminal {
        sources(first)
        app.observe(null, emptyList(), ControlCode.UNAVAILABLE)
        val message = assertNotNull(app.failureNotice).label
        assertEquals("Controller unavailable", message)
        assertContains(frame().ansi, message)
        click("reconnect")
        assertTrue(app.reconnect)
    }

    @Test fun openDetailsReportRefreshResultsWithoutReselectingTheSource() = withTerminal {
        sources(first, second)
        click("tab.1")
        click("subscription.one")
        assertContains(labels(), app.strings.locationCountLabel(0))
        sources(first.copy(cachedLocations = listOf("socks://127.0.0.2:1082#Remote"),
            lastRefreshStatus = "legacy-private-status"), second)
        assertContains(labels(), app.strings.locationCountLabel(1))
        assertContains(labels(), app.strings.get(UiText.REFRESH_STATUS_UNAVAILABLE))
        assertTrue(labels().none { "private" in it })
    }

    @Test fun detailFollowsIdentityWhileWritesKeepTheirOpeningGuard() = withTerminal {
        sources(first, second)
        click("tab.1")
        press("subscription.one")
        val before = app.guard
        val renamed = owner.submit(before.request(tuiCommand(SUBSCRIPTIONS_UPDATE,
            "id" to first.id, "name" to "Renamed"), async = false))
        assertEquals(ControlCode.OK, renamed.code)
        observe()
        assertTrue(app.guard.revision > before.revision)
        assertContains(labels(), "Renamed")
        click("delete")
        assertContains(labels(), "Renamed")
        click("confirm")
        assertNull(app.pending)
        assertTrue(app.pane.blocked)
    }

    @Test fun disappearingSourceCannotTargetOtherRowsOrOfferStaleActions() = withTerminal {
        sources(first, second)
        click("tab.1")
        click("subscription.one")
        sources(second)
        assertTrue(labels().none { it == "First" || it == "Other" })
        assertTrue(frame().targets.none { it.id in setOf("use", "refresh", "edit", "delete") })
        key(TuiKey.ESCAPE)
        assertEquals("tab.1", app.pane.name)
    }
}
