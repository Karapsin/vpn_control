package com.kardinal.vpncontrol.desktop

import com.kardinal.vpncontrol.data.LocationConfigs
import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.shared.storageapi.FetchedSubscriptionContent
import com.kardinal.vpncontrol.shared.storageapi.SubscriptionContentFetcher
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.*
import kotlinx.coroutines.test.runTest

class DesktopLocationSelectionTest {
    private val source = SubscriptionSource("test", "https://example.test/locations")
    private val firstLink = "socks://127.0.0.1:1080#Office"
    private val secondLink = "socks://127.0.0.1:1081#Office"
    private fun row(index: Int, raw: String) = listOf(LocationConfigs.normalizeStoredReference(raw))
        .toDesktopLocationRecords(index).single().copy(sourceUrl = source.url)
    private val first = row(10, firstLink)
    private val second = row(11, secondLink)
    private var response = ""

    private fun withOwner(
        rows: List<DesktopLocationRecord>,
        selected: DesktopLocationRecord,
        selectedJson: String = "",
        block: suspend DesktopControllerOwner.(DesktopStateStore, Runtime) -> Unit,
    ) = runTest {
        val directory = Files.createTempDirectory("location-selection")
        try {
            val store = DesktopStateStore(directory)
            val runtime = Runtime()
            val state = PersistedState(appMode = AppMode.PROXY_ONLY, subscriptions = listOf(source),
                activeSubscriptionId = source.id, profileSourceMode = if (selected.sourceUrl.isBlank())
                    ProfileSourceMode.CURRENT_LOCATIONS else ProfileSourceMode.SUBSCRIPTION,
                selectedProfileName = selected.name, selectedProfileServer = selected.server,
                selectedProfileRawLink = selected.rawLink, selectedProfileSourceUrl = selected.sourceUrl,
                selectedProfileJson = selectedJson)
            val service = DesktopAppServiceFactory.createForTesting(store, DesktopWorkspace(state, rows),
                runtimeController = runtime, controlPlatform = ControlPlatform.LINUX,
                subscriptionContentFetcher = object : SubscriptionContentFetcher {
                    override suspend fun fetch(url: String, subscriptionHwid: String) =
                        FetchedSubscriptionContent(response, "text/plain")
                })
            DesktopControllerOwner(service, scope = backgroundScope).use { it.block(store, runtime) }
        } finally {
            directory.toFile().deleteRecursively()
        }
    }

    @Test fun changingPortByOpaqueIdIsPendingUntilRestartAndSurvivesPersistence() =
        withOwner(listOf(first, second), first) { store, runtime ->
            assertTrue(session.execute(DesktopCliCommand.On).success)
            val id = assertNotNull(service.controlLocationId(second))
            val request = desktopGuiLocationAction("frontend", controllerId, service.configurationRevision,
                id, ControlOperationId.LOCATIONS_SELECT)
            assertEquals(ControlCode.OK, submit(request).code)
            val pending = service.controlPresentationSnapshot(controllerId).frontend
            assertEquals(id, pending.locations.single { it.selected }.id)
            assertEquals(service.controlLocationId(first), pending.locations.single { it.active }.id)
            assertTrue(pending.runtime.restartRequired)
            assertEquals(listOf(1080), runtime.ports)
            assertEquals(second.rawLink, store.loadWorkspace(defaultDesktopWorkspace()).persistedState.selectedProfileRawLink)
            service.restartConnection().getOrThrow()
            assertEquals(listOf(1080, 1081), runtime.ports)
            assertEquals(id, service.controlSnapshot(controllerId).activeLocationId)
            assertFalse(service.controlSnapshot(controllerId).restartRequired)
        }

    @Test fun normalizedReferenceWinsOverAnEarlierLabelOnRestoreAndStart() =
        withOwner(listOf(first, second), second.copy(rawLink = secondLink)) { _, runtime ->
            assertEquals(second.rawLink, service.selectedDesktopLocation()?.rawLink)
            assertTrue(session.execute(DesktopCliCommand.On).success)
            assertEquals(listOf(1081), runtime.ports)
        }

    @Test fun legacyWorkspaceWithoutASourceRecoversOneEquivalentSubscription() =
        withOwner(listOf(first, second), second.copy(sourceUrl = "", rawLink = secondLink)) { _, _ ->
            assertEquals(source.url, service.state.selectedProfileSourceUrl)
            assertEquals(second.rawLink, service.selectedDesktopLocation()?.rawLink)
        }

    @Test fun savedLegacyRawWinsOverEquivalentJsonAndDeletingInactiveCopyPreservesRuntime() {
        val json = first.copy(sourceUrl = "")
        val raw = json.copy(index = 12, rawLink = firstLink)
        return withOwner(listOf(json, raw), raw) { _, runtime ->
            assertTrue(session.execute(DesktopCliCommand.On).success)
            val before = service.controlSnapshot(controllerId)
            assertEquals(service.controlLocationId(raw), before.activeLocationId)
            service.deleteLocation(json.index).getOrThrow()
            service.importLocationsRaw(LocationConfigs.export(listOf(raw.rawLink)).content).getOrThrow()
            val after = service.controlSnapshot(controllerId)
            assertEquals(before.activeLocationId, after.selectedLocationId)
            assertEquals(before.runtimeId, after.runtimeId)
            assertEquals(0, runtime.stops)
        }
    }

    @Test fun refreshingPendingSubscriptionDoesNotStopOrRetargetAnIdenticalSavedRuntime() {
        val manual = second.copy(index = 12, sourceUrl = "")
        return withOwner(listOf(manual, second), manual) { _, runtime ->
            assertTrue(session.execute(DesktopCliCommand.On).success)
            val active = service.controlSnapshot(controllerId)
            service.activateSelection(source.id).getOrThrow()
            service.applyCliLocationSelection("Office").getOrThrow()
            response = "$firstLink\n$secondLink"
            service.refreshControlSubscriptions("active").getOrThrow()
            val pending = service.controlSnapshot(controllerId)
            assertEquals(service.controlLocationId(second), pending.selectedLocationId)
            assertEquals(active.activeLocationId, pending.activeLocationId)
            assertEquals(active.runtimeId, pending.runtimeId)
            assertTrue(pending.restartRequired)
            assertEquals(0, runtime.stops)
        }
    }

    @Test fun importingOneEquivalentCopyRetainsTheLiveRepresentation() {
        val json = first.copy(sourceUrl = "")
        val raw = json.copy(index = 12, rawLink = firstLink)
        return withOwner(listOf(json, raw), json) { _, runtime ->
            assertTrue(session.execute(DesktopCliCommand.On).success)
            val before = service.controlSnapshot(controllerId)
            service.importLocationsRaw(LocationConfigs.export(listOf(raw.rawLink)).content).getOrThrow()
            val after = service.controlSnapshot(controllerId)
            assertEquals(0, runtime.stops)
            assertEquals(before.activeLocationId, after.selectedLocationId)
            assertEquals(before.runtimeId, after.runtimeId)
            assertEquals(json.rawLink, service.visibleDesktopLocations().single().rawLink)
        }
    }

    @Test fun repeatedOpaqueIdentityCannotBeSelectedByCliIndex() =
        withOwner(listOf(first, first.copy(index = 14), second), second) { _, _ ->
            val before = service.controlSnapshot(controllerId)
            val result = service.applyCliLocationSelection("1")
            assertEquals(ControlCode.AMBIGUOUS_LOCATION.wireName, result.exceptionOrNull()?.message)
            assertEquals(before.selectedLocationId, service.controlSnapshot(controllerId).selectedLocationId)
            assertEquals(before.configurationRevision, service.configurationRevision)
        }

    @Test fun ambiguousLegacyRefreshDoesNotGuessByLabel() {
        val obsolete = first.copy(rawLink = "legacy-reference")
        return withOwner(listOf(obsolete), obsolete) { _, _ ->
            response = "$firstLink\n$secondLink"
            service.refreshControlSubscriptions("active").getOrThrow()
            assertNull(service.controlSnapshot(controllerId).selectedLocationId)
            assertNull(service.selectedDesktopLocation())
        }
    }

    @Test fun uniqueRenewalKeepsTheEndpointButChangingItsPortClearsSelection() =
        withOwner(listOf(first), first) { _, _ ->
            response = "socks://demo:renewed@127.0.0.1:1080#Office"
            service.refreshControlSubscriptions("active").getOrThrow()
            assertEquals(LocationConfigs.normalizeStoredReference(response), service.selectedDesktopLocation()?.rawLink)
            response = secondLink
            service.refreshControlSubscriptions("active").getOrThrow()
            assertNull(service.selectedDesktopLocation())
            assertTrue(service.desktopLocations.none { it.isSelected })
        }

    private fun DesktopControllerOwner.assertCommittedSelection(store: DesktopStateStore, expected: DesktopLocationRecord?) {
        val saved = store.loadWorkspace(defaultDesktopWorkspace()).persistedState
        val json = expected?.normalizedStorageKey().orEmpty()
        assertEquals(json, service.state.selectedProfileJson)
        assertEquals(json, saved.selectedProfileJson)
        assertEquals(expected?.rawLink.orEmpty(), service.state.selectedProfileRawLink)
        assertEquals(service.state.selectedProfileRawLink, saved.selectedProfileRawLink)
        assertEquals(expected?.sourceUrl.orEmpty(), service.state.selectedProfileSourceUrl)
        assertEquals(service.state.selectedProfileSourceUrl, saved.selectedProfileSourceUrl)
        assertEquals(expected?.name.orEmpty(), service.state.selectedProfileName)
        assertEquals(service.state.selectedProfileName, saved.selectedProfileName)
        assertEquals(expected?.server.orEmpty(), service.state.selectedProfileServer)
        assertEquals(service.state.selectedProfileServer, saved.selectedProfileServer)
        assertEquals(expected?.let(service::controlLocationId), service.controlSnapshot(controllerId).selectedLocationId)
    }

    @Test fun restoreRepairsStaleJsonWithoutRewritingTheDirectRuntimeReference() {
        val legacy = second.copy(rawLink = secondLink)
        return withOwner(listOf(first, legacy), legacy, first.rawLink) { store, runtime ->
            assertEquals(second.rawLink, service.state.selectedProfileJson)
            assertTrue(session.execute(DesktopCliCommand.On).success)
            assertCommittedSelection(store, legacy)
            assertEquals(listOf(1081), runtime.ports)
            assertEquals(secondLink, service.activeDesktopLocation()?.rawLink)
        }
    }

    @Test fun pendingPortSelectionUpdatesJsonWithoutChangingLiveInputs() =
        withOwner(listOf(first, second), first, first.rawLink) { store, runtime ->
            assertTrue(session.execute(DesktopCliCommand.On).success)
            val active = service.controlSnapshot(controllerId)
            service.applyLocationSelection(second.index).getOrThrow()
            assertCommittedSelection(store, second)
            val pending = service.controlSnapshot(controllerId)
            assertEquals(active.activeLocationId, pending.activeLocationId)
            assertEquals(active.runtimeId, pending.runtimeId)
            assertTrue(pending.restartRequired)
            assertEquals(listOf(1080), runtime.ports)
        }

    @Test fun credentialRenewalReplacesThePreviousJsonInMemoryAndOnDisk() =
        withOwner(listOf(first), first, first.rawLink) { store, _ ->
            response = "socks://demo:renewed@127.0.0.1:1080#Office"
            service.refreshControlSubscriptions("active").getOrThrow()
            assertCommittedSelection(store, row(12, response))
        }

    @Test fun ambiguousRefreshClearsEverySelectedProfileField() =
        withOwner(listOf(first), first, first.rawLink) { store, _ ->
            response = "$secondLink\nsocks://127.0.0.1:1082#Office"
            service.refreshControlSubscriptions("active").getOrThrow()
            assertCommittedSelection(store, null)
        }

    @Test fun vanishedPortClearsTheNextConfigurationWhileRetainingTheLiveOne() =
        withOwner(listOf(first), first, first.rawLink) { store, runtime ->
            assertTrue(session.execute(DesktopCliCommand.On).success)
            val before = service.controlSnapshot(controllerId)
            response = secondLink
            service.refreshDesktopSubscriptions(listOf(source), "Refreshing", stopVpnIfSelectedRemoved = false).getOrThrow()
            assertCommittedSelection(store, null)
            val after = service.controlSnapshot(controllerId)
            assertEquals(before.activeLocationId, after.activeLocationId)
            assertEquals(before.runtimeId, after.runtimeId)
            assertEquals(0, runtime.stops)
        }

    @Test fun deletingAnEditedSavedRowAlsoDropsItsJson() {
        val manual = first.copy(sourceUrl = "")
        return withOwner(listOf(manual), manual) { store, _ ->
            val edited = service.saveLocation(secondLink, manual.index, manual.rawLink).getOrThrow()
            assertCommittedSelection(store, edited)
            service.deleteLocation(edited.index).getOrThrow()
            assertCommittedSelection(store, null)
        }
    }

    private class Runtime : DesktopRuntimeController {
        val ports = mutableListOf<Int>()
        var stops = 0
        private var mode: AppMode? = null
        override suspend fun start(profile: ProxyProfile, routingRules: RoutingRules, dnsSettings: DnsSettings,
            appMode: AppMode, activeVerificationPort: Int?, homeSshRouteSettings: HomeSshRouteSettings,
        ): Result<DesktopRuntimeSession> {
            ports += profile.serverPort
            mode = appMode
            return Result.success(DesktopRuntimeSession(appMode, 1080, null, null, "{}", Path.of("synthetic.log"), 1L))
        }
        override suspend fun stop(): Result<Unit> {
            stops++
            mode = null
            return Result.success(Unit)
        }
        override fun isRunning() = mode != null
        override fun currentMode() = mode
        override fun currentPort() = mode?.let { 1080 }
    }
}
