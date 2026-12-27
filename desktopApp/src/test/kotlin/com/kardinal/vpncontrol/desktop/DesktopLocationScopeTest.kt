package com.kardinal.vpncontrol.desktop

import com.kardinal.vpncontrol.MainUiState
import com.kardinal.vpncontrol.data.LocationConfigs
import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.model.ControlOperationId.*
import com.kardinal.vpncontrol.shared.storageapi.FetchedSubscriptionContent
import com.kardinal.vpncontrol.shared.storageapi.SubscriptionContentFetcher
import java.nio.file.Files
import java.util.UUID
import kotlin.test.*
import kotlinx.coroutines.test.runTest

class DesktopLocationScopeTest {
    private val first = SubscriptionSource("first", "https://first.example/sub")
    private val second = SubscriptionSource("second", "https://second.example/sub")
    private val common = "socks://127.0.0.1:1080#Common"
    private fun row(index: Int, url: String, raw: String = common) =
        listOf(LocationConfigs.normalizeStoredReference(raw)).toDesktopLocationRecords(index).single().copy(sourceUrl = url)

    private val firstOnly = row(10, first.url, "socks://127.0.0.2:1080#First")
    private val firstCopy = row(11, first.url)
    private val secondCopy = row(12, second.url)
    private val secondOnly = row(13, second.url, "socks://127.0.0.3:1080#Second")
    private val manual = row(14, "")

    private fun workspace(selected: DesktopLocationRecord? = null) = DesktopWorkspace(
        PersistedState(subscriptions = listOf(first, second), activeSubscriptionId = first.id,
            profileSourceMode = ProfileSourceMode.SUBSCRIPTION,
            selectedProfileName = selected?.name.orEmpty(), selectedProfileServer = selected?.server.orEmpty(),
            selectedProfileRawLink = selected?.rawLink.orEmpty(), selectedProfileSourceUrl = selected?.sourceUrl.orEmpty()),
        // Partial refreshes can put the active subscription last in storage.
        listOf(secondCopy, secondOnly, manual, firstOnly, firstCopy),
    )

    private fun withOwner(
        initial: DesktopWorkspace = workspace(),
        block: suspend DesktopControllerOwner.(DesktopStateStore) -> Unit,
    ) = runTest {
        val directory = Files.createTempDirectory("location-scope")
        try {
            val store = DesktopStateStore(directory)
            val service = DesktopAppServiceFactory.createForTesting(store, initial, controlPlatform = ControlPlatform.LINUX)
            DesktopControllerOwner(service, scope = backgroundScope).use { it.block(store) }
        } finally {
            directory.toFile().deleteRecursively()
        }
    }

    private suspend fun DesktopControllerOwner.inspect(operation: ControlOperationId) =
        submit(ControlRequest(UUID.randomUUID().toString(), ControlCommand(operation), controllerId = controllerId))
            .also { assertEquals(ControlCode.OK, it.code) }.data

    private suspend fun DesktopControllerOwner.expectRows(vararg expected: DesktopLocationRecord) {
        val ids = expected.map { assertNotNull(service.controlLocationId(it)) }
        val visible = service.visibleDesktopLocations()
        assertEquals(ids, visible.map(service::controlLocationId))
        val displayed = service.controlPresentationSnapshot(controllerId).frontend.locations
        assertEquals(ids, displayed.map { it.id })
        assertEquals(expected.map { it.sourceUrl.isBlank() }, displayed.map { it.editable })
        val rows = (inspect(LOCATIONS_LIST).getValue("locations") as ControlValue.ArrayValue).values
        assertEquals(ids.map { ControlValue.Text(it) }, rows.map { (it as ControlValue.ObjectValue).values.getValue("id") })
        val exported = (inspect(LOCATIONS_EXPORT).getValue("content") as ControlValue.Text).value
        assertEquals(expected.map { it.rawLink }, LocationConfigs.import(exported))
        val cli = session.execute(DesktopCliCommand.LocationsList)
        assertTrue(cli.success)
        assertEquals(expected.mapIndexed { i, row -> "${i + 1}\t\"${row.name}\"" }, cli.message.lines())
    }

    @Test fun listSnapshotsAndExportProjectTheSameOrderedSource() = withOwner {
        expectRows(firstOnly, firstCopy)
        service.activateSelection(second.id).getOrThrow()
        expectRows(secondCopy, secondOnly)
        service.activateSelection(ALL_SUBSCRIPTIONS_ID).getOrThrow()
        expectRows(firstOnly, firstCopy, secondOnly)
        service.setSourceMode(ProfileSourceMode.CURRENT_LOCATIONS).getOrThrow()
        expectRows(manual)
    }

    @Test fun selectingAndRestoringTheLaterStorageRowKeepsItsOwnSource() = withOwner { store ->
        val id = assertNotNull(service.controlLocationId(firstCopy))
        val action = desktopGuiLocationAction("frontend", controllerId, service.configurationRevision, id, LOCATIONS_SELECT)
        assertEquals(ControlCode.OK, submit(action).code)
        assertEquals(id, service.controlSnapshot(controllerId).selectedLocationId)
        assertEquals(first.url, service.selectedDesktopLocation()?.sourceUrl)
        assertEquals(first.url, service.desktopLocations.single { it.isSelected }.sourceUrl)
        assertEquals(first.url, store.loadWorkspace(defaultDesktopWorkspace()).persistedState.selectedProfileSourceUrl)
        service.activateSelection(second.id).getOrThrow()
        assertTrue(service.controlPresentationSnapshot(controllerId).frontend.locations.none { it.selected })
        assertEquals(second.url, service.applyCliLocationSelection("Common").getOrThrow().sourceUrl)
        assertEquals(second.url, service.state.selectedProfileSourceUrl)
    }

    @Test fun aHiddenConfigurationIdCannotSelectOrEditThroughTheSavedList() = withOwner {
        service.setSourceMode(ProfileSourceMode.CURRENT_LOCATIONS).getOrThrow()
        val hidden = assertNotNull(service.controlLocationId(firstCopy))
        val visible = assertNotNull(service.controlLocationId(manual))
        assertNotEquals(hidden, visible)
        val revision = service.configurationRevision
        assertEquals(ControlCode.CONFLICT, submit(desktopGuiLocationAction("frontend", controllerId, revision,
            hidden, LOCATIONS_SELECT)).code)
        val edit = DesktopLocationDraft(controllerId, revision, hidden, "socks://127.0.0.4:1080#Edited")
        assertEquals(ControlCode.CONFLICT, submit(edit.request()).code)
        val show = ControlCommand(LOCATIONS_SHOW, mapOf("id" to ControlValue.Text(hidden)))
        assertEquals(ControlCode.CONFLICT, submit(ControlRequest("hidden", show, controllerId = controllerId)).code)
        assertEquals(ControlCode.OK, submit(edit.copy(configurationId = visible).request()).code)
        assertEquals("Edited", service.visibleDesktopLocations().single().name)
        service.activateSelection(first.id).getOrThrow()
        expectRows(firstOnly, firstCopy)
    }

    @Test fun editingTheManualCopyDoesNotRetargetAnOutOfScopeSelection() = withOwner(workspace(secondCopy)) {
        service.setSourceMode(ProfileSourceMode.CURRENT_LOCATIONS).getOrThrow()
        service.saveLocation("socks://127.0.0.4:1080#Edited", manual.index, manual.rawLink).getOrThrow()
        assertEquals(second.url, service.state.selectedProfileSourceUrl)
        assertEquals(secondCopy.rawLink, service.state.selectedProfileRawLink)
    }

    @Test fun deletingTheManualCopyDoesNotClearTheSelectedSubscription() = withOwner(workspace(secondCopy)) {
        service.setSourceMode(ProfileSourceMode.CURRENT_LOCATIONS).getOrThrow()
        service.deleteLocation(manual.index).getOrThrow()
        assertEquals(second.url, service.state.selectedProfileSourceUrl)
        assertEquals(secondCopy.rawLink, service.state.selectedProfileRawLink)
    }

    @Test fun replacingTheSavedListCannotMoveASelectionIntoAnotherSource() = withOwner(
        workspace(manual).copy(locations = listOf(manual, firstCopy)),
    ) {
        service.setSourceMode(ProfileSourceMode.CURRENT_LOCATIONS).getOrThrow()
        assertEquals(manual.sourceUrl, service.selectedDesktopLocation()?.sourceUrl)
        service.importLocationsRaw(LocationConfigs.export(listOf(firstOnly.rawLink)).content).getOrThrow()
        assertNull(service.selectedDesktopLocation())
        assertTrue(service.state.selectedProfileRawLink.isBlank())
        assertTrue(service.desktopLocations.none { it.isSelected })
    }

    @Test fun restoringAnExistingIndexCollisionKeepsTheTwoActionsDistinct() {
        val rows = listOf(secondCopy, firstCopy.copy(index = secondCopy.index))
        val restored = syncDesktopLocationsWithSelection(MainUiState(), rows)
        assertEquals(2, restored.map { it.index }.distinct().size)
        assertEquals(rows.map { it.sourceUrl }, restored.map { it.sourceUrl })
    }

    @Test fun refreshingOneSourceDoesNotReuseAnotherRetainedRowsIndex() = runTest {
        val refresh = DesktopSubscriptionService(object : SubscriptionContentFetcher {
            override suspend fun fetch(url: String, subscriptionHwid: String) = FetchedSubscriptionContent(
                body = "socks://127.0.0.5:1080#New\n$common", contentType = "text/plain")
        })
        val existing = firstCopy.copy(index = 1)
        val kept = secondCopy.copy(index = 0)
        val result = refresh.refreshSubscriptions(MainUiState(subscriptions = listOf(first, second)),
            listOf(kept, existing), listOf(first), {}).getOrThrow()
        assertEquals(3, result.locations.size)
        assertEquals(existing.index, result.locations.single { it.sourceUrl == first.url && it.rawLink == existing.rawLink }.index)
        assertEquals(3, result.locations.map { it.index }.distinct().size)
    }
}
