package com.kardinal.vpncontrol

import com.kardinal.vpncontrol.control.*
import com.kardinal.vpncontrol.data.*
import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.shared.ui.AppStrings
import kotlinx.coroutines.test.runTest
import org.junit.Assert.*
import org.junit.Test

class AndroidLocationOwnerTest {
    @Test fun duplicateAddReportsOnlyTheOneBasedVisibleRowAndNeverClaimsSuccess() = runTest {
        val existing = "socks://127.0.0.1:1080#Zeta"
        val second = "socks://127.0.0.1:1081#Alpha"
        val rows = listOf(existing, second).map(LocationConfigs::normalizeStoredReference)
        val committed = ControlCommitted("owner", 7L, PersistedState(profileSourceMode = ProfileSourceMode.CURRENT_LOCATIONS,
            currentLocations = rows, savedLocations = rows))
        var writes = 0
        val control = AndroidSettingsControl("owner", backgroundScope, { committed },
            { _, _, _ -> error("Unexpected settings") }, {}, { false },
            location = { operation, values, owner, _ ->
                val plan = AndroidLocationControl.plan(committed.value, operation, values, owner, AppStrings(AppLanguage.ENGLISH))
                if (plan.locations != null) writes++
                AndroidSettingsCommit(committed, false, mapOf("id" to ControlValue.Text(plan.id)))
            })
        val request = ControlRequest("duplicate", ControlCommand(ControlOperationId.LOCATIONS_ADD,
            mapOf("input" to ControlValue.Text(existing))), controllerId = "owner", ifRevision = committed.revision)
        val result = control.execute(request)
        assertEquals(ControlCode.INVALID_ARGUMENT, result.code)
        assertEquals(StatusMessageKey.LOCATION_ALREADY_SAVED.name, result.messageKey)
        assertEquals(listOf("#2"), result.messageArgs)
        assertEquals(7L, result.configurationRevision)
        assertTrue(result.data.isEmpty())
        assertFalse(ControlDocumentCodec.encodeResult(result).contains("Zeta"))
        assertEquals(result, control.execute(request))
        assertEquals(0, writes)
    }

    @Test fun subscriptionSaveIsReadOnlyThroughTheSameOwnerAsManualRows() = runTest {
        val row = LocationConfigs.normalizeStoredReference("socks://127.0.0.1:1080#Remote")
        val committed = ControlCommitted("owner", 7L, PersistedState(profileSourceMode = ProfileSourceMode.SUBSCRIPTION,
            currentLocations = listOf(row)))
        val control = AndroidSettingsControl("owner", backgroundScope, { committed },
            { _, _, _ -> error("Unexpected settings") }, {}, { false },
            location = { operation, values, owner, _ ->
                AndroidLocationControl.plan(committed.value, operation, values, owner, AppStrings(AppLanguage.ENGLISH))
                error("Must fail before mutation")
            })
        for (operation in listOf(ControlOperationId.LOCATIONS_ADD, ControlOperationId.LOCATIONS_UPDATE)) {
            val args = mapOf("input" to ControlValue.Text(row)) +
                if (operation == ControlOperationId.LOCATIONS_UPDATE) mapOf("selector" to ControlValue.Text("1")) else emptyMap()
            val request = ControlRequest(operation.wireName, ControlCommand(operation, args),
                controllerId = "owner", ifRevision = committed.revision)
            assertEquals(ControlCode.READ_ONLY_SOURCE, control.execute(request).code)
        }
    }

    @Test fun activeASelectionBAndRevertKeepRuntimeUnchangedWithExactRetryAndStaleGuards() = runTest {
        val a = "socks://127.0.0.1:1080#A"
        val b = "socks://127.0.0.1:1081#B"
        val rows = listOf(a, b).map(LocationConfigs::normalizeStoredReference)
        val observer = AndroidRuntimeObserver()
        var state = PersistedState(profileSourceMode = ProfileSourceMode.CURRENT_LOCATIONS, currentLocations = rows, savedLocations = rows,
            selectedProfileRawLink = a, selectedProfileJson = rows[0], selectedProfileName = "A", runtimeConfigJson = "ACTIVE_CONFIG")
        observer.started(Any(), AppMode.VPN, "ACTIVE_CONFIG", ControlRuntimeConfiguration.committed(MainUiStateProjector.mergePersistedState(MainUiState(), state)))
        val runtime = observer.state.value
        var committed = ControlCommitted("owner", 0, state)
        var writes = 0
        val control = AndroidSettingsControl("owner", backgroundScope, { committed },
            { _, _, _ -> error("settings path") }, {}, observer::pendingRestart,
            location = { operation, values, owner, revision ->
                check(owner == committed.controllerId && revision == committed.revision) { "CONFLICT" }
                val plan = AndroidLocationControl.plan(committed.value, operation, values, owner, AppStrings(AppLanguage.ENGLISH))
                state = committed.value
                plan.selected?.let {
                    val profile = LocationConfigs.decodeStoredLocation(it)
                    state = state.copy(selectedProfileName = profile.remarks, selectedProfileRawLink = profile.rawLink,
                        selectedProfileJson = LocationConfigs.encodeStoredLocation(profile), selectedProfileSourceUrl = plan.source, runtimeConfigJson = "PREPARED_${profile.remarks}")
                }
                plan.locations?.let { state = state.copy(currentLocations = it, savedLocations = it) }
                if (state != committed.value) writes++
                committed = committed.copy(revision = committed.revision + if (state == committed.value) 0 else 1, value = state)
                AndroidSettingsCommit(committed, false, mapOf("id" to ControlValue.Text(plan.id)))
            })
        fun request(id: String, selector: String) = ControlRequest(id, ControlCommand(ControlOperationId.LOCATIONS_SELECT,
            mapOf("selector" to ControlValue.Text(AppStrings(AppLanguage.ENGLISH).locationLabel(ProfileSourceMode.CURRENT_LOCATIONS, selector)))), controllerId = "owner", ifRevision = committed.revision)
        val selectB = request("B", "B")
        val changed = control.execute(selectB)
        assertEquals(ControlCode.OK, changed.code); assertTrue(changed.restartRequired)
        assertEquals(runtime, observer.state.value)
        val visual = observer.locationVisualState(committed.value)
        val visibleRows = androidLocationRows(MainUiStateProjector.mergePersistedState(MainUiState(), committed.value), AppStrings(AppLanguage.ENGLISH), visual)
        assertEquals(true, visibleRows.first { it.rawLink == rows[0] }.selection?.active)
        assertEquals(false, visibleRows.first { it.rawLink == rows[0] }.selection?.selected)
        assertEquals(false, visibleRows.first { it.rawLink == rows[1] }.selection?.active)
        assertEquals(true, visibleRows.first { it.rawLink == rows[1] }.selection?.selected)
        assertEquals(changed, control.execute(selectB)); assertEquals(1, writes)
        val same = control.execute(request("sameB", "B"))
        assertEquals(1L, same.configurationRevision); assertTrue(same.restartRequired)
        assertEquals(ControlCode.CONFLICT, control.execute(selectB.copy(requestId = "stale")).code)
        val reverted = control.execute(request("A", "A"))
        assertFalse(reverted.restartRequired); assertEquals(runtime, observer.state.value)
        assertEquals(false, observer.locationVisualState(committed.value).restartRequired)
        val differentMode = committed.value.copy(appMode = AppMode.PROXY_ONLY)
        assertEquals(true, observer.locationVisualState(differentMode).restartRequired)
        assertEquals(2, writes)
        observer.resetCompleted(false)
        assertEquals(ControlCode.UNAVAILABLE, control.execute(request("unknown", "B")).code)
        assertEquals(2, writes)
    }
}
