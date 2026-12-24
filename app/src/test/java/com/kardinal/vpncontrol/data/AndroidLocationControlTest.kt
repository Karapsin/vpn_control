package com.kardinal.vpncontrol.data

import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.shared.ui.AppStrings
import org.junit.Assert.*
import org.junit.Test

class AndroidLocationControlTest {
    private val a = LocationConfigs.normalizeStoredReference("socks://127.0.0.1:1080#A")
    private val b = LocationConfigs.normalizeStoredReference("socks://127.0.0.1:1081#2")
    private val state = PersistedState(profileSourceMode = ProfileSourceMode.CURRENT_LOCATIONS, currentLocations = listOf(b, a), savedLocations = listOf(b, a))
    private fun plan(op: ControlOperationId, state: PersistedState = this.state, vararg values: Pair<String, String>) =
        AndroidLocationControl.plan(state, op, values.associate { it.first to ControlValue.Text(it.second) }, "owner", AppStrings(AppLanguage.ENGLISH))

    @Test fun exactVisibleNameAndIndexUseGuiProjectionAndOpaqueTargetsNeverRetarget() {
        val selected = plan(ControlOperationId.LOCATIONS_SELECT, values = arrayOf("selector" to AppStrings(AppLanguage.ENGLISH).locationLabel(ProfileSourceMode.CURRENT_LOCATIONS, "2")))
        assertEquals(b, selected.selected)
        assertEquals(a, plan(ControlOperationId.LOCATIONS_SELECT, values = arrayOf("selector" to "2")).selected)
        val id = AndroidLocationControl.identity("owner", state, a)
        assertEquals(a, plan(ControlOperationId.LOCATIONS_SELECT, state.copy(currentLocations = listOf(a, b)), "id" to id).selected)
        assertEquals("CONFLICT", runCatching { plan(ControlOperationId.LOCATIONS_SELECT, state.copy(currentLocations = listOf(b)), "id" to id) }.exceptionOrNull()?.message)
        assertEquals("CONFLICT", runCatching { plan(ControlOperationId.LOCATIONS_SELECT, values = arrayOf("id" to AndroidLocationControl.identity("old", state, a))) }.exceptionOrNull()?.message)
    }
    @Test fun savedEditsCanonicalizeMergeAndNeverMutateSubscriptionRows() {
        val duplicate = runCatching { plan(ControlOperationId.LOCATIONS_ADD, values = arrayOf("input" to a)) }
        assertEquals(2, (duplicate.exceptionOrNull() as AndroidDuplicateLocation).number)
        val updated = plan(ControlOperationId.LOCATIONS_UPDATE, values = arrayOf("id" to AndroidLocationControl.identity("owner", state, a), "input" to b))
        assertEquals(listOf(b), updated.locations)
        for (operation in listOf(ControlOperationId.LOCATIONS_ADD, ControlOperationId.LOCATIONS_UPDATE)) {
            val args = mapOf("input" to ControlValue.Text(a)) + if (operation == ControlOperationId.LOCATIONS_UPDATE) mapOf("selector" to ControlValue.Text("2")) else emptyMap()
            assertEquals("READ_ONLY_SOURCE", runCatching { AndroidLocationControl.plan(state.copy(profileSourceMode = ProfileSourceMode.SUBSCRIPTION), operation, args, "owner", AppStrings(AppLanguage.ENGLISH)) }.exceptionOrNull()?.message)
        }
    }
    @Test fun selectingSamePendingIdentityIsNoOpButSwitchingBackToActivePreparesIt() {
        val pending = state.copy(selectedProfileJson = b, selectedProfileRawLink = LocationConfigs.decodeStoredLocation(b).rawLink)
        assertNull(plan(ControlOperationId.LOCATIONS_SELECT, pending, "id" to AndroidLocationControl.identity("owner", pending, b)).selected)
        assertEquals(a, plan(ControlOperationId.LOCATIONS_SELECT, pending, "id" to AndroidLocationControl.identity("owner", pending, a)).selected)
    }
    @Test fun manualPreparationDropsPreviousSubscriptionSourceAndSingleSubscriptionUsesItsOwnSource() {
        val prior = state.copy(selectedProfileSourceUrl = "https://old.invalid")
        val selected = plan(ControlOperationId.LOCATIONS_SELECT, prior, "selector" to "2")
        assertEquals("", selected.source)
        assertEquals("", AndroidLocationControl.preparationState(prior, selected).selectedProfileSourceUrl)
        assertEquals("https://old.invalid", prior.selectedProfileSourceUrl)
        val subscription = prior.copy(profileSourceMode = ProfileSourceMode.SUBSCRIPTION, activeSubscriptionId = "two",
            profileUrl = "https://two.invalid", subscriptions = listOf(
                SubscriptionSource("one", "https://one.invalid", cachedLocations = listOf(b)),
                SubscriptionSource("two", "https://two.invalid", cachedLocations = listOf(b))))
        assertEquals("https://two.invalid", AndroidLocationControl.source(subscription, b))
    }

    @Test fun deleteAndImportResolveStableRowsWithoutPreparingOrSelectingFallback() {
        val pending = state.copy(selectedProfileJson = b, selectedProfileRawLink = LocationConfigs.decodeStoredLocation(b).rawLink)
        val deleted = plan(ControlOperationId.LOCATIONS_DELETE, pending, "id" to AndroidLocationControl.identity("owner", pending, a))
        assertEquals(listOf(b), deleted.locations)
        assertNull(deleted.selected)
        assertEquals(AndroidLocationControl.identity("owner", pending, a), deleted.id)
        val imported = plan(ControlOperationId.LOCATIONS_IMPORT, pending, "input" to a)
        assertEquals(listOf(a), imported.locations)
        assertNull(imported.selected)
        assertEquals("READ_ONLY_SOURCE", runCatching {
            plan(ControlOperationId.LOCATIONS_IMPORT, pending.copy(profileSourceMode = ProfileSourceMode.SUBSCRIPTION), "input" to a)
        }.exceptionOrNull()?.message)
    }

    @Test fun opaqueDeleteIdentitySurvivesBenchmarkRankingChanges() {
        val opening = LocationConfigs.normalizeStoredReference("socks://127.0.0.1:1083#Opening")
        val ranked = LocationConfigs.normalizeStoredReference("socks://127.0.0.1:1084#Ranked")
        val beforeBenchmark = state.copy(currentLocations = listOf(opening, a, ranked),
            savedLocations = listOf(opening, a, ranked), locationBenchmarkDetails = emptyMap())
        val id = AndroidLocationControl.identity("owner", beforeBenchmark, opening)
        val reordered = beforeBenchmark.copy(
            locationBenchmarkDetails = mapOf(ranked to "Ranked: score=1 tcp=2ms", a to "A: score=10 tcp=90ms"))
        val deleted = plan(ControlOperationId.LOCATIONS_DELETE, reordered, "id" to id)
        assertEquals(id, deleted.id)
        assertEquals(listOf(a, ranked), deleted.locations)
    }
}
