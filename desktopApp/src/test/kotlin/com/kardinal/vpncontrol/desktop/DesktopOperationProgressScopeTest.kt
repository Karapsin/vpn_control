package com.kardinal.vpncontrol.desktop

import com.kardinal.vpncontrol.MainUiState
import com.kardinal.vpncontrol.data.BestCandidateAttemptPlan
import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.shared.storageapi.FetchedSubscriptionContent
import com.kardinal.vpncontrol.shared.storageapi.SubscriptionContentFetcher
import kotlinx.coroutines.test.runTest
import kotlin.test.*

class DesktopOperationProgressScopeTest {
    private val source = SubscriptionSource(id = "local", url = "https://example.invalid/sub")
    private val initial = MainUiState(profileSourceMode = ProfileSourceMode.SUBSCRIPTION,
        activeSubscriptionId = source.id, subscriptions = listOf(source))

    private fun subscriptions(onFetch: suspend () -> Unit = {}) = DesktopSubscriptionService(
        subscriptionContentFetcher = object : SubscriptionContentFetcher {
            override suspend fun fetch(url: String, subscriptionHwid: String): FetchedSubscriptionContent {
                onFetch()
                return FetchedSubscriptionContent(body = "socks://127.0.0.1:1080#Local", contentType = "text/plain")
            }
        },
    )

    @Test fun findBestDoesNotReportOneOfOneBeforeBenchmarkingBegins() = runTest {
        val runner = DesktopOperationRunner(this, "isolated")
        var state = initial
        var locations = emptyList<DesktopLocationRecord>()
        var evaluating: ControlResult? = null
        val search = DesktopFindBestService(
            captureRuntimeRestore = { { Result.success(Unit) } },
            stateProvider = { state }, visibleLocationsProvider = { locations }, locationsProvider = { locations },
            refreshSubscriptions = { targets, _ ->
                subscriptions().refreshSubscriptions(state, locations, targets, {}).map { refreshed ->
                    locations = refreshed.locations
                    state = state.copy(subscriptions = refreshed.subscriptions)
                    refreshed.refreshedCount
                }
            },
            startConnection = { _, _, _ -> error("No candidate should start") },
            verifyCandidate = { _, _, _, _ -> error("No candidate should be verified") },
            commitState = { _, next -> state = next; Result.success(Unit) },
            updateState = { state = it(state) },
            evaluateProfiles = { _, _, _, _, _ ->
                evaluating = runner.liveStatus()
                BestCandidateAttemptPlan(emptyList(), emptyList(), emptyMap(), null)
            },
        )
        runner.execute(ControlOperationId.FIND_BEST, DesktopCliCommand.FindBest) {
            assertTrue(search.findBestLocation().isFailure)
            DesktopCliResponse.failure("RUNTIME_FAILED")
        }
        val status = assertNotNull(evaluating)
        assertEquals(ControlValue.Text(ControlOperationId.FIND_BEST.wireName), status.data["operation"])
        assertEquals(ControlValue.Null, status.data["completedUnits"])
        assertEquals(ControlValue.Null, status.data["totalUnits"])
        assertNull(runner.snapshot().single().completedUnits)
    }

    @Test fun directRefreshReportsZeroOfOneDuringTheFetchAndOneOfOneAtCompletion() = runTest {
        val runner = DesktopOperationRunner(this, "isolated")
        var fetching: ControlResult? = null
        val refresh = subscriptions { fetching = runner.liveStatus() }
        runner.execute(ControlOperationId.SUBSCRIPTIONS_REFRESH, DesktopCliCommand.SubscriptionRefresh("active")) {
            refresh.refreshSubscriptions(initial, emptyList(), initial.subscriptions, {}).getOrThrow()
            DesktopCliResponse.success("OK")
        }
        val status = assertNotNull(fetching)
        assertEquals(ControlValue.IntegerValue(0), status.data["completedUnits"])
        assertEquals(ControlValue.IntegerValue(1), status.data["totalUnits"])
        val final = runner.snapshot().single()
        assertEquals(status.operationId, final.id)
        assertEquals(ControlOperationPhase.SUCCEEDED, final.phase)
        assertEquals(1L, final.completedUnits)
        assertEquals(1L, final.totalUnits)
    }

    private suspend fun DesktopOperationRunner.liveStatus(): ControlResult {
        val job = snapshot().single()
        assertEquals(ControlOperationPhase.RUNNING, job.phase)
        val result = assertNotNull(inspectResult(job.id, "inspect", wait = false))
        assertEquals(ControlCode.ACCEPTED, result.code)
        assertFalse(result.final)
        return result
    }
}
