package com.kardinal.vpncontrol

import com.kardinal.vpncontrol.control.ControlCommitted
import com.kardinal.vpncontrol.model.*
import kotlinx.coroutines.*
import kotlinx.coroutines.test.*
import org.junit.Assert.*
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class AndroidGuiCancellationTest {
    private class Fixture(scope: CoroutineScope) {
        val jobs = AndroidCommandJobs(scope)
        private val saved = listOf("socks://127.0.0.1:1080#Zulu")
        val committed = ControlCommitted("owner", 7L, PersistedState(
            profileSourceMode = ProfileSourceMode.CURRENT_LOCATIONS, currentLocations = saved, savedLocations = saved,
            subscriptions = listOf(SubscriptionSource(id = "a", url = "https://a.example"))))
        var entered = 0
        private val runtime = object : AndroidFindBestControl.Runtime {
            override suspend fun start(selection: ProfileSelection) = error("start")
            override suspend fun stopCandidate() = error("stop")
            override suspend fun recover() = "RUNTIME_NOT_CHANGED"
            override suspend fun release() = Result.success(Unit)
        }
        private val find = AndroidFindBestControl("owner", { committed }, { false }, { _, _, _, _ -> ControlCode.OK },
            { runtime }, { entered++; awaitCancellation() }, { _, _ -> error("probe") }, { error("verify") },
            { _, _, _, _ -> error("commit") }, {})
        private val refresh = AndroidSubscriptionRefreshControl("owner", { committed }, { _, _ ->
            entered++; awaitCancellation()
        }, { _, _, _ -> error("commit") }, { false }, { _, _ -> })
        private val benchmark = AndroidLocationBenchmarkControl("owner", { committed }, { _, _ ->
            entered++; awaitCancellation()
        }, { _, _, _, _ -> error("commit") }, { false })
        val owner = AndroidSettingsControl("owner", scope, { committed }, { _, _, _ -> error("settings") },
            {}, { false }, mutationJobs = jobs, findBest = { find }, refresh = { refresh }, benchmark = { benchmark })

        suspend fun start(id: String, operation: ControlOperationId = ControlOperationId.FIND_BEST): String {
            val arguments = when (operation) {
                ControlOperationId.SUBSCRIPTIONS_REFRESH -> mapOf("id" to ControlValue.Text("all"))
                ControlOperationId.LOCATIONS_BENCHMARK -> mapOf("selector" to ControlValue.Text("1"))
                else -> emptyMap()
            }
            val result = owner.execute(ControlRequest(id, ControlCommand(operation, arguments),
                controllerId = "owner", ifRevision = 7, asynchronous = true))
            assertEquals(ControlCode.ACCEPTED, result.code)
            return requireNotNull(result.operationId)
        }

        suspend fun inspect(target: String, operation: ControlOperationId): ControlCode =
            owner.execute(ControlRequest(operation.wireName + target, ControlCommand(operation,
                mapOf("id" to ControlValue.Text(target))), controllerId = "owner")).code

        fun rendered(id: String?) = owner.prepareGuiCancellation(id) { error(it) }
    }

    @Test fun currentSearchCancelsThroughTheOwnerAndReleasesTheLease() = runTest {
        val f = Fixture(backgroundScope)
        val visible = f.start("first")
        runCurrent()
        assertEquals(1, f.entered)
        f.rendered(visible).invoke()
        runCurrent()
        assertEquals(ControlCode.CANCELLED, f.inspect(visible, ControlOperationId.OPERATIONS_STATUS))
        assertFalse(f.jobs.busy.value)
    }

    @Test fun staleDialogCannotCancelAnotherSearch() = later(ControlOperationId.FIND_BEST)
    @Test fun staleDialogCannotCancelSubscriptionRefresh() = later(ControlOperationId.SUBSCRIPTIONS_REFRESH)
    @Test fun staleDialogCannotCancelBenchmark() = later(ControlOperationId.LOCATIONS_BENCHMARK)

    private fun later(operation: ControlOperationId) = runTest {
        val f = Fixture(backgroundScope)
        val first = f.start("first")
        runCurrent()
        val stale = f.rendered(first)
        assertEquals(ControlCode.OK, f.inspect(first, ControlOperationId.OPERATIONS_CANCEL))
        val active = f.start("second", operation)
        runCurrent()
        assertEquals(2, f.entered)
        stale()
        runCurrent()
        assertEquals(ControlCode.ACCEPTED, f.inspect(active, ControlOperationId.OPERATIONS_STATUS))
        assertEquals(ControlCode.OK, f.inspect(active, ControlOperationId.OPERATIONS_CANCEL))
    }

    @Test fun staleDialogCannotFallThroughToAnUnrelatedLegacyJob() = runTest {
        val f = Fixture(backgroundScope)
        val first = f.start("first")
        runCurrent()
        val stale = f.rendered(first)
        assertEquals(ControlCode.OK, f.inspect(first, ControlOperationId.OPERATIONS_CANCEL))
        val legacy = requireNotNull(f.jobs.launchTracked { awaitCancellation() })
        runCurrent()
        stale()
        runCurrent()
        assertTrue(legacy.isActive)
        f.rendered(null).invoke()
        runCurrent()
        assertTrue(legacy.isCancelled)
    }

    @Test fun delayedLegacyCancelTargetsOnlyTheOriginallyDisplayedJob() = runTest {
        val f = Fixture(backgroundScope)
        val first = requireNotNull(f.jobs.launchTracked { awaitCancellation() })
        runCurrent()
        val stale = f.rendered(null)
        first.cancelAndJoin()
        val next = requireNotNull(f.jobs.launchTracked { awaitCancellation() })
        runCurrent()
        stale()
        runCurrent()
        assertTrue(next.isActive)
        f.rendered(null).invoke()
        runCurrent()
        assertTrue(next.isCancelled)
    }
}
