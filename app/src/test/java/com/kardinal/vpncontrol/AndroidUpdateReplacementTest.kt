package com.kardinal.vpncontrol

import com.kardinal.vpncontrol.control.ControlRuntimeConfiguration
import com.kardinal.vpncontrol.model.AppMode
import com.kardinal.vpncontrol.model.DnsSettings
import com.kardinal.vpncontrol.model.HomeSshRouteSettings
import com.kardinal.vpncontrol.model.PersistedState
import com.kardinal.vpncontrol.model.RoutingRules
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class AndroidUpdateReplacementTest {
    @get:Rule val directory = TemporaryFolder()
    private val recovery get() = AndroidRuntimeRecovery(directory.root)
    private val state = PersistedState(isVpnRunning = true, runtimeStartSequence = 3,
        selectedProfileRawLink = "pending-B", runtimeConfigJson = "pending-B")
    private val active = ControlRuntimeConfiguration("A", "saved", AppMode.VPN,
        RoutingRules(), DnsSettings(), HomeSshRouteSettings())

    @Test fun onlyAnActiveSavedGenerationCanDispatchAfterReplacement() = runTest {
        var starts = 0
        suspend fun replace(current: PersistedState) = requestReplacementRecovery(
            { AndroidRuntimeKnowledge.STOPPED }, { current }, recovery, { starts++ })

        replace(state) // Legacy app, no activation record.
        recovery.stage(2, "A", active)
        replace(state.copy(isVpnRunning = false))
        replace(state.copy(runtimeStartSequence = 4))
        assertEquals(0, starts)
        replace(state)
        assertEquals(1, starts)
        directory.root.listFiles()!!.single().writeText("unreadable")
        assertTrue(runCatching { replace(state) }.isFailure)
        assertEquals(1, starts)
    }

    @Test fun neverDisplaceAConcurrentStartOrRequestAnUnknownRuntime() = runTest {
        recovery.stage(2, "A", active)
        for (unavailable in listOf(AndroidRuntimeKnowledge.RUNNING, AndroidRuntimeKnowledge.UNKNOWN)) {
            requestReplacementRecovery({ unavailable }, { error("must not read") }, recovery, { error("dispatched") })
            var observed = AndroidRuntimeKnowledge.STOPPED
            requestReplacementRecovery({ observed }, { observed = unavailable; state }, recovery, { error("dispatched") })
        }
        assertTrue(runCatching {
            requestReplacementRecovery({ AndroidRuntimeKnowledge.STOPPED }, { error("unreadable") },
                recovery, { error("dispatched") })
        }.exceptionOrNull()?.message == "unreadable")
    }
}
