package com.kardinal.vpncontrol

import com.kardinal.vpncontrol.control.ControlRuntimeConfiguration
import com.kardinal.vpncontrol.data.AndroidPersistedDomainSuffixes
import com.kardinal.vpncontrol.model.*
import kotlinx.coroutines.test.runTest
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class AndroidRuntimeRecoveryTest {
    @get:Rule val directory = TemporaryFolder()
    private val recovery get() = AndroidRuntimeRecovery(directory.root)
    private val active = ControlRuntimeConfiguration(
        "socks://private-A#⚡", "saved", AppMode.PROXY_ONLY,
        RoutingRules(
            blockQuicUdp443 = true, proxyPackages = listOf("app.one"), bypassPackages = listOf("app.two"),
            directDomainSuffixes = listOf("one.test", "two.test"),
            ruleSets = listOf(RoutingRuleSet("private-id", "name", source = "rule-set", updateIntervalHours = 48)),
        ),
        DnsSettings(DnsMode.CUSTOM_DOH, "https://dns.test/query"),
        HomeSshRouteSettings(true, "relay.test", 8011, "user", listOf("host-key"), 8001, 33),
    )
    private val state = PersistedState(
        isVpnRunning = true, runtimeStartSequence = 17, appMode = AppMode.VPN,
        selectedProfileRawLink = "candidate-B", runtimeConfigJson = "unverified-B",
    )

    @Test fun stagedReplacementAndChangedSettingsCannotDisplaceLastConfirmedActivation() {
        val json = "runtime-secret" + "🟢".repeat(40_000)
        recovery.stage(16, json, active)
        val other = active.copy(locationReference = "B", mode = AppMode.VPN)
        recovery.stage(17, "unverified-B", other)
        val cold = checkNotNull(recovery.restore(state))
        assertEquals(json, cold.runtimeJson)
        assertEquals(active, cold.configuration)
        assertFalse(cold.toString().contains("secret"))
        assertFalse(cold.toString().contains("private"))
        assertNull(recovery.restore(state.copy(isVpnRunning = false)))
        assertEquals(other, recovery.restore(state.copy(runtimeStartSequence = 18))?.configuration)
        assertTrue(runCatching { recovery.restore(state.copy(runtimeStartSequence = 19)) }.isFailure)
        recovery.stage(17, "unknown", null)
        assertNull(recovery.restore(state.copy(runtimeStartSequence = 18)))
        assertEquals(active, recovery.restore(state)?.configuration)
    }

    @Test fun identicalLargeProjectionIsSharedAndChangedSameLengthProjectionIsNotSubstituted() {
        val suffixes = AndroidPersistedDomainSuffixes.decode((1..56_000).joinToString("\n") { "d$it.test" })
        val routing = active.routing.copy(directDomainSuffixes = suffixes)
        recovery.stage(16, "A", active.copy(routing = routing))
        fun restore(rules: RoutingRules) = checkNotNull(recovery.restore(state.copy(routingRules = rules)))
            .configuration.routing.directDomainSuffixes
        assertSame(suffixes, restore(routing))
        val changed = suffixes.toMutableList().apply { set(55_999, "changed.test") }
        assertEquals(suffixes, restore(routing.copy(directDomainSuffixes = changed)))
    }

    @Test fun malformedRecordsCannotAuthorizeAnActivationAndOffCleansOnlyRecoveryArtifacts() {
        recovery.stage(16, "A", active)
        val file = directory.root.listFiles()!!.single()
        val original = file.readBytes()
        for (damaged in listOf(original.copyOf(20), original + 0.toByte(),
            original.clone().apply { this[0] = (this[0].toInt() xor 1).toByte() },
            original.clone().apply { fill(0x7f, 44, 48) })) {
            file.writeBytes(damaged)
            assertTrue(runCatching { recovery.restore(state) }.isFailure)
            assertArrayEquals(damaged, file.readBytes())
        }
        val unrelated = directory.newFile("another.pending")
        File(directory.root, "vpn-runtime-123.pending").writeText("interrupted write")
        recovery.clear()
        assertNull(recovery.restore(state))
        assertEquals(listOf(unrelated), directory.root.listFiles()!!.toList())
    }

    @Test fun recoveryIsAnExclusiveOwnerMutationAndRequiresKnownIdleReadableIntent() = runTest {
        val jobs = AndroidCommandJobs(this)
        recovery.stage(16, "A", active)
        val started = mutableListOf<String>()
        val start: suspend (AndroidRuntimeRecovery.Record) -> Unit = {
            assertTrue(jobs.busy.value)
            assertNull(jobs.tryAcquireMutation())
            started += it.runtimeJson
        }
        val busy = checkNotNull(jobs.tryAcquireMutation())
        assertFalse(recovery.recover(jobs, { true }, { error("must not read") }, start))
        jobs.releaseMutation(busy)
        assertFalse(recovery.recover(jobs, { false }, { error("must not read") }, start))
        assertTrue(runCatching { recovery.recover(jobs, { true }, { error("unreadable") }, start) }.isFailure)
        assertFalse(recovery.recover(jobs, { true }, { state.copy(isVpnRunning = false) }, start))
        var idle = true
        assertFalse(recovery.recover(jobs, { idle }, { idle = false; state }, start))
        assertTrue(started.isEmpty())
        assertTrue(recovery.recover(jobs, { true }, { state }, start))
        assertEquals(listOf("A"), started)
        assertFalse(jobs.busy.value)
    }

    @Test fun aLauncherAndReplacementDeliveryMayOnlyRequestOneServiceForTheSameActivation() = runTest {
        val owner = recovery
        owner.stage(16, "A", active)
        var dispatches = 0
        suspend fun request(current: PersistedState) = requestReplacementRecovery(
            observed = { AndroidRuntimeKnowledge.STOPPED },
            snapshot = { current },
            recovery = owner,
            start = { dispatches++ },
        )
        request(state)
        // The process receives a second foreground entry before Android
        // invokes onStartCommand for the first one.
        request(state)
        assertEquals(1, dispatches)
        owner.stage(17, "B", active.copy(locationReference = "B"))
        request(state.copy(runtimeStartSequence = 18))
        assertEquals(2, dispatches)
    }

    @Test fun launcherChecksTheActivatedModeAndDoesNotDispatchAfterALaterOffOrLostFocus() = runTest {
        val owner = recovery
        owner.stage(16, "A", active.copy(mode = AppMode.VPN))
        val pendingProxy = state.copy(appMode = AppMode.PROXY_ONLY)
        val starts = mutableListOf<Long>()
        suspend fun request(second: PersistedState, eligibleNow: () -> Boolean) {
            var first = true
            requestReplacementRecovery(
                observed = { AndroidRuntimeKnowledge.STOPPED },
                snapshot = { if (first) pendingProxy.also { first = false } else second },
                recovery = owner,
                start = { starts += it },
                eligible = { mode ->
                    assertEquals(AppMode.VPN, mode)
                    eligibleNow()
                },
            )
        }
        request(pendingProxy) { false }
        request(pendingProxy.copy(isVpnRunning = false)) { true }
        request(pendingProxy.copy(runtimeStartSequence = 18)) { true }
        var checks = 0
        request(pendingProxy) { ++checks == 1 }
        assertTrue(starts.isEmpty())
        request(pendingProxy) { true }
        assertEquals(listOf(17L), starts)
    }
}
