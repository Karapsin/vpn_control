package com.kardinal.vpncontrol.desktop

import com.kardinal.vpncontrol.data.BenchmarkSearchLogic
import com.kardinal.vpncontrol.data.BestCandidateAttemptPlan
import com.kardinal.vpncontrol.data.PreflightResult
import com.kardinal.vpncontrol.data.ProxyRunResult
import com.kardinal.vpncontrol.model.AppMode
import com.kardinal.vpncontrol.model.ControlPlatform
import com.kardinal.vpncontrol.model.ControlValue
import com.kardinal.vpncontrol.model.DnsSettings
import com.kardinal.vpncontrol.model.HomeSshRouteSettings
import com.kardinal.vpncontrol.model.PersistedState
import com.kardinal.vpncontrol.model.ProfileSourceMode
import com.kardinal.vpncontrol.model.ProxyProfile
import com.kardinal.vpncontrol.model.RoutingRules
import com.kardinal.vpncontrol.model.SubscriptionSource
import com.kardinal.vpncontrol.shared.storageapi.FetchedSubscriptionContent
import com.kardinal.vpncontrol.shared.storageapi.SubscriptionContentFetcher
import java.nio.file.Files
import java.nio.file.Paths
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest

class DesktopScheduledRefreshContinuityTest {
    @Test fun replacedProxyEntryPreservesLiveAAndPendingB() = runTest {
        exercise(AppMode.PROXY_ONLY, changed = true, findBest = false)
    }

    @Test fun replacedVpnEntryPreservesLiveAAndPendingB() = runTest {
        exercise(AppMode.VPN, changed = true, findBest = false)
    }

    @Test fun reverifiedWinnerKeepsItsProcessAndTrafficIdentity() = runTest {
        exercise(AppMode.PROXY_ONLY, changed = false, findBest = true)
    }

    @Test fun scheduledFindBestStillStartsADifferentVerifiedWinner() = runTest {
        exercise(AppMode.PROXY_ONLY, changed = false, findBest = true, winner = "B")
    }

    @Test fun automaticWinnerCannotConsumePendingSelection() = runTest {
        exercise(AppMode.VPN, winner = "C", pendingSelection = true, replace = false)
    }

    @Test fun verifiedPendingLocationIsNotActivatedByATimer() = runTest {
        exercise(AppMode.PROXY_ONLY, winner = "B", pendingSelection = true, replace = false)
    }

    @Test fun automaticWinnerCannotApplyPendingModeButManualSearchStillCan() = runTest {
        exercise(AppMode.PROXY_ONLY, winner = "B", pendingMode = true, replace = false)
    }

    @Test fun renamedWinnerDoesNotRestartAnIdenticalOutbound() = runTest {
        exercise(AppMode.PROXY_ONLY, winner = "Renamed", rename = true, replace = false)
    }

    @Test fun renameUpdatesTheReconnectTargetWithoutApplyingPendingMode() = runTest {
        exercise(AppMode.PROXY_ONLY, winner = "Renamed", pendingMode = true, rename = true, replace = false)
    }

    @Test fun changedEndpointStillReplacesTheRuntimeWithoutPendingEdits() = runTest {
        exercise(AppMode.PROXY_ONLY, changed = true, replace = true)
    }

    private suspend fun exercise(
        mode: AppMode,
        changed: Boolean = false,
        findBest: Boolean = true,
        winner: String = "A",
        pendingSelection: Boolean = !findBest,
        pendingMode: Boolean = false,
        rename: Boolean = false,
        replace: Boolean = winner != "A",
    ) {
        val directory = Files.createTempDirectory("desktop-refresh-continuity")
        try {
            val source = SubscriptionSource(id = "test", url = "https://example.test/source")
            val runtime = RecordingRuntime()
            var content = "socks://127.0.0.1:28081#A\nsocks://127.0.0.1:28082#B\nsocks://127.0.0.1:28083#C\n"
            val state = PersistedState(
                activeSubscriptionId = source.id,
                profileUrl = source.url,
                profileSourceMode = ProfileSourceMode.SUBSCRIPTION,
                subscriptions = listOf(source),
                appMode = mode,
                findBestAfterSubscriptionRefresh = findBest,
            )
            val service = DesktopAppServiceFactory.createForTesting(
                store = DesktopStateStore(directory),
                initialWorkspace = DesktopWorkspace(state, emptyList()),
                subscriptionContentFetcher = object : SubscriptionContentFetcher {
                    override suspend fun fetch(url: String, subscriptionHwid: String) =
                        FetchedSubscriptionContent(body = content, contentType = "text/plain")
                },
                // The simulated runtime supports VPN even when the test host is macOS.
                controlPlatform = ControlPlatform.LINUX,
                runtimeController = runtime,
            )
            var verified = 0
            if (findBest) supplyMeasurements(service, winner) { verified++ }
            service.refreshControlSubscriptions("active").getOrThrow()
            service.applyCliLocationSelection("A").getOrThrow()
            service.startSelectedLocationProxy().getOrThrow()
            if (pendingSelection) service.applyCliLocationSelection("B").getOrThrow()
            if (pendingMode) service.applyControlSettings(mapOf("mode" to ControlValue.Text("vpn"))).getOrThrow()
            val before = service.controlSnapshot("owner")
            assertNotNull(before.runtimeId)
            assertEquals(pendingSelection || pendingMode, before.restartRequired)
            val original = assertNotNull(service.activeDesktopLocation())
            if (changed) content = content.replace("127.0.0.1:28081", "localhost:28081")
            if (rename) content = content.replace("#A", "#Renamed")
            val result = assertNotNull(service.prepareAutoRefreshCycle()).invoke()
            assertTrue(result.success)
            val after = service.controlSnapshot("owner")
            assertEquals(if (findBest) 1 else 0, verified)
            assertEquals(0, runtime.stops)
            assertEquals(if (replace) 2 else 1, runtime.starts)
            if (changed || rename) assertTrue(service.desktopLocations.none { it.rawLink == original.rawLink })
            if (pendingSelection) assertEquals("B", service.selectedDesktopLocation()?.name)
            if (pendingSelection || pendingMode) assertTrue(after.restartRequired)
            if (replace) {
                assertEquals(winner, service.activeDesktopLocation()?.name)
                assertEquals(after.selectedLocationId, after.activeLocationId)
                assertTrue(before.runtimeId != after.runtimeId)
            } else {
                assertEquals(mode, after.activeMode)
                assertEquals(before.runtimeId, after.runtimeId)
                assertEquals(before.runtimeStartedAt, after.runtimeStartedAt)
                if (rename) {
                    assertEquals(winner, service.selectedDesktopLocation()?.name)
                    assertEquals(winner, service.activeDesktopLocation()?.name)
                    assertEquals(after.activeLocationId, after.selectedLocationId)
                    assertEquals(pendingMode, after.restartRequired)
                    val saved = DesktopStateStore(directory).loadWorkspace(defaultDesktopWorkspace())
                    assertEquals(winner, saved.persistedState.selectedProfileName)
                    assertEquals(service.selectedDesktopLocation()?.rawLink, saved.persistedState.selectedProfileRawLink)
                } else {
                    assertEquals(before.activeLocationId, after.activeLocationId)
                    assertEquals(before.selectedLocationId, after.selectedLocationId)
                }
            }
            if (pendingMode) {
                assertEquals(AppMode.VPN, after.configuredMode)
                service.findBestLocation(refreshSubscriptionsFirst = false).getOrThrow()
                assertEquals(2, verified)
                assertEquals(2, runtime.starts)
                assertEquals(winner, service.activeDesktopLocation()?.name)
                assertEquals(AppMode.VPN, service.controlSnapshot("owner").activeMode)
            }
        } finally {
            directory.toFile().deleteRecursively()
        }
    }

    // Substitute only the two network measurements. The real scheduler callback, candidate
    // selection, start, persistence and active-vs-pending bookkeeping run unchanged.
    private fun supplyMeasurements(service: DesktopAppService, winner: String, verified: () -> Unit) {
        val search = DesktopAppService::class.java.getDeclaredField("findBestService")
            .apply { isAccessible = true }.get(service)
        val evaluate: DesktopProfileEvaluator = { profiles, _, _, _, _ ->
            val profile = profiles.single { it.remarks == winner }
            val attempt = PreflightResult(profile = profile, connectMillis = 1.0, detail = "tcp", candidateCountryCode = "DE")
            BestCandidateAttemptPlan(listOf(attempt), emptyList(), emptyMap(), null)
        }
        val verify: DesktopCandidateVerifierFn = { candidate, _, _, _ ->
            verified()
            Result.success(BenchmarkSearchLogic.buildActiveVerificationBenchmark(
                candidate = candidate, testResult = ProxyRunResult(codes = listOf("200"), totals = listOf(5.0)),
            ))
        }
        DesktopFindBestService::class.java.getDeclaredField("evaluateProfiles").apply { isAccessible = true }.set(search, evaluate)
        DesktopFindBestService::class.java.getDeclaredField("verifyCandidate").apply { isAccessible = true }.set(search, verify)
    }

    private class RecordingRuntime : DesktopRuntimeController {
        var starts = 0
        var stops = 0
        private var mode: AppMode? = null
        override suspend fun start(
            profile: ProxyProfile, routingRules: RoutingRules, dnsSettings: DnsSettings,
            appMode: AppMode, activeVerificationPort: Int?, homeSshRouteSettings: HomeSshRouteSettings,
        ): Result<DesktopRuntimeSession> {
            starts++
            mode = appMode
            return Result.success(DesktopRuntimeSession(appMode, 1080, interfaceName = null,
                configJson = "{}", logFile = Paths.get("runtime.log"), processId = starts.toLong()))
        }

        override suspend fun stop(): Result<Unit> {
            stops++
            mode = null
            return Result.success(Unit)
        }

        override fun isRunning() = mode != null
        override fun currentMode() = mode
        override fun currentPort() = 1080.takeIf { isRunning() }
    }
}
