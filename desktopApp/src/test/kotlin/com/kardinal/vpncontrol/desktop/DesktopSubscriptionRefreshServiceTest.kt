package com.kardinal.vpncontrol.desktop

import com.kardinal.vpncontrol.model.SubscriptionStatusMessages
import com.kardinal.vpncontrol.MainUiState
import com.kardinal.vpncontrol.SubscriptionRefreshResultLogic
import com.kardinal.vpncontrol.model.AppMode
import com.kardinal.vpncontrol.model.ProfileSourceMode
import com.kardinal.vpncontrol.model.SubscriptionRefreshPolicy
import com.kardinal.vpncontrol.model.SubscriptionRefreshFailureException
import com.kardinal.vpncontrol.model.SubscriptionRefreshFailureReason
import com.kardinal.vpncontrol.model.SubscriptionSource
import com.kardinal.vpncontrol.shared.storageapi.FetchedSubscriptionContent
import com.kardinal.vpncontrol.shared.storageapi.SubscriptionContentFetcher
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest

class DesktopSubscriptionRefreshServiceTest {
    @Test
    fun refreshReportsPreparationFailureWithoutNativeDetails() = runTest {
        val source = SubscriptionSource(id = "source", url = "https://example.test/sub")
        var state = MainUiState(subscriptions = listOf(source))
        var updates = 0
        val service = DesktopSubscriptionRefreshService(
            stateProvider = { state }, locationsProvider = { emptyList() },
            subscriptionService = DesktopSubscriptionService(RefreshSubscriptionFetcher(
                mapOf(source.url to "socks://127.0.0.1:1080#New"))),
            isRuntimeRunning = { false }, stopConnection = { error("Must not stop") },
            findBestAfterRefresh = { error("Must not select") }, commitState = { _, _ -> Result.success(Unit) },
            updateState = { transform ->
                updates++
                if (updates == 2) throw IllegalStateException("https://private.example/?token=SECRET")
                state = transform(state)
            },
        )

        val failure = assertIs<SubscriptionRefreshFailureException>(service.refreshAll().exceptionOrNull())
        assertEquals(SubscriptionRefreshFailureReason.PREPARATION, failure.reason)
        assertNull(failure.message)
        assertFalse(state.isBusy)
        assertFalse(state.isRefreshing)
    }

    @Test
    fun refreshRestoresStoppedRuntimeOnCommitFailureAndReportsFailedRollback() = runTest {
        for (rollbackFails in listOf(false, true)) {
            val source = SubscriptionSource(id = "source", url = "https://example.test/sub")
            val old = DesktopLocationRecord(0, source.url, "old", "Old", "example.test", "SOCKS", "Imported", true)
            var state = MainUiState(subscriptions = listOf(source), isVpnRunning = true,
                selectedProfileRawLink = "old", selectedProfileSourceUrl = source.url)
            var restored = 0
            var released = 0
            var stops = 0
            val service = DesktopSubscriptionRefreshService(
                stateProvider = { state }, locationsProvider = { listOf(old) },
                subscriptionService = DesktopSubscriptionService(RefreshSubscriptionFetcher(
                    mapOf(source.url to "socks://127.0.0.1:1080#New"))),
                isRuntimeRunning = { state.isVpnRunning },
                stopConnection = { stops++; state = state.copy(isVpnRunning = false); Result.success(Unit) },
            findBestAfterRefresh = { error("No selection") },
                commitState = { _, _ -> Result.failure(IllegalStateException("PERSISTENCE_FAILED")) },
                updateState = { state = it(state) },
                captureRestore = {
                    assertTrue(state.isVpnRunning)
                    DesktopRuntimeRestoreAction(AutoCloseable { released++ }) {
                        restored++
                        if (rollbackFails) Result.failure(IllegalStateException("private runtime error"))
                        else { state = state.copy(isVpnRunning = true); Result.success(Unit) }
                    }
                },
            )
            val result = service.refreshAll()
            if (rollbackFails) {
                assertEquals("ROLLBACK_FAILED", result.exceptionOrNull()?.message)
            } else {
                val failure = assertIs<SubscriptionRefreshFailureException>(result.exceptionOrNull())
                assertEquals(SubscriptionRefreshFailureReason.PERSISTENCE, failure.reason)
                assertNull(failure.message)
            }
            assertEquals(1, stops)
            assertEquals(1, restored)
            assertEquals(1, released)
            assertEquals(!rollbackFails, state.isVpnRunning)
            assertEquals("old", state.selectedProfileRawLink)
            assertFalse(state.isBusy)
            assertFalse(state.isRefreshing)
        }
    }

    @Test
    fun persistenceFailureAndCancellationDoNotPublishCacheOrLeaveBusy() = runTest {
        val subscription = SubscriptionSource(id = "test", url = "https://example.test/source")
        val initial = MainUiState(subscriptions = listOf(subscription))
        var state = initial
        var cancel = false
        var commits = 0
        val service = DesktopSubscriptionRefreshService(
            stateProvider = { state }, locationsProvider = { emptyList() },
            subscriptionService = DesktopSubscriptionService(object : SubscriptionContentFetcher {
                override suspend fun fetch(url: String, subscriptionHwid: String): FetchedSubscriptionContent {
                    if (cancel) throw kotlinx.coroutines.CancellationException("cancelled")
                    return FetchedSubscriptionContent("socks://127.0.0.1:1080#Test", "text/plain")
                }
            }),
            isRuntimeRunning = { false }, stopConnection = { error("Must not stop") },
            findBestAfterRefresh = { error("Must not select") },
            commitState = { _, _ -> commits++; Result.failure(IllegalStateException("PERSISTENCE_FAILED")) },
            updateState = { state = it(state) },
        )
        val persistence = assertIs<SubscriptionRefreshFailureException>(service.refreshAll().exceptionOrNull())
        assertEquals(SubscriptionRefreshFailureReason.PERSISTENCE, persistence.reason)
        assertNull(persistence.message)
        assertEquals(1, commits)
        assertEquals(initial.subscriptions, state.subscriptions)
        assertFalse(state.isBusy)
        assertFalse(state.isRefreshing)
        cancel = true
        var cancelled = false
        try { service.refreshAll() } catch (_: kotlinx.coroutines.CancellationException) { cancelled = true }
        assertTrue(cancelled)
        assertEquals(1, commits)
        assertEquals(initial.subscriptions, state.subscriptions)
        assertFalse(state.isBusy)
        assertFalse(state.isRefreshing)
    }

    @Test
    fun refreshClassifiesThrownCommitFailureButPreservesConflictAndUnknownSignals() = runTest {
        fun serviceWithCommit(commit: (MainUiState, List<DesktopLocationRecord>) -> Result<Unit>): DesktopSubscriptionRefreshService {
            val source = SubscriptionSource(id = "source", url = "https://example.test/sub")
            var state = MainUiState(subscriptions = listOf(source))
            return DesktopSubscriptionRefreshService(
                stateProvider = { state }, locationsProvider = { emptyList() },
                subscriptionService = DesktopSubscriptionService(RefreshSubscriptionFetcher(
                    mapOf(source.url to "socks://127.0.0.1:1080#New"))),
                isRuntimeRunning = { false }, stopConnection = { error("Must not stop") },
                findBestAfterRefresh = { error("Must not select") }, commitState = commit,
                updateState = { transform -> state = transform(state) },
            )
        }

        val thrown = serviceWithCommit { _, _ -> throw IllegalStateException("https://private.example/?token=SECRET") }
        val persistence = assertIs<SubscriptionRefreshFailureException>(thrown.refreshAll().exceptionOrNull())
        assertEquals(SubscriptionRefreshFailureReason.PERSISTENCE, persistence.reason)
        assertNull(persistence.message)

        val conflict = serviceWithCommit { _, _ -> Result.failure(IllegalStateException("CONFLICT")) }
        assertEquals("CONFLICT", conflict.refreshAll().exceptionOrNull()?.message)

        val unknown = serviceWithCommit { _, _ -> Result.failure(IllegalStateException("OUTCOME_UNKNOWN")) }
        assertEquals("OUTCOME_UNKNOWN", unknown.refreshAll().exceptionOrNull()?.message)
    }

    @Test
    fun refreshActiveWithoutTargetsPostsNoRemoteSourceMessage() = runTest {
        var state = MainUiState()
        val service = service(
            stateProvider = { state },
            locationsProvider = { emptyList() },
            updateState = { transform -> state = transform(state) },
        )

        service.refreshActive()

        assertEquals(SubscriptionRefreshResultLogic.NO_REMOTE_SOURCE_MESSAGE, state.statusMessage)
        assertFalse(state.isBusy)
    }

    @Test
    fun autoRefreshTriggersPostRefreshSelectionWhenConnectionWasRunning() = runTest {
        val subscription = SubscriptionSource(
            id = "sub",
            url = "https://example.com/subscription.txt",
            customName = "Example",
        )
        var state = MainUiState(
            profileUrl = subscription.url,
            activeSubscriptionId = subscription.id,
            subscriptions = listOf(subscription),
            profileSourceMode = ProfileSourceMode.SUBSCRIPTION,
            appMode = AppMode.VPN,
            isVpnRunning = true,
            subscriptionRefreshPolicy = SubscriptionRefreshPolicy.CUSTOM,
            findBestAfterSubscriptionRefresh = true,
            subscriptionRefreshCustomHours = 0.5,
        )
        var locations = emptyList<DesktopLocationRecord>()
        var postRefreshSelections = 0
        val service = service(
            stateProvider = { state },
            locationsProvider = { locations },
            fetcher = RefreshSubscriptionFetcher(
                mapOf(subscription.url to "socks://user:pass@127.0.0.1:1080#Auto%20Refresh"),
            ),
            isRuntimeRunning = { true },
            findBestAfterRefresh = { postRefreshSelections += 1; Result.success(Unit) },
            commitState = { nextState, nextLocations ->
                state = nextState
                locations = nextLocations
            },
            updateState = { transform -> state = transform(state) },
        )

        service.prepareAutoRefreshCycle()!!.invoke().getOrThrow()

        assertEquals(1, postRefreshSelections)
        assertFalse(state.isBusy)
        assertFalse(state.isRefreshing)
        assertEquals(1, state.subscriptions.single().cachedLocations.size)
        assertEquals(1, locations.size)
        assertEquals(SubscriptionStatusMessages.subscriptionRefreshed(), state.statusMessage)
    }

    @Test
    fun autoRefreshRetainsRefreshPayloadWhenPostRefreshSelectionFails() = runTest {
        val subscription = SubscriptionSource(id = "sub", url = "https://example.com/subscription.txt")
        var state = MainUiState(profileUrl = subscription.url, activeSubscriptionId = subscription.id,
            subscriptions = listOf(subscription), profileSourceMode = ProfileSourceMode.SUBSCRIPTION,
            isVpnRunning = true, subscriptionRefreshPolicy = SubscriptionRefreshPolicy.CUSTOM,
            findBestAfterSubscriptionRefresh = true)
        var locations = emptyList<DesktopLocationRecord>()
        val service = service(stateProvider = { state }, locationsProvider = { locations },
            fetcher = RefreshSubscriptionFetcher(mapOf(subscription.url to "socks://127.0.0.1:1080#Auto")),
            isRuntimeRunning = { true }, findBestAfterRefresh = { Result.failure(IllegalStateException("ROLLBACK_FAILED")) },
            commitState = { nextState, nextLocations -> state = nextState; locations = nextLocations },
            updateState = { transform -> state = transform(state) })

        val result = service.prepareAutoRefreshCycle()!!.invoke().getOrThrow()

        assertEquals("ROLLBACK_FAILED", result.postRefreshFailure?.message)
        assertEquals(1, result.refreshed.refreshedCount)
        assertEquals(1, locations.size)
    }

    @Test
    fun autoRefreshRetainsCommittedPayloadWhenPostRefreshSelectionIsCancelled() = runTest {
        val subscription = SubscriptionSource(id = "sub", url = "https://example.com/subscription.txt")
        var state = MainUiState(profileUrl = subscription.url, activeSubscriptionId = subscription.id,
            subscriptions = listOf(subscription), profileSourceMode = ProfileSourceMode.SUBSCRIPTION,
            isVpnRunning = true, subscriptionRefreshPolicy = SubscriptionRefreshPolicy.CUSTOM,
            findBestAfterSubscriptionRefresh = true)
        var locations = emptyList<DesktopLocationRecord>()
        val service = service(stateProvider = { state }, locationsProvider = { locations },
            fetcher = RefreshSubscriptionFetcher(mapOf(subscription.url to "socks://127.0.0.1:1080#Auto")),
            isRuntimeRunning = { true }, findBestAfterRefresh = { throw kotlinx.coroutines.CancellationException() },
            commitState = { nextState, nextLocations -> state = nextState; locations = nextLocations },
            updateState = { transform -> state = transform(state) })

        val result = service.prepareAutoRefreshCycle()!!.invoke().getOrThrow()

        assertEquals("CANCELLED", result.postRefreshFailure?.message)
        assertEquals(130, result.postRefreshFailure?.exitCode)
        assertEquals(1, result.refreshed.refreshedCount)
        assertEquals(1, locations.size)
    }

    @Test
    fun autoRefreshPreservesActualRefreshOutcomeUnknown() = runTest {
        val subscription = SubscriptionSource(id = "sub", url = "https://example.com/subscription.txt")
        var state = MainUiState(profileUrl = subscription.url, activeSubscriptionId = subscription.id,
            subscriptions = listOf(subscription), profileSourceMode = ProfileSourceMode.SUBSCRIPTION,
            subscriptionRefreshPolicy = SubscriptionRefreshPolicy.CUSTOM)
        val service = DesktopSubscriptionRefreshService(stateProvider = { state }, locationsProvider = { emptyList() },
            subscriptionService = DesktopSubscriptionService(RefreshSubscriptionFetcher(
                mapOf(subscription.url to "socks://127.0.0.1:1080#Auto"))), isRuntimeRunning = { false },
            stopConnection = { error("not running") }, findBestAfterRefresh = { Result.success(Unit) },
            commitState = { _, _ -> Result.failure(IllegalStateException("OUTCOME_UNKNOWN")) },
            updateState = { transform -> state = transform(state) })

        val response = desktopAutoRefreshResponse(service.prepareAutoRefreshCycle()!!.invoke())

        assertEquals("OUTCOME_UNKNOWN", response.message)
        assertEquals(2, response.exitCode)
    }

    @Test
    fun refreshSubscriptionOnlyRefreshesRequestedSubscription() = runTest {
        val first = SubscriptionSource(
            id = "sub-1",
            url = "https://example.com/one.txt",
            customName = "One",
        )
        val second = SubscriptionSource(
            id = "sub-2",
            url = "https://example.com/two.txt",
            customName = "Two",
        )
        var state = MainUiState(
            activeSubscriptionId = first.id,
            subscriptions = listOf(first, second),
            profileSourceMode = ProfileSourceMode.SUBSCRIPTION,
        )
        var locations = emptyList<DesktopLocationRecord>()
        val service = service(
            stateProvider = { state },
            locationsProvider = { locations },
            fetcher = RefreshSubscriptionFetcher(
                mapOf(second.url to "socks://user:pass@127.0.0.1:1080#Second"),
            ),
            commitState = { nextState, nextLocations ->
                state = nextState
                locations = nextLocations
            },
            updateState = { transform -> state = transform(state) },
        )

        service.refreshSubscription(second.id)

        assertEquals(emptyList(), state.subscriptions.first { it.id == first.id }.cachedLocations)
        assertEquals(1, state.subscriptions.first { it.id == second.id }.cachedLocations.size)
        assertEquals(1, locations.size)
        assertEquals(SubscriptionStatusMessages.subscriptionRefreshed(), state.statusMessage)
        assertFalse(state.isBusy)
    }

    @Test
    fun refreshStopsRunningConnectionWhenSelectedLocationWasRemoved() = runTest {
        for (selectedWasActive in listOf(true, false)) {
        val subscription = SubscriptionSource(
            id = "sub",
            url = "https://example.com/subscription.txt",
            customName = "Example",
            cachedLocations = listOf("old-location"),
        )
        var state = MainUiState(
            profileUrl = subscription.url,
            activeSubscriptionId = subscription.id,
            subscriptions = listOf(subscription),
            profileSourceMode = ProfileSourceMode.SUBSCRIPTION,
            appMode = AppMode.VPN,
            isVpnRunning = true,
            selectedProfileName = "Old",
            selectedProfileServer = "192.0.2.1",
            selectedProfileRawLink = "old-location",
            selectedProfileSourceUrl = subscription.url,
        )
        var locations = listOf(
            DesktopLocationRecord(
                index = 0,
                sourceUrl = subscription.url,
                rawLink = "old-location",
                name = "Old",
                server = "192.0.2.1",
                details = "SOCKS",
                benchmarkDetail = "Imported",
                isValid = true,
                isSelected = true,
            ),
        )
        var stopMessage = ""
        val service = service(
            isActiveLocation = { selectedWasActive && it.rawLink == "old-location" },
            stateProvider = { state },
            locationsProvider = { locations },
            fetcher = RefreshSubscriptionFetcher(
                mapOf(subscription.url to "socks://user:pass@127.0.0.1:1080#New"),
            ),
            stopConnection = { message ->
                stopMessage = message.orEmpty()
                state = state.copy(isVpnRunning = false)
                Result.success(Unit)
            },
            commitState = { nextState, nextLocations ->
                state = nextState
                locations = nextLocations
            },
            updateState = { transform -> state = transform(state) },
        )

        service.refresh(
            subscriptionsToRefresh = listOf(subscription),
            statusPrefix = "Refreshing",
        )

        assertEquals(if (selectedWasActive) SubscriptionStatusMessages.subscriptionRefreshRemovedSelectedStopped(AppMode.VPN) else "", stopMessage)
        assertEquals(!selectedWasActive, state.isVpnRunning)
        assertEquals("", state.selectedProfileRawLink)
        assertEquals(1, locations.size)
        }
    }

    private fun service(
        stateProvider: () -> MainUiState,
        locationsProvider: () -> List<DesktopLocationRecord>,
        fetcher: SubscriptionContentFetcher = RefreshSubscriptionFetcher(emptyMap()),
        isRuntimeRunning: () -> Boolean = { false },
        stopConnection: suspend (String?) -> Result<Unit> = { Result.success(Unit) },
        findBestAfterRefresh: suspend () -> Result<Unit> = { Result.success(Unit) },
        commitState: (MainUiState, List<DesktopLocationRecord>) -> Unit = { _, _ -> },
        updateState: ((MainUiState) -> MainUiState) -> Unit,
        isActiveLocation: (DesktopLocationRecord) -> Boolean = { it.matchesSelectedLocation(stateProvider()) },
    ): DesktopSubscriptionRefreshService {
        return DesktopSubscriptionRefreshService(
            stateProvider = stateProvider,
            locationsProvider = locationsProvider,
            subscriptionService = DesktopSubscriptionService(
                subscriptionContentFetcher = fetcher,
                clockMillis = { 1_000L },
                hwidGenerator = { "0123456789abcdef0123456789abcdef" },
            ),
            isRuntimeRunning = isRuntimeRunning,
            stopConnection = stopConnection,
            findBestAfterRefresh = { findBestAfterRefresh() },
            commitState = { state, locations -> commitState(state, locations); Result.success(Unit) },
            updateState = updateState,
            isActiveLocation = isActiveLocation,
        )
    }
}

private class RefreshSubscriptionFetcher(
    private val payloadsByUrl: Map<String, String>,
) : SubscriptionContentFetcher {
    override suspend fun fetch(url: String, subscriptionHwid: String): FetchedSubscriptionContent {
        return FetchedSubscriptionContent(
            body = payloadsByUrl[url] ?: error("Unexpected subscription fetch: $url"),
            contentType = "text/plain",
        )
    }
}
