package com.kardinal.vpncontrol.desktop

import com.kardinal.vpncontrol.model.SubscriptionStatusMessages
import com.kardinal.vpncontrol.model.ConnectionStatusMessages
import com.kardinal.vpncontrol.AutoRefreshLogic
import com.kardinal.vpncontrol.MainCommandLogic
import com.kardinal.vpncontrol.MainUiState
import com.kardinal.vpncontrol.control.ControlRuntimeConfiguration
import com.kardinal.vpncontrol.SubscriptionRefreshResultLogic
import com.kardinal.vpncontrol.model.SubscriptionSource
import com.kardinal.vpncontrol.model.SubscriptionRefreshFailureException
import com.kardinal.vpncontrol.model.SubscriptionRefreshFailureReason

internal data class DesktopAutoRefreshResult(
    val refreshed: DesktopSubscriptionRefreshPayload,
    val postRefreshFailure: DesktopCliResponse? = null,
)

internal class DesktopSubscriptionRefreshService(
    private val stateProvider: () -> MainUiState,
    private val locationsProvider: () -> List<DesktopLocationRecord>,
    private val subscriptionService: DesktopSubscriptionService,
    private val isRuntimeRunning: () -> Boolean,
    private val stopConnection: suspend (String?) -> Result<Unit>,
    private val findBestAfterRefresh: suspend (ControlRuntimeConfiguration) -> Result<Unit>,
    private val commitState: (nextState: MainUiState, nextLocations: List<DesktopLocationRecord>) -> Result<Unit>,
    private val updateState: ((MainUiState) -> MainUiState) -> Unit,
    private val isActiveLocation: (DesktopLocationRecord) -> Boolean = { it.matchesSelectedLocation(stateProvider()) },
    private val captureRestore: () -> (suspend () -> Result<Unit>) = {
        { Result.failure(IllegalStateException("ROLLBACK_FAILED")) }
    },
) {
    suspend fun refreshAll(): Result<DesktopSubscriptionRefreshPayload> {
        val subscriptions = stateProvider().subscriptions.filter { it.url.isNotBlank() }
        return refreshDetailed(
            subscriptionsToRefresh = subscriptions,
            statusPrefix = SubscriptionRefreshResultLogic.refreshStartMessage(subscriptions.size),
        )
    }

    suspend fun refreshActive(): Result<DesktopSubscriptionRefreshPayload> {
        val refreshTargets = MainCommandLogic.currentSubscriptionSearchTargets(stateProvider())
        if (refreshTargets.isEmpty()) {
            updateState { it.withStatus(SubscriptionRefreshResultLogic.NO_REMOTE_SOURCE_MESSAGE) }
            return Result.failure(IllegalStateException("NOT_FOUND"))
        }
        return refreshDetailed(
            subscriptionsToRefresh = refreshTargets,
            statusPrefix = SubscriptionRefreshResultLogic.refreshStartMessage(refreshTargets.size),
        )
    }

    suspend fun refreshSubscription(subscriptionId: String): Result<DesktopSubscriptionRefreshPayload> {
        val target = stateProvider().subscriptions.firstOrNull { subscription ->
            subscription.id == subscriptionId.trim() && subscription.url.isNotBlank()
        }
        if (target == null) {
            updateState { it.withStatus(SubscriptionStatusMessages.noSubscriptionsToRefresh()) }
            return Result.failure(IllegalStateException("NOT_FOUND"))
        }
        return refreshDetailed(
            subscriptionsToRefresh = listOf(target),
            statusPrefix = SubscriptionRefreshResultLogic.refreshStartMessage(targetCount = 1),
        )
    }

    /** Captures an eligible auto-refresh plan before owner operation admission. */
    fun prepareAutoRefreshCycle(): (suspend () -> Result<DesktopAutoRefreshResult>)? {
        val plan = AutoRefreshLogic.plan(
            state = stateProvider(),
            isRuntimeRunning = isRuntimeRunning(),
        ) ?: return null
        return suspend {
            // Evaluate pending inputs against the original selection. Rebuilding the
            // catalog can itself change or clear the selection's stored reference.
            val beforeRefresh = ControlRuntimeConfiguration.committed(stateProvider())
            refreshDetailed(
                subscriptionsToRefresh = plan.subscriptionsToRefresh,
                statusPrefix = plan.statusPrefix,
                stopVpnIfSelectedRemoved = plan.stopVpnIfSelectedRemoved,
                scheduled = true,
            ).fold(
                onSuccess = { refreshed ->
                    if (plan.shouldFindBestAfterRefresh) runCatching { findBestAfterRefresh(beforeRefresh) }.getOrElse {
                        Result.failure(it)
                    }.fold(
                        onSuccess = { Result.success(DesktopAutoRefreshResult(refreshed)) },
                        onFailure = { failure -> Result.success(DesktopAutoRefreshResult(refreshed,
                            failure.toConnectionFailureResponse())) },
                    ) else Result.success(DesktopAutoRefreshResult(refreshed))
                },
                onFailure = { Result.failure(it) },
            )
        }
    }

    fun hasAutoRefreshCycle(): Boolean = AutoRefreshLogic.plan(
        state = stateProvider(),
        isRuntimeRunning = isRuntimeRunning(),
    ) != null

    suspend fun refresh(
        subscriptionsToRefresh: List<SubscriptionSource>,
        statusPrefix: String,
        stopVpnIfSelectedRemoved: Boolean = true,
    ): Result<Int> {
        return refreshDetailed(subscriptionsToRefresh, statusPrefix, stopVpnIfSelectedRemoved).map { it.refreshedCount }
    }

    private suspend fun refreshDetailed(
        subscriptionsToRefresh: List<SubscriptionSource>,
        statusPrefix: String,
        stopVpnIfSelectedRemoved: Boolean = true,
        scheduled: Boolean = false,
    ): Result<DesktopSubscriptionRefreshPayload> {
        if (subscriptionsToRefresh.isEmpty()) {
            updateState { it.withStatus(SubscriptionRefreshResultLogic.NO_REMOTE_SOURCE_MESSAGE) }
            return Result.failure(IllegalStateException(SubscriptionStatusMessages.noSubscriptionsToRefresh()))
        }

        updateState { it.copy(isBusy = true, isRefreshing = true).withStatus(statusPrefix) }

        val refreshResult = try { subscriptionService.refreshSubscriptions(
            state = stateProvider(),
            locations = locationsProvider(),
            subscriptionsToRefresh = subscriptionsToRefresh,
            concurrency = stateProvider().validationSettings.normalized().subscriptionRefreshConcurrency,
            onProgress = { message ->
                updateState { it.withStatus(message) }
            },
        ) } catch (cancelled: kotlinx.coroutines.CancellationException) {
            updateState { it.copy(isBusy = false, isRefreshing = false) }
            throw cancelled
        } catch (failure: Exception) {
            if (failure.message in setOf("OUTCOME_UNKNOWN", "CONFLICT")) Result.failure(failure)
            else Result.failure(SubscriptionRefreshFailureException(SubscriptionRefreshFailureReason.PREPARATION, failure))
        }
        if (refreshResult.isFailure) {
            updateState { it.copy(isBusy = false, isRefreshing = false) }
            return Result.failure(
                refreshResult.exceptionOrNull()
                    ?: IllegalStateException(SubscriptionStatusMessages.failedToRefreshSubscriptions()),
            )
        }
        val refreshed = refreshResult.getOrThrow()

        // Once runtime effects begin, finish persistence or rollback even if the client cancels.
        return kotlinx.coroutines.withContext(kotlinx.coroutines.NonCancellable) {
            finishRefresh(refreshed, stopVpnIfSelectedRemoved, scheduled)
        }
    }

    private suspend fun finishRefresh(
        refreshed: DesktopSubscriptionRefreshPayload,
        stopVpnIfSelectedRemoved: Boolean,
        scheduled: Boolean,
    ): Result<DesktopSubscriptionRefreshPayload> {
        val state = stateProvider()
        val previous = locationsProvider()
        val selected = refreshed.locations.selectedFor(state, refreshedFrom = previous)
        val removedSelected = state.selectedProfileRawLink.isNotBlank() && selected == null
        val removedActive = previous.any(isActiveLocation) && refreshed.locations.none(isActiveLocation)
        var restore: (suspend () -> Result<Unit>)? = null
        try {
            // A timer replaces cached entries. The running configuration is independently
            // owned and may still be carrying traffic for A while B is selected for later.
            if (!scheduled && removedActive && state.isVpnRunning && stopVpnIfSelectedRemoved) {
                restore = captureRestore()
                retainDesktopRuntimeInputs(restore as? AutoCloseable)
                val stopResult = runCatching {
                    stopConnection(SubscriptionStatusMessages.subscriptionRefreshRemovedSelectedStopped(state.appMode)).getOrThrow()
                }
                if (stopResult.isFailure) {
                    if (stopResult.exceptionOrNull()?.message == "OUTCOME_UNKNOWN") {
                        desktopControlReportPendingOutcome()
                        return Result.failure(stopResult.exceptionOrNull()!!)
                    }
                    val rollback = kotlinx.coroutines.withContext(kotlinx.coroutines.NonCancellable) { restore() }
                    if (rollback.exceptionOrNull()?.message == "OUTCOME_UNKNOWN") {
                        desktopControlReportPendingOutcome()
                        return Result.failure(rollback.exceptionOrNull()!!)
                    }
                    updateState { it.copy(isBusy = false, isRefreshing = false) }
                    if (rollback.isFailure) return Result.failure(IllegalStateException("ROLLBACK_FAILED"))
                    return Result.failure(stopResult.exceptionOrNull() ?: IllegalStateException(ConnectionStatusMessages.connectionStopFailed(state.appMode)))
                }
            }

            val latestState = stateProvider()
            val remapped = when {
                latestState.selectedProfileRawLink != state.selectedProfileRawLink ||
                    latestState.selectedProfileSourceUrl != state.selectedProfileSourceUrl -> latestState
                selected == null -> latestState.clearSelectedLocationIf(removedSelected && stopVpnIfSelectedRemoved)
                else -> latestState.copy(selectedProfileRawLink = selected.rawLink)
            }
            val committed = try {
                commitState(
                    remapped.copy(
                        isBusy = false,
                        isRefreshing = false,
                        subscriptionHwid = refreshed.subscriptionHwid,
                        subscriptions = refreshed.subscriptions,
                    ).withStatus(refreshed.statusMessage),
                    refreshed.locations,
                )
            } catch (cancelled: kotlinx.coroutines.CancellationException) {
                throw cancelled
            } catch (failure: Exception) {
                Result.failure(failure)
            }
            if (committed.isFailure) {
                if (committed.exceptionOrNull()?.message == "OUTCOME_UNKNOWN") {
                    desktopControlReportPendingOutcome()
                    return Result.failure(committed.exceptionOrNull()!!)
                }
                val rollback = restore?.let { action ->
                    kotlinx.coroutines.withContext(kotlinx.coroutines.NonCancellable) { action() }
                }
                if (rollback?.exceptionOrNull()?.message == "OUTCOME_UNKNOWN") {
                    desktopControlReportPendingOutcome()
                    return Result.failure(rollback.exceptionOrNull()!!)
                }
                updateState { it.copy(isBusy = false, isRefreshing = false) }
                if (rollback?.isFailure == true) return Result.failure(IllegalStateException("ROLLBACK_FAILED"))
            }
            return if (committed.isSuccess) {
                Result.success(refreshed)
            } else {
                val failure = committed.exceptionOrNull()!!
                if (failure.message == "CONFLICT") Result.failure(failure)
                else Result.failure(SubscriptionRefreshFailureException(SubscriptionRefreshFailureReason.PERSISTENCE, failure))
            }
        } finally {
            releaseDesktopRuntimeRestore(restore)
        }
    }
}
