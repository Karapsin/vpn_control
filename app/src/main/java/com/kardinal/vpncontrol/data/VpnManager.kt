package com.kardinal.vpncontrol.data

import com.kardinal.vpncontrol.model.ConnectionStatusMessages
import android.content.Context
import android.content.Intent
import com.kardinal.vpncontrol.model.ProfileSelection
import com.kardinal.vpncontrol.vpn.AndroidVpnService
import java.io.IOException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout

class VpnManager(
    private val context: Context,
    private val storage: ProfileStorage,
) {
    suspend fun start(
        selection: ProfileSelection,
        rememberProfile: Boolean = true,
    ): Result<Unit> = startAndAwait(selection, rememberProfile, 15_000L, null)

    internal suspend fun startForControl(selection: ProfileSelection,
        expected: com.kardinal.vpncontrol.AndroidRuntimeObservation?, eligible: () -> Boolean): Result<Unit> =
        startAndAwait(selection, true, 300_000L, eligible, expected)

    internal suspend fun startRetained(selection: ProfileSelection, session: com.kardinal.vpncontrol.AndroidRetainedRuntimeSession,
        expected: com.kardinal.vpncontrol.AndroidRuntimeObservation): Result<Unit> =
        startAndAwait(selection, true, 300_000L, null, expected, session)

    internal suspend fun restoreRetained(point: com.kardinal.vpncontrol.AndroidRuntimeRestorePoint,
        expected: com.kardinal.vpncontrol.AndroidRuntimeObservation, session: com.kardinal.vpncontrol.AndroidRetainedRuntimeSession): Result<Unit> = runCatching {
        val profile = LocationConfigs.decodeStoredLocation(point.configuration.locationReference)
        val selection = ProfileSelection(profile, com.kardinal.vpncontrol.model.ProfileBenchmark(profile, "", "", null, null, 0.0, ""),
            point.runtimeJson, point.configuration.sourceReference)
        com.kardinal.vpncontrol.AndroidApplicationOwner.get(context).preparedConnections.remember(selection, point.configuration, point.retainRuleSetLease())
        startAndAwait(selection, true, 300_000L, null, expected, session).getOrThrow()
    }

    internal suspend fun restoreUnchangedRuntimeArtifacts(point: com.kardinal.vpncontrol.AndroidRuntimeRestorePoint): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            val actual = com.kardinal.vpncontrol.AndroidApplicationOwner.get(context).runtimeObserver.captureRuntime()
            actual.use {
            check(actual != null && actual.observation == point.observation && actual.runtimeJson == point.runtimeJson &&
                actual.configuration == point.configuration) { "RUNTIME_COMMAND_STALE" }
            storage.runtimeConfigFile().writeText(point.runtimeJson)
            storage.lastProfileFile().writeText(LocationConfigs.decodeStoredLocation(point.configuration.locationReference).rawLink)
            }
        }
    }

    internal suspend fun stopRetained(expected: com.kardinal.vpncontrol.AndroidRuntimeObservation,
        session: com.kardinal.vpncontrol.AndroidRetainedRuntimeSession): Result<Unit> = stopAndAwait(300_000L, expected, session)

    internal suspend fun restoreForControl(point: com.kardinal.vpncontrol.AndroidRuntimeRestorePoint,
        stopped: com.kardinal.vpncontrol.AndroidRuntimeObservation, eligible: () -> Boolean): Result<Unit> = runCatching {
        val owner = com.kardinal.vpncontrol.AndroidApplicationOwner.get(context)
        check(owner.runtimeObserver.state.value == stopped && stopped.knowledge == com.kardinal.vpncontrol.AndroidRuntimeKnowledge.STOPPED) { "RUNTIME_COMMAND_STALE" }
        val profile = LocationConfigs.decodeStoredLocation(point.configuration.locationReference)
        val selection = ProfileSelection(profile, com.kardinal.vpncontrol.model.ProfileBenchmark(profile, "", "", null, null, 0.0, ""),
            point.runtimeJson, point.configuration.sourceReference)
        owner.preparedConnections.remember(selection, point.configuration, point.retainRuleSetLease())
        startAndAwait(selection, false, 300_000L, eligible, stopped).getOrThrow()
    }

    private suspend fun startAndAwait(selection: ProfileSelection, rememberProfile: Boolean, timeoutMillis: Long,
        eligible: (() -> Boolean)?, expectedObservation: com.kardinal.vpncontrol.AndroidRuntimeObservation? = null,
        retained: com.kardinal.vpncontrol.AndroidRetainedRuntimeSession? = null): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            if (eligible != null) withContext(Dispatchers.Main.immediate) { check(eligible()) { "INTERACTION_REQUIRED" } }
            val initialState = storage.snapshot()
            val appMode = initialState.appMode
            storage.runtimeConfigFile().apply {
                parentFile?.mkdirs()
                writeText(selection.runtimeConfigJson)
            }
            if (rememberProfile) {
                if (selection.profile.rawLink.isNotBlank()) {
                    storage.lastProfileFile().writeText(selection.profile.rawLink)
                } else {
                    storage.lastProfileFile().delete()
                }
            }
            val prepared = com.kardinal.vpncontrol.AndroidApplicationOwner.get(context).preparedConnections
            val preparedId = prepared.dispatch(selection)
            val commands = com.kardinal.vpncontrol.AndroidApplicationOwner.get(context).runtimeCommands
            val ticket = commands.register(com.kardinal.vpncontrol.AndroidRuntimeAction.START,
                selection.runtimeConfigJson, expectedObservation, timeoutMillis)
            val intent = Intent(context, AndroidVpnService::class.java).apply {
                action = AndroidVpnService.ACTION_START
                putExtra(AndroidVpnService.EXTRA_PREPARED_CONNECTION_ID, preparedId)
                putExtra(AndroidVpnService.EXTRA_COMMAND_ID, ticket.id)
            }
            try {
                if (retained != null) retained.dispatch(com.kardinal.vpncontrol.AndroidRuntimeAction.START, ticket.id, preparedId)
                else withContext(Dispatchers.Main.immediate) {
                    check(eligible == null || eligible()) { "INTERACTION_REQUIRED" }
                    context.startForegroundService(intent)
                }
            } catch (error: Throwable) {
                prepared.discard(preparedId)
                commands.discard(ticket)
                throw VpnCommandException(
                    message = error.message ?: ConnectionStatusMessages.connectionStartFailed(appMode),
                    cause = error,
                    commandDispatched = false,
                )
            }
            try {
                commands.await(ticket, timeoutMillis).getOrThrow()
            } catch (error: Throwable) {
                prepared.discard(preparedId)
                throw VpnCommandException(
                    message = error.message ?: ConnectionStatusMessages.connectionStartFailed(appMode),
                    cause = error,
                    commandDispatched = true,
                )
            }
        }
    }

    suspend fun stop(): Result<Unit> = stopAndAwait(STOP_TIMEOUT_MILLIS)

    // Provider wait cancellation never cancels this owner operation. Keep admission
    // while waiting for actual cleanup, up to the bounded native receipt retention.
    internal suspend fun stopPinnedForControl(expected: com.kardinal.vpncontrol.AndroidRuntimeObservation): Result<Unit> = stopAndAwait(300_000L, expected)

    private suspend fun stopAndAwait(timeoutMillis: Long, expected: com.kardinal.vpncontrol.AndroidRuntimeObservation? = null,
        retained: com.kardinal.vpncontrol.AndroidRetainedRuntimeSession? = null): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            val initialState = storage.snapshot()
            val commands = com.kardinal.vpncontrol.AndroidApplicationOwner.get(context).runtimeCommands
            val ticket = commands.register(com.kardinal.vpncontrol.AndroidRuntimeAction.STOP,
                expectedObservation = expected, timeoutMillis = timeoutMillis)
            val intent = Intent(context, AndroidVpnService::class.java).apply {
                action = AndroidVpnService.ACTION_STOP
                putExtra(AndroidVpnService.EXTRA_COMMAND_ID, ticket.id)
            }
            try {
                if (retained != null) retained.dispatch(com.kardinal.vpncontrol.AndroidRuntimeAction.STOP, ticket.id)
                else context.startService(intent)
            } catch (error: Throwable) {
                commands.discard(ticket)
                throw VpnCommandException(
                    message = error.message ?: ConnectionStatusMessages.connectionStopFailed(initialState.appMode),
                    cause = error,
                    commandDispatched = false,
                )
            }
            try {
                commands.await(ticket, timeoutMillis).getOrThrow()
            } catch (error: Throwable) {
                throw VpnCommandException(
                    message = error.message ?: ConnectionStatusMessages.connectionStopFailed(initialState.appMode),
                    cause = error,
                    commandDispatched = true,
                )
            }
        }
    }

    private companion object {
        const val STOP_TIMEOUT_MILLIS = 10_000L
    }
}

internal object VpnStartWaiter {
    suspend fun waitForStart(
        snapshot: suspend () -> com.kardinal.vpncontrol.model.PersistedState,
        initialStatus: String,
        initialRuntimeStartSequence: Long,
        timeoutMillis: Long = 15_000L,
        pollIntervalMillis: Long = 100L,
        delayFn: suspend (Long) -> Unit = { delay(it) },
    ) {
        withTimeout(timeoutMillis) {
            while (true) {
                val state = snapshot()
                if (state.runtimeStartSequence > initialRuntimeStartSequence) {
                    return@withTimeout
                }
                if (!state.isVpnRunning &&
                    state.statusMessage.isNotBlank() &&
                    state.statusMessage != initialStatus
                ) {
                    error(state.statusMessage)
                }
                delayFn(pollIntervalMillis)
            }
        }
    }
}

class VpnCommandException(
    message: String,
    cause: Throwable? = null,
    val commandDispatched: Boolean,
) : IOException(message, cause) {
    /** Waiting ending is not evidence that the native operation failed. */
    val outcomeUnknown: Boolean = commandDispatched &&
        (cause is kotlinx.coroutines.CancellationException ||
            cause is com.kardinal.vpncontrol.AndroidRuntimeOutcomeUnknownException ||
            cause?.message == "RUNTIME_OUTCOME_UNKNOWN")
}
