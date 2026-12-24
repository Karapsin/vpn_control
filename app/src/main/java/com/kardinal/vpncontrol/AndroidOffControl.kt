package com.kardinal.vpncontrol

import com.kardinal.vpncontrol.control.ControlCommitted
import com.kardinal.vpncontrol.model.*

/** Runs only inside the owner's shared mutation lease. Never starts a service for an off no-op. */
internal class AndroidOffControl(
    private val controllerId: String,
    private val snapshot: suspend () -> ControlCommitted<PersistedState>,
    private val observation: () -> AndroidRuntimeObservation,
    private val stopOrClearIntent: suspend (AndroidRuntimeObservation) -> Result<Unit>,
    private val pendingRestart: (PersistedState) -> Boolean?,
) {
    fun available(): Boolean = observation().knowledge != AndroidRuntimeKnowledge.UNKNOWN

    suspend fun execute(request: ControlRequest, operationId: String,
        expectedActivation: AndroidRuntimeObservation? = null): ControlResult {
        val committed = try { snapshot() } catch (_: Exception) {
            return ControlResult(controllerId, request.requestId, ControlCode.PERSISTENCE_FAILED, 0,
                operationId = operationId, warnings = listOf("CONFIGURATION_REVISION_UNAVAILABLE", "PENDING_RESTART_STATE_UNAVAILABLE"))
        }
        fun result(code: ControlCode, warnings: List<String> = emptyList(),
            current: ControlCommitted<PersistedState> = committed): ControlResult {
            val pending = pendingRestart(current.value)
            return ControlResult(controllerId, request.requestId, code, current.revision,
                operationId = operationId, restartRequired = pending ?: false,
                warnings = warnings + if (pending == null) listOf("PENDING_RESTART_STATE_UNAVAILABLE") else emptyList())
        }
        if (request.controllerId != controllerId || committed.controllerId != controllerId ||
            request.ifRevision != null && request.ifRevision != committed.revision) return result(ControlCode.CONFLICT)
        val observed = observation()
        if (expectedActivation != null && observed != expectedActivation) return result(ControlCode.CONFLICT)
        when (observed.knowledge) {
            AndroidRuntimeKnowledge.STOPPED -> {
                // A cold application owner has no native handle. The prior
                // process's durable reconnect intent may still be armed.
                if (!committed.value.isVpnRunning) return result(ControlCode.OK)
                val after = try {
                    stopOrClearIntent(observed).getOrThrow()
                    snapshot()
                } catch (_: Exception) { return result(ControlCode.PERSISTENCE_FAILED) }
                if (after.controllerId != controllerId || after.value.isVpnRunning)
                    return result(ControlCode.PERSISTENCE_FAILED)
                if (observation().knowledge != AndroidRuntimeKnowledge.STOPPED)
                    return result(ControlCode.RUNTIME_FAILED, listOf("RUNTIME_OUTCOME_UNKNOWN"), after)
                return result(ControlCode.OK, current = after)
            }
            AndroidRuntimeKnowledge.UNKNOWN -> return result(ControlCode.RUNTIME_FAILED, listOf("RUNTIME_NOT_CHANGED", "RUNTIME_OUTCOME_UNKNOWN"))
            AndroidRuntimeKnowledge.RUNNING -> Unit
        }
        val stopped = runCatching { stopOrClearIntent(observed).getOrThrow() }
        if (stopped.isFailure) {
            val error = stopped.exceptionOrNull()
            val unknown = (error as? com.kardinal.vpncontrol.data.VpnCommandException)?.outcomeUnknown == true ||
                error is kotlinx.coroutines.CancellationException ||
                observation().knowledge == AndroidRuntimeKnowledge.UNKNOWN
            return result(ControlCode.RUNTIME_FAILED, if (unknown) listOf("RUNTIME_OUTCOME_UNKNOWN") else emptyList())
        }
        return if (observation().knowledge == AndroidRuntimeKnowledge.STOPPED) result(ControlCode.OK)
        else result(ControlCode.RUNTIME_FAILED, listOf("RUNTIME_OUTCOME_UNKNOWN"))
    }
}
