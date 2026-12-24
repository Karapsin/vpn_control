package com.kardinal.vpncontrol

import com.kardinal.vpncontrol.control.ControlCommitted
import com.kardinal.vpncontrol.model.ControlCode
import com.kardinal.vpncontrol.model.ControlCommand
import com.kardinal.vpncontrol.model.ControlOperationId
import com.kardinal.vpncontrol.model.ControlRequest
import com.kardinal.vpncontrol.model.ControlResult
import java.util.UUID
import kotlinx.coroutines.CancellationException

/** Pin the displayed configuration without retaining a previous large DataStore snapshot. */
internal data class AndroidGuiRevision(val owner: String, val revision: Long) {
    constructor(committed: ControlCommitted<*>) : this(committed.controllerId, committed.revision)
}

/**
 * One frontend opening. Keep the identity of an uncertain submission, never an imported
 * key or document. Only the owner's operation ledger can determine its durable result.
 */
internal class AndroidGuiMutation(
    val guard: AndroidGuiRevision,
    private val execute: suspend (ControlRequest) -> ControlResult,
) {
    private class Attempt(val operation: ControlOperationId, val fingerprint: String) {
        val id = UUID.randomUUID().toString()
        var unresolved = true
    }

    private var attempt: Attempt? = null
    private var waiting = false
    val unresolved: Boolean get() = attempt?.unresolved == true

    suspend fun submit(command: ControlCommand): ControlResult {
        val previous = attempt
        if (waiting) return failure(ControlCode.BUSY)
        val fingerprint = androidControlRequestFingerprint(command.arguments, guard.revision, interactive = false, scheduled = false)
        val matches = previous != null && previous.operation == command.operation && previous.fingerprint == fingerprint
        if (!matches && previous?.unresolved == true) return unknown(previous)
        val current = if (matches) requireNotNull(previous) else Attempt(command.operation, fingerprint).also { attempt = it }
        val request = ControlRequest(current.id, command, controllerId = guard.owner, ifRevision = guard.revision)
        val recovering = previous?.unresolved == true
        current.unresolved = true
        waiting = true
        return try {
            val result = execute(request).correlatedGuiReply(request, recovering)
            current.unresolved = result.isUnresolvedGuiReply()
            if (!current.unresolved && result.code == ControlCode.PERSISTENCE_FAILED) {
                // A completed failure is immutable in the ledger. A user retry needs a
                // new ID but must still satisfy the same epoch and revision guard.
                attempt = null
            }
            result
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            unknown(current)
        } finally {
            waiting = false
        }
    }

    private fun failure(code: ControlCode) =
        ControlResult(guard.owner, UUID.randomUUID().toString(), code, guard.revision)

    private fun unknown(current: Attempt) = ControlResult(guard.owner, current.id, ControlCode.OUTCOME_UNKNOWN,
        guard.revision, final = false, warnings = listOf("CONFIGURATION_OUTCOME_UNKNOWN"))
}

internal fun ControlResult.isUnresolvedGuiReply() = !final || code == ControlCode.OUTCOME_UNKNOWN ||
    code == ControlCode.TIMEOUT || "CONFIGURATION_OUTCOME_UNKNOWN" in warnings ||
    "RUNTIME_OUTCOME_UNKNOWN" in warnings || "PREVIOUS_REQUEST_OUTCOME_UNKNOWN" in warnings

internal fun ControlResult.correlatedGuiReply(request: ControlRequest, recovering: Boolean): ControlResult {
    // A new owner rejects a stale opening before admission. It cannot settle a
    // previously uncertain operation from the original owner.
    val staleOpening = !recovering && controllerId != null && operationId == null &&
        code == ControlCode.CONFLICT && !isUnresolvedGuiReply()
    if (requestId == request.requestId && (controllerId == request.controllerId || staleOpening) &&
        !(ok && isUnresolvedGuiReply())) return this
    return ControlResult(request.controllerId, request.requestId, ControlCode.OUTCOME_UNKNOWN,
        request.ifRevision ?: 0L, final = false, warnings = listOf("CONFIGURATION_OUTCOME_UNKNOWN"))
}
