package com.kardinal.vpncontrol.desktop

import com.kardinal.vpncontrol.control.ControlDocumentCodec
import com.kardinal.vpncontrol.model.ControlCode
import com.kardinal.vpncontrol.model.ControlRequest
import com.kardinal.vpncontrol.model.ControlResult
import java.util.UUID

internal fun desktopGuiSourceAction(openingId: String, owner: String?, revision: Long,
    command: com.kardinal.vpncontrol.model.ControlCommand): com.kardinal.vpncontrol.model.ControlRequest {
    require(command.operation in setOf(com.kardinal.vpncontrol.model.ControlOperationId.SOURCE_SET,
        com.kardinal.vpncontrol.model.ControlOperationId.SUBSCRIPTIONS_DELETE))
    return frontendSettingsRequest(openingId, owner, revision, command.arguments,
        command.operation.wireName + ":" + ControlDocumentCodec.encodeValues(command.arguments)).copy(command = command)
}

internal fun desktopGuiLocationAction(openingId: String, owner: String?, revision: Long,
    id: String, operation: com.kardinal.vpncontrol.model.ControlOperationId): com.kardinal.vpncontrol.model.ControlRequest {
    require(operation in setOf(com.kardinal.vpncontrol.model.ControlOperationId.LOCATIONS_SELECT,
        com.kardinal.vpncontrol.model.ControlOperationId.LOCATIONS_DELETE))
    val args = mapOf("id" to com.kardinal.vpncontrol.model.ControlValue.Text(id))
    return frontendSettingsRequest(openingId, owner, revision, args, operation.wireName + ":" + id)
        .copy(command = com.kardinal.vpncontrol.model.ControlCommand(operation, args))
}

/** Benchmark the rendered opaque row under the same owner/revision guard as selection and deletion. */
internal fun desktopGuiBenchmarkAction(openingId: String, owner: String?, revision: Long,
    id: String): com.kardinal.vpncontrol.model.ControlRequest {
    val args = mapOf("id" to com.kardinal.vpncontrol.model.ControlValue.Text(id))
    return frontendSettingsRequest(openingId, owner, revision, args,
        com.kardinal.vpncontrol.model.ControlOperationId.LOCATIONS_BENCHMARK.wireName + ":" + id)
        .copy(command = com.kardinal.vpncontrol.model.ControlCommand(
            com.kardinal.vpncontrol.model.ControlOperationId.LOCATIONS_BENCHMARK, args))
}

/** A measurement does not change the configuration revision. Keep a request only until the
 * owner confirms its outcome, so a later intentional recheck actually runs another probe. */
internal class DesktopGuiBenchmarkActions(private val owner: String, private val revision: Long) {
    private val retained = mutableMapOf<String, ControlRequest>()
    private val inFlight = mutableSetOf<String>()

    suspend fun recheck(id: String, submit: suspend (ControlRequest) -> ControlResult): ControlCode? {
        val request = synchronized(this) {
            if (!inFlight.add(id)) return null
            retained.getOrPut(id) { desktopGuiBenchmarkAction(UUID.randomUUID().toString(), owner, revision, id) }
        }
        try {
            val result = submit(request)
            if (result.requestId != request.requestId || result.controllerId != owner && result.ok)
                return ControlCode.OUTCOME_UNKNOWN
            if (result.controllerId == owner && result.final && result.code !in setOf(
                    ControlCode.TIMEOUT, ControlCode.OUTCOME_UNKNOWN, ControlCode.UNAVAILABLE, ControlCode.INCOMPATIBLE_PROTOCOL)) {
                synchronized(this) { retained.remove(id) }
            }
            return result.code.takeUnless { result.ok }
        } finally {
            synchronized(this) { inFlight.remove(id) }
        }
    }
}

/** Frontend feedback retains a stable code only, never controller response text or private inputs. */
internal fun desktopGuiCommandFailure(response: DesktopCliResponse): ControlCode? {
    if (response.success) return null
    val encoded = runCatching { ControlDocumentCodec.decodeResult(response.message) }.getOrNull()
    val code = encoded?.code ?: ControlCode.entries.firstOrNull { it.wireName == response.message }
    return code?.takeUnless { it.exitCode == 0 } ?: ControlCode.RUNTIME_FAILED
}

internal suspend fun executeDesktopGuiCommand(
    command: DesktopCliCommand,
    execute: suspend (DesktopCliCommand) -> DesktopCliResponse,
    onFailure: (ControlCode) -> Unit,
): DesktopCliResponse {
    val response = execute(command)
    desktopGuiCommandFailure(response)?.let(onFailure)
    return response
}

/** Capture the rendered configuration, never reinterpret a GUI row as a terminal name/index. */
internal fun desktopGuiBenchmarkCommand(
    index: Int,
    visible: List<DesktopLocationRecord>,
    configurationId: (DesktopLocationRecord) -> String?,
): DesktopCliCommand.LocationBenchmark? = visible.singleOrNull { it.index == index }?.let(configurationId)?.let {
    DesktopCliCommand.LocationBenchmark(target = "", configurationId = it)
}

internal fun resolveDesktopConfigurationReference(
    id: String,
    visible: List<DesktopLocationRecord>,
    configurationId: (DesktopLocationRecord) -> String?,
): Result<DesktopLocationRecord> = visible.singleOrNull { configurationId(it) == id }?.let(Result.Companion::success)
    ?: Result.failure(IllegalStateException("CONFLICT"))
