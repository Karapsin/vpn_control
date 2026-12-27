package com.kardinal.vpncontrol.desktop

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import com.kardinal.vpncontrol.DirectDomainDrafts
import com.kardinal.vpncontrol.control.ControlDocumentCodec
import com.kardinal.vpncontrol.model.*
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive

internal data class DesktopFrontendRoutingDraft(val owner: String?, val revision: Long, val domains: String,
    val openingId: String = java.util.UUID.randomUUID().toString(), val failure: ControlCode? = null,
    val committedDomains: String = domains, val blockQuic: Boolean = false) {
    val pendingSave: Boolean get() = failure == null && domains != committedDomains

    fun edit(displayed: DesktopFrontendRoutingDraft, replacement: String): DesktopFrontendRoutingDraft {
        if (failure != null || openingId != displayed.openingId || owner != displayed.owner) return this
        if (domains == displayed.domains) return copy(domains = replacement)

        // Multiple chip events can use one rendered list. Apply only this event's delta within this opening.
        val before = RoutingRules.parseDirectDomainSuffixes(displayed.domains).toSet()
        val after = RoutingRules.parseDirectDomainSuffixes(replacement).toSet()
        val current = RoutingRules.parseDirectDomainSuffixes(domains).toMutableSet()
        current.removeAll(before - after)
        current.addAll(after - before)
        val merged = current.toList()
        return copy(domains = DirectDomainDrafts.orderedIndices(merged).joinToString("\n") { merged[it] })
    }

    fun request(): ControlRequest {
        // Domain text can itself look like a JSON array. Preserve every chip as one literal string.
        val input = if (domains.isEmpty()) "[]" else JsonArray(domains.lines().map { JsonPrimitive(it) }).toString()
        val args = mapOf("key" to ControlValue.Text("direct-domains"), "value" to ControlValue.Text(input))
        return frontendSettingsRequest(openingId, owner, revision, args).copy(command = ControlCommand(ControlOperationId.ROUTING_SET, args))
    }
    fun changeRequest(command: ControlCommand): ControlRequest {
        require(command.changesDisplayedRules)
        return frontendSettingsRequest(openingId, owner, revision, command.arguments,
            command.operation.wireName + ":" + ControlDocumentCodec.encodeValues(command.arguments)).copy(command = command)
    }

    override fun toString() = "DesktopFrontendRoutingDraft(revision=$revision, input=<redacted>)"
    companion object {
        fun from(result: ControlResult): DesktopFrontendRoutingDraft {
            require(result.final && result.code == ControlCode.OK && !result.controllerId.isNullOrBlank())
            // A typed SHOW must supply the array, even when empty. File imports allow omitted fields.
            val routing = (result.data.getValue("routing") as ControlValue.ObjectValue).values
            val rules = (routing.getValue("rules") as ControlValue.ObjectValue).values
            val suffixes = (rules.getValue("direct_domain_suffixes") as ControlValue.ArrayValue).values
            val domains = RoutingRules.parseDirectDomainSuffixes(suffixes.map { (it as ControlValue.Text).value })
            val blockQuic = (rules["block_quic_udp_443"] as? ControlValue.BooleanValue)?.value ?: false
            return DesktopFrontendRoutingDraft(result.controllerId, result.configurationRevision, domains.joinToString("\n"),
                blockQuic = blockQuic)
        }
    }
}

/** Home's global Use Rules switch has its own presentation revision. These act on the open rules editor. */
internal val ControlCommand.changesDisplayedRules: Boolean
    get() = operation == ControlOperationId.ROUTING_IMPORT ||
        operation == ControlOperationId.ROUTING_SET && arguments["key"] == ControlValue.Text("block-quic-udp443")

internal fun desktopFrontendGuardedRequest(frame: DesktopPresentationSnapshot, command: ControlCommand,
    openingId: String): ControlRequest = frontendSettingsRequest(openingId, frame.controllerId, frame.configurationRevision,
    command.arguments, command.operation.wireName + ":" + ControlDocumentCodec.encodeValues(command.arguments)).copy(command = command)

/** A missing, interrupted or uncorrelated write reply cannot mark a draft saved or authorize a replay. */
internal suspend fun DesktopFrontendClient.submitRouting(request: ControlRequest): ControlResult? = try {
    submit(request).takeIf { result ->
        !result.ok || result.final && result.controllerId == request.controllerId && result.requestId == request.requestId &&
            result.configurationRevision >= checkNotNull(request.ifRevision)
    }
} catch (_: Exception) {
    currentCoroutineContext().ensureActive()
    null
}

/** Window close, tray Quit and confirmed shutdown wait for edits. Owner-authorized exits bypass this guard. */
internal class DesktopRoutingExitGuard {
    var draft by mutableStateOf<DesktopFrontendRoutingDraft?>(null)
    var saving by mutableStateOf(false)
    var updatingRules by mutableStateOf(false)
    var exiting by mutableStateOf(false)
        private set
    val busy: Boolean get() = updatingRules || saving || draft?.pendingSave == true

    fun request(
        scope: CoroutineScope,
        frontend: DesktopFrontendClient,
        quitOwner: Boolean,
        detach: () -> Unit,
        blocked: (ControlCode?) -> Unit,
        confirmedFrame: DesktopPresentationSnapshot? = null,
    ) {
        if (exiting) return
        val pending = busy
        exiting = true
        scope.launch {
            if (pending) {
                // One in-flight write plus the debounced successor, each with a bounded controller request.
                val settled = withTimeoutOrNull(25_000) { snapshotFlow { !busy }.first { it } } == true
                if (!settled || draft?.failure != null) {
                    exiting = false
                    // A failed write already opened the editor error dialog. Reveal it if the tray was hidden.
                    blocked(if (settled) null else ControlCode.TIMEOUT)
                    return@launch
                }
            }
            if (quitOwner) {
                val result = try {
                    if (confirmedFrame == null) frontend.read(ControlOperationId.QUIT)
                    else frontend.submit(desktopFrontendGuardedRequest(confirmedFrame, ControlCommand(ControlOperationId.QUIT),
                        java.util.UUID.randomUUID().toString()))
                } catch (_: Exception) {
                    currentCoroutineContext().ensureActive()
                    null
                }
                if (result == null || !result.ok || !result.final) {
                    exiting = false
                    blocked(result?.takeUnless { it.ok }?.code ?: ControlCode.OUTCOME_UNKNOWN)
                    return@launch
                }
            }
            detach()
        }
    }
}
