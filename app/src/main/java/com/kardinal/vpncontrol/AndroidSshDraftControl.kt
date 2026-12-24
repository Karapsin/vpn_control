package com.kardinal.vpncontrol

import com.kardinal.vpncontrol.control.ControlCommitted
import com.kardinal.vpncontrol.control.ControlDocumentCodec
import com.kardinal.vpncontrol.model.*
import java.util.UUID

/** Picker completion leaves the settings draft pinned to its original owner revision. */
internal class AndroidSshDraftControl(
    private val snapshot: suspend () -> ControlCommitted<PersistedState>,
    private val prepareRestart: (() -> suspend (ControlRequest) -> ControlResult)? = null,
    private val execute: suspend (ControlRequest) -> ControlResult,
) {
    private var opening: AndroidGuiMutation? = null
    private var picker: AndroidGuiMutation? = null
    private var generation = 0L
    private var pickerGeneration = 0L
    var isOpenOrOpening = false
        private set

    fun beginOpen(): Long {
        close()
        isOpenOrOpening = true
        return generation
    }

    suspend fun open(token: Long = beginOpen()): HomeSshRouteSettings? {
        if (token != generation) return null
        val captured = snapshot()
        if (token != generation) return null
        opening = AndroidGuiMutation(AndroidGuiRevision(captured), execute)
        return captured.value.homeSshRouteSettings
    }

    fun close() {
        generation++
        opening = null
        isOpenOrOpening = false
        cancelKeyPicker()
    }

    fun reservePicker(): Long = ++pickerGeneration

    suspend fun beginKeyPicker(token: Long = reservePicker()): Boolean {
        if (token != pickerGeneration) return false
        if (picker?.unresolved == true) return true
        val captured = snapshot()
        if (token != pickerGeneration) return false
        picker = AndroidGuiMutation(AndroidGuiRevision(captured), execute)
        return true
    }

    fun cancelKeyPicker() {
        pickerGeneration++
        picker = null
    }

    /** The confirmation is for the exact settings or credential version that just committed. */
    fun restartProposal(result: ControlResult): AndroidGuiMutation? {
        val owner = result.controllerId ?: return null
        if (!result.ok || !result.final || !result.restartRequired) return null
        return AndroidGuiMutation(AndroidGuiRevision(owner, result.configurationRevision),
            prepareRestart?.invoke() ?: return null)
    }

    suspend fun importKey(content: String): ControlResult {
        val opened = picker ?: return unavailable()
        val arguments = mapOf("input" to ControlValue.Text(content))
        val result = opened.submit(ControlCommand(ControlOperationId.SSH_KEY_IMPORT, arguments))
        if (picker === opened && result.final && result.code in setOf(ControlCode.OK, ControlCode.CONFLICT)) {
            cancelKeyPicker()
        }
        return result
    }

    suspend fun save(settings: HomeSshRouteSettings): ControlResult {
        val opened = opening ?: return unavailable()
        val patch = mapOf(
            "ssh.enabled" to ControlValue.BooleanValue(settings.enabled), "ssh.host" to ControlValue.Text(settings.host),
            "ssh.port" to ControlValue.IntegerValue(settings.port.toLong()), "ssh.user" to ControlValue.Text(settings.user),
            "ssh.host-keys" to ControlValue.ArrayValue(settings.hostKeys.map(ControlValue::Text)),
            "ssh.relay-port" to ControlValue.IntegerValue(settings.relayPort.toLong()))
        val arguments = mapOf("input" to ControlValue.Text(ControlDocumentCodec.encodeValues(patch)))
        return opened.submit(ControlCommand(ControlOperationId.SETTINGS_APPLY, arguments))
    }

    private fun unavailable() = ControlResult(null, UUID.randomUUID().toString(), ControlCode.CONFLICT, 0,
        warnings = listOf("CONFIGURATION_REVISION_UNAVAILABLE"))
}
