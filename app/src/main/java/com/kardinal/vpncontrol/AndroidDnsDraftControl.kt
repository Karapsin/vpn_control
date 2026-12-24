package com.kardinal.vpncontrol

import com.kardinal.vpncontrol.control.ControlCommitted
import com.kardinal.vpncontrol.model.*

/** The DNS editor shares opening, correlation, and explicit retry rules with other settings. */
internal class AndroidDnsDraftControl(
    snapshot: suspend () -> ControlCommitted<PersistedState>,
    execute: suspend (ControlRequest) -> ControlResult,
) {
    private val draft = AndroidSettingsDraftControl(snapshot, execute)
    val isOpenOrOpening get() = draft.isOpenOrOpening

    fun capture() = draft.capture()
    fun isCurrent(token: AndroidSettingsDraftControl.Token) = draft.isCurrent(token)
    fun isCurrent(attempt: AndroidSettingsDraftControl.SaveAttempt) = draft.isCurrent(attempt)
    fun beginOpen() = draft.beginOpen()
    suspend fun open(token: AndroidSettingsDraftControl.Token) = draft.open(token)?.dnsSettings
    fun changed() = draft.changed()
    fun close() = draft.close()

    fun prepareSave(settings: DnsSettings): AndroidSettingsDraftControl.SaveAttempt {
        val patch = mapOf("dns.mode" to ControlValue.Text(when (settings.mode) {
            DnsMode.AUTOMATIC -> "automatic"
            DnsMode.CUSTOM_DOH -> "custom-doh"
            DnsMode.CUSTOM_DOT -> "custom-dot"
        }), "dns.endpoint" to ControlValue.Text(settings.endpoint))
        return draft.prepareSave(patch)
    }

    suspend fun save(attempt: AndroidSettingsDraftControl.SaveAttempt) = draft.save(attempt)
    fun complete(attempt: AndroidSettingsDraftControl.SaveAttempt) = draft.complete(attempt)
}
