package com.kardinal.vpncontrol.desktop

import com.kardinal.vpncontrol.model.ControlCode
import com.kardinal.vpncontrol.model.ControlResult
import com.kardinal.vpncontrol.model.ControlValue
import com.kardinal.vpncontrol.shared.ui.AppStrings
import com.kardinal.vpncontrol.shared.ui.UiText

/** Display only the verified public installation fields. A request ID can contain arbitrary
 * client text. Never use it, free-form messages or receipt data as a fallback label. */
internal class DesktopUpdateReceipt private constructor(
    private val id: String,
    private val phase: DesktopInstallJobPhase?,
    private val code: ControlCode,
    private val cleanup: ControlCode?,
) {
    val active: Boolean get() = phase?.terminal != true

    fun label(strings: AppStrings): String {
        val status = when (phase) {
            null -> UiText.UPDATE_INSTALL_UNKNOWN
            DesktopInstallJobPhase.PREPARING -> UiText.UPDATE_INSTALLING
            DesktopInstallJobPhase.AUTHORIZED -> UiText.UPDATE_INSTALL_AUTHORIZED
            DesktopInstallJobPhase.WAITING_FOR_EXIT -> UiText.UPDATE_INSTALL_WAITING_EXIT
            DesktopInstallJobPhase.INSTALLING -> UiText.UPDATE_INSTALL_IN_PROGRESS
            DesktopInstallJobPhase.SUCCEEDED -> UiText.UPDATE_INSTALL_COMPLETED
            DesktopInstallJobPhase.CANCELLED -> UiText.UPDATE_INSTALL_CANCELLED
            DesktopInstallJobPhase.FAILED -> when (code) {
                ControlCode.PERMISSION_DENIED -> UiText.UPDATE_INSTALL_PERMISSION_DENIED
                ControlCode.INTERACTION_REQUIRED -> UiText.UPDATE_INSTALL_INTERACTION_REQUIRED
                else -> UiText.UPDATE_FAILED
            }
        }
        return buildList {
            add(strings.get(status))
            if (status == UiText.UPDATE_FAILED) add(code.wireName)
            if (cleanup != null && cleanup != ControlCode.OK)
                add(strings.format(UiText.UPDATE_INSTALL_CLEANUP, cleanup.wireName))
            add(id)
        }.joinToString("  ·  ")
    }

    companion object {
        fun read(result: ControlResult): List<DesktopUpdateReceipt> {
            require(result.final && result.code == ControlCode.OK)
            // Older controllers and previews can omit the additive history field.
            val rows = result.data["installations"] ?: return emptyList()
            require(rows is ControlValue.ArrayValue && rows.values.size <= 256)
            val jobs = mutableSetOf<String>()
            return rows.values.map { row ->
                require(row is ControlValue.ObjectValue)
                val fields = row.values
                fun text(name: String) = requireNotNull((fields[name] as? ControlValue.Text)?.value)
                fun code(name: String): ControlCode {
                    val wire = text(name)
                    return requireNotNull(ControlCode.entries.singleOrNull { it.wireName == wire })
                }
                val job = text("jobId")
                require(DesktopInstallJobNames.validJob(job) && jobs.add(job))
                val operation = (fields["operationId"] as? ControlValue.Text)?.value
                val identifier = operation?.takeIf(DesktopInstallJobNames::validJob) ?: job
                val stage = text("phase")
                val phase = if (stage == "unknown") null else requireNotNull(
                    DesktopInstallJobPhase.entries.singleOrNull { it.name.lowercase() == stage })
                val outcome = code("code")
                val installed = fields["installed"]
                require(fields["final"] == ControlValue.BooleanValue(phase?.terminal == true))
                require(when (phase) {
                    null -> outcome == ControlCode.OUTCOME_UNKNOWN && installed == ControlValue.Null
                    DesktopInstallJobPhase.SUCCEEDED -> outcome == ControlCode.OK && installed == ControlValue.BooleanValue(true)
                    DesktopInstallJobPhase.CANCELLED ->
                        outcome == ControlCode.CANCELLED && installed == ControlValue.BooleanValue(false)
                    DesktopInstallJobPhase.FAILED ->
                        outcome !in setOf(ControlCode.OK, ControlCode.ACCEPTED, ControlCode.CANCELLED) &&
                            (installed == ControlValue.Null || installed == ControlValue.BooleanValue(false))
                    else -> outcome == ControlCode.ACCEPTED && installed == ControlValue.Null
                })
                val cleanup = when (fields["cleanupCode"]) {
                    null, ControlValue.Null -> null
                    else -> code("cleanupCode")
                }
                DesktopUpdateReceipt(identifier, phase, outcome, cleanup)
            }.sortedByDescending { it.active }
        }
    }
}
