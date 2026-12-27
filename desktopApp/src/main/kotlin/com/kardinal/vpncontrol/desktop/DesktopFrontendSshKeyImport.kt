package com.kardinal.vpncontrol.desktop

import com.kardinal.vpncontrol.control.ControlSession
import com.kardinal.vpncontrol.model.*
import java.util.UUID

/** Ephemeral picker action; discard on dialog close/reopen or successful completion. */
internal data class DesktopSshKeyImportAction(
    val controllerId: String?, val revision: Long, val content: String,
    val openingId: String = UUID.randomUUID().toString(),
) {
    fun request(): ControlRequest {
        val arguments = mapOf("input" to ControlValue.Text(content))
        return frontendSettingsRequest(openingId, controllerId, revision, arguments)
            .copy(command = ControlCommand(ControlOperationId.SSH_KEY_IMPORT, arguments))
    }
    override fun toString() = "DesktopSshKeyImportAction(revision=$revision, content=<redacted>)"
}

/** A nested key write changes only the credential. Keep edits from this opening
 * and advance its guard only to the owner's receipt for this exact request. */
internal fun DesktopSettingsDraft.afterSshKeyImport(
    parentOpeningId: String,
    request: ControlRequest,
    result: ControlResult,
): DesktopSettingsDraft? {
    if (group != DesktopSettingsDraftGroup.SSH || openingId != parentOpeningId ||
        request.command.operation != ControlOperationId.SSH_KEY_IMPORT ||
        controllerId == null || request.controllerId != controllerId || request.ifRevision != revision ||
        result.controllerId != controllerId || result.requestId != request.requestId ||
        !result.final || result.code != ControlCode.OK || result.configurationRevision < revision) return null
    return copy(revision = result.configurationRevision, failure = null)
}

internal suspend fun submitFrontendSshKeyImport(
    action: DesktopSshKeyImportAction, session: ControlSession?,
    previewWrite: (String, Long?) -> DesktopControlWriteResponse,
): ControlResult {
    val request = action.request()
    if (session != null) return session.submit(request)
    val committed = previewWrite(action.content, action.revision)
    return ControlResult(action.controllerId, request.requestId,
        desktopGuiCommandFailure(committed.response) ?: ControlCode.OK, committed.metadata.configurationRevision,
        restartRequired = committed.metadata.restartRequired)
}
