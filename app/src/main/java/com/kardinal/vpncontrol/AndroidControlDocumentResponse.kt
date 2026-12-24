package com.kardinal.vpncontrol

import com.kardinal.vpncontrol.control.ControlDocumentCodec
import com.kardinal.vpncontrol.model.ControlCode
import com.kardinal.vpncontrol.model.ControlResult
import com.kardinal.vpncontrol.model.ControlValue

/** Transport-only streaming content; never exposed as a fake empty public result. */
internal class AndroidControlDocumentResponse(val result: ControlResult,
    private val content: ((Appendable) -> Unit)? = null) {
    fun writeTo(output: Appendable) {
        if (content == null) ControlDocumentCodec.writeResult(result, output)
        else ControlDocumentCodec.writeResultWithContent(result, output, content)
    }
    /** GUI/file adapters receive the same captured raw export as the document transport. */
    fun writeExportContentTo(output: Appendable): Boolean {
        if (!result.final || result.code != ControlCode.OK) return false
        if (content != null) {
            content(output)
        } else {
            // Location exports carry the exact captured content in the public result.
            val inline = result.data["content"] as? ControlValue.Text ?: return false
            output.append(inline.value)
        }
        return true
    }
    override fun toString() = "AndroidControlDocumentResponse(<redacted>)"
}
