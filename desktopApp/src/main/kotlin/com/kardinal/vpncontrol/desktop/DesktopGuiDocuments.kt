package com.kardinal.vpncontrol.desktop

import androidx.compose.ui.awt.ComposeWindow
import com.kardinal.vpncontrol.data.QrExportPolicy
import com.kardinal.vpncontrol.model.ControlCode
import java.nio.file.Path
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** The picker runs on the frontend. Only decoded content can cross the owner boundary. */
internal class DesktopGuiDocuments(
    private val chooseOpen: (String) -> Result<Path?>,
    private val chooseSave: (String, String) -> Result<Path?>,
) {
    constructor(window: () -> ComposeWindow) : this(
        { title -> DesktopTextTransfer.chooseOpenFile(window(), title) },
        { title, name -> DesktopTextTransfer.chooseSaveFile(window(), title, name) },
    )

    suspend fun open(title: String, qr: Boolean = false): Result<String?> {
        val path = chooseOpen(title).getOrElse { return Result.failure(it) } ?: return Result.success(null)
        return withContext(Dispatchers.IO) {
            if (qr) DesktopQrImage.read(path.toString()) else DesktopTextTransfer.readTextFile(path)
        }
    }

    suspend fun save(title: String, name: String, content: String, qr: Boolean = false): DesktopGuiWriteResult {
        val image = if (!qr) null else withContext(Dispatchers.Default) {
            DesktopQrImage.encode(content)
        }.getOrElse {
            return DesktopGuiWriteResult(ControlCode.INVALID_ARGUMENT,
                if (QrExportPolicy.fits(content)) null else QrExportPolicy.byteCount(content))
        }
        val filename = if (qr) name.substringBeforeLast('.') + ".png" else name
        val path = chooseSave(title, filename).getOrElse {
            return DesktopGuiWriteResult(ControlCode.PERSISTENCE_FAILED)
        } ?: return DesktopGuiWriteResult(ControlCode.CANCELLED)
        val written = withContext(Dispatchers.IO) {
            if (image != null) DesktopPrivateExportWriter.write(path.toString(), image)
            else DesktopPrivateExportWriter.writeText(path.toString(), content)
        }
        return DesktopGuiWriteResult(if (written.isSuccess) ControlCode.OK else ControlCode.PERSISTENCE_FAILED)
    }
}

internal data class DesktopGuiWriteResult(val code: ControlCode, val oversizedQrBytes: Int? = null)
