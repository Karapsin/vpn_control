package com.kardinal.vpncontrol

import com.kardinal.vpncontrol.model.ControlCode
import java.io.InputStream
import java.io.InputStreamReader
import java.nio.charset.CodingErrorAction
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Retain the purpose of an outstanding picker across Activity recreation in the ViewModel.
 * A fresh process cannot safely infer the destination of a restored result.
 */
internal class AndroidTextPicker(
    private val launch: (suspend () -> Unit) -> Unit,
    private val status: (String) -> Unit,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) {
    private class Opening(val consume: (String) -> Unit, val cancelled: () -> Unit, val failed: String) {
        var reading = false
    }
    private var opening: Opening? = null

    fun begin(consume: (String) -> Unit, cancelled: () -> Unit, failed: String) {
        opening = Opening(consume, cancelled, failed)
    }

    fun cancel() {
        val current = opening ?: return
        opening = null
        current.cancelled()
    }

    fun scanned(raw: String) {
        if (raw.isBlank()) {
            cancel()
            return
        }
        val current = opening ?: return status(ControlCode.CONFLICT.wireName)
        opening = null
        current.consume(raw.trim())
    }

    fun read(open: () -> InputStream?) {
        val current = opening ?: return status(ControlCode.CONFLICT.wireName)
        if (current.reading) return
        current.reading = true
        launch {
            if (opening !== current) return@launch
            val raw = try {
                withContext(io) {
                    val decoder = Charsets.UTF_8.newDecoder()
                        .onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT)
                    open()?.let { InputStreamReader(it, decoder).buffered().use { reader -> reader.readText() } }
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                null
            } catch (_: OutOfMemoryError) {
                null
            }
            if (opening !== current) return@launch
            opening = null
            if (raw == null) status(current.failed) else current.consume(raw)
        }
    }
}
