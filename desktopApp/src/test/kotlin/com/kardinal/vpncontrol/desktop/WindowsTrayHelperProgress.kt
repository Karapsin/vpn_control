package com.kardinal.vpncontrol.desktop

import java.io.PrintStream
import java.nio.charset.StandardCharsets
import java.util.Collections

/** Last entered phase identifies custody only; it does not establish why an OS call did not return. */
internal enum class TrayHelperPhase {
    JVM_ENTRY, PARENT_CHECK, PARENT_NATIVE_PROOF, SELF_NATIVE_PROOF,
    COM_INITIALIZE, UIA_CREATE, UIA_POINT, UIA_RUNTIME_ID, UIA_NAME, UIA_CONTROL_TYPE,
    UIA_PROCESS_ID, UIA_ENABLED, UIA_OFFSCREEN, UIA_BOUNDS, UIA_NATIVE_WINDOW, UIA_PARENT,
    UIA_REREAD, COM_RELEASE, COM_UNINITIALIZE, NATIVE_ANCESTRY, VERIFY_PROCESSES,
    WIRE_ENCODE, WIRE_WRITE, DONE, PHASE_LIMIT,
}

internal data class TrayHelperProgress(
    val processId: Long,
    val phases: List<TrayHelperPhase>,
    val complete: Boolean,
    val valid: Boolean,
    val error: String? = null,
) {
    fun diagnostic(): String =
        "helperPID=$processId lastEnteredPhase=${phases.lastOrNull() ?: "unavailable"} phaseCount=${phases.size}" +
            " phaseStreamComplete=$complete phaseStreamValid=$valid" +
            (error?.let { " phaseError=$it" } ?: "") + "; timeout cause remains unproved"
}

/** Fixed bounded ASCII phase records on stderr; binary result bytes remain on stdout. */
internal class TrayHelperPhaseWriter(private val processId: Long, private val output: PrintStream = System.err) {
    private var sequence = 0
    private var saturated = false

    fun enter(phase: TrayHelperPhase) {
        if (saturated) return
        val emitted = if (sequence == MAX_TRAY_HELPER_PHASES - 1) TrayHelperPhase.PHASE_LIMIT else phase
        sequence++
        output.println("VCTP1\t$processId\t$sequence\t${emitted.name}")
        output.flush()
        if (emitted == TrayHelperPhase.PHASE_LIMIT || output.checkError()) saturated = true
    }
}

// Covers both bounded 16-element point paths and their getter/cleanup phases without truncation.
internal const val MAX_TRAY_HELPER_PHASES = 384
internal const val MAX_TRAY_HELPER_PHASE_BYTES = 16_384

/**
 * Parses only complete records from the exact owned Process's bounded stderr. Pending partial bytes
 * are preserved as incomplete custody, never accepted as successful observation or inferred cause.
 */
internal fun parseTrayHelperProgress(bytes: ByteArray, expectedProcessId: Long, streamClosed: Boolean): TrayHelperProgress {
    fun invalid(phases: List<TrayHelperPhase>, reason: String) = TrayHelperProgress(
        expectedProcessId, immutablePhases(phases), streamClosed, false, reason,
    )
    if (bytes.size > MAX_TRAY_HELPER_PHASE_BYTES) return invalid(emptyList(), "phase byte bound exceeded")
    if (bytes.any { it < 0 || (it < 0x20 && it != 0x09.toByte() && it != 0x0a.toByte() && it != 0x0d.toByte()) }) {
        return invalid(emptyList(), "non-ASCII phase bytes")
    }
    val text = String(bytes, StandardCharsets.US_ASCII)
    val completeEnd = text.lastIndexOf('\n') + 1
    val complete = text.substring(0, completeEnd)
    val partial = text.substring(completeEnd)
    if (streamClosed && partial.isNotEmpty()) return invalid(emptyList(), "closed phase stream has a partial record")
    val phases = mutableListOf<TrayHelperPhase>()
    for (line in complete.split('\n').filter { it.isNotEmpty() }) {
        if (phases.size >= MAX_TRAY_HELPER_PHASES) return invalid(phases, "phase count exceeded")
        val parts = line.removeSuffix("\r").split('\t')
        if (parts.size != 4 || parts[0] != "VCTP1" || parts[1].toLongOrNull() != expectedProcessId ||
            parts[2].toIntOrNull() != phases.size + 1
        ) return invalid(phases, "phase PID/schema/sequence mismatch")
        val phase = TrayHelperPhase.entries.firstOrNull { it.name == parts[3] }
            ?: return invalid(phases, "unknown phase")
        if (phases.lastOrNull() in listOf(TrayHelperPhase.DONE, TrayHelperPhase.PHASE_LIMIT)) {
            return invalid(phases, "record after terminal phase")
        }
        phases += phase
    }
    if (phases.isEmpty() || phases.first() != TrayHelperPhase.JVM_ENTRY) return invalid(phases, "entry phase absent")
    return TrayHelperProgress(
        expectedProcessId, immutablePhases(phases), streamClosed && partial.isEmpty(),
        true, if (partial.isNotEmpty()) "pending partial phase record" else null,
    )
}

private fun immutablePhases(values: Collection<TrayHelperPhase>): List<TrayHelperPhase> =
    Collections.unmodifiableList(ArrayList(values))
