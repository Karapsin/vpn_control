package com.kardinal.vpncontrol.desktop

import java.io.ByteArrayOutputStream
import java.io.PrintStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.test.assertContains

class WindowsTrayHelperProgressTest {
    private fun bytes(text: String) = text.toByteArray(Charsets.US_ASCII)

    @Test fun pendingPartialProgressPreservesLastCompletePhaseWithoutInventingACompletionOrCause() {
        val progress = parseTrayHelperProgress(
            bytes("VCTP1\t7552\t1\tJVM_ENTRY\nVCTP1\t7552\t2\tUIA_POINT\nVCTP1\t7552\t3\tUIA_"), 7552, false)
        assertTrue(progress.valid)
        assertFalse(progress.complete)
        assertEquals(TrayHelperPhase.UIA_POINT, progress.phases.last())
        assertContains(progress.diagnostic(), "timeout cause remains unproved")
        assertFalse(parseTrayHelperProgress(bytes("VCTP1\t7552\t1\tJVM_ENTRY"), 7552, true).valid)
    }

    @Test fun wrongPidSequenceForeignStderrAndTerminalReplayAreRejected() {
        listOf(
            "VCTP1\t7553\t1\tJVM_ENTRY\n",
            "VCTP1\t7552\t2\tJVM_ENTRY\n",
            "untrusted stderr\n",
            "VCTP1\t7552\t1\tJVM_ENTRY\nVCTP1\t7552\t2\tDONE\nVCTP1\t7552\t3\tUIA_POINT\n",
        ).forEach { assertFalse(parseTrayHelperProgress(bytes(it), 7552, true).valid) }
    }

    @Test fun writerSaturatesWithinThePipeBoundAndCannotTurnTruncationIntoDone() {
        val output = ByteArrayOutputStream()
        val writer = TrayHelperPhaseWriter(7552, PrintStream(output))
        writer.enter(TrayHelperPhase.JVM_ENTRY)
        repeat(MAX_TRAY_HELPER_PHASES * 2) { writer.enter(TrayHelperPhase.UIA_POINT) }
        writer.enter(TrayHelperPhase.DONE)
        assertTrue(output.size() <= MAX_TRAY_HELPER_PHASE_BYTES)
        val progress = parseTrayHelperProgress(output.toByteArray(), 7552, true)
        assertTrue(progress.valid)
        assertEquals(MAX_TRAY_HELPER_PHASES, progress.phases.size)
        assertEquals(TrayHelperPhase.PHASE_LIMIT, progress.phases.last())
    }

    @Test fun aValidClosedPhaseStreamMustActuallyEndInDoneBeforeItCanSupportAnObservation() {
        val progress = parseTrayHelperProgress(bytes("VCTP1\t7552\t1\tJVM_ENTRY\nVCTP1\t7552\t2\tUIA_POINT\n"), 7552, true)
        assertTrue(progress.valid && progress.complete)
        assertFalse(progress.phases.last() == TrayHelperPhase.DONE)
    }
}
