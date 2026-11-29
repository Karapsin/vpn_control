package com.kardinal.vpncontrol.desktop

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class WindowsFileDialogCapturePolicyTest {
    /**
     * OpenJDK 17 awt_FileDialog.cpp (6488834) passes its hidden toolkit HWND to
     * OPENFILENAME.hwndOwner, while WM_INITDIALOG stores the actual dialog HWND
     * in the FileDialog peer. Values here are symbolic, not a retained hosted census.
     */
    @Test
    fun exactPeerDialogIsFoundWhenNativeOwnerIsTheAwtToolkit() {
        val rule = rule()
        val target = window()
        val result = awaitTarget("windows-open-dialog", rule, 1, { listOf(target) }) {}
        assertEquals(target, result)
    }

    @Test
    fun anotherSameTitleDialogCannotReplaceTheExactPeer() {
        val target = window()
        val impostor = target.copy(handle = target.handle + 1, ownerHandle = JAVA_OWNER)
        val result = awaitTarget("windows-open-dialog", rule(), 1, { listOf(impostor, target) }) {}
        assertEquals(target, result)
    }

    @Test
    fun nativeProcessClassAndTitleRemainRequiredOnTheExactHandle() {
        val target = window()
        listOf(
            target.copy(processId = target.processId + 1),
            target.copy(className = "OtherDialog"),
            target.copy(title = "Other title"),
            target.copy(handle = target.handle + 1),
        ).forEach { changed ->
            assertTrue(selectTarget(listOf(changed), rule()) is TargetSelection.Missing)
        }
    }

    @Test
    fun waitsForTheExactPeerHwndRatherThanSelectingAnUnrelatedDialog() {
        var reads = 0
        var pauses = 0
        val bound = awaitWindowsFileDialogTargetRule(
            "windows-open-dialog", PID, TITLE, true,
            readHandle = {
                reads++
                when (reads) {
                    1 -> throw Error("Can't get drawing surface lock")
                    2 -> 0L
                    else -> DIALOG
                }
            },
            pause = { pauses++ },
            maxPolls = 3,
        )
        assertEquals(DIALOG, bound.handle)
        assertEquals(3, reads)
        assertEquals(2, pauses)
    }

    @Test
    fun refusesAnUnboundPeerWithoutAnyFallback() {
        var reads = 0
        var pauses = 0
        val refusal = refusal {
            awaitWindowsFileDialogTargetRule("windows-open-dialog", PID, TITLE, true,
                readHandle = { reads++; 0L }, pause = { pauses++ }, maxPolls = 3)
        }
        assertEquals(RegionCaptureRefusal.TARGET_MISSING, refusal.refusal)
        assertEquals(3, reads)
        assertEquals(2, pauses)
    }

    @Test
    fun refusesAFileDialogWithAnotherJavaOwnerBeforeNativeLookup() {
        val refusal = refusal {
            awaitWindowsFileDialogTargetRule("windows-open-dialog", PID, TITLE, false,
                readHandle = { fail("Wrong-owner dialog must not be read"); 0L }, pause = {})
        }
        assertEquals(RegionCaptureRefusal.TARGET_MISSING, refusal.refusal)
    }

    @Test(expected = LinkageError::class)
    fun doesNotRetryNativeLinkageFailures() {
        awaitWindowsFileDialogTargetRule("windows-open-dialog", PID, TITLE, true,
            readHandle = { throw LinkageError("native mismatch") }, pause = { fail("Must not retry") })
    }

    private fun rule() = awaitWindowsFileDialogTargetRule(
        "windows-open-dialog", PID, TITLE, true, readHandle = { DIALOG }, pause = {},
    )

    private fun window() = NativeWindow(
        handle = DIALOG, processId = PID, className = WindowsRegionScenes.FILE_DIALOG_CLASS,
        title = TITLE, visible = true, cloaked = false, minimized = false,
        bounds = RegionRect(15, 30, 570, 445), ownerHandle = TOOLKIT_OWNER,
    )

    private fun refusal(block: () -> Unit): RegionCaptureRefusedException {
        try {
            block()
            throw AssertionError("Expected a region refusal")
        } catch (refusal: RegionCaptureRefusedException) {
            return refusal
        }
    }

    private companion object {
        const val PID = 2456
        const val JAVA_OWNER = 0x7015EL
        const val TOOLKIT_OWNER = 0x10001L
        const val DIALOG = 0x20001L
        const val TITLE = "Import VPN Control configuration"
    }
}
