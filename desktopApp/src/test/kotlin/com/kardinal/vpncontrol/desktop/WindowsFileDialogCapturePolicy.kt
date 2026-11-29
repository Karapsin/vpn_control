package com.kardinal.vpncontrol.desktop

/**
 * Bind the exact live AWT FileDialog, never a first title match or a guessed owner HWND.
 *
 * OpenJDK's Windows file-dialog implementation uses its hidden toolkit HWND as the native
 * owner, while FileDialog.owner retains the Java application owner. Its WM_INITDIALOG hook
 * records the actual top-level file-dialog HWND in the peer; JAWT reads that same field.
 * AWT may report isShowing before the native hook has supplied that HWND, so retry only
 * the exact peer lookup within a fixed bound. Native PID/class/title/controls are checked
 * by the region engine after binding.
 */
internal fun awaitWindowsFileDialogTargetRule(
    sceneId: String,
    processId: Int,
    title: String,
    javaOwnerMatches: Boolean,
    readHandle: () -> Long,
    pause: () -> Unit,
    maxPolls: Int = 80,
): TargetRule {
    require(maxPolls >= 1)
    if (!javaOwnerMatches) {
        refuseRegion(sceneId, RegionCaptureRefusal.TARGET_MISSING, "the exact AWT FileDialog has a different Java owner")
    }
    var lastError: Throwable? = null
    for (poll in 1..maxPolls) {
        val handle = try {
            readHandle()
        } catch (error: IllegalStateException) {
            lastError = error
            0L
        } catch (error: Error) {
            // JNA reports an unrealized JAWT surface as java.lang.Error. Do not swallow
            // VM failures, linking errors, or unrelated Errors under a readiness retry.
            if (error.javaClass != Error::class.java ||
                error.message !in setOf("Can't get drawing surface lock", "Can't get drawing surface", "Can't get drawing surface info")) {
                throw error
            }
            lastError = error
            0L
        }
        if (handle != 0L) {
            return TargetRule(
                "file-dialog",
                handle = handle,
                processId = processId,
                className = WindowsRegionScenes.FILE_DIALOG_CLASS,
                title = title,
            )
        }
        if (poll < maxPolls) pause()
    }
    refuseRegion(
        sceneId,
        RegionCaptureRefusal.TARGET_MISSING,
        "the exact AWT FileDialog peer had no native HWND after $maxPolls reads" +
            lastError?.let { "; ${it.javaClass.simpleName}: ${it.message}" }.orEmpty(),
    )
}
