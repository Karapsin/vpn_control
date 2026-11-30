package com.kardinal.vpncontrol.desktop

import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertNull

/** Actual policy API discriminator for lost requested identity in run 46331391506. */
class WindowsTrayBindingDiagnosticsTest {
    @Test
    fun aRejectedContainerRetainsTheExactRequestedNativeBindingBeforeObservedDetails() {
        val owner = TrayAccessibilityProcess(31, 1001, "C:\\fixture\\java.exe")
        val explorer = TrayAccessibilityProcess(41, 2001, "C:\\Windows\\explorer.exe")
        val taskbar = NativeWindow(700, 41, WindowsRegionScenes.TASKBAR_CLASS, "", true, false, false,
            RegionRect(0, 752, 1280, 800))
        val requested = RegionRect(1048, 764, 1064, 780)
        val binding = NotifyIconCaptureBinding(owner, 101, 2, "fixture exact tooltip", requested, taskbar, explorer.executablePath)
        // The retained failed-run MSAA shape: generic XAML client/full taskbar, never an icon.
        val facts = TrayAccessibilityFacts(
            "DesktopWindowXamlSource", 10, 1048576, taskbar.bounds, 701, 700, 41,
            listOf(TrayAccessibilityWindow(701, 700, "DesktopWindowXamlSource", explorer),
                TrayAccessibilityWindow(700, 0, WindowsRegionScenes.TASKBAR_CLASS, explorer)),
            owner, TrayAccessibilityProcess(32, 1002, owner.executablePath), owner, 0, 10, 20, emptyList(),
            helperExited = true, helperOutputDrained = true, helperTimeoutMillis = 5000,
        )
        val result = VerifiedNotifyIconVisibility.verify(binding, facts)
        assertNull(result.proof)
        assertContains(result.diagnostics, "ShellRect=$requested")
        assertContains(result.diagnostics, "message=0x65 UID=2")
        assertContains(result.diagnostics, "ownedPID=31 birth=1001")
        assertContains(result.diagnostics, "tooltip='fixture exact tooltip'")
        assertContains(result.diagnostics, "observed name='DesktopWindowXamlSource'")
    }
}
