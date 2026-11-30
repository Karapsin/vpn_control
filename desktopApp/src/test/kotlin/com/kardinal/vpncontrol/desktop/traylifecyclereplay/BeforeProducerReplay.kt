package com.kardinal.vpncontrol.desktop.traylifecyclereplay

import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.mutableStateOf
import com.kardinal.vpncontrol.desktop.*
import com.kardinal.vpncontrol.shared.ui.VpnControlTheme
import java.awt.Rectangle
import java.nio.file.Path
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import javax.swing.SwingUtilities
import kotlinx.serialization.json.*
import com.kardinal.vpncontrol.desktop.traylifecyclereplay.ReplayComposeWindow as ComposeWindow
import com.kardinal.vpncontrol.desktop.traylifecyclereplay.ReplayWindow as Window
import com.kardinal.vpncontrol.desktop.traylifecyclereplay.ReplayTrayIcon as TrayIcon
import com.kardinal.vpncontrol.desktop.traylifecyclereplay.ReplaySystemTray as SystemTray
import com.kardinal.vpncontrol.desktop.traylifecyclereplay.ReplayWindowsRegionDesktop as WindowsRegionDesktop
import com.kardinal.vpncontrol.desktop.traylifecyclereplay.ReplaySystem as System
import com.kardinal.vpncontrol.desktop.traylifecyclereplay.ReplayDorkboxSystemTray as DorkboxSystemTray

internal class BeforeProducerReplay {
    private fun captureWindowsRegionScenes(scenes: List<String>, output: Path, bounds: Rectangle) {
        require(System.getProperty("os.name").startsWith("Windows", ignoreCase = true)) {
            "Windows region capture requires a Windows desktop"
        }
        val desktop = WindowsRegionDesktop(robot)
        runRegionCaptureScenes(desktop, "windows", desktop.sessionSettings(), scenes, output) { engine, sceneId ->
            captureWindowsRegionScene(WindowsRegion(desktop, engine), sceneId, output, bounds)
        }
    }

    private class WindowsRegion(val desktop: WindowsRegionDesktop, val engine: RegionCaptureEngine)

    private fun captureWindowsRegionScene(region: WindowsRegion, sceneId: String, output: Path, bounds: Rectangle) {
        when {
            sceneId == "windows-uac" -> refuseRegion(
                sceneId,
                RegionCaptureRefusal.SECURE_DESKTOP,
                "the secure desktop cannot be captured from the user session; crop the owned VM frame with scripts/visual_region.py",
            )
            sceneId.endsWith("window-frame") -> withApplicationWindow(sceneId) { window ->
                captureWindowsApplicationWindow(region, sceneId, window, output)
            }
            sceneId.endsWith("open-dialog") -> withApplicationWindow(sceneId) { window ->
                captureFileDialog("windows", window, save = false, output = output.resolve("$sceneId.png"), bounds = bounds, region = region)
            }
            sceneId.endsWith("save-dialog") -> withApplicationWindow(sceneId) { window ->
                captureFileDialog("windows", window, save = true, output = output.resolve("$sceneId.png"), bounds = bounds, region = region)
            }
            "tray" in sceneId -> captureTray(sceneId, output.resolve("$sceneId.png"), bounds, region)
            sceneId == "windows-msi" -> captureWindowsInstaller(
                region, sceneId, output, listOf("msiexec.exe", "/i", requireVisualPackage(".msi").toString()),
            )
            sceneId == "windows-update-installer" -> captureWindowsInstaller(
                region, sceneId, output, listOf("msiexec.exe", "/i", requireVisualPackage(".msi").toString(), "/norestart"),
            )
            else -> error("Unsupported Windows native scene: $sceneId")
        }
    }

    private fun captureTray(sceneId: String, output: Path, bounds: Rectangle, region: WindowsRegion? = null) {
        val connected = "connected" in sceneId && "disconnected" !in sceneId
        val backend = when {
            "tray-awt" in sceneId -> "awt"
            "tray-native" in sceneId -> "native"
            else -> null
        }
        val prior = System.getProperty("vpn.control.linux.trayBackend")
        val priorAutoHide = System.getProperty("vpn.control.trayPopupAutoHideMillis")
        val priorDorkboxTrayType = DorkboxSystemTray.FORCE_TRAY_TYPE
        if (backend != null) System.setProperty("vpn.control.linux.trayBackend", backend)
        System.setProperty("vpn.control.trayPopupAutoHideMillis", "120000")
        if (backend == "native") {
            DorkboxSystemTray.FORCE_TRAY_TYPE = DorkboxSystemTray.TrayType.Gtk
        }
        val available = CountDownLatch(1)
        val window = onEventThread {
            ComposeWindow().apply {
                title = "VPN Control"
                // Keep the tray fixture's helper window out of the full-screen capture. The
                // production tray owns the visible surface; this window only hosts Compose.
                setSize(1, 1)
                setLocation(0, 0)
                setContent {
                    VpnControlTheme {
                        DesktopTrayIcon(
                            appTitle = "VPN Control",
                            connectionActionLabel = if (connected) "Disconnect" else "Connect",
                            findBestLabel = "Find best",
                            showWindowLabel = "Show window",
                            hideWindowLabel = "Hide window",
                            exitLabel = "Exit",
                            connectionActionEnabled = true,
                            findBestEnabled = !connected,
                            onToggleConnection = {},
                            onFindBest = {},
                            onShowWindow = {},
                            onHideWindow = {},
                            onExit = {},
                            events = object : DesktopTrayEvents {
                                override fun onTrayAvailable() = available.countDown()

                                override fun onTrayUnavailable() = Unit

                                override fun onTrayLost() = Unit
                            },
                        )
                    }
                }
                isVisible = true
            }
        }
        var awtPopup: Window? = null
        try {
            check(available.await(30, TimeUnit.SECONDS)) { "The production tray backend did not become available" }
            if (region == null) preparePrivateWindowCapturePermission(bounds)
            if (backend == "native") openNativeTrayMenuWhenAvailable()
            else awtPopup = openAwtTrayMenuWhenAvailable(sceneId, bounds)
            Thread.sleep(300)
            check(awtPopup == null || awtPopup.isShowing) { "VPN Control tray menu closed before capture" }
            if (region != null) {
                captureWindowsTray(region, sceneId, checkNotNull(awtPopup), window, output.parent)
            } else {
                captureVisibleSurface(output, bounds)
            }
            check(awtPopup == null || awtPopup.isShowing) { "VPN Control tray menu closed during capture" }
        } finally {
            awtPopup?.let { popup ->
                onEventThread {
                    popup.isVisible = false
                    popup.dispose()
                }
            }
            onEventThread {
                window.isVisible = false
                window.dispose()
            }
            if (prior == null) System.clearProperty("vpn.control.linux.trayBackend")
            else System.setProperty("vpn.control.linux.trayBackend", prior)
            if (priorAutoHide == null) System.clearProperty("vpn.control.trayPopupAutoHideMillis")
            else System.setProperty("vpn.control.trayPopupAutoHideMillis", priorAutoHide)
            DorkboxSystemTray.FORCE_TRAY_TYPE = priorDorkboxTrayType
        }
    }

    private fun <T> onEventThread(block: () -> T): T {
        if (SwingUtilities.isEventDispatchThread()) return block()
        var value: Result<T>? = null
        SwingUtilities.invokeAndWait { value = runCatching(block) }
        return requireNotNull(value).getOrThrow()
    }
    private val robot = Unit
    fun run(scenes: List<String>, output: Path, bounds: Rectangle) = captureWindowsRegionScenes(scenes, output, bounds)
    private fun withApplicationWindow(sceneId: String, block: (ComposeWindow) -> Unit): Unit = error("unexpected non-tray boundary")
    private fun captureWindowsApplicationWindow(region: WindowsRegion, sceneId: String, window: ComposeWindow, output: Path): Unit = error("unexpected non-tray boundary")
    private fun captureFileDialog(platform: String, window: ComposeWindow, save: Boolean, output: Path, bounds: Rectangle, region: WindowsRegion): Unit = error("unexpected non-tray boundary")
    private fun captureWindowsInstaller(region: WindowsRegion, sceneId: String, output: Path, command: List<String>): Unit = error("unexpected non-tray boundary")
    private fun requireVisualPackage(suffix: String): Path = error("unexpected package boundary")
    private fun preparePrivateWindowCapturePermission(bounds: Rectangle): Unit = error("unexpected permission boundary")
    private fun openNativeTrayMenuWhenAvailable(): Unit = error("unexpected native Linux boundary")
    private fun captureVisibleSurface(output: Path, bounds: Rectangle): Unit = error("unexpected full-screen boundary")
    private fun openAwtTrayMenuWhenAvailable(sceneId: String, bounds: Rectangle, ownedIcon: TrayIcon? = null,
        onOwnedPopup: (Window) -> Unit = {}): Window = TrayReplayOs.openPopup(ownedIcon).also(onOwnedPopup)

    private fun captureWindowsTray(region: WindowsRegion, sceneId: String, popup: Window, helper: Window,
        output: Path) = TrayReplayOs.capture(sceneId, popup, null, null)
}
