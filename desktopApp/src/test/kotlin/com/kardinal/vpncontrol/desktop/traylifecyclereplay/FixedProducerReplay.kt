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

internal class FixedProducerReplay {
    private fun captureWindowsRegionScenes(scenes: List<String>, output: Path, bounds: Rectangle) {
        require(System.getProperty("os.name").startsWith("Windows", ignoreCase = true)) {
            "Windows region capture requires a Windows desktop"
        }
        val desktop = WindowsRegionDesktop(robot)
        var currentRegion: WindowsRegion? = null
        val trayBatch = WindowsTrayFixtureBatch(scenes) {
            SharedWindowsTrayFixture(checkNotNull(currentRegion), output, bounds)
        }
        trayBatch.use {
            runRegionCaptureScenes(desktop, "windows", desktop.sessionSettings(), scenes, output) { engine, sceneId ->
                val region = WindowsRegion(desktop, engine)
                engine.keepingRefusedMoment {
                    try {
                        if (WindowsTrayFixtureState.forScene(sceneId) != null) {
                            currentRegion = region
                            trayBatch.capture(sceneId)
                        } else {
                            trayBatch.beforeUnrelatedScene(sceneId)
                            captureWindowsRegionScene(region, sceneId, output, bounds)
                        }
                    } catch (failure: WindowsTrayFixtureRefused) {
                        refuseRegion(sceneId, RegionCaptureRefusal.CONTROLS_MISSING, failure.message.orEmpty())
                    }
                }
            }
        }
    }

    private class WindowsRegion(val desktop: WindowsRegionDesktop, val engine: RegionCaptureEngine)

    private data class WindowsTrayCompositionRequest(
        val state: WindowsTrayFixtureState,
        val applied: CountDownLatch = CountDownLatch(1),
    )

    private inner class SharedWindowsTrayFixture(
        private val region: WindowsRegion,
        private val output: Path,
        private val bounds: Rectangle,
    ) : WindowsTrayFixtureOwner {
        private val available = CountDownLatch(1)
        private val request = mutableStateOf(WindowsTrayCompositionRequest(WindowsTrayFixtureState.Disconnected))
        @Volatile private var availabilityFailure: String? = null
        private var window: ComposeWindow? = null
        private var icon: TrayIcon? = null
        private var popup: Window? = null
        private var state: WindowsTrayFixtureState? = null
        private var menu: WindowsTrayMenuObservation? = null
        private var identity: WindowsTrayFixtureIdentity? = null
        private var priorAutoHide: String? = null
        private var settingsCaptured = false
        private var compositionStarted = false
        private var closeAttempted = false

        override fun initialize(initial: WindowsTrayFixtureState) {
            priorAutoHide = System.getProperty("vpn.control.trayPopupAutoHideMillis")
            settingsCaptured = true
            System.setProperty("vpn.control.trayPopupAutoHideMillis", "120000")
            onEventThread {
                if (Window.getWindows().any { it.name == "vpn-control-tray-menu" && it.isDisplayable }) {
                    throw WindowsTrayFixtureRefused("an existing tray popup prevents exclusive fixture ownership")
                }
                if (SystemTray.getSystemTray().trayIcons.isNotEmpty()) {
                    throw WindowsTrayFixtureRefused("an existing Java tray icon prevents exclusive fixture ownership")
                }
                val created = ComposeWindow()
                window = created // custody precedes setContent/side effects and every possible failure
                request.value = WindowsTrayCompositionRequest(initial)
                created.title = "VPN Control"
                created.setSize(1, 1)
                created.setLocation(0, 0)
                compositionStarted = true
                created.setContent {
                    val current = request.value
                    VpnControlTheme {
                        // Keep one composition/effect/backend; only production menu state changes.
                        DesktopTrayIcon(
                            appTitle = "VPN Control",
                            connectionActionLabel = current.state.connectionLabel,
                            findBestLabel = "Find best",
                            showWindowLabel = "Show window",
                            hideWindowLabel = "Hide window",
                            exitLabel = "Exit",
                            connectionActionEnabled = true,
                            findBestEnabled = current.state.findBestEnabled,
                            onToggleConnection = {}, onFindBest = {}, onShowWindow = {},
                            onHideWindow = {}, onExit = {},
                            events = object : DesktopTrayEvents {
                                override fun onTrayAvailable() = available.countDown()
                                override fun onTrayUnavailable() {
                                    availabilityFailure = "production tray unavailable"
                                    available.countDown()
                                }
                                override fun onTrayLost() { availabilityFailure = "production tray host was lost" }
                            },
                        )
                        SideEffect { current.applied.countDown() }
                    }
                }
                created.isVisible = true
            }
            if (!available.await(30, TimeUnit.SECONDS)) {
                throw WindowsTrayFixtureRefused("production tray backend did not become available")
            }
            availabilityFailure?.let { throw WindowsTrayFixtureRefused(it) }
            icon = onEventThread {
                SystemTray.getSystemTray().trayIcons.singleOrNull()
                    ?: throw WindowsTrayFixtureRefused("fixture has no unique owned Java tray icon")
            }
        }

        override fun keepingRefusedMoment(sceneId: String, block: () -> Unit) {
            region.engine.keepingRefusedMoment {
                try { block() } catch (failure: WindowsTrayFixtureRefused) {
                    refuseRegion(sceneId, RegionCaptureRefusal.CONTROLS_MISSING, failure.message.orEmpty())
                }
            }
        }

        override fun applyAndAwait(state: WindowsTrayFixtureState) {
            val next = WindowsTrayCompositionRequest(state)
            onEventThread {
                if (window?.isDisplayable != true) throw WindowsTrayFixtureRefused("tray owner window disappeared")
                request.value = next
            }
            if (!next.applied.await(10, TimeUnit.SECONDS)) {
                throw WindowsTrayFixtureRefused("Compose did not apply production tray state $state")
            }
            availabilityFailure?.let { throw WindowsTrayFixtureRefused(it) }
            this.state = state
            menu = null
        }

        override fun readIdentity(): WindowsTrayFixtureIdentity {
            val actualIcon = icon ?: throw WindowsTrayFixtureRefused("owned Java tray icon was not established")
            val (uid, tooltip) = onEventThread {
                availabilityFailure?.let { throw WindowsTrayFixtureRefused(it) }
                if (SystemTray.getSystemTray().trayIcons.none { it === actualIcon }) {
                    throw WindowsTrayFixtureRefused("owned Java tray object is no longer registered")
                }
                WindowsRegionDesktop.awtTrayIconId(actualIcon) to actualIcon.toolTip.orEmpty()
            }
            val location = region.desktop.notifyIcon(uid)
            val fields = location.identity
            val message = fields["message_window"]?.jsonPrimitive?.content.orEmpty()
                .removePrefix("0x").toULongOrNull(16)?.toLong()
                ?: throw WindowsTrayFixtureRefused("owned native tray message HWND unavailable")
            val pid = fields["process_id"]?.jsonPrimitive?.content?.toIntOrNull()
                ?: throw WindowsTrayFixtureRefused("owned native tray PID unavailable")
            val birth = fields["process_birth"]?.jsonPrimitive?.content?.toLongOrNull()
                ?: throw WindowsTrayFixtureRefused("owned native tray process birth unavailable")
            if (fields["uid"]?.jsonPrimitive?.content?.toIntOrNull() != uid) {
                throw WindowsTrayFixtureRefused("owned native tray UID changed")
            }
            return WindowsTrayFixtureIdentity(actualIcon, uid, message, pid, birth, tooltip).also { identity = it }
        }

        override fun openMenuAndObserve(sceneId: String): WindowsTrayMenuObservation {
            popup = openAwtTrayMenuWhenAvailable(sceneId, bounds, checkNotNull(icon)) { popup = it }
            Thread.sleep(300) // retain the original popup settle interval; readiness is observed below
            val observed = onEventThread { observeWindowsTrayMenu(checkNotNull(popup)) }
            menu = observed
            return observed
        }

        override fun capture(sceneId: String) {
            val current = state ?: throw WindowsTrayFixtureRefused("tray state was not applied")
            val observed = menu ?: throw WindowsTrayFixtureRefused("tray menu was not observed")
            val owned = identity ?: throw WindowsTrayFixtureRefused("tray native identity was not observed")
            if (current.sceneId != sceneId || popup?.isShowing != true) {
                throw WindowsTrayFixtureRefused("current owned popup/state does not match $sceneId")
            }
            val evidence = buildJsonObject {
                put("kind", "one-production-registration-state-update")
                put("scene", sceneId)
                put("compose_applied", true)
                put("menu_labels", JsonArray(observed.labels.map { JsonPrimitive(it) }))
                put("find_best_enabled", observed.findBestEnabled)
                put("uid", owned.uid)
                put("message_window", hexHandle(owned.messageWindow))
                put("owner_pid", owned.processId)
                put("owner_birth", owned.processBirth.toString())
            }
            captureWindowsTray(region, sceneId, checkNotNull(popup), checkNotNull(window),
                output, checkNotNull(icon), evidence)
            if (popup?.isShowing != true) throw WindowsTrayFixtureRefused("owned tray popup closed during capture")
        }

        override fun dismissPopup() {
            val ownedPopup = popup ?: return
            popup = null
            onEventThread {
                ownedPopup.isVisible = false
                ownedPopup.dispose()
                if (ownedPopup.isDisplayable || ownedPopup.isShowing) {
                    throw WindowsTrayFixtureRefused("owned popup did not close")
                }
            }
        }

        override fun close() {
            if (closeAttempted) return
            closeAttempted = true
            var failure: Throwable? = null
            fun retain(error: Throwable) {
                if (failure == null) failure = error else failure!!.addSuppressed(error)
            }
            try { dismissPopup() } catch (error: Throwable) { retain(error) }
            try {
                onEventThread {
                    window?.let { it.isVisible = false; it.dispose() }
                    if (window?.isDisplayable == true) throw WindowsTrayFixtureRefused("tray owner window remains displayable")
                    if (Window.getWindows().any { it.name == "vpn-control-tray-menu" && it.isDisplayable }) {
                        throw WindowsTrayFixtureRefused("production tray popup remains after owner disposal")
                    }
                    icon?.let { actual ->
                        if (SystemTray.getSystemTray().trayIcons.any { it === actual }) {
                            throw WindowsTrayFixtureRefused("owned Java tray icon remains registered after owner disposal")
                        }
                    }
                }
                if (compositionStarted && icon == null) {
                    throw WindowsTrayFixtureRefused("partial tray startup cleanup is not positively settled")
                }
            } catch (error: Throwable) { retain(error) }
            try {
                if (settingsCaptured) {
                    if (priorAutoHide == null) System.clearProperty("vpn.control.trayPopupAutoHideMillis")
                    else System.setProperty("vpn.control.trayPopupAutoHideMillis", priorAutoHide)
                }
            } catch (error: Throwable) { retain(error) }
            failure?.let { throw it }
        }
    }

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
                captureWindowsTray(region, sceneId, checkNotNull(awtPopup), window, output.parent,
                    checkNotNull(SystemTray.getSystemTray().trayIcons.singleOrNull()))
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
        output: Path, ownedIcon: TrayIcon, fixtureEvidence: JsonObject? = null) = TrayReplayOs.capture(sceneId, popup, ownedIcon, fixtureEvidence)
}
