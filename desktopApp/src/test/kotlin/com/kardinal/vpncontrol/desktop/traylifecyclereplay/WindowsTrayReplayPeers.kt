package com.kardinal.vpncontrol.desktop.traylifecyclereplay

import androidx.compose.runtime.AbstractApplier
import androidx.compose.runtime.BroadcastFrameClock
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Composition
import androidx.compose.runtime.Recomposer
import androidx.compose.runtime.snapshots.Snapshot
import com.kardinal.vpncontrol.desktop.*
import java.awt.Container
import java.awt.image.BufferedImage
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicReference
import javax.swing.JPanel
import kotlinx.coroutines.*
import kotlinx.serialization.json.*

/** No native window: each setContent owns one actual Compose runtime and real effects. */
internal class ReplayComposition : AutoCloseable {
    private val dispatcher = Executors.newSingleThreadExecutor { Thread(it, "tray-consumer-replay").apply { isDaemon = true } }.asCoroutineDispatcher()
    private val clock = BroadcastFrameClock()
    private val scope = CoroutineScope(SupervisorJob() + dispatcher + clock)
    private val recomposer = Recomposer(scope.coroutineContext)
    private val failure = AtomicReference<Throwable>()
    private val runner = scope.launch { try { recomposer.runRecomposeAndApplyChanges() } catch (t: Throwable) {
        if (t !is CancellationException) failure.set(t)
    } }
    private val frames = scope.launch {
        while (isActive) {
            Snapshot.sendApplyNotifications()
            clock.sendFrame(java.lang.System.nanoTime())
            delay(2)
        }
    }
    private val composition = Composition(object : AbstractApplier<Unit>(Unit) {
        override fun onClear() = Unit
        override fun insertBottomUp(index: Int, instance: Unit) = error("unexpected UI node")
        override fun insertTopDown(index: Int, instance: Unit) = error("unexpected UI node")
        override fun move(from: Int, to: Int, count: Int) = error("unexpected UI node move")
        override fun remove(index: Int, count: Int) = error("unexpected UI node removal")
    }, recomposer)
    fun setContent(content: @Composable () -> Unit) { composition.setContent(content) }
    override fun close() {
        composition.dispose()
        recomposer.cancel()
        frames.cancel()
        runBlocking { withTimeout(5_000) { runner.join(); recomposer.join(); frames.join() } }
        scope.cancel()
        dispatcher.close()
        failure.get()?.let { throw it }
    }
}

internal open class ReplayWindow : JPanel() {
    private var alive = true
    private var shown = false
    var title: String = ""
    var registration: ReplayTrayIcon? = null
    init { synchronized(windows) { windows += this } }
    override fun setVisible(value: Boolean) { shown = value }
    override fun isVisible(): Boolean = shown
    override fun isShowing(): Boolean = alive && shown
    override fun isDisplayable(): Boolean = alive
    open fun dispose() { shown = false; alive = false; removeAll() }
    companion object {
        private val windows = mutableListOf<ReplayWindow>()
        fun getWindows(): Array<ReplayWindow> = synchronized(windows) { windows.toTypedArray() }
        fun resetClosed() = synchronized(windows) { check(windows.none { it.isDisplayable }); windows.clear() }
    }
}

internal class ReplayComposeWindow : ReplayWindow() {
    private var composition: ReplayComposition? = null
    fun setContent(content: @Composable () -> Unit) {
        check(composition == null) { "unexpected second setContent on one window peer" }
        composition = ReplayComposition().also { it.setContent(content) }
    }
    override fun dispose() {
        val owned = composition
        composition = null
        try { owned?.close() } finally { super.dispose() }
    }
}

internal class ReplayTrayIcon(val uid: Int, var toolTip: String, val menuState: () -> TrayMenuState)
internal object ReplaySystemTray {
    fun getSystemTray() = this
    val trayIcons: Array<ReplayTrayIcon> get() = TrayReplayOs.icons()
}
internal object ReplayDorkboxSystemTray {
    enum class TrayType { Auto, Gtk }
    var FORCE_TRAY_TYPE = TrayType.Auto
}
internal data class ReplayCapture(val scene: String, val registration: ReplayTrayIcon,
    val actualMenu: WindowsTrayMenuObservation, val fixtureEvidence: JsonObject?)

/** Only OS registration/popup/capture operations are peers; menu state always comes from production. */
internal object TrayReplayOs {
    private val active = linkedSetOf<ReplayTrayIcon>()
    val installed = mutableListOf<ReplayTrayIcon>()
    val removed = mutableListOf<ReplayTrayIcon>()
    val captures = mutableListOf<ReplayCapture>()
    val backend = object : DesktopTrayBackend {
        override fun install(appTitle: () -> String, menuState: () -> TrayMenuState,
            onAvailable: () -> Unit, onUnavailable: () -> Unit, onLost: () -> Unit): DesktopTrayHandle {
            val icon = synchronized(TrayReplayOs) {
                ReplayTrayIcon(installed.size + 1, appTitle(), menuState).also { active += it; installed += it }
            }
            onAvailable()
            return object : DesktopTrayHandle {
                override fun update(appTitle: String, menuState: TrayMenuState) { icon.toolTip = appTitle }
                override fun dispose() = synchronized(TrayReplayOs) {
                    check(active.remove(icon)) { "registration disposal replayed" }
                    ReplayWindow.getWindows().filter { it.registration === icon }.forEach { it.dispose() }
                    removed += icon
                }
            }
        }
    }
    @Synchronized fun icons(): Array<ReplayTrayIcon> = active.toTypedArray()
    @Synchronized fun reset() {
        check(active.isEmpty()) { "previous registration is still live" }
        ReplayWindow.resetClosed()
        installed.clear(); removed.clear(); captures.clear()
    }
    fun openPopup(owned: ReplayTrayIcon?): ReplayWindow {
        val icon = synchronized(this) {
            (owned ?: active.single()).also { check(it in active) { "popup requested for an absent registration" } }
        }
        val state = icon.menuState() // real rememberUpdatedState supplier; never built from sceneId
        val constructor = Class.forName("com.kardinal.vpncontrol.desktop.traylifecyclereplay.TrayMenuPanel")
            .declaredConstructors.single().apply { isAccessible = true }
        val panel = constructor.newInstance(state.connectionActionLabel, state.findBestLabel,
            state.showWindowLabel, state.hideWindowLabel, state.exitLabel, state.connectionActionEnabled,
            state.findBestEnabled, state.onToggleConnection, state.onFindBest, state.onShowWindow,
            state.onHideWindow, state.onExit) as Container
        return ReplayWindow().apply {
            name = "vpn-control-tray-menu"
            registration = icon
            add(panel)
            isVisible = true
        }
    }
    @Synchronized fun capture(scene: String, popup: ReplayWindow, owned: ReplayTrayIcon?, fixture: JsonObject?) {
        check(popup.isShowing)
        val icon = checkNotNull(popup.registration)
        check(icon in active && (owned == null || owned === icon))
        val menu = observeWindowsTrayMenu(popup)
        captures += ReplayCapture(scene, icon, menu, fixture)
    }
}

/** Session/identity observations only, never a native visibility acceptance oracle. */
internal class ReplayWindowsRegionDesktop(robot: Unit) : RegionDesktop {
    val processId = 31
    fun sessionSettings(): List<Pair<String, SessionSetting>> = emptyList()
    override fun notifyIcon(uid: Int): NotifyIconLocation {
        val icon = TrayReplayOs.icons().single { it.uid == uid }
        return NotifyIconLocation(RegionRect(0, 0, 32, 48), buildJsonObject {
            put("uid", icon.uid); put("message_window", "0x" + (100 + icon.uid).toString(16))
            put("process_id", processId); put("process_birth", "41")
        })
    }
    override fun screen() = RegionRect(0, 0, 1280, 800)
    override fun workArea() = screen()
    override fun scale() = 1.0 to 1.0
    override fun census(): List<NativeWindow> = error("unexpected native census")
    override fun window(handle: Long): NativeWindow? = error("unexpected native window")
    override fun captureScreen(screen: RegionRect) = BufferedImage(screen.width, screen.height, BufferedImage.TYPE_INT_ARGB)
    override fun disableTransitions(handle: Long): Boolean = error("unexpected transition")
    override fun stackBelow(window: Long, above: Long): Boolean = error("unexpected stacking")
    override fun showKeyboardCues(handle: Long): Unit = error("unexpected keyboard")
    override fun bringToForeground(handle: Long, pause: () -> Unit): Boolean = error("unexpected foreground")
    override fun foregroundHandle(): Long = error("unexpected foreground")
    override fun focus(handle: Long): JsonObject = error("unexpected focus")
    override fun parkCursor(x: Int, y: Int): Boolean = error("unexpected cursor")
    override fun dismissHostedSystemProperties(pause: () -> Unit): List<String> = error("unexpected system dialog")
    override fun pause(millis: Long): Unit = error("unexpected native pause")
    override fun notificationArea(): NotificationArea? = error("unexpected notification area")
    override fun notifyIconSettings(): List<NotifyIconEntry>? = error("unexpected registry read")
    override fun setNotifyIconPromoted(key: String, value: Int?): Unit = error("unexpected registry write")
    override fun processExecutable(): String = error("unexpected executable probe")
    override fun knownFolderPath(guid: String): String? = error("unexpected known-folder probe")
    override fun isHungAppWindow(handle: Long): Boolean = error("unexpected native readiness")
    override fun answersWithin(handle: Long, timeoutMillis: Int): Boolean = error("unexpected native readiness")
    override fun childWindows(handle: Long): List<NativeControl> = error("unexpected controls")
    override fun clientArea(handle: Long): RegionRect? = error("unexpected client area")
    companion object { fun awtTrayIconId(icon: ReplayTrayIcon): Int = icon.uid }
}
