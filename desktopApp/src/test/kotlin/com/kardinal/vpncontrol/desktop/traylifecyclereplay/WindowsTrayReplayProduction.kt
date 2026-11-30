package com.kardinal.vpncontrol.desktop.traylifecyclereplay

import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import com.sun.jna.platform.win32.User32
import dorkbox.systemTray.MenuItem as DorkboxMenuItem
import dorkbox.systemTray.Separator as DorkboxSeparator
import dorkbox.systemTray.SystemTray as DorkboxSystemTray
import java.awt.BasicStroke
import java.awt.Color as AwtColor
import java.awt.Cursor
import java.awt.Dimension
import java.awt.GradientPaint
import java.awt.GraphicsEnvironment
import java.awt.Graphics
import java.awt.Graphics2D
import java.awt.Image
import java.awt.MouseInfo
import java.awt.Point
import java.awt.Polygon
import java.awt.RenderingHints
import java.awt.TrayIcon
import java.awt.Window
import java.awt.event.MouseAdapter
import java.awt.event.MouseEvent
import java.awt.image.BufferedImage
import java.net.URL
import java.util.concurrent.atomic.AtomicBoolean
import javax.imageio.ImageIO
import javax.swing.BorderFactory
import javax.swing.BoxLayout
import javax.swing.JLabel
import javax.swing.JPanel
import javax.swing.JSeparator
import javax.swing.JWindow
import javax.swing.SwingUtilities
import javax.swing.Timer
import kotlin.concurrent.thread
import kotlin.math.roundToInt
import java.awt.SystemTray as AwtSystemTray


@Composable
internal fun DesktopTrayIcon(
    appTitle: String,
    connectionActionLabel: String,
    findBestLabel: String,
    showWindowLabel: String,
    hideWindowLabel: String,
    exitLabel: String,
    connectionActionEnabled: Boolean,
    findBestEnabled: Boolean,
    onToggleConnection: () -> Unit,
    onFindBest: () -> Unit,
    onShowWindow: () -> Unit,
    onHideWindow: () -> Unit,
    onExit: () -> Unit,
    events: DesktopTrayEvents,
) {
    val currentAppTitle = rememberUpdatedState(appTitle)
    val currentMenuState = rememberUpdatedState(
        TrayMenuState(
            connectionActionLabel = connectionActionLabel,
            findBestLabel = findBestLabel,
            showWindowLabel = showWindowLabel,
            hideWindowLabel = hideWindowLabel,
            exitLabel = exitLabel,
            connectionActionEnabled = connectionActionEnabled,
            findBestEnabled = findBestEnabled,
            onToggleConnection = onToggleConnection,
            onFindBest = onFindBest,
            onShowWindow = onShowWindow,
            onHideWindow = onHideWindow,
            onExit = onExit,
        ),
    )
    val trayHandleHolder = remember { DesktopTrayHandleHolder() }

    SideEffect {
        trayHandleHolder.update(appTitle, currentMenuState.value)
    }

    DisposableEffect(Unit) {
        val stop = startDesktopTray(
            installer = AsyncDesktopTrayBackendInstaller(createDesktopTrayBackendInstaller()),
            holder = trayHandleHolder,
            appTitle = { currentAppTitle.value },
            menuState = { currentMenuState.value },
            events = events,
        )
        onDispose { stop() }
    }
}

internal interface DesktopTrayEvents {
    /** The tray is confirmed usable: a close or a gui hide may put the window there. */
    fun onTrayAvailable()

    /** There is no tray for this GUI, and none will come. */
    fun onTrayUnavailable()

    /** The tray was available and its host went away (Windows: the notification area); it may come back. */
    fun onTrayLost()
}

internal fun startDesktopTray(
    installer: AsyncDesktopTrayBackendInstaller,
    holder: DesktopTrayHandleHolder,
    appTitle: () -> String,
    menuState: () -> TrayMenuState,
    events: DesktopTrayEvents,
    dispatch: (() -> Unit) -> Unit = { action -> SwingUtilities.invokeLater(action) },
): () -> Unit {
    val disposed = AtomicBoolean(false)
    fun deliver(report: DesktopTrayEvents.() -> Unit) {
        dispatch {
            if (!disposed.get()) events.report()
        }
    }
    installer.install(
        appTitle = appTitle,
        menuState = menuState,
        onAvailable = { deliver { onTrayAvailable() } },
        onUnavailable = { deliver { onTrayUnavailable() } },
        onLost = { deliver { onTrayLost() } },
    ) { trayHandle ->
        val accepted = holder.install(trayHandle)
        if (accepted && trayHandle == null) {
            deliver { onTrayUnavailable() }
        }
    }
    return {
        disposed.set(true)
        holder.dispose()
    }
}

internal interface DesktopTrayHandle {
    fun update(appTitle: String, menuState: TrayMenuState)

    fun dispose()
}

internal interface DesktopTrayBackend {
    /** [onLost]: an available tray's host went away; [onAvailable] follows if it comes back. */
    fun install(
        appTitle: () -> String,
        menuState: () -> TrayMenuState,
        onAvailable: () -> Unit,
        onUnavailable: () -> Unit,
        onLost: () -> Unit,
    ): DesktopTrayHandle?
}

internal class DesktopTrayBackendInstaller(
    private val backends: List<DesktopTrayBackend>,
) {
    fun install(
        appTitle: () -> String,
        menuState: () -> TrayMenuState,
        onAvailable: () -> Unit = {},
        onUnavailable: () -> Unit = {},
        onLost: () -> Unit = {},
    ): DesktopTrayHandle? {
        for (backend in backends) {
            val handle = runCatching {
                backend.install(
                    appTitle = appTitle,
                    menuState = menuState,
                    onAvailable = onAvailable,
                    onUnavailable = onUnavailable,
                    onLost = onLost,
                )
            }.getOrNull()
            if (handle != null) return handle
        }
        return null
    }
}

internal class AsyncDesktopTrayBackendInstaller(
    private val installer: DesktopTrayBackendInstaller,
    private val launchWorker: ((() -> Unit) -> Unit) = { task ->
        thread(
            start = true,
            isDaemon = true,
            name = "vpn-control-tray-install",
            block = task,
        )
    },
) {
    fun install(
        appTitle: () -> String,
        menuState: () -> TrayMenuState,
        onAvailable: () -> Unit,
        onUnavailable: () -> Unit,
        onLost: () -> Unit = {},
        onComplete: (DesktopTrayHandle?) -> Unit,
    ) {
        launchWorker {
            onComplete(
                installer.install(
                    appTitle = appTitle,
                    menuState = menuState,
                    onAvailable = onAvailable,
                    onUnavailable = onUnavailable,
                    onLost = onLost,
                ),
            )
        }
    }
}

internal class DesktopTrayHandleHolder {
    private var handle: DesktopTrayHandle? = null
    private var latestAppTitle: String? = null
    private var latestMenuState: TrayMenuState? = null
    private var disposed = false

    @Synchronized
    fun update(appTitle: String, menuState: TrayMenuState) {
        latestAppTitle = appTitle
        latestMenuState = menuState
        handle?.update(appTitle, menuState)
    }

    @Synchronized
    fun install(candidate: DesktopTrayHandle?): Boolean {
        if (disposed) {
            candidate?.dispose()
            return false
        }
        handle = candidate
        val appTitle = latestAppTitle
        val menuState = latestMenuState
        if (candidate != null && appTitle != null && menuState != null) {
            candidate.update(appTitle, menuState)
        }
        return true
    }

    @Synchronized
    fun dispose() {
        if (disposed) return
        disposed = true
        handle?.dispose()
        handle = null
    }
}

internal data class TrayMenuState(
    val connectionActionLabel: String,
    val findBestLabel: String,
    val showWindowLabel: String,
    val hideWindowLabel: String,
    val exitLabel: String,
    val connectionActionEnabled: Boolean,
    val findBestEnabled: Boolean,
    val onToggleConnection: () -> Unit,
    val onFindBest: () -> Unit,
    val onShowWindow: () -> Unit,
    val onHideWindow: () -> Unit,
    val onExit: () -> Unit,
)

private class TrayMenuPanel(
    connectionActionLabel: String,
    findBestLabel: String,
    showWindowLabel: String,
    hideWindowLabel: String,
    exitLabel: String,
    connectionActionEnabled: Boolean,
    findBestEnabled: Boolean,
    onToggleConnection: () -> Unit,
    onFindBest: () -> Unit,
    onShowWindow: () -> Unit,
    onHideWindow: () -> Unit,
    onExit: () -> Unit,
) : RoundedPanel() {
    init {
        layout = BoxLayout(this, BoxLayout.Y_AXIS)
        border = BorderFactory.createEmptyBorder(8, 8, 8, 8)
        add(row(showWindowLabel, true, onShowWindow))
        add(row(hideWindowLabel, true, onHideWindow))
        add(separator())
        add(row(connectionActionLabel, connectionActionEnabled, onToggleConnection))
        add(row(findBestLabel, findBestEnabled, onFindBest))
        add(separator())
        add(row(exitLabel, true, onExit))
    }

    private fun separator(): JSeparator {
        return JSeparator().apply {
            foreground = AwtColor(80, 112, 140)
            background = AwtColor(42, 58, 76)
            border = BorderFactory.createEmptyBorder(7, 0, 7, 0)
            alignmentX = LEFT_ALIGNMENT
        }
    }

    private fun row(
        title: String,
        enabled: Boolean,
        action: () -> Unit,
    ): JPanel {
        return TrayMenuRow(title, enabled, action).apply {
            alignmentX = LEFT_ALIGNMENT
        }
    }
}

private open class RoundedPanel : JPanel() {
    init {
        isOpaque = false
    }

    override fun paintComponent(graphics: Graphics) {
        val g = graphics.create() as Graphics2D
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
        g.paint = GradientPaint(
            0f,
            0f,
            AwtColor(18, 31, 45, 248),
            0f,
            height.toFloat(),
            AwtColor(7, 16, 30, 248),
        )
        g.fillRoundRect(0, 0, width - 1, height - 1, 18, 18)
        g.color = AwtColor(118, 162, 225, 130)
        g.stroke = BasicStroke(1.2f)
        g.drawRoundRect(0, 0, width - 1, height - 1, 18, 18)
        g.dispose()
        super.paintComponent(graphics)
    }
}

private class TrayMenuRow(
    title: String,
    enabled: Boolean,
    private val action: () -> Unit,
) : JPanel() {
    private var hovered = false

    init {
        isOpaque = false
        layout = BoxLayout(this, BoxLayout.X_AXIS)
        border = BorderFactory.createEmptyBorder(9, 12, 9, 12)
        preferredSize = java.awt.Dimension(176, 38)
        maximumSize = java.awt.Dimension(176, 38)
        cursor = if (enabled) Cursor.getPredefinedCursor(Cursor.HAND_CURSOR) else Cursor.getDefaultCursor()

        add(JLabel(title).apply {
            foreground = if (enabled) AwtColor.WHITE else AwtColor(122, 139, 154)
            font = font.deriveFont(java.awt.Font.BOLD, 13f)
        })

        addMouseListener(
            object : MouseAdapter() {
                override fun mouseEntered(event: MouseEvent) {
                    if (enabled) {
                        hovered = true
                        repaint()
                    }
                }

                override fun mouseExited(event: MouseEvent) {
                    hovered = false
                    repaint()
                }

                override fun mouseReleased(event: MouseEvent) {
                    if (enabled) {
                        action()
                    }
                }
            },
        )
    }

    override fun paintComponent(graphics: Graphics) {
        val g = graphics.create() as Graphics2D
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
        if (hovered) {
            g.color = AwtColor(72, 123, 181, 92)
            g.fillRoundRect(0, 3, width, height - 6, 14, 14)
        }
        g.dispose()
        super.paintComponent(graphics)
    }
}

private fun createDesktopTrayBackendInstaller(): DesktopTrayBackendInstaller =
    DesktopTrayBackendInstaller(listOf(TrayReplayOs.backend))
