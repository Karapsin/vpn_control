package com.kardinal.vpncontrol.desktop

import com.sun.jna.Native
import com.sun.jna.Pointer
import com.sun.jna.Structure
import com.sun.jna.platform.win32.Advapi32Util
import com.sun.jna.platform.win32.Guid
import com.sun.jna.platform.win32.Kernel32
import com.sun.jna.platform.win32.Shell32Util
import com.sun.jna.platform.win32.User32
import com.sun.jna.platform.win32.WinBase
import com.sun.jna.platform.win32.WinDef
import com.sun.jna.platform.win32.WinReg
import com.sun.jna.platform.win32.WinUser
import com.sun.jna.ptr.IntByReference
import com.sun.jna.win32.StdCallLibrary
import com.sun.jna.win32.W32APIOptions
import java.awt.GraphicsEnvironment
import java.awt.Rectangle
import java.awt.Robot
import java.awt.Toolkit
import java.awt.SystemTray
import java.awt.TrayIcon
import java.awt.image.BufferedImage
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.intOrNull

/*
 * Thin Windows glue for NativeRegionCapture.kt: it reads native state into the pure types and
 * applies their plans. Every decision (target choice, placement, occlusion, stability, session
 * restore) lives in the pure logic, which is unit-tested on every host.
 */

@Suppress("FunctionName")
internal interface VisualDwmLibrary : StdCallLibrary {
    fun DwmGetWindowAttribute(window: WinDef.HWND, attribute: Int, value: WinDef.RECT, size: Int): Int
    fun DwmGetWindowAttribute(window: WinDef.HWND, attribute: Int, value: IntByReference, size: Int): Int
    fun DwmSetWindowAttribute(window: WinDef.HWND, attribute: Int, value: IntByReference, size: Int): Int
}

@Suppress("FunctionName")
internal interface VisualUserLibrary : StdCallLibrary {
    fun SystemParametersInfo(action: Int, parameter: Int, value: IntByReference, update: Int): Boolean
    fun SystemParametersInfo(action: Int, parameter: Int, value: Pointer?, update: Int): Boolean
    fun SystemParametersInfo(action: Int, parameter: Int, value: VisualAnimationInfo, update: Int): Boolean
    fun GetCaretBlinkTime(): Int
    fun SetCaretBlinkTime(milliseconds: Int): Boolean
    fun IsChild(parent: WinDef.HWND, window: WinDef.HWND): Boolean
    fun IsHungAppWindow(window: WinDef.HWND): Boolean
    fun GetDlgCtrlID(window: WinDef.HWND): Int
    fun ClientToScreen(window: WinDef.HWND, point: WinDef.POINT): Boolean
    fun SendMessageTimeout(
        window: WinDef.HWND,
        message: Int,
        wParam: WinDef.WPARAM,
        lParam: String?,
        flags: Int,
        timeout: Int,
        result: IntByReference?,
    ): WinDef.LRESULT
}

@Suppress("FunctionName")
internal interface VisualShellLibrary : StdCallLibrary {
    fun Shell_NotifyIconGetRect(identifier: VisualNotifyIconIdentifier, location: WinDef.RECT): Int
}

@Structure.FieldOrder("cbSize", "iMinAnimate")
internal class VisualAnimationInfo : Structure() {
    @JvmField var cbSize: Int = 8
    @JvmField var iMinAnimate: Int = 0
}

@Structure.FieldOrder("cbSize", "hWnd", "uID", "guidItem")
internal class VisualNotifyIconIdentifier : Structure() {
    @JvmField var cbSize: Int = 0
    @JvmField var hWnd: WinDef.HWND? = null
    @JvmField var uID: Int = 0
    @JvmField var guidItem: Guid.GUID = Guid.GUID()
}

internal class WindowsRegionDesktop(private val robot: Robot) : RegionDesktop, NotificationIconVisibilitySource {
    private val user32 = User32.INSTANCE
    private val user by lazy { Native.load("user32", VisualUserLibrary::class.java, W32APIOptions.DEFAULT_OPTIONS) }
    private val dwm by lazy { Native.load("dwmapi", VisualDwmLibrary::class.java, W32APIOptions.DEFAULT_OPTIONS) }
    private val shell by lazy { Native.load("shell32", VisualShellLibrary::class.java, W32APIOptions.DEFAULT_OPTIONS) }

    val processId: Int = ProcessHandle.current().pid().toInt()

    override fun pause(millis: Long) = Thread.sleep(millis)

    override fun screen(): RegionRect = GraphicsEnvironment.getLocalGraphicsEnvironment().defaultScreenDevice.defaultConfiguration
        .bounds.let { RegionRect.sized(it.x, it.y, it.width, it.height) }

    override fun workArea(): RegionRect {
        val configuration = GraphicsEnvironment.getLocalGraphicsEnvironment().defaultScreenDevice.defaultConfiguration
        val bounds = configuration.bounds
        val insets = Toolkit.getDefaultToolkit().getScreenInsets(configuration)
        return RegionRect(bounds.x + insets.left, bounds.y + insets.top, bounds.x + bounds.width - insets.right, bounds.y + bounds.height - insets.bottom)
    }

    /** Native rectangles are device pixels; they equal AWT and Robot coordinates only at 100%. */
    override fun scale(): Pair<Double, Double> = GraphicsEnvironment.getLocalGraphicsEnvironment().defaultScreenDevice
        .defaultConfiguration.defaultTransform.let { it.scaleX to it.scaleY }

    override fun captureScreen(screen: RegionRect): BufferedImage =
        robot.createScreenCapture(Rectangle(screen.left, screen.top, screen.width, screen.height))

    /** Every top-level window in z-order, topmost first. */
    override fun census(): List<NativeWindow> {
        val handles = mutableListOf<WinDef.HWND>()
        check(user32.EnumWindows(WinUser.WNDENUMPROC { window, _ -> handles += window; true }, null)) {
            "Windows top-level window census failed"
        }
        return handles.mapNotNull(::describe)
    }

    override fun window(handle: Long): NativeWindow? = describe(hwnd(handle))

    private fun className(window: WinDef.HWND): String {
        val buffer = CharArray(256)
        return String(buffer, 0, user32.GetClassName(window, buffer, buffer.size).coerceAtLeast(0))
    }

    private fun windowText(window: WinDef.HWND): String {
        val length = user32.GetWindowTextLength(window)
        if (length <= 0) return ""
        val buffer = CharArray(length + 1)
        return String(buffer, 0, user32.GetWindowText(window, buffer, buffer.size).coerceAtLeast(0))
    }

    override fun isHungAppWindow(handle: Long): Boolean = user.IsHungAppWindow(hwnd(handle))

    /** A WM_NULL round trip through the window's thread; SMTO_ABORTIFHUNG returns at once for a hung one. */
    override fun answersWithin(handle: Long, timeoutMillis: Int): Boolean =
        user32.SendMessageTimeout(
            hwnd(handle), WM_NULL, WinDef.WPARAM(0), WinDef.LPARAM(0), SMTO_ABORTIFHUNG, timeoutMillis, WinDef.DWORDByReference(),
        ).toLong() != 0L

    override fun childWindows(handle: Long): List<NativeControl> {
        val children = mutableListOf<WinDef.HWND>()
        user32.EnumChildWindows(hwnd(handle), WinUser.WNDENUMPROC { child, _ -> children += child; true }, null)
        return children.map { child ->
            NativeControl(
                handleOf(child), className(child), windowText(child), user.GetDlgCtrlID(child),
                visible = user32.IsWindowVisible(child),
                enabled = user32.IsWindowEnabled(child),
            )
        }
    }

    override fun clientArea(handle: Long): RegionRect? {
        val window = hwnd(handle)
        val client = WinDef.RECT()
        val origin = WinDef.POINT(0, 0)
        if (!user32.GetClientRect(window, client) || !user.ClientToScreen(window, origin)) return null
        return RegionRect(origin.x + client.left, origin.y + client.top, origin.x + client.right, origin.y + client.bottom)
    }

    private fun describe(window: WinDef.HWND): NativeWindow? {
        if (!user32.IsWindow(window)) return null
        val process = IntByReference()
        user32.GetWindowThreadProcessId(window, process)
        val title = windowText(window)
        val visible = user32.IsWindowVisible(window)
        val style = user32.GetWindowLong(window, WinUser.GWL_STYLE)
        val windowRect = WinDef.RECT().also { user32.GetWindowRect(window, it) }.region()
        var bounds = windowRect
        var source = "window-rect"
        var cloaked = false
        if (visible) {
            val frame = WinDef.RECT()
            if (dwm.DwmGetWindowAttribute(window, DWMWA_EXTENDED_FRAME_BOUNDS, frame, frame.size()) == 0) {
                bounds = frame.region()
                source = "dwm-extended-frame-bounds"
            }
            val cloak = IntByReference()
            cloaked = dwm.DwmGetWindowAttribute(window, DWMWA_CLOAKED, cloak, 4) == 0 && cloak.value != 0
        }
        val owner = user32.GetWindow(window, WinDef.DWORD(GW_OWNER.toLong()))
        return NativeWindow(
            handle = handleOf(window),
            processId = process.value,
            className = className(window),
            title = title,
            visible = visible,
            cloaked = cloaked,
            minimized = style and WS_MINIMIZE != 0,
            bounds = bounds,
            windowRect = windowRect,
            ownerHandle = owner?.let(::handleOf) ?: 0,
            boundsSource = source,
        )
    }

    /** SetWindowPos for windows this process does not own through AWT. */
    fun moveForeign(handle: Long, move: PlacementMove, resize: Boolean) {
        val flags = SWP_NOZORDER or SWP_NOOWNERZORDER or SWP_NOACTIVATE or (if (resize) 0 else SWP_NOSIZE)
        val rect = move.windowRect
        check(user32.SetWindowPos(hwnd(handle), null, rect.left, rect.top, rect.width, rect.height, flags)) {
            "SetWindowPos failed for ${hexHandle(handle)}: ${Kernel32.INSTANCE.GetLastError()}"
        }
    }

    /** Puts [window] directly beneath [above] in z-order without activating either. */
    override fun stackBelow(window: Long, above: Long): Boolean =
        user32.SetWindowPos(hwnd(window), hwnd(above), 0, 0, 0, 0, SWP_NOMOVE or SWP_NOSIZE or SWP_NOACTIVATE or SWP_NOOWNERZORDER)

    /** Best effort: no DWM open/close/move transition while the capture owns the window. */
    override fun disableTransitions(handle: Long): Boolean =
        dwm.DwmSetWindowAttribute(hwnd(handle), DWMWA_TRANSITIONS_FORCEDISABLED, IntByReference(1), 4) == 0

    override fun bringToForeground(handle: Long, pause: () -> Unit): Boolean {
        val target = hwnd(handle)
        repeat(FOREGROUND_ATTEMPTS) {
            if (foregroundHandle() == handle) return true
            val foreground = user32.GetForegroundWindow()
            val current = Kernel32.INSTANCE.GetCurrentThreadId()
            val foregroundThread = foreground?.let { user32.GetWindowThreadProcessId(it, null) } ?: 0
            val attached = foregroundThread != 0 && foregroundThread != current &&
                user32.AttachThreadInput(WinDef.DWORD(current.toLong()), WinDef.DWORD(foregroundThread.toLong()), true)
            try {
                user32.BringWindowToTop(target)
                user32.SetForegroundWindow(target)
            } finally {
                if (attached) {
                    user32.AttachThreadInput(WinDef.DWORD(current.toLong()), WinDef.DWORD(foregroundThread.toLong()), false)
                }
            }
            pause()
        }
        return foregroundHandle() == handle
    }

    override fun foregroundHandle(): Long = user32.GetForegroundWindow()?.let(::handleOf) ?: 0

    /** Keyboard focus of the target's GUI thread; focus must be the target or one of its descendants. */
    override fun focus(handle: Long): JsonObject {
        val target = hwnd(handle)
        val thread = user32.GetWindowThreadProcessId(target, null)
        val info = WinUser.GUITHREADINFO()
        info.cbSize = info.size()
        val read = thread != 0 && user32.GetGUIThreadInfo(thread, info)
        val focus = info.hwndFocus?.let(::handleOf) ?: 0
        val inside = read && focus != 0L && (focus == handle || user.IsChild(target, hwnd(focus)))
        return buildJsonObject {
            put("read", read)
            put("focus", hexHandle(focus))
            put("focus_class", if (focus == 0L) "" else window(focus)?.className.orEmpty())
            put("focus_inside_target", inside)
            put("caret", hexHandle(info.hwndCaret?.let(::handleOf) ?: 0))
        }
    }

    /** Shows focus rectangles and accelerators on the target and its children. */
    override fun showKeyboardCues(handle: Long) {
        user32.SendMessageTimeout(
            hwnd(handle), WM_UPDATEUISTATE,
            WinDef.WPARAM(((UISF_HIDEFOCUS or UISF_HIDEACCEL) shl 16 or UIS_CLEAR).toLong()),
            WinDef.LPARAM(0), SMTO_ABORTIFHUNG, 2_000, WinDef.DWORDByReference(),
        )
    }

    override fun parkCursor(x: Int, y: Int): Boolean {
        robot.mouseMove(x, y)
        val point = WinDef.POINT()
        return user32.GetCursorPos(point) && point.x == x && point.y == y
    }

    /** Closes a hosted runner's leftover paging-file warning; the occlusion guard decides what remains. */
    override fun dismissHostedSystemProperties(pause: () -> Unit): List<String> {
        if (System.getenv("VPN_CONTROL_VISUAL_PROVIDER") != "hosted") return emptyList()
        fun residue() = census().filter { it.visible && it.title.startsWith("System Properties", ignoreCase = true) }
        return dismissForeignResidue(
            maxAttempts = 20,
            residue = { residue().map(NativeWindow::describe) },
            dismiss = {
                residue().forEach { window ->
                    user32.PostMessage(hwnd(window.handle), WinUser.WM_CLOSE, WinDef.WPARAM(0), WinDef.LPARAM(0))
                }
            },
            pause = pause,
        )
    }

    /**
     * The visible taskbar's notification area. Promoted icons show in TrayNotifyWnd's
     * SysPager/ToolbarWindow32; without it, TrayNotifyWnd counts only when its overflow chevron
     * (a Button child) is located too. Windows inside the taskbar only; a shell that exposes
     * neither yields no visible area, and the capture refuses rather than guesses.
     */
    override fun notificationArea(): NotificationArea? {
        val windows = census()
        val taskbar = windows.firstOrNull { it.className == WindowsRegionScenes.TASKBAR_CLASS && it.paints } ?: return null
        val bar = hwnd(taskbar.handle)
        val tray = child(bar, "TrayNotifyWnd")
        val promoted = tray?.let { child(it, "SysPager") }?.let { child(it, "ToolbarWindow32") }
        val chevron = tray?.let { child(it, "Button") }
        fun shown(window: WinDef.HWND?): RegionRect? =
            window?.let(::describe)?.takeIf { it.paints && taskbar.bounds.contains(it.bounds) }?.bounds
        val overflow = windows.filter { it.className in WindowsRegionScenes.NOTIFY_ICON_OVERFLOW_CLASSES && it.paints }
        val chevronRect = shown(chevron)
        shown(promoted)?.let { return NotificationArea(taskbar, it, "TrayNotifyWnd/SysPager/ToolbarWindow32", chevronRect, true, overflow) }
        shown(tray)?.let {
            val detail = if (chevronRect == null) "; native child windows: " + directChildren(checkNotNull(tray)).take(32).joinToString { child ->
                child.describe() + " owner=" + hexHandle(child.ownerHandle) + " visible=" + child.visible + " cloaked=" + child.cloaked + " minimized=" + child.minimized
            } else ""
            return NotificationArea(taskbar, it, "TrayNotifyWnd" + detail, chevronRect, false, overflow)
        }
        val children = directChildren(bar).joinToString { window ->
            window.className + if (window.paints) window.bounds.toString() else "(hidden)"
        }
        return NotificationArea(
            taskbar, null,
            "no visible TrayNotifyWnd inside the taskbar; its child windows: ${children.ifEmpty { "none" }}",
            chevronRect, false, overflow,
        )
    }

    private fun child(parent: WinDef.HWND, className: String): WinDef.HWND? = user32.FindWindowEx(parent, null, className, null)

    private fun directChildren(parent: WinDef.HWND): List<NativeWindow> {
        val children = mutableListOf<NativeWindow>()
        var after: WinDef.HWND? = null
        while (children.size < 64) {
            val next = user32.FindWindowEx(parent, after, null, null) ?: break
            describe(next)?.let(children::add)
            after = next
        }
        return children
    }

    /** Shell_NotifyIconGetRect for this process's AWT tray icon (message window plus uID identity). */
    override fun notifyIcon(uid: Int): NotifyIconLocation {
        val messageWindows = census().filter {
            it.processId == processId && it.className == WindowsRegionScenes.AWT_TRAY_MESSAGE_WINDOW_CLASS
        }
        val identity = buildJsonObject {
            put("kind", "notification-icon")
            put("locator", "Shell_NotifyIconGetRect")
            put("process_id", processId)
            put("process_birth", currentProcessGeneration()?.creationFileTime?.toString().orEmpty())
            put("uid", uid)
            put("message_window", messageWindows.singleOrNull()?.let { hexHandle(it.handle) } ?: "")
            put("message_windows", messageWindows.size)
        }
        val messageWindow = messageWindows.singleOrNull() ?: return NotifyIconLocation(null, identity)
        val identifier = VisualNotifyIconIdentifier().apply {
            hWnd = hwnd(messageWindow.handle)
            uID = uid
            cbSize = size()
        }
        val rect = WinDef.RECT()
        return NotifyIconLocation(if (shell.Shell_NotifyIconGetRect(identifier, rect) == 0) rect.region() else null, identity)
    }

    /** Current JVM generation, read from its native handle rather than a rounded wall-clock instant. */
    private fun currentProcessGeneration(): TrayAccessibilityProcess? {
        val created = WinBase.FILETIME()
        if (!Kernel32.INSTANCE.GetProcessTimes(Kernel32.INSTANCE.GetCurrentProcess(), created,
                WinBase.FILETIME(), WinBase.FILETIME(), WinBase.FILETIME())) return null
        val birth = ((created.dwHighDateTime.toLong() and 0xffffffffL) shl 32) or (created.dwLowDateTime.toLong() and 0xffffffffL)
        val name = CharArray(32768)
        val size = IntByReference(name.size)
        if (!Kernel32.INSTANCE.QueryFullProcessImageName(Kernel32.INSTANCE.GetCurrentProcess(), 0, name, size)) return null
        return TrayAccessibilityProcess(processId, birth, String(name, 0, size.value))
    }

    /** No input: the exact owned icon's native API rectangle and independently observed accessibility identity. */
    override fun readNotifyIconVisibility(uid: Int, timeoutMillis: Long): NotifyIconVisibilityRead {
        fun refused(detail: String) = NotifyIconVisibilityRead(diagnostics = detail)
        val owner = currentProcessGeneration() ?: return refused("owned JVM native process generation is unavailable")
        val icon = SystemTray.getSystemTray().trayIcons.singleOrNull { awtTrayIconId(it) == uid }
            ?: return refused("exact owned AWT icon UID=$uid is absent or ambiguous")
        val tooltip = icon.toolTip.orEmpty()
        if (tooltip.isBlank()) return refused("owned AWT icon has no exact tooltip")
        val location = notifyIcon(uid)
        val rect = location.rect ?: return refused("Shell_NotifyIconGetRect has no rectangle for owned UID=$uid")
        val message = location.identity["message_window"]?.jsonPrimitive?.content.orEmpty()
            .removePrefix("0x").toULongOrNull(16)?.toLong()
            ?: return refused("owned native tray message window is unavailable")
        if (message == 0L || location.identity["process_id"]?.jsonPrimitive?.intOrNull != processId ||
            location.identity["uid"]?.jsonPrimitive?.intOrNull != uid) return refused("owned native tray identity changed")
        val area = notificationArea() ?: return refused("native taskbar is unavailable")
        val systemRoot = System.getenv("SystemRoot")?.takeIf { it.isNotBlank() }
            ?: return refused("Windows system image root is unavailable")
        val request = "requested ownedPID=${owner.processId} birth=${owner.creationFileTime}" +
            " message=${hexHandle(message)} UID=$uid tooltip='${tooltip.take(256)}' ShellRect=$rect" +
            " taskbar=${hexHandle(area.taskbar.handle)} taskbarPID=${area.taskbar.processId}"
        val observed = when (val read = WindowsTrayAccessibility.readAtNativeTrayRect(rect, processId, timeoutMillis)) {
            is TrayAccessibilityReadResult.Observed -> read.facts
            is TrayAccessibilityReadResult.Refused -> return refused((request + "; " + read.diagnostics.joinToString("; ")).take(2048))
        }
        val after = notifyIcon(uid)
        val afterArea = notificationArea()
        if (after.rect != rect || after.identity != location.identity || afterArea?.taskbar != area.taskbar ||
            currentProcessGeneration() != owner || icon !in SystemTray.getSystemTray().trayIcons || icon.toolTip != tooltip) {
            return refused("$request; native owned icon/taskbar/process changed during accessibility read")
        }
        return VerifiedNotifyIconVisibility.verify(
            NotifyIconCaptureBinding(owner, message, uid, tooltip, rect, area.taskbar, systemRoot.trimEnd('\\') + "\\explorer.exe"), observed,
        )
    }

    private var notifyIconReadDiagnostics = emptyList<String>()
    override fun nativeNotifyIconDiagnostics(): List<String> = notifyIconReadDiagnostics.toList()

    override fun notifyIconSettings(): List<NotifyIconEntry>? {
        val errors = mutableListOf<String>()
        notifyIconReadDiagnostics = emptyList()
        val key = WindowsRegionScenes.NOTIFY_ICON_SETTINGS
        if (!Advapi32Util.registryKeyExists(WinReg.HKEY_CURRENT_USER, key)) return null
        // Explorer adds and removes entries while it runs; an entry that vanishes mid-read is skipped.
        return Advapi32Util.registryGetKeys(WinReg.HKEY_CURRENT_USER, key).mapNotNull { name ->
            runCatching {
                val path = "$key\\$name"
                NotifyIconEntry(
                    key = name,
                    executablePath = registryString(path, "ExecutablePath").orEmpty(),
                    uid = registryInt(path, "UID"),
                    promoted = registryInt(path, "IsPromoted"),
                )
            }.onFailure { error ->
                if (errors.size < 16) errors += "$name: ${error.javaClass.simpleName}: ${error.message.orEmpty().take(160)}"
            }.getOrNull()
        }.also { notifyIconReadDiagnostics = errors.toList() }
    }

    override fun setNotifyIconPromoted(key: String, value: Int?) {
        val path = "${WindowsRegionScenes.NOTIFY_ICON_SETTINGS}\\$key"
        if (value == null) {
            Advapi32Util.registryDeleteValue(WinReg.HKEY_CURRENT_USER, path, "IsPromoted")
        } else {
            Advapi32Util.registrySetIntValue(WinReg.HKEY_CURRENT_USER, path, "IsPromoted", value)
        }
    }

    override fun processExecutable(): String = ProcessHandle.current().info().command().orElse("")

    /** Caret blink, animations, keyboard cues, transparency and theme for the capture session. */
    fun sessionSettings(): List<Pair<String, SessionSetting>> = listOf(
        "caret-blink-ms" to sessionSetting("caret-blink-ms", INFINITE_BLINK, { user.GetCaretBlinkTime() }) { value ->
            check(user.SetCaretBlinkTime(value)) { "SetCaretBlinkTime failed" }
        },
        "keyboard-cues" to spiFlag("keyboard-cues", SPI_GETKEYBOARDCUES, SPI_SETKEYBOARDCUES, true),
        "client-area-animation" to spiFlag("client-area-animation", SPI_GETCLIENTAREAANIMATION, SPI_SETCLIENTAREAANIMATION, false),
        "menu-animation" to spiFlag("menu-animation", SPI_GETMENUANIMATION, SPI_SETMENUANIMATION, false),
        "combobox-animation" to spiFlag("combobox-animation", SPI_GETCOMBOBOXANIMATION, SPI_SETCOMBOBOXANIMATION, false),
        "listbox-smooth-scrolling" to spiFlag("listbox-smooth-scrolling", SPI_GETLISTBOXSMOOTHSCROLLING, SPI_SETLISTBOXSMOOTHSCROLLING, false),
        "selection-fade" to spiFlag("selection-fade", SPI_GETSELECTIONFADE, SPI_SETSELECTIONFADE, false),
        "tooltip-animation" to spiFlag("tooltip-animation", SPI_GETTOOLTIPANIMATION, SPI_SETTOOLTIPANIMATION, false),
        "window-animation" to sessionSetting("window-animation", 0, {
            VisualAnimationInfo().also { info ->
                info.cbSize = info.size()
                check(user.SystemParametersInfo(SPI_GETANIMATION, info.size(), info, 0)) { "SPI_GETANIMATION failed" }
            }.iMinAnimate
        }) { value ->
            val info = VisualAnimationInfo().also { it.cbSize = it.size(); it.iMinAnimate = value }
            check(user.SystemParametersInfo(SPI_SETANIMATION, info.size(), info, SPIF_SENDCHANGE)) { "SPI_SETANIMATION failed" }
        },
        "transparency" to personalizeValue("transparency", "EnableTransparency", 0),
        "system-light-theme" to personalizeValue("system-light-theme", "SystemUsesLightTheme", 1),
        "apps-light-theme" to personalizeValue("apps-light-theme", "AppsUseLightTheme", 1),
    )

    private fun spiFlag(name: String, get: Int, set: Int, capture: Boolean): SessionSetting =
        sessionSetting(name, capture, {
            val value = IntByReference()
            check(user.SystemParametersInfo(get, 0, value, 0)) { "SystemParametersInfo($get) failed" }
            value.value != 0
        }) { value ->
            check(user.SystemParametersInfo(set, 0, if (value) Pointer.createConstant(1) else null, SPIF_SENDCHANGE)) {
                "SystemParametersInfo($set) failed"
            }
        }

    private fun personalizeValue(name: String, value: String, capture: Int): SessionSetting =
        sessionSetting<Int?>(name, capture, { registryInt(PERSONALIZE, value) }) { next ->
            if (next == null) {
                Advapi32Util.registryDeleteValue(WinReg.HKEY_CURRENT_USER, PERSONALIZE, value)
            } else {
                Advapi32Util.registrySetIntValue(WinReg.HKEY_CURRENT_USER, PERSONALIZE, value, next)
            }
            user.SendMessageTimeout(
                WinDef.HWND(Pointer.createConstant(HWND_BROADCAST)), WM_SETTINGCHANGE, WinDef.WPARAM(0),
                "ImmersiveColorSet", SMTO_ABORTIFHUNG, 5_000, null,
            )
        }

    private fun registryInt(key: String, value: String): Int? =
        if (Advapi32Util.registryValueExists(WinReg.HKEY_CURRENT_USER, key, value)) {
            Advapi32Util.registryGetIntValue(WinReg.HKEY_CURRENT_USER, key, value)
        } else {
            null
        }

    private fun registryString(key: String, value: String): String? =
        if (Advapi32Util.registryValueExists(WinReg.HKEY_CURRENT_USER, key, value)) {
            runCatching { Advapi32Util.registryGetStringValue(WinReg.HKEY_CURRENT_USER, key, value) }.getOrNull()
        } else {
            null
        }

    override fun knownFolderPath(guid: String): String? =
        runCatching { Shell32Util.getKnownFolderPath(Guid.GUID.fromString("{$guid}")) }.getOrNull()

    private fun WinDef.RECT.region(): RegionRect = RegionRect(left, top, right, bottom)

    companion object {
        private const val DWMWA_TRANSITIONS_FORCEDISABLED = 3
        private const val DWMWA_EXTENDED_FRAME_BOUNDS = 9
        private const val DWMWA_CLOAKED = 14
        private const val GW_OWNER = 4
        private const val WS_MINIMIZE = 0x20000000
        private const val SWP_NOSIZE = 0x0001
        private const val SWP_NOMOVE = 0x0002
        private const val SWP_NOZORDER = 0x0004
        private const val SWP_NOACTIVATE = 0x0010
        private const val SWP_NOOWNERZORDER = 0x0200
        private const val WM_NULL = 0x0000
        private const val WM_SETTINGCHANGE = 0x001A
        private const val WM_UPDATEUISTATE = 0x0128
        private const val UIS_CLEAR = 2
        private const val UISF_HIDEFOCUS = 0x1
        private const val UISF_HIDEACCEL = 0x2
        private const val SMTO_ABORTIFHUNG = 0x0002
        private const val HWND_BROADCAST = 0xFFFFL
        private const val SPIF_SENDCHANGE = 0x0002
        private const val SPI_GETANIMATION = 0x0048
        private const val SPI_SETANIMATION = 0x0049
        private const val SPI_GETMENUANIMATION = 0x1002
        private const val SPI_SETMENUANIMATION = 0x1003
        private const val SPI_GETCOMBOBOXANIMATION = 0x1004
        private const val SPI_SETCOMBOBOXANIMATION = 0x1005
        private const val SPI_GETLISTBOXSMOOTHSCROLLING = 0x1006
        private const val SPI_SETLISTBOXSMOOTHSCROLLING = 0x1007
        private const val SPI_GETKEYBOARDCUES = 0x100A
        private const val SPI_SETKEYBOARDCUES = 0x100B
        private const val SPI_GETSELECTIONFADE = 0x1014
        private const val SPI_SETSELECTIONFADE = 0x1015
        private const val SPI_GETTOOLTIPANIMATION = 0x1016
        private const val SPI_SETTOOLTIPANIMATION = 0x1017
        private const val SPI_GETCLIENTAREAANIMATION = 0x1042
        private const val SPI_SETCLIENTAREAANIMATION = 0x1043
        private const val FOREGROUND_ATTEMPTS = 10
        private const val PERSONALIZE = "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize"

        /** GetCaretBlinkTime/SetCaretBlinkTime use INFINITE (0xFFFFFFFF) for "does not blink". */
        const val INFINITE_BLINK = -1

        fun hwnd(handle: Long): WinDef.HWND = WinDef.HWND(Pointer(handle))

        fun handleOf(window: WinDef.HWND): Long = Pointer.nativeValue(window.pointer)

        /** java.awt.TrayIcon.id is the uID AWT passes to Shell_NotifyIcon with its message window. */
        fun awtTrayIconId(icon: TrayIcon): Int =
            TrayIcon::class.java.getDeclaredField("id").apply { isAccessible = true }.getInt(icon)
    }
}
