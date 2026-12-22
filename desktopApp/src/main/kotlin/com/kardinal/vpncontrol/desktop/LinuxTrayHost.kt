package com.kardinal.vpncontrol.desktop

import com.sun.jna.NativeLibrary
import com.sun.jna.Pointer
import com.sun.jna.Structure
import com.sun.jna.ptr.IntByReference
import dorkbox.jna.linux.GtkEventDispatch
import dorkbox.systemTray.SystemTray
import java.util.Timer
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.schedule

/**
 * Dorkbox 4.4 accepts an image even when its icon has no host. Its public menu is
 * the native tray object, but the native handle is private. Restrict access to the
 * two known peer types and read the live GObject only on its owning GTK thread.
 * A changed backend or a failed query must never authorize hiding the window.
 */
internal fun observeLinuxTrayHost(tray: SystemTray, onChange: (Boolean) -> Unit): AutoCloseable {
    val menu = tray.menu
    val field = when (tray.type) {
        SystemTray.TrayType.Gtk -> "trayIcon"
        SystemTray.TrayType.AppIndicator -> "appIndicator"
        else -> error("Unsupported native Linux tray peer")
    }
    val handle = menu.javaClass.getDeclaredField(field).apply { isAccessible = true }
    val disposed = AtomicBoolean()
    val pending = AtomicBoolean()
    val timer = Timer("vpn-control-linux-tray-host", true)
    timer.schedule(0L, 500L) {
        if (disposed.get() || !pending.compareAndSet(false, true)) return@schedule
        runCatching {
            GtkEventDispatch.dispatch {
                try {
                    if (!disposed.get()) {
                        val hosted = runCatching {
                            when (val value = handle.get(menu)) {
                                is Pointer -> LinuxTrayProperties.embedded(value)
                                is Structure -> LinuxTrayProperties.connected(value.pointer)
                                else -> false
                            }
                        }.getOrDefault(false)
                        if (!disposed.get()) onChange(hosted)
                    }
                } finally {
                    pending.set(false)
                }
            }
        }.onFailure {
            pending.set(false)
            if (!disposed.get()) onChange(false)
        }
    }
    return AutoCloseable {
        disposed.set(true)
        timer.cancel()
    }
}

private object LinuxTrayProperties {
    private val get = NativeLibrary.getInstance("gobject-2.0").getFunction("g_object_get")

    private fun property(icon: Pointer, name: String): Int {
        val result = IntByReference()
        get.invokeVoid(arrayOf(icon, name, result, null))
        return result.value
    }

    fun embedded(icon: Pointer): Boolean =
        property(icon, "visible") != 0 && property(icon, "embedded") != 0

    fun connected(indicator: Pointer): Boolean =
        property(indicator, "connected") != 0 && property(indicator, "status") != 0
}
