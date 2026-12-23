package com.kardinal.vpncontrol.desktop

import com.sun.jna.NativeLibrary
import com.sun.jna.Pointer
import com.sun.jna.Structure
import com.sun.jna.ptr.IntByReference
import com.sun.jna.ptr.PointerByReference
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
    val notifier = LinuxNotifier()
    fun report(hosted: Boolean) {
        pending.set(false)
        if (!disposed.get()) onChange(hosted)
    }
    timer.schedule(0L, 500L) {
        if (disposed.get() || !pending.compareAndSet(false, true)) return@schedule
        runCatching {
            GtkEventDispatch.dispatch {
                if (disposed.get()) return@dispatch
                runCatching {
                    when (val value = handle.get(menu)) {
                        is Pointer -> report(LinuxTrayProperties.embedded(value))
                        is Structure -> {
                            val id = LinuxTrayProperties.id(value.pointer)
                            timer.schedule(0L) {
                                if (!disposed.get()) {
                                    report(runCatching { notifier.hosted(id, disposed::get) }.getOrDefault(false))
                                }
                            }
                        }
                        else -> report(false)
                    }
                }.onFailure { report(false) }
            }
        }.onFailure { report(false) }
    }
    return AutoCloseable {
        disposed.set(true)
        timer.cancel()
        notifier.close()
    }
}

private object LinuxTrayProperties {
    private val free = NativeLibrary.getInstance("glib-2.0").getFunction("g_free")
    private val get = NativeLibrary.getInstance("gobject-2.0").getFunction("g_object_get")

    private fun booleanProperty(icon: Pointer, name: String): Boolean {
        val result = IntByReference()
        get.invokeVoid(arrayOf(icon, name, result, null))
        return result.value != 0
    }

    fun embedded(icon: Pointer): Boolean =
        booleanProperty(icon, "visible") && booleanProperty(icon, "embedded")

    // AppIndicator status is a string, unlike GtkStatusIcon boolean properties.
    // Read only the immutable ID here. Status comes from typed item properties.
    fun id(indicator: Pointer): String {
        val result = PointerByReference()
        get.invokeVoid(arrayOf(indicator, "id", result, null))
        val text = checkNotNull(result.value)
        return try {
            text.getString(0).also { check(it.isNotBlank()) }
        } finally {
            free.invokeVoid(arrayOf(text))
        }
    }
}
