package com.kardinal.vpncontrol.desktop

import com.sun.jna.Library
import com.sun.jna.Native
import com.sun.jna.NativeLong
import com.sun.jna.Pointer
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

internal data class NotifierAddress(
    val watcher: String,
    val sender: String,
    val path: String,
)

internal data class NotifierItem(
    val address: NotifierAddress,
    val status: String,
    val iconName: String,
    val menu: String,
)

/**
 * An exported item alone cannot make a hidden window accessible. Check the
 * watcher's list on each sample, even when the native backend says connected.
 * If the same export remains missing, announce it once per watcher and sender.
 * Only a later positive observation confirms that the host received the item.
 */
internal class NotifierRegistration {
    private var missing: NotifierAddress? = null
    private val attempted = mutableSetOf<NotifierAddress>()

    fun observe(item: NotifierItem?, registered: Set<String>, announce: () -> Unit): Boolean {
        val previous = missing
        missing = null
        if (item == null || item.status != "Active" || item.iconName.isBlank()) return false
        val address = item.address
        val path = address.path
        if (item.menu != "$path/Menu") return false

        // Plasma lists sender plus path. GNOME can return just the submitted path.
        // A conflicting sender makes a path-only entry ambiguous.
        val identity = address.sender + path
        if (registered.any { it.endsWith(path) && it != identity && it != path }) return false
        if (identity in registered || path in registered) return true

        missing = address
        if (previous == address && attempted.add(address)) announce()
        return false
    }
}

private const val WATCHER = "org.kde.StatusNotifierWatcher"
private const val BUS = "org.freedesktop.DBus"
private val invalidIdChar = Regex("[^a-zA-Z0-9]")

/**
 * Runs on the tray timer, outside GTK and the EDT. Use AppIndicator's shared
 * GIO session because a path belongs to the connection that registered it.
 */
internal class LinuxNotifier : AutoCloseable {
    private val registration = NotifierRegistration()

    // Only the timer worker checks out the connection. Never wait on GTK or
    // the EDT to dispose an in-flight query. Its finally returns the reference.
    private val idle = AtomicReference<Pointer?>()

    override fun close() {
        idle.getAndSet(null)?.let { gio.g_object_unref(it) }
    }

    fun hosted(id: String, disposed: () -> Boolean): Boolean {
        return try {
            val connection = idle.getAndSet(null) ?: sessionBus()
            try {
                val bus = Session(connection)
                val sender = checkNotNull(gio.g_dbus_connection_get_unique_name(connection))
                val watcher = bus.owner()
                val path = "/org/ayatana/NotificationItem/" + id.replace(invalidIdChar, "_")
                val item = bus.properties(sender, path, "org.kde.StatusNotifierItem") { properties ->
                    NotifierItem(
                        address = NotifierAddress(watcher, sender, path),
                        status = properties.field("Status", "s") { it.text() },
                        iconName = properties.field("IconName", "s") { it.text() },
                        menu = properties.field("Menu", "o") { it.text() },
                    )
                }
                val registered = bus.properties(watcher, "/StatusNotifierWatcher", WATCHER) { properties ->
                    check(properties.field("IsStatusNotifierHostRegistered", "b") { gio.g_variant_get_boolean(it) != 0 })
                    properties.field("RegisteredStatusNotifierItems", "as") { items ->
                        val count = gio.g_variant_n_children(items).toLong()
                        check(count in 0..4096)
                        (0 until count.toInt()).mapTo(mutableSetOf()) { items.child(it) { value -> value.text() } }
                    }
                }
                check(bus.owner() == watcher && !disposed())
                registration.observe(item, registered) {
                    bus.call(watcher, "/StatusNotifierWatcher", WATCHER, "RegisterStatusNotifierItem", path, "()") {}
                }
            } finally {
                val closed = gio.g_dbus_connection_is_closed(connection) != 0
                idle.set(connection)
                if (disposed() || closed) close()
            }
        } catch (_: Exception) {
            registration.observe(null, emptySet()) {}
        }
    }
}

// The shared connection normally exists already. Bound initial discovery as well
// as individual RPCs in case the session bus is going away.
private fun sessionBus(): Pointer {
    val cancel = gio.g_cancellable_new()
    var finished = false
    CompletableFuture.delayedExecutor(500, TimeUnit.MILLISECONDS).execute {
        synchronized(cancel) {
            if (!finished) gio.g_cancellable_cancel(cancel)
        }
    }
    return try {
        checkNotNull(gio.g_bus_get_sync(2, cancel, null)) // G_BUS_TYPE_SESSION
    } finally {
        synchronized(cancel) {
            finished = true
            gio.g_object_unref(cancel)
        }
    }
}

private class Session(private val connection: Pointer) {
    fun owner(): String =
        call(BUS, "/org/freedesktop/DBus", BUS, "GetNameOwner", WATCHER, "(s)") { reply ->
            reply.child(0) { it.text() }.also { check(it.startsWith(":")) }
        }

    fun <T> properties(dest: String, path: String, type: String, read: (Pointer) -> T): T =
        call(dest, path, "$BUS.Properties", "GetAll", type, "(a{sv})") { it.child(0, read) }

    fun <T> call(
        dest: String, path: String, type: String, method: String, argument: String, reply: String,
        read: (Pointer) -> T,
    ): T {
        // GDBus consumes the floating tuple. NO_AUTO_START avoids starting a missing service.
        val request = gio.g_variant_new("(s)", argument)
        val result = gio.g_dbus_connection_call_sync(
            connection, dest, path, type, method, request, null, 1, 300, null, null,
        )
        return result.variant {
            check(gio.g_variant_get_type_string(it) == reply)
            read(it)
        }
    }
}

private inline fun <T> Pointer?.variant(read: (Pointer) -> T): T {
    checkNotNull(this)
    return try { read(this) } finally { gio.g_variant_unref(this) }
}

private fun <T> Pointer.child(index: Int, read: (Pointer) -> T): T =
    gio.g_variant_get_child_value(this, NativeLong(index.toLong())).variant(read)

private fun <T> Pointer.field(key: String, type: String, read: (Pointer) -> T): T =
    gio.g_variant_lookup_value(this, key, null).variant {
        check(gio.g_variant_get_type_string(it) == type)
        read(it)
    }

private fun Pointer.text(): String = gio.g_variant_get_string(this, null)

private val gio: Gio by lazy { Native.load("gio-2.0", Gio::class.java) }

private interface Gio : Library {
    fun g_cancellable_new(): Pointer
    fun g_cancellable_cancel(cancel: Pointer)
    fun g_bus_get_sync(type: Int, cancel: Pointer?, error: Pointer?): Pointer?
    fun g_dbus_connection_is_closed(bus: Pointer): Int
    fun g_dbus_connection_get_unique_name(bus: Pointer): String?
    fun g_dbus_connection_call_sync(
        bus: Pointer, dest: String, path: String, type: String, method: String, params: Pointer,
        replyType: Pointer?, flags: Int, timeoutMs: Int, cancel: Pointer?, error: Pointer?,
    ): Pointer?
    fun g_variant_new(format: String, vararg args: Any): Pointer
    fun g_variant_get_type_string(value: Pointer): String
    fun g_variant_n_children(value: Pointer): NativeLong
    fun g_variant_get_child_value(value: Pointer, index: NativeLong): Pointer?
    fun g_variant_get_string(value: Pointer, size: Pointer?): String
    fun g_variant_get_boolean(value: Pointer): Int
    fun g_variant_lookup_value(dict: Pointer, key: String, type: Pointer?): Pointer?
    fun g_variant_unref(value: Pointer)
    fun g_object_unref(value: Pointer)
}
