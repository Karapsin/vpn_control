package com.kardinal.vpncontrol.ui

/** The notification shade ignores the demo clock's date. Scope the guest clock
 * change to that one frame and restore it even if the host capture times out. */
internal class VisualSystemUi(
    private val shell: (String) -> String,
    private val elapsed: () -> Long,
    private val wall: () -> Long,
    private val awaitShade: (expanded: Boolean) -> Unit = {},
    private val awaitScale: (Float) -> Unit = {},
) {
    fun start(demo: () -> Unit) {
        check(shell("getprop ro.kernel.qemu").trim() == "1") { "Visual capture requires an emulator" }
        // On a fresh boot and after a landscape run SystemUI can keep stale cutout
        // insets or a four-column shade in portrait. Deliver a real configuration
        // change before entering demo mode, without altering the captured scale.
        relayout(1.3f) {}
        demo()
    }

    private fun relayout(scale: Float, action: () -> Unit) {
        val original = shell("settings get system font_scale").trim()
        check(original == "1.0" || original == "1") { "Unexpected initial font scale" }
        try {
            shell("settings put system font_scale $scale")
            awaitScale(scale)
            action()
        } finally {
            shell("settings put system font_scale $original")
            awaitScale(1f)
            check(shell("settings get system font_scale").trim().toFloatOrNull() == 1f)
        }
    }

    // Android 15 can retain a weekday even after the guest date changes. Return
    // from Quick Settings at a width that selects the compact date, then close
    // the shade and restore the normal font before posting the notification.
    private fun prepareCompactDate() = relayout(1.5f) {
        try {
            shell("cmd statusbar expand-settings")
            awaitShade(true)
            check(shell("dumpsys window").lineSequence().any {
                "mCurrentFocus" in it && "NotificationShade" in it
            }) { "Quick Settings lost focus before returning to the shade" }
            shell("input keyevent KEYCODE_BACK")
            awaitShade(false)
        } finally {
            shell("cmd statusbar collapse")
        }
    }

    fun <T> capture(notification: Boolean, action: () -> T): T {
        if (!notification) return action()
        check(shell("getprop ro.kernel.qemu").trim() == "1") { "Visual clock requires an emulator" }
        val automatic = shell("settings get global auto_time").trim()
        check(automatic == "0" || automatic == "1")
        val original = wall()
        val start = elapsed()
        try {
            shell("settings put global auto_time 0")
            shell("cmd alarm set-time 1788523200000")
            check(shell("date +%F").trim() == "2026-09-04") { "Could not set the notification fixture date" }
            prepareCompactDate()
            // Only the emulator serial-console and physical-keyboard notices can
            // be deferred. The OS restores them on expiry, without impersonating
            // Android to repost system notifications as the shell user.
            val setupKeys = setOf("-1|android|19|null|1000", "-1|android|55|null|1000")
            fun visibleSetupNotices() = shell("cmd notification list").lineSequence()
                .map(String::trim).filter(setupKeys::contains).toSet()
            for (key in visibleSetupNotices()) {
                // UiAutomation splits arguments directly. Quotes would become part of the ID.
                shell("cmd notification snooze --for 90000 $key")
            }
            for (attempt in 1..10) {
                if (visibleSetupNotices().isEmpty()) break
                Thread.sleep(100)
            }
            check(visibleSetupNotices().isEmpty()) { "Android setup notices still visible" }
            return action()
        } finally {
            try {
                val restored = original + (elapsed() - start)
                shell("cmd alarm set-time $restored")
                check(kotlin.math.abs(wall() - restored) < 10_000L) { "Guest clock restoration failed" }
            } finally {
                shell("settings put global auto_time $automatic")
                check(shell("settings get global auto_time").trim() == automatic)
            }
        }
    }
}
