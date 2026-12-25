package com.kardinal.vpncontrol.ui

import org.junit.Assert.*
import org.junit.Test

class VisualSystemUiTest {
    private val commands = mutableListOf<String>()
    private var now = 1_798_122_003_456L
    private var elapsed = 73L
    private var emulator = true
    private var automatic = "1"
    private var scale = "1.0"
    private var failOnLarge = false
    private var deferred = true
    private var expanded = false
    private var shadeHasFocus = true
    private val headerMeasurements = mutableListOf<Pair<Long, String>>()
    private val notifications = mutableSetOf("-1|android|19|null|1000", "-1|android|55|null|1000")
    private fun shell(command: String): String {
        commands += command
        return when {
            command == "getprop ro.kernel.qemu" -> if (emulator) "1" else ""
            command == "settings get system font_scale" -> scale
            command.startsWith("settings put system font_scale ") -> "".also {
                scale = command.substringAfterLast(' ')
                if (failOnLarge && scale == "1.3") error("Interrupted configuration change")
            }
            command == "settings get global auto_time" -> automatic
            command.startsWith("settings put global auto_time ") -> "".also { automatic = command.substringAfterLast(' ') }
            command.startsWith("cmd alarm set-time ") -> "".also { now = command.substringAfterLast(' ').toLong() }
            command == "date +%F" -> if (now == 1_788_523_200_000L) "2026-09-04" else "2026-12-24"
            command == "cmd statusbar expand-settings" -> "".also { expanded = true }
            command == "dumpsys window" -> if (expanded && shadeHasFocus) {
                "  mCurrentFocus=Window{123 u0 NotificationShade}"
            } else "  mCurrentFocus=Window{456 u0 Launcher}"
            command == "input keyevent KEYCODE_BACK" -> "".also {
                check(expanded)
                headerMeasurements += now to scale
                expanded = false
            }
            command == "cmd statusbar collapse" -> "".also { expanded = false }
            command == "cmd notification list" -> notifications.joinToString("\n")
            command.startsWith("cmd notification snooze --for ") -> "snoozing".also {
                if (deferred) notifications.remove(command.substringAfterLast(' '))
            }
            else -> error("Unexpected command $command")
        }
    }
    private val fixture = VisualSystemUi(::shell, { elapsed }, { now })

    @Test fun firstSceneHasACompleteDemoCycleBeforeItsOwnNetworkBroadcasts() {
        var cycles = 0
        fixture.start { cycles++ }
        assertEquals(1, cycles)
    }

    @Test fun portraitSystemUiIsRelayoutedBeforeFreezingTheFirstClock() {
        fixture.start {
            assertEquals(listOf("1.3", "1.0"), commands.filter { it.startsWith("settings put system font_scale ") }
                .map { it.substringAfterLast(' ') })
            assertEquals("1.0", scale)
        }
    }

    @Test fun anInterruptedRelayoutRestoresTheOriginalScaleAndDoesNotCapture() {
        failOnLarge = true
        assertThrows(IllegalStateException::class.java) { fixture.start { fail("Unsettled clock") } }
        assertEquals("1.0", scale)
        assertFalse(commands.any { "demo" in it })
    }

    @Test fun compactHeaderIsMeasuredAtTheFrozenDateBeforeReturningToNormalScale() {
        fixture.capture(true) {
            // Android selects the date pattern when Quick Settings shrinks to the notification shade.
            assertEquals(listOf(1_788_523_200_000L to "1.5"), headerMeasurements)
            assertFalse(expanded)
            assertEquals("1.0", scale)
            assertEquals("2026-09-04", shell("date +%F"))
        }
    }

    @Test fun lostShadeFocusPreventsBackAndRestoresTheClockAndFont() {
        shadeHasFocus = false
        val before = now
        assertThrows(IllegalStateException::class.java) {
            fixture.capture(true) { fail("Captured without a focused notification shade") }
        }
        assertFalse("input keyevent KEYCODE_BACK" in commands)
        assertFalse(expanded)
        assertEquals("1.0", scale)
        assertEquals(before, now)
        assertEquals("1", automatic)
    }

    @Test fun notificationDateAndGuestSetupNoticesDoNotDependOnTheDayOfCapture() {
        val before = now
        notifications += "0|com.example|1|null|10213"
        fixture.capture(true) {
            assertEquals("2026-09-04", shell("date +%F"))
            assertEquals("0", automatic)
            assertEquals(setOf("0|com.example|1|null|10213"), notifications)
            elapsed += 123
        }
        assertEquals(before + 123, now)
        assertEquals("1", automatic)
        assertFalse(commands.any { "unsnooze" in it })
    }

    @Test fun visibleSystemNoticesPreventNotificationCaptureAndRestoreTheClock() {
        deferred = false
        val before = now
        assertThrows(IllegalStateException::class.java) {
            fixture.capture(true) { fail("Setup notices still obscure the product") }
        }
        assertEquals(before, now)
        assertEquals("1", automatic)
    }

    @Test fun failedCaptureRestoresTheManualClockIncludingTimeSpentWaiting() {
        automatic = "0"
        val before = now
        assertThrows(IllegalArgumentException::class.java) {
            fixture.capture(true) { elapsed += 99; throw IllegalArgumentException("host timeout") }
        }
        assertEquals(before + 99, now)
        assertEquals("0", automatic)
    }

    @Test fun refusePhysicalDeviceAndLeaveOtherScenesAlone() {
        emulator = false
        assertEquals(7, fixture.capture(false) { 7 })
        assertTrue(commands.isEmpty())
        assertThrows(IllegalStateException::class.java) { fixture.capture(true) { fail("Physical device") } }
        assertEquals(listOf("getprop ro.kernel.qemu"), commands)
    }
}
