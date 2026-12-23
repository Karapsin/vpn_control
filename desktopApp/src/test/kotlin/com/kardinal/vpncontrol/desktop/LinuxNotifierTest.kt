package com.kardinal.vpncontrol.desktop

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class LinuxNotifierTest {
    private val path = "/org/ayatana/NotificationItem/DBST279130952901"
    private val address = NotifierAddress(":1.12", ":1.13", path)
    private val item = NotifierItem(address, "Active", "vpn-control", "$path/Menu")
    private val registration = NotifierRegistration()
    private val announced = mutableListOf<NotifierAddress>()

    private fun observe(current: NotifierItem? = item, vararg items: String) =
        registration.observe(current, items.toSet()) { announced += checkNotNull(current).address }

    @Test
    fun activeExportMissingFromReadyWatcherNeedsConfirmedMembershipBeforeHiding() {
        assertFalse(observe())
        assertTrue(announced.isEmpty())
        assertFalse(observe())
        assertEquals(listOf(address), announced)
        assertFalse(observe())
        assertTrue(observe(item, address.sender + path))
        assertFalse(observe(null))
        assertEquals(listOf(address), announced)
    }

    @Test
    fun nativeRegistrationAndPathOnlyHostsDoNotTriggerAnotherAnnouncement() {
        assertFalse(observe())
        assertTrue(observe(item, address.sender + path))
        assertTrue(observe(item, path))
        assertFalse(observe(item, path, ":1.9$path"))
        assertFalse(observe(item, ":1.9$path"))
        assertTrue(announced.isEmpty())
    }

    @Test
    fun passiveItemRemainsUnavailableWhileStillListed() {
        assertTrue(observe(item, address.sender + path))
        assertFalse(observe(item.copy(status = "Passive"), address.sender + path))
        repeat(3) { assertFalse(observe(item.copy(status = "Passive"))) }
        assertTrue(announced.isEmpty())
    }

    @Test
    fun incompleteIconOrDifferentMenuCannotBeUsedOrAnnounced() {
        for (incomplete in listOf(item.copy(iconName = ""), item.copy(menu = "/other/Menu"))) {
            repeat(3) { assertFalse(observe(incomplete)) }
            assertFalse(observe(incomplete, address.sender + path))
        }
        assertTrue(announced.isEmpty())
        assertTrue(observe(item, path))
    }

    @Test
    fun twoConsecutiveReadsMustAgreeOnWatcherAndExport() {
        val next = item.copy(address = address.copy(watcher = ":1.14"))
        assertFalse(observe())
        assertFalse(observe(null))
        assertFalse(observe())
        assertFalse(observe(next))
        assertFalse(observe(next.copy(address = next.address.copy(sender = ":1.15"))))
        assertFalse(observe(next))
        assertTrue(announced.isEmpty())
        assertFalse(observe(next))
        assertEquals(listOf(next.address), announced)
    }

    @Test
    fun unknownRegistrationDoesNotRetryOrGrantAvailability() {
        assertFalse(observe())
        assertFailsWith<IllegalStateException> {
            registration.observe(item, emptySet()) { error("No reply") }
        }
        repeat(4) { assertFalse(observe()) }
        assertFalse(observe(null))
        repeat(2) { assertFalse(observe()) }
        assertTrue(announced.isEmpty())
        assertTrue(observe(item, address.sender + path))
    }
}
