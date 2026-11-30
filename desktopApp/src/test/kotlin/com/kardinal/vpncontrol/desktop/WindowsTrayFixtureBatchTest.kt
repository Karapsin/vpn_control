package com.kardinal.vpncontrol.desktop

import java.awt.Cursor
import javax.swing.JLabel
import javax.swing.JPanel
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue

class WindowsTrayFixtureBatchTest {
    private class World {
        val icons = linkedSetOf<Any>()
        var windowAlive = false
        var popup: JPanel? = null
        var promoted = false
        var popupProperty = "prior"
        val capturedMenus = mutableListOf<WindowsTrayMenuObservation>()
        val capturedIcons = mutableListOf<Any>()
        val trace = mutableListOf<String>()
    }

    private class Owner(
        val world: World,
        val staleConnectedMenu: Boolean = false,
        val failInitialize: Boolean = false,
        val failCapture: String? = null,
        val replaceOnConnected: Boolean = false,
        val failClose: Boolean = false,
        val failDismiss: Boolean = false,
        val failOpen: Boolean = false,
        val failRestore: Boolean = false,
    ) : WindowsTrayFixtureOwner {
        var closes = 0
        private var icon = Any()
        private var appliedConnected = false
        private lateinit var menuSupplier: () -> Boolean

        override fun initialize(initial: WindowsTrayFixtureState) {
            world.windowAlive = true
            world.icons += icon
            world.popupProperty = "capture"
            menuSupplier = { appliedConnected } // installed once, read afresh for every popup
            world.trace += "install"
            if (failInitialize) error("partial initialize")
        }
        override fun keepingRefusedMoment(sceneId: String, block: () -> Unit) {
            try { block() } catch (failure: Throwable) {
                world.trace += "refusal-frame:$sceneId"
                throw failure
            }
        }
        override fun applyAndAwait(state: WindowsTrayFixtureState) {
            check(world.popup == null) { "prior popup leaked into state application" }
            check(!world.promoted) { "prior promotion was not restored" }
            if (!staleConnectedMenu || state != WindowsTrayFixtureState.Connected) {
                appliedConnected = state == WindowsTrayFixtureState.Connected
            }
            if (replaceOnConnected && state == WindowsTrayFixtureState.Connected) {
                world.icons -= icon
                icon = Any()
                world.icons += icon
            }
            world.trace += "apply:$state"
        }
        override fun readIdentity() = WindowsTrayFixtureIdentity(icon, 17, 0x1234, 31, 41, "VPN Control")

        override fun openMenuAndObserve(sceneId: String): WindowsTrayMenuObservation {
            val connected = menuSupplier()
            val labels = listOf("Show window", "Hide window", if (connected) "Disconnect" else "Connect", "Find best", "Exit")
            val root = JPanel()
            for (text in labels) {
                val row = JPanel()
                row.cursor = if (text == "Find best" && connected) Cursor.getDefaultCursor()
                    else Cursor.getPredefinedCursor(Cursor.HAND_CURSOR)
                row.add(JLabel(text))
                root.add(row)
            }
            world.popup = root
            world.trace += "popup:$sceneId"
            if (failOpen) error("popup activation failed after creation")
            return observeWindowsTrayMenu(root)
        }
        override fun capture(sceneId: String) {
            val prior = world.promoted
            world.promoted = true
            // Use the actual promotion lease to exercise exception restoration, not a counter.
            NotifyIconPromotion(emptyList(), null) {
                if (failRestore) error("registry restoration unknown")
                world.promoted = prior
                world.trace += "restore:$sceneId"
            }.use {
                world.capturedMenus += observeWindowsTrayMenu(checkNotNull(world.popup))
                world.capturedIcons += icon
                world.trace += "capture:$sceneId"
                if (sceneId == failCapture) refuseRegion(sceneId, RegionCaptureRefusal.TRAY_ICON_UNAVAILABLE, "native capture refused")
            }
        }
        override fun dismissPopup() {
            check(!world.promoted)
            if (failDismiss) error("popup cleanup failed")
            world.popup = null
            world.trace += "dismiss"
        }
        override fun close() {
            closes++
            if (failClose) error("owned cleanup unknown")
            world.popup = null
            world.icons.clear()
            world.windowAlive = false
            world.popupProperty = "prior"
            world.trace += "owner-close"
        }
    }

    @Test fun oneRegisteredOwnerSupplierRendersBothStatesAndClosesBeforeUnrelatedScene() {
        val world = World()
        val owner = Owner(world)
        var creations = 0
        val batch = WindowsTrayFixtureBatch(listOf("windows-tray-disconnected", "windows-tray-connected", "windows-window-frame")) {
            creations++; owner
        }
        batch.capture("windows-tray-disconnected")
        val installed = world.icons.single()
        assertTrue(world.windowAlive)
        assertEquals(listOf("Show window", "Hide window", "Connect", "Find best", "Exit"), world.capturedMenus[0].labels)
        assertTrue(world.capturedMenus[0].findBestEnabled)
        assertFalse(world.promoted)
        assertEquals(null, world.popup)
        batch.capture("windows-tray-connected")
        assertEquals(listOf("Show window", "Hide window", "Disconnect", "Find best", "Exit"), world.capturedMenus[1].labels)
        assertFalse(world.capturedMenus[1].findBestEnabled)
        assertSame(installed, world.capturedIcons[0])
        assertSame(installed, world.capturedIcons[1])
        batch.beforeUnrelatedScene("windows-window-frame")
        assertTrue(world.icons.isEmpty())
        assertFalse(world.windowAlive)
        assertEquals("prior", world.popupProperty)
        batch.close()
        assertEquals(1, creations)
        assertEquals(1, owner.closes)
    }

    @Test fun requestedSubsetsAndReverseStateOrderUseCurrentMenusWithoutAnotherRegistration() {
        for (states in listOf(
            listOf(WindowsTrayFixtureState.Connected),
            listOf(WindowsTrayFixtureState.Disconnected),
            listOf(WindowsTrayFixtureState.Connected, WindowsTrayFixtureState.Disconnected),
        )) {
            val world = World()
            val owner = Owner(world)
            var creations = 0
            val batch = WindowsTrayFixtureBatch(states.map { it.sceneId }) { creations++; owner }
            states.forEach { batch.capture(it.sceneId) }
            assertEquals(states.map { it.connectionLabel }, world.capturedMenus.map { it.labels[2] })
            assertEquals(states.map { it.findBestEnabled }, world.capturedMenus.map { it.findBestEnabled })
            assertEquals(1, creations)
            assertEquals(1, owner.closes)
            assertTrue(world.icons.isEmpty())
        }
    }

    @Test fun staleSupplierMenuIsObservedAndRejectedRatherThanAcceptedFromRequestedState() {
        val world = World()
        val owner = Owner(world, staleConnectedMenu = true)
        val batch = WindowsTrayFixtureBatch(listOf("windows-tray-disconnected", "windows-tray-connected")) { owner }
        batch.capture("windows-tray-disconnected")
        assertFailsWith<WindowsTrayFixtureRefused> { batch.capture("windows-tray-connected") }
        assertEquals(1, world.capturedMenus.size)
        assertEquals(null, world.popup)
        assertFalse(world.promoted)
        assertTrue(world.icons.isEmpty())
        assertEquals(1, owner.closes)
        assertTrue(world.trace.indexOf("refusal-frame:windows-tray-connected") < world.trace.lastIndexOf("dismiss"))
    }

    @Test fun partialInitializationHasAnOwnerAndCannotBeReplayedAsAnotherRegistration() {
        val world = World()
        val owner = Owner(world, failInitialize = true)
        var creations = 0
        val batch = WindowsTrayFixtureBatch(listOf("windows-tray-disconnected", "windows-tray-connected")) { creations++; owner }
        assertFailsWith<IllegalStateException> { batch.capture("windows-tray-disconnected") }
        assertFailsWith<WindowsTrayFixtureRefused> { batch.capture("windows-tray-connected") }
        batch.close()
        assertEquals(1, creations)
        assertEquals(1, owner.closes)
        assertTrue(world.icons.isEmpty())
        assertFalse(world.windowAlive)
        assertEquals("prior", world.popupProperty)
    }

    @Test fun refusedCaptureRestoresPromotionAndPopupButHoldsWithoutTypedHelperClosure() {
        val world = World()
        val owner = Owner(world, failCapture = "windows-tray-disconnected")
        val batch = WindowsTrayFixtureBatch(listOf("windows-tray-disconnected", "windows-tray-connected")) { owner }
        assertFailsWith<RegionCaptureRefusedException> { batch.capture("windows-tray-disconnected") }
        assertFalse(world.promoted)
        assertEquals(null, world.popup)
        assertFalse(world.windowAlive)
        assertTrue(world.icons.isEmpty())
        assertFailsWith<WindowsTrayFixtureRefused> { batch.capture("windows-tray-connected") }
        assertFailsWith<WindowsTrayFixtureRefused> { batch.close() }
        assertEquals(listOf("Connect"), world.capturedMenus.map { it.labels[2] })
        assertEquals(1, owner.closes)
    }

    @Test fun replacementIconAndUnknownCleanupNeverStartAnotherOwnerOrUnrelatedCapture() {
        val world = World()
        val owner = Owner(world, replaceOnConnected = true)
        var creations = 0
        val batch = WindowsTrayFixtureBatch(listOf("windows-tray-disconnected", "windows-tray-connected")) { creations++; owner }
        batch.capture("windows-tray-disconnected")
        assertFailsWith<WindowsTrayFixtureRefused> { batch.capture("windows-tray-connected") }
        assertEquals(1, world.capturedMenus.size)
        assertTrue(world.icons.isEmpty())
        assertEquals(1, creations)

        val unknownWorld = World()
        val unknownOwner = Owner(unknownWorld, failClose = true)
        val unknown = WindowsTrayFixtureBatch(listOf("windows-tray-connected", "windows-window-frame")) { unknownOwner }
        assertFailsWith<IllegalStateException> { unknown.capture("windows-tray-connected") }
        assertFailsWith<WindowsTrayFixtureRefused> { unknown.beforeUnrelatedScene("windows-window-frame") }
        assertFailsWith<WindowsTrayFixtureRefused> { unknown.close() }
        assertTrue(unknownWorld.icons.isNotEmpty())
        assertEquals(1, unknownOwner.closes)
    }

    @Test fun partialPopupAndFailedDismissalCloseOwnedStateWithoutRecreation() {
        for (partialOpen in listOf(false, true)) {
            val world = World()
            val owner = Owner(world, failDismiss = !partialOpen, failOpen = partialOpen)
            var creations = 0
            val batch = WindowsTrayFixtureBatch(listOf("windows-tray-disconnected", "windows-tray-connected")) {
                creations++; owner
            }
            assertFailsWith<IllegalStateException> { batch.capture("windows-tray-disconnected") }
            assertFailsWith<WindowsTrayFixtureRefused> { batch.capture("windows-tray-connected") }
            batch.close()
            assertEquals(1, creations)
            assertEquals(1, owner.closes)
            assertTrue(world.icons.isEmpty())
            assertFalse(world.windowAlive)
            assertEquals(null, world.popup)
            assertFalse(world.promoted)
            assertEquals("prior", world.popupProperty)
        }
    }

    @Test fun promotionRestorationFailureRetainsUnknownStateAndBlocksAnotherSceneWithoutReplay() {
        val world = World()
        val owner = Owner(world, failCapture = "windows-tray-disconnected", failRestore = true)
        var creations = 0
        val batch = WindowsTrayFixtureBatch(listOf("windows-tray-disconnected", "windows-tray-connected", "windows-window-frame")) {
            creations++; owner
        }
        val failed = assertFailsWith<RegionCaptureRefusedException> { batch.capture("windows-tray-disconnected") }
        assertTrue(failed.suppressed.any { it.message == "registry restoration unknown" })
        assertTrue(world.promoted) // unknown registry restoration is never labelled clean by owner disposal
        assertTrue(world.icons.isEmpty())
        assertFalse(world.windowAlive)
        assertFailsWith<WindowsTrayFixtureRefused> { batch.capture("windows-tray-connected") }
        assertFailsWith<WindowsTrayFixtureRefused> { batch.beforeUnrelatedScene("windows-window-frame") }
        assertFailsWith<WindowsTrayFixtureRefused> { batch.close() }
        assertEquals(1, creations)
        assertEquals(1, owner.closes)
        assertEquals(1, world.capturedMenus.size)
    }

    @Test fun noTrayRequestsCreateNoOwnerAndInvalidInterleavingOrOrderIsExplicit() {
        var creations = 0
        val noTray = WindowsTrayFixtureBatch(listOf("windows-window-frame")) { creations++; Owner(World()) }
        noTray.beforeUnrelatedScene("windows-window-frame")
        noTray.close()
        assertEquals(0, creations)
        assertFailsWith<IllegalArgumentException> {
            WindowsTrayFixtureBatch(listOf("windows-tray-disconnected", "windows-window-frame", "windows-tray-connected")) { Owner(World()) }
        }
        val wrongOrder = WindowsTrayFixtureBatch(listOf("windows-tray-connected", "windows-tray-disconnected")) { Owner(World()) }
        assertFailsWith<WindowsTrayFixtureRefused> { wrongOrder.capture("windows-tray-disconnected") }
    }
}
