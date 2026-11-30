package com.kardinal.vpncontrol.desktop

import java.awt.Container
import java.awt.event.MouseEvent
import javax.swing.JLabel
import javax.swing.SwingUtilities
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue

/** Actual pinned production holder/installer/rows; only native registration and worker/EDT are seams. */
class WindowsTrayProductionMenuUpdateTest {
    @Test fun productionHolderPreservesOneHandleAndCurrentSupplierBuildsCorrectEnabledRows() {
        var state = menuState(WindowsTrayFixtureState.Disconnected)
        val holder = DesktopTrayHandleHolder()
        val registrations = linkedSetOf<Any>()
        val installed = Any()
        lateinit var suppliedMenu: () -> TrayMenuState
        var disposed = false
        val handle = object : DesktopTrayHandle {
            override fun update(appTitle: String, menuState: TrayMenuState) {
                assertEquals("VPN Control", appTitle)
                assertEquals(state, menuState)
            }
            override fun dispose() { disposed = true; registrations.remove(installed) }
        }
        val backend = object : DesktopTrayBackend {
            override fun install(appTitle: () -> String, menuState: () -> TrayMenuState,
                onAvailable: () -> Unit, onUnavailable: () -> Unit, onLost: () -> Unit): DesktopTrayHandle {
                assertTrue(registrations.add(installed))
                suppliedMenu = menuState
                onAvailable()
                return handle
            }
        }
        holder.update("VPN Control", state)
        var available = false
        val stop = startDesktopTray(
            AsyncDesktopTrayBackendInstaller(DesktopTrayBackendInstaller(listOf(backend)), launchWorker = { it() }),
            holder, { "VPN Control" }, { state }, object : DesktopTrayEvents {
                override fun onTrayAvailable() { available = true }
                override fun onTrayUnavailable() { error("unexpected unavailable") }
                override fun onTrayLost() { error("unexpected lost") }
            }, dispatch = { it() },
        )
        try {
            assertTrue(available)
            for (requested in listOf(WindowsTrayFixtureState.Disconnected, WindowsTrayFixtureState.Connected)) {
                state = menuState(requested)
                holder.update("VPN Control", state) // DesktopTrayIcon's production SideEffect boundary
                val fromCurrentSupplier = suppliedMenu()
                assertSame(state, fromCurrentSupplier)
                SwingUtilities.invokeAndWait {
                    val panel = productionPanel(fromCurrentSupplier)
                    val actual = observeWindowsTrayMenu(panel)
                    assertEquals(requested.expectedLabels, actual.labels)
                    assertEquals(requested.findBestEnabled, actual.findBestEnabled)
                    val labels = mutableListOf<JLabel>()
                    fun visit(root: Container) { root.components.forEach {
                        if (it is JLabel) labels += it
                        if (it is Container) visit(it)
                    } }
                    visit(panel)
                    val row = labels.single { it.text == "Find best" }.parent
                    row.dispatchEvent(MouseEvent(row, MouseEvent.MOUSE_RELEASED, 1L, 0, 1, 1, 1, false))
                    assertEquals(if (requested.findBestEnabled) 1 else 0, findBestActions)
                    findBestActions = 0
                }
                assertSame(installed, registrations.single())
                assertFalse(disposed)
            }
        } finally { stop() }
        assertTrue(disposed)
        assertTrue(registrations.isEmpty())
    }

    private var findBestActions = 0
    private fun menuState(state: WindowsTrayFixtureState) = TrayMenuState(
        state.connectionLabel, "Find best", "Show window", "Hide window", "Exit", true,
        state.findBestEnabled, {}, { findBestActions++ }, {}, {}, {},
    )

    /** Private UI class is deliberately reflected instead of introducing a production testing API. */
    private fun productionPanel(state: TrayMenuState): Container {
        val constructor = Class.forName("com.kardinal.vpncontrol.desktop.TrayMenuPanel")
            .declaredConstructors.single().apply { isAccessible = true }
        return constructor.newInstance(state.connectionActionLabel, state.findBestLabel,
            state.showWindowLabel, state.hideWindowLabel, state.exitLabel,
            state.connectionActionEnabled, state.findBestEnabled, state.onToggleConnection,
            state.onFindBest, state.onShowWindow, state.onHideWindow, state.onExit) as Container
    }
}
