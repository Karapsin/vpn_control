package com.kardinal.vpncontrol.desktop.tui

import com.kardinal.vpncontrol.model.ControlOperationId
import com.kardinal.vpncontrol.shared.ui.UiText.*
import kotlin.test.*

class TuiPendingNavigationTest {
    private fun TuiTestDriver.hiddenConnection() {
        frame()
        repeat(32) { if (app.pane.focus != "connection") key(TuiKey.TAB) }
        assertEquals("connection", app.pane.focus)
        size = TuiSize(32, 6)
        assertTrue(frame().targets.any { it.id == "connection" })
        event(TuiEvent.Scroll(-frame().maxOffset))
        assertEquals("connection", app.pane.focus)
        assertFalse(frame().targets.any { it.id == "connection" })
    }

    @Test fun enterRevealsAnActionScrolledOutOfViewBeforeActivatingIt() = withTerminal {
        hiddenConnection()
        key(TuiKey.ENTER)
        assertNull(app.pending)
        assertTrue(frame().targets.any { it.id == "connection" })
        key(TuiKey.ENTER)
        assertEquals(ControlOperationId.ON, assertNotNull(app.pending).request.command.operation)
    }

    @Test fun spaceAlsoRequiresAVisibleActionAfterMouseScrolling() = withTerminal {
        hiddenConnection()
        event(TuiEvent.Text(" "))
        assertNull(app.pending)
        assertTrue(frame().targets.any { it.id == "connection" })
        event(TuiEvent.Text(" "))
        assertEquals(ControlOperationId.ON, assertNotNull(app.pending).request.command.operation)
    }

    private fun TuiTestDriver.pendingEditor(): TuiWork {
        click("tab.1")
        click("subscription.add")
        type("https://example.invalid/fixture")
        click("save")
        val work = assertNotNull(app.pending)
        assertTrue(work.freezeDraft)
        size = TuiSize(8, 3)
        assertTrue(frame().targets.none { it.id == "back" || it.id == "exit" })
        assertTrue(frame().offset in 1 until frame().maxOffset)
        return work
    }

    @Test fun scrollButtonsCanReachBothCancelAndExitDuringASave() = withTerminal {
        val work = pendingEditor()
        fun reach(id: String, arrow: String) {
            repeat(frame().maxOffset + 1) {
                if (frame().targets.any { it.id == id }) return
                val before = frame().offset
                click(arrow)
                assertNotEquals(before, frame().offset, "Cannot reach $id with $arrow")
            }
            fail("Missing $id")
        }
        reach("back", "scroll.down")
        click("back")
        assertEquals("confirm", app.pane.name)
        key(TuiKey.ESCAPE)
        assertSame(work.pane, app.pane)
        reach("exit", "scroll.up")
        click("exit")
        assertEquals("confirm", app.pane.name)
        key(TuiKey.ESCAPE)
        assertFalse(app.done)
        assertSame(work, app.pending)
        assertSame(work.pane, app.pane)
        assertTrue(app.pane.dirty())
    }

    @Test fun wheelAndPageKeysMoveOnlyTheViewportOfAFrozenEditor() = withTerminal {
        val work = pendingEditor()
        val running = app.notice
        val initial = frame().offset
        event(TuiEvent.Scroll(-1))
        assertEquals(initial - 1, frame().offset)
        event(TuiEvent.Scroll(1))
        assertEquals(initial, frame().offset)
        key(TuiKey.PAGE_UP)
        assertTrue(frame().offset < initial)
        key(TuiKey.PAGE_DOWN)
        assertEquals(initial, frame().offset)
        assertEquals("save", app.pane.focus)
        click("save")
        key(TuiKey.ENTER)
        key(TuiKey.TAB)
        type("q")
        assertSame(work, app.pending)
        assertSame(work.pane, app.pane)
        assertSame(running, app.notice)
        assertNull(app.pane.error)
        assertEquals("save", app.pane.focus)
    }

    private fun TuiTestDriver.helpLabels() = TuiBuilder(app, app.pane).compose().rows.flatten().map { it.label }

    @Test fun helpNamesEachNumberedTabAndReturnsToTheOpeningPage() = withTerminal {
        click("help")
        val labels = helpLabels()
        tabKeys.forEachIndexed { index, key ->
            assertTrue("${index + 1} ${app.strings.get(key)}" in labels)
        }
        key(TuiKey.ENTER)
        assertEquals("tab.0", app.pane.name)
        assertFalse(app.done)
    }

    @Test fun onlyModeHelpExplainsChangingTheConnectionMode() = withTerminal {
        val warning = app.strings.get(APP_MODE_DESKTOP_CHANGE_WARNING)
        click("help")
        assertFalse(warning in helpLabels())
        key(TuiKey.ESCAPE)
        click("settings")
        click("mode")
        settle(ControlOperationId.SETTINGS_SHOW)
        click("help")
        val labels = helpLabels()
        assertTrue(warning in labels)
        assertTrue(labels.none { it.startsWith("Ctrl+P") || it.startsWith("1 ") })
        key(TuiKey.ESCAPE)
        assertEquals("mode", app.pane.name)
    }
}
