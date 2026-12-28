package com.kardinal.vpncontrol.desktop.tui

import com.kardinal.vpncontrol.model.ControlCode
import com.kardinal.vpncontrol.shared.ui.UiText
import java.nio.file.Files
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import kotlin.test.*

class TuiFileIOTest {
    @Test fun filenameEnterHonorsBlockedExportsUntilThePickerIsReopened() = withTerminal {
        for (code in listOf(ControlCode.OUTCOME_UNKNOWN, ControlCode.TIMEOUT, ControlCode.CONFLICT,
            ControlCode.INCOMPATIBLE_PROTOCOL)) {
            click("diagnostics")
            click("save")
            val first = assertNotNull(app.pending)
            app.complete(first, first.error(code))
            observe()
            assertTrue(app.pane.blocked)
            assertFalse(frame().targets.any { it.id == "save" })
            click("filename")
            key(TuiKey.ENTER)
            assertNull(app.pending, "Enter retried the export after $code")
            assertFalse(Files.exists(directory.resolve("diagnostics.txt")))
            click("cwd")
            assertTrue(app.pane.blocked)
            click("back")
        }

        click("diagnostics")
        click("filename")
        key(TuiKey.ENTER)
        val next = assertNotNull(app.pending)
        app.complete(next, next.error(ControlCode.PERSISTENCE_FAILED))
        observe()
        assertFalse(app.pane.blocked)
        assertTrue(frame().targets.any { it.id == "save" })
        click("filename")
        key(TuiKey.ENTER)
        assertNotNull(app.pending)
    }

    @Test fun delayedDirectoryOrImportNeverCallsBackIntoAClosedEditor() = withTerminal {
        val snapshot = snapshot()
        Files.writeString(directory.resolve("example.txt"), "document")
        runTest {
            val io = TuiFileIO(kotlinx.coroutines.CoroutineScope(StandardTestDispatcher(testScheduler)))
            val ui = TuiApp(snapshot, directory, io)
            val size = TuiSize(90, 30)
            fun pump() {
                ui.observe(snapshot, emptyList(), null)
                ui.render(size)
            }
            fun click(id: String) {
                val target = ui.render(size).targets.single { it.id == id }
                ui.event(TuiEvent.Click(target.x, target.y))
            }
            var content: String? = null
            ui.openFile(UiText.IMPORT) { content = it }
            assertTrue(io.loading(ui.pane))
            click("back")
            testScheduler.runCurrent()
            pump()
            assertEquals("tab.0", ui.pane.name)
            ui.openFile(UiText.IMPORT) { content = it }
            testScheduler.runCurrent()
            pump()
            val frame = ui.render(size)
            val screen = TuiLayoutScreen(size).draw(frame)
            click(frame.targets.single { "example.txt" in screen.text(it) }.id)
            testScheduler.runCurrent()
            pump()
            assertTrue(io.loading(ui.pane))
            ui.event(TuiEvent.Key(TuiKey.ESCAPE))
            testScheduler.runCurrent()
            pump()
            assertEquals("tab.0", ui.pane.name)
            assertNull(content)
        }
    }

    @Test fun stalledAttachmentCanSuspendAndDetachWithoutRunningAnyPrivateInput() {
        val pending = CompletableDeferred<Int>()
        var frame = ""
        var suspended = 0
        val size = TuiSize(70, 18)
        var count = 0
        assertNull(DesktopTui.awaitAttachment(pending, { size }, { frame = it }, {
            when (++count) {
                1 -> listOf(TuiEvent.Text("q", paste = true))
                2 -> listOf(TuiEvent.Key(TuiKey.SUSPEND))
                3 -> listOf(TuiEvent.Key(TuiKey.INTERRUPT))
                else -> fail()
            }
        }, { suspended++ }))
        assertTrue(pending.isCancelled)
        assertTrue(frame.isNotBlank())
        assertEquals(1, suspended)
    }

    @Test fun coldStartupOffersAMouseExitAndReadyOwnerReturnsWithoutARead() {
        val size = TuiSize(60, 12)
        val pending = CompletableDeferred<Int>()
        var reads = 0
        assertNull(DesktopTui.awaitAttachment(pending, { size }, {}, {
            check(reads++ == 0)
            listOf(TuiEvent.Click(size.columns - 4, 0))
        }, { fail() }))
        assertEquals(23, DesktopTui.awaitAttachment(CompletableDeferred(23), { size }, { fail() }, { fail() }, { fail() }))
    }
}
