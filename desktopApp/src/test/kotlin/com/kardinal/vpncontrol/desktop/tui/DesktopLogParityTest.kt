@file:OptIn(androidx.compose.ui.test.ExperimentalTestApi::class)

package com.kardinal.vpncontrol.desktop.tui

import androidx.compose.ui.test.*
import com.kardinal.vpncontrol.control.ControlDocumentCodec
import com.kardinal.vpncontrol.control.ControlSession
import com.kardinal.vpncontrol.desktop.*
import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.model.ControlOperationId.LOGS
import com.kardinal.vpncontrol.shared.ui.VpnControlTheme
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.test.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking

class DesktopLogParityTest {
    private fun TuiTestDriver.history(): List<ConnectionLogEntry> {
        (1..201).forEach { service.postStatus(if (it == 3) "https://example.test/PRIVATE" else "Line $it") }
        fun read(vararg options: String): List<ConnectionLogEntry> {
            val lines = mutableListOf<String>()
            assertEquals(0, DesktopCli.handleArgs(arrayOf("--json", "--controller-id", owner.controllerId, "logs", *options), printLine = { lines.add(it) },
                requestCommand = { runBlocking { owner.execute(it) } }))
            assertFalse("PRIVATE" in lines.single())
            return desktopFrontendLogs(ControlDocumentCodec.decodeResult(lines.single()))
        }
        assertEquals(100, read().size)
        return read("--limit", "200").also {
            assertEquals(200, it.size)
            assertEquals("Line 2", it.first().message)
            assertEquals("Line 201", it.last().message)
        }
    }

    @Test fun terminalCanSearchAllRetainedEntries() = withTerminal {
        val history = history()
        click("tab.3")
        val request = assertNotNull(app.backgroundRequest(LOGS))
        app.completeRead(request, owner.submit(request))
        assertEquals(history.size, app.logs.size)
        assertEquals(history, app.logs)
        event(TuiEvent.Text("/"))
        type("Line 2")
        val lines = TuiBuilder(app, app.pane).compose().rows.flatten().map { it.label }
        assertTrue(lines.any { it.endsWith("  Line 2") })
        assertTrue(lines.indexOfFirst { it.endsWith("  Line 201") } < lines.indexOfFirst { it.endsWith("  Line 2") })
        assertTrue(lines.none { "PRIVATE" in it })
    }

    @Test fun desktopCanScrollToTheOldestRetainedEntry() = withTerminal {
        val expected = history()
        val replies = CopyOnWriteArrayList<ControlResult>()
        val observer = object : ControlSession by owner {
            override suspend fun submit(request: ControlRequest): ControlResult {
                // Leave repeat polls suspended under the Compose virtual clock.
                if (request.command.operation == LOGS && replies.isNotEmpty()) kotlinx.coroutines.awaitCancellation()
                return owner.submit(request).also { if (request.command.operation == LOGS) replies += it }
            }
        }
        val frontend = DesktopFrontendClient(observer, MutableStateFlow(snapshot()), MutableStateFlow(null))
        runDesktopComposeUiTest(width = 840, height = 980) {
            setContent {
                VpnControlTheme {
                    DesktopVpnControlApp({ error("No picker") }, frontend, {}, {}, {})
                }
            }
            onNodeWithTag("tab-stats").performClick()
            waitUntil(timeoutMillis = 10_000) { replies.isNotEmpty() }
            assertEquals(expected.size, desktopFrontendLogs(replies.first()).size)
            assertEquals(expected, desktopFrontendLogs(replies.first()))
            onNodeWithText("Line 201").assertExists()
            val list = hasScrollToIndexAction() and hasAnyAncestor(hasTestTag("connection-log"))
            onNode(list).performScrollToIndex(199)
            onNodeWithText("Line 2").assertExists()
            onAllNodesWithText("PRIVATE", substring = true).assertCountEquals(0)
        }
    }
}
