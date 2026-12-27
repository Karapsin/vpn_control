package com.kardinal.vpncontrol.desktop.tui

import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.model.ControlOperationId.*
import com.kardinal.vpncontrol.shared.ui.UiText
import kotlin.test.*

class TuiBackgroundReadTest {
    private fun TuiTestDriver.labels() = TuiBuilder(app, app.pane).compose().rows.flatten().map { it.label }

    @Test fun failedLogPollReplacesStaleEntriesAndAValidPollRestoresTheList() = withTerminal {
        click("tab.3")
        app.logs = listOf(ConnectionLogEntry("old", "stale log line"))
        val log = assertNotNull(app.backgroundRequest(LOGS))
        val success = owner.submit(log)
        app.completeRead(log, success.copy(code = ControlCode.BUSY, message = "private detail"))
        assertTrue(app.logs.isEmpty())
        assertContains(labels(), app.problem(ControlCode.BUSY).label)
        assertFalse(app.strings.get(UiText.NO_RECENT_EVENTS) in labels())
        assertFalse("private detail" in frame().ansi)
        app.completeRead(log, success)
        assertFalse(app.problem(ControlCode.BUSY).label in labels())
        assertTrue(app.logs.isNotEmpty() || app.strings.get(UiText.NO_RECENT_EVENTS) in labels())
    }

    @Test fun unrelatedLogsAndMalformedRepliesCannotBecomeTheDisplayedHistory() = withTerminal {
        click("tab.3")
        val request = assertNotNull(app.backgroundRequest(LOGS))
        val result = owner.submit(request)
        for (invalid in listOf(result.copy(requestId = "other"), result.copy(controllerId = "other"),
                result.copy(final = false), result.copy(data = emptyMap()),
                result.copy(data = mapOf("entries" to ControlValue.Text("private"))))) {
            app.completeRead(request, invalid)
            assertContains(labels(), app.problem(ControlCode.INCOMPATIBLE_PROTOCOL).label)
            assertFalse("private" in frame().ansi)
        }
    }

    @Test fun missingStatusDoesNotClearTheUnreadableWarningOrDisableIndependentActions() = withTerminal {
        val status = assertNotNull(app.backgroundRequest(STATUS))
        val result = owner.submit(status)
        app.completeRead(status, result.copy(warnings = listOf("UNREADABLE_WORKSPACE_KEPT")))
        app.completeRead(status, result.copy(code = ControlCode.UNAVAILABLE))
        assertContains(labels(), app.strings.get(UiText.SAVED_SETTINGS_UNREADABLE))
        assertContains(labels(), app.problem(ControlCode.UNAVAILABLE).label)
        assertNull(app.failure)
        assertTrue(frame().targets.any { it.id == "settings" })
        app.completeRead(status, result.copy(warnings = emptyList()))
        assertFalse(app.strings.get(UiText.SAVED_SETTINGS_UNREADABLE) in labels())
        assertFalse(app.problem(ControlCode.UNAVAILABLE).label in labels())
    }
}
