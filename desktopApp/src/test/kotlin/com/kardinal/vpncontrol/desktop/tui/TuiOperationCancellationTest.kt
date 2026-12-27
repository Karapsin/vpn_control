package com.kardinal.vpncontrol.desktop.tui

import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.model.ControlOperationId.*
import com.kardinal.vpncontrol.shared.ui.UiText
import kotlin.test.*

class TuiOperationCancellationTest {
    private val job = ControlOperation("refresh-job", "original", SUBSCRIPTIONS_REFRESH,
        ControlOperationPhase.RUNNING, cancellable = true, completedUnits = 1, totalUnits = 2)

    @Test fun completedOperationFetchesTheResultWithoutAskingToWaitAgain() = withTerminal {
        val result = ControlResult(app.guard.owner, job.requestId, ControlCode.OK, app.guard.revision,
            operationId = job.id)
        details(job.copy(phase = ControlOperationPhase.SUCCEEDED, cancellable = false, result = result))
        val action = frame().targets.single { it.id == "wait" }
        val text = TuiLayoutScreen(size).draw(frame()).text(action)
        assertFalse(app.strings.get(UiText.OPERATION_WAIT) in text)
        assertTrue("View result" in text)
        click("wait")
        assertNull(app.pane.waitingFor)
        assertEquals(tuiCommand(OPERATIONS_WAIT, "id" to job.id), assertNotNull(app.pending).request.command)
    }

    @Test fun backingOutOfCancellationCannotBeConfusedWithCancellingTheJob() = withTerminal {
        details()
        click("cancel")
        val back = frame().targets.single { it.id == "back" }
        assertTrue(app.strings.get(UiText.TUI_BACK) in TuiLayoutScreen(size).draw(frame()).text(back))
        assertEquals("back", app.pane.focus)
        key(TuiKey.ENTER)
        assertEquals("operation", app.pane.name)
        assertNull(app.pending)
    }

    @Test fun acknowledgementPreservesTheWaitUntilTheOriginalJobFinishes() = withTerminal {
        details()
        click("wait")
        assertEquals(job.id, app.pane.waitingFor)
        val work = cancel()
        app.complete(work, acknowledgement(work, job.id))
        assertFalse(app.strings.get(UiText.OPERATION_SUCCEEDED) in frame().ansi)
        assertTrue(app.strings.get(UiText.OPERATION_CANCELLING) in frame().ansi)
        assertFalse(frame().targets.any { it.id == "cancel" })
        app.observe(snapshot(), listOf(job.copy(phase = ControlOperationPhase.CANCELLING)), null)
        assertEquals(job.id, app.pane.waitingFor)
        assertNull(app.pending)
        val result = ControlResult(app.guard.owner, job.requestId, ControlCode.CANCELLED, app.guard.revision,
            operationId = job.id)
        val finished = job.copy(phase = ControlOperationPhase.CANCELLED, cancellable = false, result = result)
        app.observe(snapshot(), listOf(finished), null)
        val wait = assertNotNull(app.pending)
        assertEquals(tuiCommand(OPERATIONS_WAIT, "id" to job.id), wait.request.command)
        app.complete(wait, result.copy(requestId = wait.request.requestId))
        assertEquals(app.strings.get(UiText.OPERATION_CANCELLED), app.pane.error?.label)
        app.observe(snapshot(), listOf(finished), null)
        assertNull(app.pending)
        assertNull(app.pane.waitingFor)
    }

    @Test fun anotherClientsCancellationCannotBeRequestedAgain() = withTerminal {
        details(job.copy(phase = ControlOperationPhase.CANCELLING))
        assertFalse(frame().targets.any { it.id == "cancel" })
        assertTrue(frame().targets.any { it.id == "wait" })
    }

    @Test fun onlyTheRequestedJobMayBeAcknowledged() = withTerminal {
        details()
        val work = cancel()
        app.complete(work, acknowledgement(work, "unrelated"))
        assertEquals(app.problem(ControlCode.INCOMPATIBLE_PROTOCOL), app.notice)
        assertFalse(app.strings.get(UiText.OPERATION_CANCELLING) in frame().ansi)
        assertTrue(frame().targets.any { it.id == "cancel" })
    }

    @Test fun lateAcknowledgementCannotNavigateOrBlockAnUnrelatedDraft() {
        for (target in listOf(job.id, "unrelated")) withTerminal {
            details()
            val work = cancel()
            click("back")
            click("back")
            app.subscriptionEditor(null)
            type("https://example.invalid/fixture")
            val draft = app.pane
            val focus = draft.focus
            app.complete(work, acknowledgement(work, target))
            assertTrue(frame().targets.any { it.id == "save" })
            assertSame(draft, app.pane)
            assertEquals(focus, draft.focus)
            assertTrue(draft.dirty() && !draft.blocked)
            assertNull(draft.error)
            assertEquals(if (target == job.id) null else app.problem(ControlCode.INCOMPATIBLE_PROTOCOL), app.notice)
        }
    }

    private fun TuiTestDriver.details(current: ControlOperation = job) {
        app.observe(snapshot(), listOf(current), null)
        click("operations")
        click("job." + current.id)
    }

    private fun TuiTestDriver.cancel(): TuiWork {
        click("cancel")
        click("confirm")
        val work = assertNotNull(app.pending)
        assertEquals(tuiCommand(OPERATIONS_CANCEL, "id" to job.id), work.request.command)
        return work
    }

    private fun TuiTestDriver.acknowledgement(work: TuiWork, target: String) =
        ControlResult(app.guard.owner, work.request.requestId, ControlCode.OK, app.guard.revision, data = mapOf(
            "id" to ControlValue.Text(target), "phase" to ControlValue.Text("cancelling"),
            "final" to ControlValue.BooleanValue(false)))
}
