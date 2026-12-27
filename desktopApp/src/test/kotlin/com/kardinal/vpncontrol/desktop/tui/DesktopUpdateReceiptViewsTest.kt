@file:OptIn(androidx.compose.ui.test.ExperimentalTestApi::class)

package com.kardinal.vpncontrol.desktop.tui

import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.test.*
import com.kardinal.vpncontrol.AppUpdatePhase
import com.kardinal.vpncontrol.AppUpdateState
import com.kardinal.vpncontrol.control.ControlSession
import com.kardinal.vpncontrol.desktop.*
import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.model.ControlOperationId.UPDATES_STATUS
import com.kardinal.vpncontrol.shared.ui.*
import kotlin.test.*

/** The receipt fields come from the same public projection that the CLI exposes. */
class DesktopUpdateReceiptViewsTest {
    private val job = "10000000-0000-0000-0000-000000000001"
    private val operation = "00000000-0000-0000-0000-000000000002"
    private fun record(index: Int, phase: DesktopInstallJobPhase?, code: ControlCode,
        cleanup: ControlCode? = null, notStarted: Boolean = false): DesktopInstallCorrelationRecovery {
        val binding = DesktopInstallCorrelationRecord(DesktopInstallCorrelation("private-origin", "private-request",
            operation.dropLast(2) + index.toString().padStart(2, '0')), job.dropLast(2) + index.toString().padStart(2, '0'),
            "b".repeat(64))
        val receipt = phase?.let { DesktopInstallJobReceipt(binding.jobId, 3, it, code) }
        return DesktopInstallCorrelationRecovery(binding, receipt, code, notStarted = notStarted, cleanupCode = cleanup)
    }

    private val unknown = record(2, null, ControlCode.OUTCOME_UNKNOWN)
    private val history = DesktopRecoveredInstallPresentation.values(listOf(
        record(1, DesktopInstallJobPhase.SUCCEEDED, ControlCode.OK, cleanup = ControlCode.PERSISTENCE_FAILED),
        unknown,
        record(3, null, ControlCode.PERMISSION_DENIED, notStarted = true),
        record(4, DesktopInstallJobPhase.CANCELLED, ControlCode.CANCELLED),
        record(5, null, ControlCode.INTERACTION_REQUIRED, notStarted = true),
        record(6, DesktopInstallJobPhase.FAILED, ControlCode.RUNTIME_FAILED),
    ))
    private val malformed = ControlValue.ArrayValue(listOf(ControlValue.ObjectValue(
        (history.values.first() as ControlValue.ObjectValue).values + mapOf(
            "code" to ControlValue.Text("private-failure"),
            "installed" to ControlValue.BooleanValue(false),
        ))))

    private fun TuiTestDriver.inspectGui(receipts: ControlValue, phase: AppUpdatePhase = AppUpdatePhase.INSTALLING,
        verify: ComposeUiTest.(AppStrings) -> Unit) {
        val strings = AppStrings(AppLanguage.RUSSIAN)
        val client = visualPreviewClient(service, emptyList())
        val calls = mutableListOf<ControlOperationId>()
        val observer = object : ControlSession by client.session {
            override suspend fun submit(request: ControlRequest): ControlResult {
                calls += request.command.operation
                check(request.command.operation == UPDATES_STATUS)
                return client.submit(request).copy(data = mapOf(
                    "phase" to ControlValue.Text(phase.name.lowercase()),
                    "checked" to ControlValue.BooleanValue(false),
                    "installations" to receipts,
                ))
            }
        }
        val frontend = DesktopFrontendClient(observer, client.presentations, client.failure)
        val state = AppUpdateState(phase = phase, currentVersion = "1.0.0")
        runDesktopComposeUiTest(width = 520, height = 750) {
            setContent {
                VpnControlTheme {
                    CompositionLocalProvider(LocalAppStrings provides strings) {
                        DesktopUpdateStatusDialog(frontend, state, { error("Unexpected install") }, {})
                    }
                }
            }
            waitForIdle()
            verify(strings)
            onAllNodesWithText("private-", substring = true, useUnmergedTree = true).assertCountEquals(0)
            onNodeWithTag("update-close").assertIsEnabled().performClick()
        }
        assertTrue(calls.isNotEmpty() && calls.all { it == UPDATES_STATUS })
    }

    @Test fun guiShowsUnknownAndTerminalInstallationsWithoutInventingProgressOrExposingPrivateFields() = withTerminal {
        inspectGui(history) { strings ->
            for (key in captions) onNodeWithText(strings.get(key), substring = true).performScrollTo().assertIsDisplayed()
            onNodeWithText(operation, substring = true).assertExists()
            onNodeWithText("PERSISTENCE_FAILED", substring = true).assertExists()
            onNodeWithText("RUNTIME_FAILED", substring = true).assertExists()
            onNodeWithText(strings.get(UiText.UPDATE_INSTALLING)).assertDoesNotExist()
            onNodeWithTag("update-install").assertDoesNotExist()
            onNodeWithTag("update-cancel").assertDoesNotExist()
        }
    }

    @Test fun guiRejectsContradictoryOrUnrecognizedReceiptsWithoutRenderingTheirDetails() = withTerminal {
        inspectGui(malformed, AppUpdatePhase.IDLE) { strings ->
            onNodeWithText("INCOMPATIBLE_PROTOCOL", substring = true).assertExists()
            onNodeWithText(strings.get(UiText.UPDATE_INSTALL_COMPLETED), substring = true).assertDoesNotExist()
            onNodeWithTag("update-check").assertIsNotEnabled()
        }
    }

    private fun TuiTestDriver.completeStatus(receipts: ControlValue): String {
        val work = assertNotNull(app.pending)
        assertEquals(UPDATES_STATUS, work.request.command.operation)
        assertEquals(owner.controllerId, work.request.controllerId)
        app.complete(work, ControlResult(owner.controllerId, work.request.requestId, ControlCode.OK,
            app.guard.revision, data = mapOf("phase" to ControlValue.Text("installing"), "installations" to receipts)))
        assertNull(app.pending)
        return TuiLayoutScreen(size).draw(frame()).toString()
    }

    @Test fun terminalStatusUsesTheSanitizedRecordInAllThreeInputModesAndReplacesEarlierHistory() = withTerminal {
        for (input in 0..2) {
            val driver = TuiTestDriver(directory, store, owner)
            with(driver) {
                size = TuiSize(152, 45)
                if (input == 0) press("updates") else click("updates")
                if (input == 2) click("status") else press("status")
                val shown = completeStatus(history)
                for (key in captions) assertContains(shown, app.strings.get(key))
                assertContains(shown, operation)
                assertContains(shown, "PERSISTENCE_FAILED")
                assertContains(shown, "RUNTIME_FAILED")
                assertFalse("private-" in shown)
                if (input == 2) click("status") else press("status")
                val invalid = completeStatus(malformed)
                assertContains(invalid, "INCOMPATIBLE_PROTOCOL")
                assertFalse("private-" in invalid)
                assertFalse(operation in invalid)
                assertFalse(app.strings.get(UiText.UPDATE_INSTALL_COMPLETED) in invalid)
            }
        }
    }

    @Test fun aSuccessfulStatusReadCannotAnnounceCompletionOfAnActiveInstall() = withTerminal {
        service.replaceStateForVisualCapture(visualState("update-installing").copy(
            appLanguage = AppLanguage.ENGLISH, appUpdate = AppUpdateState(phase = AppUpdatePhase.INSTALLING)),
            visualLocations())
        observe()
        click("updates")
        repeat(2) { read ->
            if (read == 1) click("status")
            val shown = completeStatus(ControlValue.ArrayValue(emptyList()))
            assertContains(shown, app.strings.get(UiText.UPDATE_INSTALLING))
            assertFalse(app.strings.get(UiText.OPERATION_SUCCEEDED) in shown)
            assertFalse(frame().targets.any { it.id in setOf("install", "cancel", "check", "dismiss") })
        }
    }

    @Test fun terminalReadsARecoveredInstallOnOpeningInsteadOfAssumingItIsStillPreparing() = withTerminal {
        service.replaceStateForVisualCapture(visualState("update-installing").copy(
            appLanguage = AppLanguage.ENGLISH, appUpdate = AppUpdateState(phase = AppUpdatePhase.INSTALLING)),
            visualLocations())
        observe()
        click("updates")
        val shown = completeStatus(DesktopRecoveredInstallPresentation.values(listOf(unknown)))
        assertContains(shown, app.strings.get(UiText.UPDATE_INSTALL_UNKNOWN))
        assertFalse(app.strings.get(UiText.UPDATE_INSTALLING) in shown)
        assertFalse(frame().targets.any { it.id in setOf("install", "cancel", "check", "dismiss") })
    }

    private val captions = listOf(UiText.UPDATE_INSTALL_UNKNOWN, UiText.UPDATE_INSTALL_COMPLETED,
        UiText.UPDATE_INSTALL_PERMISSION_DENIED, UiText.UPDATE_INSTALL_CANCELLED, UiText.UPDATE_INSTALL_INTERACTION_REQUIRED)
}
