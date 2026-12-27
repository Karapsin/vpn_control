@file:OptIn(androidx.compose.ui.test.ExperimentalTestApi::class)

package com.kardinal.vpncontrol.desktop

import androidx.compose.ui.test.*
import com.kardinal.vpncontrol.control.ControlSession
import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.model.ControlOperationId.*
import com.kardinal.vpncontrol.shared.ui.VpnControlTheme
import java.nio.file.Files
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.test.*
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.MutableStateFlow

class DesktopSshDraftImportTest {
    /** Delay only delivery. The real owner has already finished the guarded key write. */
    private class Fixture(
        val owner: DesktopControllerOwner,
        val deliver: (ControlResult) -> ControlResult,
    ) : ControlSession by owner {
        val frames = MutableStateFlow(owner.service.controlPresentationSnapshot(owner.controllerId))
        val frontend = DesktopFrontendClient(this, frames, MutableStateFlow(null))
        val imports = CopyOnWriteArrayList<ControlResult>()
        val release = CompletableDeferred<Unit>()
        val saves = CopyOnWriteArrayList<Pair<ControlRequest, ControlResult>>()

        override suspend fun submit(request: ControlRequest): ControlResult {
            val result = owner.submit(request)
            if (request.command.operation == SSH_KEY_IMPORT) {
                imports += result
                release.await()
                return deliver(result)
            }
            if (request.command.operation == SETTINGS_APPLY) saves += request to result
            return result
        }

        fun publishOtherWrite(): Long {
            owner.service.applyControlSettings(mapOf("ssh.host" to ControlValue.Text("other.example"))).getOrThrow()
            frames.value = owner.service.controlPresentationSnapshot(owner.controllerId)
            return frames.value.configurationRevision
        }
    }

    private fun ComposeUiTest.awaitState(condition: () -> Boolean) {
        val start = System.nanoTime()
        while (!condition()) {
            check(System.nanoTime() - start < 10_000_000_000L) { "SSH editor did not settle" }
            mainClock.advanceTimeByFrame()
            waitForIdle()
        }
    }

    private fun ComposeUiTest.openEditor() {
        onNodeWithTag("main-settings").performClick()
        onNodeWithTag("settings-ssh").performScrollTo().performClick()
        awaitState { onAllNodesWithTag("ssh-host").fetchSemanticsNodes().isNotEmpty() }
    }

    private fun ComposeUiTest.enabled(tag: String) =
        onAllNodes(hasTestTag(tag) and isEnabled()).fetchSemanticsNodes().isNotEmpty()

    private fun ComposeUiTest.finishAndSave(fixture: Fixture): Pair<ControlRequest, ControlResult> {
        fixture.release.complete(Unit)
        awaitState { enabled("ssh-key") && enabled("dialog-save") }
        onNodeWithTag("dialog-save").performClick()
        awaitState { fixture.saves.isNotEmpty() }
        return fixture.saves.single()
    }

    private fun pendingImport(
        deliver: (ControlResult) -> ControlResult = { it },
        test: ComposeUiTest.(Fixture) -> Unit,
    ) {
        val directory = Files.createTempDirectory("ssh-draft-import")
        try {
            val key = Files.writeString(directory.resolve("fixture.key"),
                "-----BEGIN OPENSSH PRIVATE KEY-----\nSYNTHETIC-GUI-DRAFT\n-----END OPENSSH PRIVATE KEY-----\n")
            val service = DesktopAppServiceFactory.createForTesting(DesktopStateStore(directory))
            DesktopControllerOwner(service).use { owner ->
                val fixture = Fixture(owner, deliver)
                val documents = DesktopGuiDocuments({ Result.success(key) }, { _, _ -> error("Unexpected export") })
                runDesktopComposeUiTest(width = 1280, height = 900) {
                    setContent {
                        VpnControlTheme {
                            DesktopVpnControlApp(windowProvider = { error("Unexpected native dialog") },
                                frontend = fixture.frontend, documents = documents,
                                onCheckAndDownloadUpdate = {}, onDismissOrCancelUpdate = {}, onInstallUpdate = {})
                        }
                    }
                    openEditor()
                    onNodeWithTag("ssh-host").performTextReplacement("first.example")
                    onNodeWithTag("ssh-key").performScrollTo().performClick()
                    awaitState { fixture.imports.isNotEmpty() }
                    assertEquals(ControlCode.OK, fixture.imports.single().code)
                    try {
                        test(fixture)
                    } finally {
                        fixture.release.complete(Unit)
                    }
                }
            }
        } finally {
            directory.toFile().deleteRecursively()
        }
    }

    @Test fun ownImportAllowsSavingTheLatestEditsBeforeTheNextPresentationArrives() = pendingImport { fixture ->
        val blocked = !enabled("dialog-save")
        onNodeWithTag("ssh-user").performScrollTo().performTextReplacement("late-edit")
        val (request, result) = finishAndSave(fixture)
        assertEquals(fixture.imports.single().configurationRevision, request.ifRevision)
        assertEquals(ControlCode.OK, result.code)
        assertTrue(blocked, "Save must wait for the pending key import")
        val state = fixture.owner.service.state.homeSshRouteSettings
        assertEquals("first.example", state.host)
        assertEquals("late-edit", state.user)
        assertEquals(1L, state.credentialVersion)
    }

    @Test fun newerPresentationDoesNotSupersedeTheKeysOwnReceipt() = pendingImport { fixture ->
        val receipt = fixture.imports.single()
        assertTrue(fixture.publishOtherWrite() > receipt.configurationRevision)
        waitForIdle()
        val (request, result) = finishAndSave(fixture)
        assertEquals(receipt.configurationRevision, request.ifRevision)
        assertEquals(ControlCode.CONFLICT, result.code)
        assertEquals("other.example", fixture.owner.service.state.homeSshRouteSettings.host)
    }

    @Test fun reopeningWhileTheResponseIsPendingKeepsTheNewEditorsRevision() = pendingImport { fixture ->
        onNodeWithTag("dialog-cancel").performClick()
        val newer = fixture.publishOtherWrite()
        waitForIdle()
        openEditor()
        onNodeWithTag("ssh-host").performTextReplacement("reopened.example")
        val (request, result) = finishAndSave(fixture)
        assertEquals(newer, request.ifRevision)
        assertEquals(ControlCode.OK, result.code)
        assertEquals("reopened.example", fixture.owner.service.state.homeSshRouteSettings.host)
    }

    @Test fun anUnrelatedSuccessCannotRefreshTheEditorsGuard() =
        pendingImport(deliver = { it.copy(requestId = "another-request") }) { fixture ->
            val (request, result) = finishAndSave(fixture)
            assertEquals(fixture.frames.value.configurationRevision, request.ifRevision)
            assertEquals(ControlCode.CONFLICT, result.code)
        }
}
