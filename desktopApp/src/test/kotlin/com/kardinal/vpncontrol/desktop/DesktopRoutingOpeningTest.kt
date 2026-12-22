@file:OptIn(androidx.compose.ui.test.ExperimentalTestApi::class)

package com.kardinal.vpncontrol.desktop

import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.*
import androidx.compose.ui.text.AnnotatedString
import com.kardinal.vpncontrol.AppScreen
import com.kardinal.vpncontrol.MainUiState
import com.kardinal.vpncontrol.control.ControlSession
import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.shared.ui.VpnControlTheme
import java.nio.file.Files
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.test.*
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestCoroutineScheduler

class DesktopRoutingOpeningTest {
    private class Fixture(val owner: DesktopControllerOwner) : ControlSession by owner {
        val presentations = MutableStateFlow(owner.service.controlPresentationSnapshot(owner.controllerId))
        val client = DesktopFrontendClient(this, presentations, MutableStateFlow(null))
        val exit = DesktopRoutingExitGuard()
        lateinit var scope: CoroutineScope
        val events = CopyOnWriteArrayList<String>()
        val imports = CopyOnWriteArrayList<ControlRequest>()
        val reads = CopyOnWriteArrayList<String>()
        fun publish() { presentations.value = owner.service.controlPresentationSnapshot(owner.controllerId) }
        fun close(quitOwner: Boolean, requestScope: CoroutineScope = scope) =
            exit.request(requestScope, client, quitOwner, { events.add("detach") }, { events.add("blocked") })

        val read = CompletableDeferred<Unit>()
        var release = CompletableDeferred<ControlCode>()
        val writes = CopyOnWriteArrayList<ControlRequest>()
        val results = CopyOnWriteArrayList<ControlCode>()
        var revision: Long? = null
        val writeStarted = CompletableDeferred<Unit>()
        var writeFailure: ControlCode? = null
        var throwOnWrite = false
        var importRelease: CompletableDeferred<ControlCode>? = null
        var writeRelease = CompletableDeferred(Unit)
        val domains get() = owner.service.state.routingRules.directDomainSuffixes

        override suspend fun submit(request: ControlRequest): ControlResult {
            if (request.command.operation == ControlOperationId.QUIT) {
                events.add("quit")
                return ControlResult(owner.controllerId, request.requestId, ControlCode.OK, revision!!)
            }
            if (request.command.operation == ControlOperationId.ROUTING_EXPORT) {
                events.add("export")
                return ControlResult(owner.controllerId, request.requestId, ControlCode.UNAVAILABLE, revision!!)
            }
            if (request.command.operation == ControlOperationId.ROUTING_IMPORT) {
                imports.add(request)
                importRelease?.let {
                    return ControlResult(owner.controllerId, request.requestId, it.await(), revision!!, final = false)
                }
            }
            if (request.command.operation == ControlOperationId.ROUTING_SHOW) {
                reads.add(request.requestId)
                read.complete(Unit)
                val code = release.await()
                if (code != ControlCode.OK) return ControlResult(owner.controllerId, request.requestId, code, 0)
            }
            if (request.command.operation == ControlOperationId.ROUTING_SET) {
                writes.add(request)
                writeStarted.complete(Unit)
                writeRelease.await()
                if (throwOnWrite) error("Simulated interrupted owner response")
                writeFailure?.let { return ControlResult(owner.controllerId, request.requestId, it, revision!!, final = false) }
            }
            return owner.submit(request).also {
                if (request.command.operation == ControlOperationId.ROUTING_SHOW) revision = it.configurationRevision
                if (request.command.operation == ControlOperationId.ROUTING_SET) {
                    results.add(it.code)
                    events.add("write")
                }
                if (request.command.operation == ControlOperationId.ROUTING_IMPORT) events.add(it.code.wireName)
            }
        }
    }

    private fun open(
        existing: String = "existing.example",
        preview: MainUiState? = null,
        test: ComposeUiTest.(Fixture) -> Unit,
    ) {
        val directory = Files.createTempDirectory("desktop-routing-opening")
        try {
            val service = DesktopAppServiceFactory.createForTesting(DesktopStateStore(directory))
            service.setControlRouting("direct-domains", existing).getOrThrow()
            DesktopControllerOwner(service).use { owner ->
                val fixture = Fixture(owner)
                runDesktopComposeUiTest(width = 1280, height = 800) {
                    setContent {
                        VpnControlTheme {
                            fixture.scope = rememberCoroutineScope()
                            DesktopVpnControlApp(windowProvider = { error("Unexpected dialog") }, frontend = fixture.client,
                                routingExit = fixture.exit, readRoutingClipboard = {
                                    Result.success("""{"direct_domain_suffixes":["import.example"]}""")
                                },
                                onCheckAndDownloadUpdate = {}, onDismissOrCancelUpdate = {}, onInstallUpdate = {},
                                previewState = preview)
                        }
                    }
                    if (preview == null) {
                        onNodeWithTag("tab-rules").performClick()
                        awaitCondition { fixture.read.isCompleted }
                    }
                    test(fixture)
                }
            }
        } finally {
            directory.toFile().deleteRecursively()
        }
    }

    // Compose desktop 1.7.3 waitUntil can keep rendering indefinitely past its deadline.
    private fun ComposeUiTest.awaitCondition(done: () -> Boolean) {
        val start = System.nanoTime()
        while (!done()) {
            check(System.nanoTime() - start < 10_000_000_000L) { "Routing editor did not settle" }
            mainClock.advanceTimeByFrame()
            waitForIdle()
        }
    }

    private fun ComposeUiTest.awaitDomain(name: String) {
        awaitCondition { onAllNodesWithText(name, useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty() }
    }

    private fun ComposeUiTest.awaitWrite(fixture: Fixture) {
        awaitCondition { fixture.results.isNotEmpty() }
        waitForIdle()
        assertEquals(listOf(ControlCode.OK), fixture.results)
    }

    @Test fun previewKeepsItsOwnRulesWithoutAnOwnerRead() = open(
        preview = MainUiState(currentScreen = AppScreen.ROUTING_RULES, routingDirectDomainsDraft = "preview.example"),
    ) { fixture ->
        awaitDomain("preview.example")
        onNodeWithTag("routing-loading").assertDoesNotExist()
        assertFalse(fixture.read.isCompleted)
        assertTrue(fixture.writes.isEmpty())
    }

    @Test fun incompleteReplyCannotMasqueradeAsAnEmptyList() {
        val empty = ControlValue.ArrayValue(emptyList())
        fun reply(domains: ControlValue?): ControlResult {
            val rules = mutableMapOf<String, ControlValue>("ignore_rules" to ControlValue.BooleanValue(false))
            if (domains != null) rules["direct_domain_suffixes"] = domains
            val routing = ControlValue.ObjectValue(mapOf("rules" to ControlValue.ObjectValue(rules)))
            return ControlResult("owner", "show", ControlCode.OK, 3, data = mapOf("routing" to routing))
        }
        assertEquals("", DesktopFrontendRoutingDraft.from(reply(empty)).domains)
        assertFails { DesktopFrontendRoutingDraft.from(reply(null)) }
        assertFails { DesktopFrontendRoutingDraft.from(reply(empty).copy(final = false)) }
        assertFails { DesktopFrontendRoutingDraft.from(reply(empty).copy(controllerId = null)) }
        assertFails { DesktopFrontendRoutingDraft.from(reply(ControlValue.ArrayValue(listOf(ControlValue.IntegerValue(5))))) }
    }

    @Test fun noPlaceholderEditorDuringRead() = open { fixture ->
        onNodeWithTag("direct-domains", useUnmergedTree = true).assertDoesNotExist()
        onNodeWithTag("routing-loading").assertIsDisplayed()
        fixture.release.complete(ControlCode.OK)
        awaitDomain("existing.example")
        assertTrue(fixture.writes.isEmpty())
    }

    @Test fun readFailureCannotExposeAnEmptyEditor() = open { fixture ->
        fixture.release.complete(ControlCode.UNAVAILABLE)
        waitForIdle()
        onNodeWithTag("direct-domains", useUnmergedTree = true).assertDoesNotExist()
        onNodeWithTag("routing-loading").assertDoesNotExist()
        assertTrue(fixture.writes.isEmpty())
    }

    @Test fun failedReopenCannotReuseThePreviousEditor() = open { fixture ->
        fixture.release.complete(ControlCode.OK)
        awaitDomain("existing.example")
        onNodeWithTag("tab-main").performClick()
        runOnIdle { fixture.release = CompletableDeferred(ControlCode.UNAVAILABLE) }
        onNodeWithTag("tab-rules").performClick()
        waitForIdle()
        onNodeWithTag("direct-domains", useUnmergedTree = true).assertDoesNotExist()
        onNodeWithTag("routing-loading").assertDoesNotExist()
        assertTrue(fixture.writes.isEmpty())
    }

    @Test fun unknownSaveLeavesNoWritableEditorAndDoesNotReplay() = open { fixture ->
        fixture.writeFailure = ControlCode.OUTCOME_UNKNOWN
        fixture.release.complete(ControlCode.OK)
        awaitDomain("existing.example")
        onNodeWithText("x").performClick()
        mainClock.advanceTimeBy(1_000)
        awaitCondition { fixture.writeStarted.isCompleted }
        waitForIdle()
        onNodeWithTag("direct-domains", useUnmergedTree = true).assertDoesNotExist()
        mainClock.advanceTimeBy(2_000)
        assertEquals(1, fixture.writes.size)
        assertEquals(listOf("existing.example"), fixture.domains)
    }

    @Test fun singleDomainUsesTheLocalizedSectionLabelWithACount() = open { fixture ->
        fixture.release.complete(ControlCode.OK)
        awaitDomain("existing.example")
        onNodeWithText("Direct Domains (1)", useUnmergedTree = true).assertExists()
    }

    @Test fun removingTheFinalDomainCommitsAnEmptyList() = open { fixture ->
        fixture.release.complete(ControlCode.OK)
        awaitDomain("existing.example")
        onNodeWithText("x").performClick()
        mainClock.advanceTimeBy(1_000)
        awaitWrite(fixture)
        assertEquals(1, fixture.writes.size)
        assertEquals(emptyList(), fixture.domains)
    }

    @Test fun importIsUnavailableWhileAWriteIsInFlight() = open { fixture ->
        fixture.writeRelease = CompletableDeferred()
        fixture.release.complete(ControlCode.OK)
        awaitDomain("existing.example")
        onNodeWithText("x").performClick()
        mainClock.advanceTimeBy(1_000)
        awaitCondition { fixture.writeStarted.isCompleted }
        try {
            onNodeWithTag("routing-import-menu").assertIsNotEnabled()
        } finally {
            fixture.writeRelease.complete(Unit)
        }
        awaitWrite(fixture)
        assertEquals(emptyList(), fixture.domains)
        onNodeWithTag("routing-import-menu").assertIsEnabled()
    }

    @Test fun reopeningWaitsForThePreviousSave() = open { fixture ->
        fixture.writeRelease = CompletableDeferred()
        fixture.release.complete(ControlCode.OK)
        awaitDomain("existing.example")
        onNodeWithText("+").performClick()
        val input = onNode(hasSetTextAction())
        input.performTextInput("pending.example")
        input.performImeAction()
        mainClock.advanceTimeBy(1_000)
        awaitCondition { fixture.writeStarted.isCompleted }
        onNodeWithTag("tab-main").performClick()
        onNodeWithTag("tab-rules").performClick()
        try {
            onNodeWithTag("direct-domains", useUnmergedTree = true).assertDoesNotExist()
        } finally {
            fixture.writeRelease.complete(Unit)
        }
        awaitWrite(fixture)
        awaitDomain("pending.example")
        assertEquals(listOf("existing.example", "pending.example"), fixture.domains)
        assertEquals(1, fixture.writes.size)
    }

    @Test fun staleRemovalCannotReplaceANewOpening() = open("existing.example\nhold.example") { fixture ->
        fixture.release.complete(ControlCode.OK)
        awaitDomain("existing.example")
        awaitDomain("hold.example")
        val remove = onAllNodesWithText("x")[0].fetchSemanticsNode().config[SemanticsActions.OnClick].action!!
        onNodeWithTag("tab-main").performClick()
        runOnIdle { fixture.owner.service.setControlRouting("direct-domains", "new.example").getOrThrow() }
        onNodeWithTag("tab-rules").performClick()
        awaitDomain("new.example")
        runOnIdle { remove() }
        mainClock.advanceTimeBy(1_000)
        waitForIdle()
        if (fixture.writes.isNotEmpty()) awaitWrite(fixture)
        assertEquals(listOf("new.example"), fixture.domains, "Old chip replaced a different opening")
        assertTrue(fixture.writes.isEmpty(), "Old chip submitted a replacement with the new opening revision")
    }

    @Test fun rapidAddsFromOneRenderedFrameKeepBothEdits() = open { fixture ->
        fixture.release.complete(ControlCode.OK)
        awaitDomain("existing.example")
        onNodeWithText("+").performClick()
        val input = onNode(hasSetTextAction()).fetchSemanticsNode().config
        val set = input[SemanticsActions.SetText].action!!
        val commit = input[SemanticsActions.OnImeAction].action!!
        runOnIdle {
            for (domain in listOf("one.example", "two.example")) {
                assertTrue(set(AnnotatedString(domain)))
                assertTrue(commit())
            }
        }
        mainClock.advanceTimeBy(1_000)
        awaitWrite(fixture)
        assertEquals(listOf("existing.example", "one.example", "two.example"), fixture.domains)
        val write = fixture.writes.single()
        assertEquals(fixture.owner.controllerId, write.controllerId)
        assertEquals(fixture.revision, write.ifRevision)
    }

    private fun ComposeUiTest.removeAction() =
        onNodeWithText("x").fetchSemanticsNode().config[SemanticsActions.OnClick].action!!

    private fun closeWhileEditing(quitOwner: Boolean, failure: ControlCode? = null) = open { fixture ->
        fixture.writeRelease = CompletableDeferred()
        fixture.writeFailure = failure
        fixture.release.complete(ControlCode.OK)
        awaitDomain("existing.example")
        val remove = removeAction()
        runOnIdle {
            remove()
            fixture.close(quitOwner)
        }
        mainClock.advanceTimeBy(1_000)
        awaitCondition { fixture.writeStarted.isCompleted }
        try {
            assertTrue(fixture.events.isEmpty(), "Exited before confirmed save: ${fixture.events}")
            runOnIdle { fixture.close(quitOwner) }
        } finally {
            fixture.writeRelease.complete(Unit)
        }
        awaitCondition { fixture.events.any { it == "detach" || it == "blocked" } }
        mainClock.advanceTimeBy(1_000)
        assertEquals(1, fixture.writes.size)
        if (failure != null) {
            assertEquals(listOf("blocked"), fixture.events)
            assertEquals(listOf("existing.example"), fixture.domains)
            runOnIdle { fixture.close(quitOwner = false) }
            waitForIdle()
            assertEquals(listOf("blocked", "detach"), fixture.events)
            assertEquals(1, fixture.writes.size)
        } else {
            val expected = if (quitOwner) listOf("write", "quit", "detach") else listOf("write", "detach")
            assertEquals(expected, fixture.events)
            assertTrue(fixture.domains.isEmpty())
        }
    }

    @Test fun closeWaitsForTheLastAcceptedChip() = closeWhileEditing(quitOwner = false)
    @Test fun trayQuitWaitsForTheLastAcceptedChip() = closeWhileEditing(quitOwner = true)
    @Test fun failedSaveBlocksPendingQuitWithoutReplay() = closeWhileEditing(quitOwner = true, failure = ControlCode.OUTCOME_UNKNOWN)

    @Test fun nonFinalResultCannotConfirmClose() = closeWhileEditing(quitOwner = false, failure = ControlCode.OK)

    @Test fun exportWaitsForThePendingAndInFlightSave() = open { fixture ->
        fixture.writeRelease = CompletableDeferred()
        fixture.release.complete(ControlCode.OK)
        awaitDomain("existing.example")
        onNodeWithText("x").performClick()
        try {
            onNodeWithTag("routing-export-menu").assertIsNotEnabled()
            mainClock.advanceTimeBy(1_000)
            awaitCondition { fixture.writeStarted.isCompleted }
            onNodeWithTag("routing-export-menu").assertIsNotEnabled()
        } finally {
            fixture.writeRelease.complete(Unit)
        }
        awaitWrite(fixture)
        onNodeWithTag("routing-export-menu").assertIsEnabled()
    }

    @Test fun staleExportCannotReadBeforeDebounce() = open { fixture ->
        fixture.release.complete(ControlCode.OK)
        awaitDomain("existing.example")
        val remove = removeAction()
        onNodeWithTag("routing-export-menu").performClick()
        val export = onNodeWithTag("export-clipboard").fetchSemanticsNode().config[SemanticsActions.OnClick].action!!
        runOnIdle { remove(); export() }
        mainClock.advanceTimeBy(1_000)
        awaitWrite(fixture)
        assertFalse("export" in fixture.events)
    }

    private fun ComposeUiTest.importRules(fixture: Fixture) {
        onNodeWithTag("routing-import-menu").performClick()
        onNodeWithTag("import-clipboard").performClick()
        awaitCondition { fixture.events.any { it in listOf("OK", "CONFLICT") } }
    }

    @Test fun importUsesTheDisplayedRevisionWhileAnotherClientsChangeLoads() = open { fixture ->
        fixture.release.complete(ControlCode.OK)
        awaitDomain("existing.example")
        val displayed = fixture.revision
        runOnIdle {
            fixture.release = CompletableDeferred()
            fixture.owner.service.setControlRouting("direct-domains", "new.example").getOrThrow()
            fixture.publish()
        }
        try {
            waitForIdle()
            importRules(fixture)
            val request = fixture.imports.single()
            assertEquals(fixture.owner.controllerId, request.controllerId)
            assertEquals(displayed, request.ifRevision)
            assertTrue("CONFLICT" in fixture.events)
            assertEquals(listOf("new.example"), fixture.domains)
        } finally { fixture.release.complete(ControlCode.OK) }
    }

    @Test fun importUsesConfirmedChipRevisionEvenWhenPresentationLags() = open { fixture ->
        fixture.release.complete(ControlCode.OK)
        awaitDomain("existing.example")
        onNodeWithText("x").performClick()
        mainClock.advanceTimeBy(1_000)
        awaitWrite(fixture)
        val revision = fixture.owner.service.controlMetadata().configurationRevision
        importRules(fixture)
        assertEquals(revision, fixture.imports.single().ifRevision)
        assertEquals(listOf("import.example"), fixture.domains)
    }

    @Test fun cleanScreenRefreshesExactlyOnceForANewerPresentation() = open { fixture ->
        fixture.release.complete(ControlCode.OK)
        awaitDomain("existing.example")
        runOnIdle {
            fixture.owner.service.setControlRouting("direct-domains", "new.example").getOrThrow()
            fixture.publish()
        }
        waitForIdle()
        assertEquals(2, fixture.reads.size)
        awaitDomain("new.example")
        runOnIdle { fixture.publish() }
        mainClock.advanceTimeBy(1_000)
        assertEquals(2, fixture.reads.size)
        assertTrue(fixture.writes.isEmpty())
    }

    @Test fun cleanRefreshPreservesTextBeingTyped() = open { fixture ->
        fixture.release.complete(ControlCode.OK)
        awaitDomain("existing.example")
        onNodeWithText("+").performClick()
        onNode(hasSetTextAction()).performTextInput("typed.example")
        runOnIdle {
            fixture.owner.service.setControlRouting("direct-domains", "new.example").getOrThrow()
            fixture.publish()
        }
        waitForIdle()
        assertEquals(2, fixture.reads.size)
        awaitDomain("new.example")
        onNode(hasSetTextAction()).assertTextEquals("typed.example").performImeAction()
        mainClock.advanceTimeBy(1_000)
        awaitWrite(fixture)
        assertEquals(listOf("new.example", "typed.example"), fixture.domains)
    }

    @Test fun aNewPresentationCannotRebaseADirtyScreen() = open { fixture ->
        fixture.release.complete(ControlCode.OK)
        awaitDomain("existing.example")
        val revision = fixture.revision
        val remove = removeAction()
        runOnIdle {
            remove()
            fixture.owner.service.setControlRouting("direct-domains", "new.example").getOrThrow()
            fixture.publish()
        }
        mainClock.advanceTimeBy(1_000)
        awaitCondition { fixture.results.isNotEmpty() }
        assertEquals(listOf(ControlCode.CONFLICT), fixture.results)
        assertEquals(revision, fixture.writes.single().ifRevision)
        assertEquals(listOf("new.example"), fixture.domains)
        assertEquals(1, fixture.reads.size)
    }

    private fun literalChip(value: String) = open(existing = "[]") { fixture ->
        fixture.release.complete(ControlCode.OK)
        awaitCondition { onAllNodesWithText("+").fetchSemanticsNodes().isNotEmpty() }
        onNodeWithText("+").performClick()
        val input = onNode(hasSetTextAction())
        input.performTextInput(value)
        input.performImeAction()
        mainClock.advanceTimeBy(1_000)
        awaitWrite(fixture)
        awaitDomain(value)
        assertEquals(listOf(value), fixture.domains)
    }

    @Test fun emptyArrayChipRemainsLiteral() = literalChip("[]")
    @Test fun arrayOfStringsChipRemainsLiteral() = literalChip("""["example.org"]""")

    @Test fun importFailureDuringCloseDoesNotDetachOrRepeat() = open { fixture ->
        fixture.release.complete(ControlCode.OK)
        fixture.importRelease = CompletableDeferred()
        awaitDomain("existing.example")
        onNodeWithTag("routing-import-menu").performClick()
        onNodeWithTag("import-clipboard").performClick()
        awaitCondition { fixture.imports.isNotEmpty() }
        runOnIdle { fixture.close(quitOwner = false) }
        try {
            waitForIdle()
            assertTrue(fixture.events.isEmpty())
        } finally {
            fixture.importRelease?.complete(ControlCode.OUTCOME_UNKNOWN)
        }
        awaitCondition { "blocked" in fixture.events }
        mainClock.advanceTimeBy(1_000)
        assertEquals(listOf("blocked"), fixture.events)
        assertEquals(1, fixture.imports.size)
        assertEquals(listOf("existing.example"), fixture.domains)
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test fun stalledSaveReleasesTheExitGuardWithoutASecondAttempt() = open { fixture ->
        fixture.release.complete(ControlCode.OK)
        fixture.writeRelease = CompletableDeferred()
        awaitDomain("existing.example")
        val remove = removeAction()
        // The exit deadline belongs to the caller's coroutine scope, independently of Compose frame time.
        val timer = TestCoroutineScheduler()
        val caller = CoroutineScope(StandardTestDispatcher(timer))
        runOnIdle { remove(); fixture.close(quitOwner = true, requestScope = caller) }
        try {
            timer.runCurrent()
            mainClock.advanceTimeBy(1_000)
            awaitCondition { fixture.writeStarted.isCompleted }
            timer.advanceTimeBy(26_000)
            timer.runCurrent()
            assertEquals(listOf("blocked"), fixture.events)
        } finally {
            caller.cancel()
            fixture.writeRelease.complete(Unit)
        }
        awaitWrite(fixture)
        assertEquals(listOf("blocked", "write"), fixture.events)
        assertEquals(1, fixture.writes.size)
    }

    @Test fun interruptedResponseNeverRestartsTheWrite() = open { fixture ->
        fixture.throwOnWrite = true
        fixture.release.complete(ControlCode.OK)
        awaitDomain("existing.example")
        onNodeWithText("x").performClick()
        mainClock.advanceTimeBy(2_000)
        waitForIdle()
        assertEquals(1, fixture.writes.size)
        onNodeWithTag("direct-domains", useUnmergedTree = true).assertDoesNotExist()
    }

    @Test fun failedRefreshDoesNotDiscardTypedInput() = open { fixture ->
        fixture.release.complete(ControlCode.OK)
        awaitDomain("existing.example")
        onNodeWithText("+").performClick()
        onNode(hasSetTextAction()).performTextInput("typed.example")
        runOnIdle {
            fixture.release = CompletableDeferred(ControlCode.UNAVAILABLE)
            fixture.owner.service.setControlRouting("direct-domains", "new.example").getOrThrow()
            fixture.publish()
        }
        mainClock.advanceTimeBy(1_000)
        waitForIdle()
        assertEquals(2, fixture.reads.size)
        onNode(hasSetTextAction()).assertTextEquals("typed.example")
        assertTrue(fixture.writes.isEmpty())
    }

    @Test fun anEditAcceptedDuringRefreshRetainsItsOriginalRevision() = open { fixture ->
        fixture.release.complete(ControlCode.OK)
        awaitDomain("existing.example")
        val revision = fixture.revision
        runOnIdle {
            fixture.release = CompletableDeferred()
            fixture.owner.service.setControlRouting("direct-domains", "new.example").getOrThrow()
            fixture.publish()
        }
        waitForIdle()
        assertEquals(2, fixture.reads.size)
        val remove = removeAction()
        runOnIdle { remove(); fixture.release.complete(ControlCode.OK) }
        mainClock.advanceTimeBy(1_000)
        awaitCondition { fixture.results.isNotEmpty() }
        assertEquals(listOf(ControlCode.CONFLICT), fixture.results)
        assertEquals(revision, fixture.writes.single().ifRevision)
        assertEquals(listOf("new.example"), fixture.domains)
        assertEquals(2, fixture.reads.size)
    }
}
