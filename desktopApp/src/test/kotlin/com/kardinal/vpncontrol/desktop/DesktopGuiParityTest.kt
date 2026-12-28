@file:OptIn(androidx.compose.ui.test.ExperimentalTestApi::class)

package com.kardinal.vpncontrol.desktop

import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.test.*
import com.kardinal.vpncontrol.AppUpdatePhase
import com.kardinal.vpncontrol.AppUpdateState
import com.kardinal.vpncontrol.control.ControlOperationRegistry
import com.kardinal.vpncontrol.control.ControlSession
import com.kardinal.vpncontrol.data.LocationConfigs
import com.kardinal.vpncontrol.data.RoutingRulesTransfer
import com.kardinal.vpncontrol.desktop.tui.comparePersistedClients
import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.model.ControlOperationId.*
import com.kardinal.vpncontrol.shared.ui.VpnControlTheme
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.test.*
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking

/** Each inventory row is executed below against the production Compose callbacks. A presentation
 * read (e.g. statistics) already delivered by the session must actually render its view. */
private data class GuiProbe(
    val id: ControlOperationId,
    val clicks: String,
    val scene: String = "main-disconnected",
    val rendered: String? = null,
    val input: String? = null,
)

private const val LOCATION = "socks://127.0.0.7:1080#Example"
private const val SOURCE = "https://new.example.invalid/subscription"
private const val SETTINGS = """{"mode":"proxy-only","validation.batch-size":12}"""
private const val KEY = "fixture-only-credential"
private const val TOOLS = "main-settings settings-operations"
private const val UPDATE = "main-settings settings-update-status"
private const val MANUAL = "locations-manual"
private val localWrites = setOf(SETTINGS_APPLY, ROUTING_SET, ROUTING_IMPORT, LOCATIONS_IMPORT)
private val guiProbes = listOf(
    GuiProbe(STATUS, "", rendered = "status"),
    GuiProbe(ON, "connect"),
    GuiProbe(OFF, "disconnect", "main-connected"),
    GuiProbe(RESTART, "main-restart", "main-restart-desktop"),
    GuiProbe(FIND_BEST, "find-best"),
    GuiProbe(DIAGNOSTICS_EXPORT, "export-diagnostics"),
    GuiProbe(SOURCE_SHOW, "tab-profile", rendered = "profile-source-mode"),
    GuiProbe(SOURCE_SET, "tab-profile profile-all-subscriptions"),
    GuiProbe(SUBSCRIPTIONS_LIST, "tab-profile", rendered = "profile-current-source"),
    GuiProbe(SUBSCRIPTIONS_SHOW, "tab-profile profile-rename"),
    GuiProbe(SUBSCRIPTIONS_ADD, "tab-profile profile-add-subscription profile-import-qr profile-save", input = SOURCE),
    GuiProbe(SUBSCRIPTIONS_UPDATE, "tab-profile profile-rename profile-rename-file dialog-save", input = SOURCE),
    GuiProbe(SUBSCRIPTIONS_DELETE, "tab-profile profile-delete profile-delete-confirm"),
    GuiProbe(SUBSCRIPTIONS_REFRESH, "tab-profile profile-refresh"),
    GuiProbe(LOCATIONS_LIST, "tab-locations", MANUAL, rendered = "location-row-0"),
    GuiProbe(LOCATIONS_SHOW, "tab-locations location-edit-0", MANUAL),
    GuiProbe(LOCATIONS_ADD, "tab-locations location-add location-import-qr dialog-save", MANUAL, input = LOCATION),
    GuiProbe(LOCATIONS_UPDATE, "tab-locations location-edit-0 location-import-file dialog-save", MANUAL, input = LOCATION),
    GuiProbe(LOCATIONS_DELETE, "tab-locations location-delete-0", MANUAL),
    GuiProbe(LOCATIONS_SELECT, "tab-locations location-select-0", MANUAL),
    GuiProbe(LOCATIONS_BENCHMARK, "tab-locations location-check-0", MANUAL),
    GuiProbe(LOCATIONS_IMPORT, "tab-locations locations-import-menu import-qr", MANUAL,
        input = LocationConfigs.export(listOf(LOCATION)).content),
    GuiProbe(LOCATIONS_EXPORT, "tab-locations locations-export-menu export-qr", MANUAL),
    GuiProbe(ROUTING_SHOW, "tab-rules"),
    GuiProbe(ROUTING_SET, "tab-rules rules-block-quic"),
    GuiProbe(ROUTING_IMPORT, "tab-rules routing-import-menu import-qr",
        input = RoutingRulesTransfer.export(RoutingRules(directDomainSuffixes = listOf("direct.example"))).content),
    GuiProbe(ROUTING_EXPORT, "tab-rules routing-export-menu export-qr"),
    GuiProbe(SETTINGS_SHOW, "main-settings settings-dns"),
    GuiProbe(SETTINGS_SET, "main-settings settings-start-login"),
    GuiProbe(SETTINGS_APPLY, "main-settings settings-apply", input = SETTINGS),
    GuiProbe(SETTINGS_LANGUAGES, "main-settings settings-language", rendered = "language-system"),
    GuiProbe(SSH_KEY_STATUS, "main-settings settings-ssh"),
    GuiProbe(SSH_KEY_IMPORT, "main-settings settings-ssh ssh-key", input = KEY),
    GuiProbe(STATS, "tab-stats", rendered = "session-stats"),
    GuiProbe(LOGS, "tab-stats"),
    GuiProbe(OPERATIONS_LIST, TOOLS, rendered = "operation-progress"),
    GuiProbe(OPERATIONS_STATUS, "$TOOLS operation-status"),
    GuiProbe(OPERATIONS_WAIT, "$TOOLS operation-wait"),
    GuiProbe(OPERATIONS_CANCEL, "$TOOLS operation-cancel"),
    GuiProbe(UPDATES_STATUS, UPDATE, "update-status-desktop"),
    GuiProbe(UPDATES_CHECK, "$UPDATE update-check", "update-status-desktop"),
    GuiProbe(UPDATES_DOWNLOAD, "$UPDATE update-download", "update-available-desktop"),
    GuiProbe(UPDATES_INSTALL, "$UPDATE update-install", "update-ready"),
    GuiProbe(UPDATES_CANCEL, "$UPDATE update-cancel", "update-downloading"),
    GuiProbe(UPDATES_DISMISS, "$UPDATE update-dismiss", "update-available-desktop"),
    GuiProbe(CAPABILITIES, "main-settings settings-capabilities"),
    GuiProbe(QUIT, "$TOOLS operation-shutdown shutdown-confirm"),
)

internal val desktopGuiOperationBindings: Map<ControlOperationId, String> =
    guiProbes.associate { it.id to (ControlOperationRegistry[it.id].guiAction ?: it.id.wireName) }

class DesktopGuiParityTest {
    /** The owner applies selected offline configuration changes to disposable storage. All
     * connections, downloads, credentials, OS integration and installer actions stop at the recorder. */
    private class Fixture(val directory: Path, val probe: GuiProbe) {
        val workspace = directory.resolve("owner-" + probe.id.wireName)
        val service = DesktopAppServiceFactory.createForTesting(DesktopStateStore(workspace))
        val initialize: (DesktopAppService) -> Unit
        @Volatile var committed: ControlResult? = null
        @Volatile var exported: String? = null
        val requests = CopyOnWriteArrayList<ControlRequest>()
        val output = directory.resolve("export-${probe.id.wireName}.png")
        val documents: DesktopGuiDocuments
        val frontend: DesktopFrontendClient
        val frame: DesktopPresentationSnapshot
        val current: MutableStateFlow<ControlSnapshot>
        val presentation = MutableStateFlow<DesktopPresentationSnapshot?>(null)

        init {
            var state = visualState(probe.scene).copy(appLanguage = AppLanguage.ENGLISH)
            if (state.appUpdate.phase == AppUpdatePhase.READY) {
                state = state.copy(appUpdate = state.appUpdate.copy(
                    preparedAsset = preparedUpdateFixture(state.appUpdate.availableVersion)))
            }
            var locations = visualLocations()
            if (probe.scene == MANUAL) {
                state = state.copy(profileSourceMode = ProfileSourceMode.CURRENT_LOCATIONS,
                    selectedProfileName = "", selectedProfileSourceUrl = "", selectedProfileRawLink = "", selectedProfileJson = "")
                locations = locations.map { it.copy(sourceUrl = "", isSelected = false) }
            }
            initialize = { it.replaceStateForVisualCapture(state, locations) }
            initialize(service)
            val running = ControlOperation("owned-job", "owned-request", FIND_BEST, ControlOperationPhase.RUNNING,
                cancellable = true, completedUnits = 1, totalUnits = 4)
            val preview = visualPreviewClient(service, listOf(running), AppMode.VPN.takeIf { probe.id == RESTART })
            frame = requireNotNull(preview.presentations.value)
            current = MutableStateFlow(preview.session.snapshots.value)
            val session = object : ControlSession by preview.session {
                override val snapshots = current
                override suspend fun submit(request: ControlRequest): ControlResult {
                    val id = request.command.operation
                    // Keep a repeat poll suspended until tab disposal so advancing virtual time
                    // cannot generate an unbounded stream of requests to an instant fixture.
                    if (id == LOGS && requests.any { it.command.operation == LOGS }) awaitCancellation()
                    requests += request
                    if (id == probe.id && id in localWrites) {
                        check(!service.state.isVpnRunning)
                        if (id == SETTINGS_APPLY) check(request.command.arguments["input"] == ControlValue.Text(SETTINGS))
                        return DesktopControllerOwner(service, frame.controllerId).use { owner ->
                            owner.submit(request)
                        }.also { committed = it }
                    }
                    val target = (request.command.arguments["id"] as? ControlValue.Text)?.value
                    if (target == "owned-job") {
                        if (id == OPERATIONS_STATUS) return ControlResult(frame.controllerId, request.requestId,
                            ControlCode.ACCEPTED, frame.configurationRevision, final = false, operationId = target)
                        if (id == OPERATIONS_CANCEL) return ControlResult(frame.controllerId, request.requestId,
                            ControlCode.OK, frame.configurationRevision, data = mapOf("id" to ControlValue.Text(target)))
                        if (id == OPERATIONS_WAIT) return ControlResult(frame.controllerId, request.requestId,
                            ControlCode.OK, frame.configurationRevision, operationId = target,
                            data = mapOf("content" to ControlValue.Text("retained report")))
                    }
                    if (id == DIAGNOSTICS_EXPORT) return ControlResult(frame.controllerId, request.requestId,
                        ControlCode.OK, frame.configurationRevision, data = mapOf("content" to ControlValue.Text("redacted report")))
                    if (id == QUIT) return ControlResult(frame.controllerId, request.requestId, ControlCode.OK, frame.configurationRevision)
                    return preview.session.submit(request).also {
                        if (id == LOCATIONS_EXPORT || id == ROUTING_EXPORT) {
                            exported = (it.data.getValue("content") as ControlValue.Text).value
                        }
                    }
                }
            }
            presentation.value = frame
            frontend = DesktopFrontendClient(session, presentation, preview.failure)
            val input = probe.input?.let {
                val file = directory.resolve("input файл ${probe.id.wireName}")
                if ("-qr" in probe.clicks) Files.write(file, DesktopQrImage.encode(it).getOrThrow())
                else Files.writeString(file, it)
            }
            documents = DesktopGuiDocuments({ Result.success(input) }, { _, _ -> Result.success(output) })
        }

        fun finish(operation: ControlOperationId) {
            val row = current.value.operations.single()
            val result = ControlResult(frame.controllerId, row.requestId, ControlCode.OK, frame.configurationRevision,
                operationId = row.id)
            current.value = current.value.copy(operations = listOf(row.copy(operation = operation,
                phase = ControlOperationPhase.SUCCEEDED, cancellable = false, result = result)))
        }

        fun verifyCommit(request: ControlRequest) {
            val result = assertNotNull(committed)
            assertTrue(result.final)
            assertEquals(ControlCode.OK, result.code)
            assertEquals(frame.controllerId, result.controllerId)
            assertEquals(request.requestId, result.requestId)
            assertTrue(result.configurationRevision > frame.configurationRevision)
            val cold = DesktopStateStore(workspace).loadWorkspace(DesktopWorkspace(PersistedState(), emptyList()))
            assertFalse(cold.resumeConnectionOnLaunch)
            when (probe.id) {
                SETTINGS_APPLY -> {
                    assertEquals(AppMode.PROXY_ONLY, service.state.appMode)
                    assertEquals(12, service.state.validationSettings.batchSize)
                    assertEquals(service.state.appMode, cold.persistedState.appMode)
                    assertEquals(service.state.validationSettings, cold.persistedState.validationSettings)
                }
                LOCATIONS_IMPORT -> {
                    assertEquals(ControlValue.IntegerValue(1), result.data["importedLocations"])
                    assertEquals("Example", service.visibleDesktopLocations().single().name)
                    assertEquals(service.state.currentLocations, cold.persistedState.currentLocations)
                    assertEquals("Example", cold.locations.single().name)
                }
                ROUTING_IMPORT, ROUTING_SET -> {
                    if (probe.id == ROUTING_IMPORT) assertEquals(listOf("direct.example"),
                        service.state.routingRules.directDomainSuffixes)
                    else assertTrue(service.state.routingRules.blockQuicUdp443)
                    assertEquals(service.state.routingRules, cold.persistedState.routingRules)
                }
                else -> error("Unverified local write")
            }
            comparePersistedClients(directory, initialize, request.command, cold)
        }
    }

    @Test fun cancellingRetainedReportPickerNeverReportsASuccessfulExport() {
        val directory = Files.createTempDirectory("vpn-report-cancel")
        try {
            val fixture = Fixture(directory, GuiProbe(OPERATIONS_WAIT, ""))
            fixture.finish(DIAGNOSTICS_EXPORT)
            var picked = false
            val documents = DesktopGuiDocuments({ error("Unexpected open") }, { _, _ -> picked = true; Result.success(null) })
            runDesktopComposeUiTest(width = 1280, height = 800) {
                setContent {
                    VpnControlTheme {
                        DesktopGuiToolDialog(DesktopGuiTool.OPERATIONS, fixture.frontend, AppUpdateState(),
                            documents, {}, {}, {})
                    }
                }
                onNodeWithTag("operation-export").performClick()
                waitForIdle()
                assertTrue(picked)
                onNodeWithTag("operation-feedback").assertDoesNotExist()
                assertFalse(Files.exists(fixture.output))
            }
        } finally { directory.toFile().deleteRecursively() }
    }

    private fun inspectUpdate(scene: String, compatibleAsset: Boolean,
        verify: ComposeUiTest.(closed: () -> Boolean) -> Unit): List<ControlOperationId> {
        val directory = Files.createTempDirectory("vpn-update-inspection")
        try {
            val fixture = Fixture(directory, GuiProbe(UPDATES_STATUS, "", scene))
            val update = visualState(scene).appUpdate
            val original = fixture.frontend
            val observer = object : ControlSession by original.session {
                override suspend fun submit(request: ControlRequest): ControlResult {
                    if (request.command.operation != UPDATES_STATUS) return original.submit(request)
                    return ControlResult(fixture.frame.controllerId, request.requestId, ControlCode.OK,
                        fixture.frame.configurationRevision, data = mapOf(
                            "phase" to ControlValue.Text(update.phase.name.lowercase()),
                            "availableVersion" to ControlValue.Text(update.availableVersion),
                            "available" to ControlValue.BooleanValue(compatibleAsset),
                            "checked" to ControlValue.BooleanValue(compatibleAsset),
                            "compatible" to ControlValue.BooleanValue(compatibleAsset),
                        ))
                }
            }
            val frontend = DesktopFrontendClient(observer, original.presentations, original.failure)
            var closed = false
            runDesktopComposeUiTest(width = 1280, height = 800) {
                setContent {
                    VpnControlTheme {
                        DesktopUpdateStatusDialog(frontend, update, { error("Unexpected install") }, { closed = true })
                    }
                }
                waitForIdle()
                verify { closed }
                waitForIdle()
            }
            return fixture.requests.map { it.command.operation }
        } finally { directory.toFile().deleteRecursively() }
    }

    @Test fun combinedUpdateCloseLeavesCheckedAndPreparedUpdatesAvailableToOtherClients() {
        for (scene in listOf("update-ready", "update-failed", "update-up-to-date")) {
            assertEquals(emptyList(), combinedUpdateActions(scene, "update-close"), scene)
        }
    }

    @Test fun combinedUpdateEscapeClosesTheReadyDialogWithoutCancelling() {
        assertEquals(emptyList(), combinedUpdateActions("update-ready", "update-close", escape = true))
    }

    @Test fun combinedUpdateCancelStillRequestsTransferCancellation() {
        for (scene in listOf("update-checking", "update-downloading", "update-verifying")) {
            assertEquals(listOf(UPDATES_CANCEL), combinedUpdateActions(scene, "update-cancel"), scene)
        }
    }

    private fun combinedUpdateActions(scene: String, action: String, escape: Boolean = false): List<ControlOperationId> {
        val directory = Files.createTempDirectory("vpn-combined-update")
        try {
            val fixture = Fixture(directory, GuiProbe(UPDATES_STATUS, "", scene))
            val shown = mutableStateOf(false)
            runDesktopComposeUiTest(width = 1280, height = 900) {
                setContent {
                    val scope = rememberCoroutineScope()
                    fun close(cancelTransfer: Boolean) {
                        shown.value = false
                        if (cancelTransfer) scope.launch { fixture.frontend.read(UPDATES_CANCEL) }
                    }
                    VpnControlTheme {
                        DesktopVpnControlApp(
                            windowProvider = { error("Unexpected native dialog") },
                            frontend = fixture.frontend,
                            onCheckAndDownloadUpdate = { shown.value = true },
                            onDismissOrCancelUpdate = ::close,
                            onInstallUpdate = { error("Unexpected installation") },
                            showUpdateDialog = shown.value,
                        )
                    }
                }
                onNodeWithTag("main-settings").performClick()
                onNodeWithTag("settings-update").performClick()
                val button = onNodeWithTag(action).assertIsEnabled()
                if (escape) button.performKeyInput { pressKey(androidx.compose.ui.input.key.Key.Escape) }
                else button.performClick()
                waitForIdle()
                assertFalse(shown.value)
                onNodeWithTag(action).assertDoesNotExist()
            }
            return fixture.requests.map { it.command.operation }
        } finally { directory.toFile().deleteRecursively() }
    }

    @Test fun independentUpdateRetryUsesTheCheckedDownloadWithoutAnotherCheck() {
        val writes = inspectUpdate("update-failed", compatibleAsset = true) {
            onNodeWithTag("update-check").assertIsEnabled()
            onNodeWithTag("update-download").assertIsEnabled().performClick()
        }
        assertEquals(listOf(UPDATES_DOWNLOAD), writes)
        val recheck = inspectUpdate("update-failed", compatibleAsset = false) {
            onNodeWithTag("update-download").assertDoesNotExist()
            onNodeWithTag("update-retry").assertIsEnabled().performClick()
        }
        assertEquals(listOf(UPDATES_CHECK), recheck)
    }

    @Test fun independentUpdateCloseLeavesAnotherClientsTransferAndInstallerAlone() {
        for (scene in listOf("update-downloading", "update-installing")) {
            val writes = inspectUpdate(scene, compatibleAsset = true) { closed ->
                if (visualState(scene).appUpdate.phase == AppUpdatePhase.DOWNLOADING) {
                    onNodeWithTag("update-cancel").assertIsEnabled()
                }
                onNodeWithTag("update-close").assertIsEnabled().performClick()
                runOnIdle { assertTrue(closed()) }
            }
            assertTrue(writes.isEmpty())
        }
    }

    @Test fun everyDesktopProductOrInspectionBindingExecutes() = exerciseProbes(guiProbes)

    @Test fun importingMobileRoutingRulesWarnsAboutSkippedAppsWithoutRevealingTheirNames() =
        exerciseProbes(listOf(GuiProbe(ROUTING_IMPORT, "tab-rules routing-import-menu import-qr",
            input = RoutingRulesTransfer.export(RoutingRules(proxyPackages = listOf("private.sample"),
                directDomainSuffixes = listOf("direct.example"))).content)))

    @Test fun refreshButtonDescribesAndAddressesTheInactiveRow() = exerciseProbes(listOf(
        GuiProbe(SUBSCRIPTIONS_REFRESH, "tab-profile profile-refresh-1")))

    @Test fun renameSubscriptionAcceptsQrInput() = exerciseProbes(listOf(
        GuiProbe(SUBSCRIPTIONS_UPDATE, "tab-profile profile-rename profile-rename-qr dialog-save", input = SOURCE)))

    @Test fun editLocationAcceptsQrInput() = exerciseProbes(listOf(
        GuiProbe(LOCATIONS_UPDATE, "tab-locations location-edit-0 location-import-qr dialog-save", MANUAL, input = LOCATION)))

    private fun exerciseProbes(probes: List<GuiProbe>) {
        val directory = Files.createTempDirectory("vpn-gui-parity")
        try {
            val subject = mutableStateOf<Fixture?>(null)
            assertEquals(guiProbes.size, desktopGuiOperationBindings.size)
            runDesktopComposeUiTest(width = 1280, height = 900) {
                setContent {
                    val fixture = subject.value ?: return@setContent
                    key(fixture.probe.id) {
                        val scope = rememberCoroutineScope()
                        val guard = androidx.compose.runtime.remember { DesktopRoutingExitGuard() }
                        VpnControlTheme {
                            DesktopVpnControlApp(
                                windowProvider = { error("Unexpected native dialog") },
                                frontend = fixture.frontend,
                                onCheckAndDownloadUpdate = { error("Independent update control used combined flow") },
                                onDismissOrCancelUpdate = { error("Independent update control used combined flow") },
                                onInstallUpdate = { rendered -> scope.launch { fixture.frontend.installUpdate(rendered) } },
                                documents = fixture.documents,
                                routingExit = guard,
                                onQuitController = { guard.request(scope, fixture.frontend, true, {}, { error("Quit failed") }, it) },
                            )
                        }
                    }
                }
                for (probe in probes) {
                    val fixture = Fixture(directory, probe)
                    runOnIdle { subject.value = fixture }
                    try {
                        exercise(fixture)
                    } catch (failure: Throwable) {
                        throw AssertionError("GUI binding ${probe.id.wireName} via ${probe.clicks}", failure)
                    }
                }
            }
            val exit = Fixture(directory, GuiProbe(QUIT, ""))
            for (quit in listOf(false, true)) {
                var detached = false
                runBlocking {
                    DesktopRoutingExitGuard().request(this, exit.frontend, quit, { detached = true }, { error("Exit failed") })
                }
                assertTrue(detached)
                assertEquals(if (quit) listOf(QUIT) else emptyList(), exit.requests.map { it.command.operation })
            }
        } finally {
            directory.toFile().deleteRecursively()
        }
    }

    private fun ComposeUiTest.await(message: String, condition: () -> Boolean) {
        val start = System.nanoTime()
        while (!condition()) {
            check((System.nanoTime() - start) < 10_000_000_000L) { message }
            mainClock.advanceTimeByFrame()
            waitForIdle()
        }
    }

    private fun ComposeUiTest.exercise(fixture: Fixture) {
        val probe = fixture.probe
        fun has(tag: String) = onAllNodesWithTag(tag, useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty()
        if (probe.id == RESTART) {
            onNodeWithTag("active-mode").assertTextContains("VPN mode", substring = true)
            onNodeWithTag("disconnect").assertExists()
            onNodeWithTag("stop-proxy").assertDoesNotExist()
        }
        val clicks = probe.clicks.split(' ').filter(String::isNotEmpty)
        for ((index, tag) in clicks.withIndex()) {
            // The first button is on the settled screen. Later actions may wait for a dialog or a document.
            if (index != 0) await("Missing $tag") { has(tag) }
            if (tag == "profile-refresh-1") {
                onNodeWithTag(tag).assertContentDescriptionEquals("Refresh subscription · Travel")
            }
            if (tag == "profile-delete-confirm") {
                assertTrue(fixture.requests.none { it.command.operation == SUBSCRIPTIONS_DELETE })
                onNodeWithTag("profile-delete-target").assertTextEquals("Work")
            }
            if (tag == "shutdown-confirm") {
                assertTrue(fixture.requests.none { it.command.operation == QUIT })
                onNodeWithTag("shutdown-cancel").performClick()
                onNodeWithTag("operation-shutdown").performClick()
                assertTrue(fixture.requests.none { it.command.operation == QUIT })
                // A concurrent commit must not rebind a stale confirmation to the new revision.
                runOnIdle { fixture.presentation.value = fixture.frame.copy(
                    configurationRevision = fixture.frame.configurationRevision + 1) }
            }
            val button = onNodeWithTag(tag)
            if (tag.startsWith("settings-") || tag in setOf("profile-add-subscription", "profile-save",
                    "profile-import-qr", "ssh-key", "rules-block-quic", "export-diagnostics")) button.performScrollTo()
            if (tag == "dialog-save" || tag == "profile-save") {
                await("File was not loaded into the editor") {
                    onAllNodesWithText(requireNotNull(probe.input), useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty()
                }
            }
            button.assertIsEnabled().performClick()
            // Start the transition and sample the settled tab or menu. The following
            // lookup still waits for the UI, including any remaining animation frames.
            if (tag.startsWith("tab-") || tag == "main-settings") {
                mainClock.advanceTimeByFrame()
                mainClock.advanceTimeBy(256L)
            }
            // The next semantics lookup synchronizes with Compose. Settle the last click before reading the owner.
            if (index == clicks.lastIndex) waitForIdle()
        }
        if (probe.rendered != null) {
            await("No rendered ${probe.rendered}") { has(probe.rendered) }
            if (probe.id == OPERATIONS_LIST) onNodeWithText("1 / 4").assertExists()
            return
        }
        await("Callback did not reach the session") { fixture.requests.any { it.command.operation == probe.id } }
        val requests = fixture.requests.filter { it.command.operation == probe.id }
        val request = if (probe.id in setOf(LOGS, UPDATES_STATUS)) requests.first() else requests.single()
        assertEquals(fixture.frame.controllerId, request.controllerId)
        assertFalse(request.interactive)
        assertFalse(request.asynchronous)
        if (probe.id in DesktopControlSupport.revisionGuardOperations) {
            assertEquals(fixture.frame.configurationRevision, request.ifRevision)
        } else assertNull(request.ifRevision)
        val arguments = request.command.arguments
        if (probe.input != null) {
            val key = if (probe.id in setOf(SUBSCRIPTIONS_ADD, SUBSCRIPTIONS_UPDATE)) "source" else "input"
            assertEquals(ControlValue.Text(probe.input), arguments[key])
            if (probe.id in setOf(SETTINGS_APPLY, LOCATIONS_IMPORT, ROUTING_IMPORT, SSH_KEY_IMPORT, LOCATIONS_ADD)) {
                assertEquals(setOf(key), arguments.keys)
            }
        }
        if (probe.id in localWrites) {
            await("The isolated owner did not complete its write") { fixture.committed != null }
            fixture.verifyCommit(request)
        }
        when (probe.id) {
            OPERATIONS_CANCEL, OPERATIONS_WAIT, OPERATIONS_STATUS -> {
                assertEquals(ControlValue.Text("owned-job"), arguments["id"])
                if (probe.id == OPERATIONS_CANCEL) {
                    onNodeWithTag("operation-cancel").assertIsNotEnabled()
                    onNodeWithTag("operation-progress").assertExists()
                } else if (probe.id == OPERATIONS_STATUS) {
                    onNodeWithTag("operation-feedback").assertExists()
                    runOnIdle { fixture.finish(FIND_BEST) }
                    onNodeWithTag("operation-progress").assertDoesNotExist()
                    onNodeWithTag("operation-feedback").assertDoesNotExist()
                }
            }
            LOCATIONS_BENCHMARK, LOCATIONS_SELECT, LOCATIONS_DELETE, LOCATIONS_UPDATE, LOCATIONS_SHOW ->
                assertEquals(ControlValue.Text(requireNotNull(fixture.frame.locations.first().id)), arguments["id"])
            ROUTING_IMPORT -> {
                val expected = "private.sample" in requireNotNull(probe.input)
                assertEquals(expected, "ROUTING_APP_ASSIGNMENTS_UNSUPPORTED" in assertNotNull(fixture.committed).warnings)
                if (expected) {
                    await("The desktop import omitted the assignment warning") { has("routing-assignments-skipped") }
                    onNodeWithText("Rules imported. Per-app routing is unavailable on desktop.").assertExists()
                    onAllNodesWithText("private.sample", substring = true).assertCountEquals(0)
                    onNodeWithText("Close").performClick()
                }
                onNodeWithTag("routing-assignments-skipped").assertDoesNotExist()
            }
            ROUTING_SET -> assertEquals(mapOf("key" to ControlValue.Text("block-quic-udp443"),
                "value" to ControlValue.Text("true")), arguments)
            SUBSCRIPTIONS_REFRESH -> assertEquals(
                ControlValue.Text(if (probe.clicks.endsWith("profile-refresh-1")) "visual-b" else "visual-a"), arguments["id"])
            SUBSCRIPTIONS_SHOW, SUBSCRIPTIONS_UPDATE, SUBSCRIPTIONS_DELETE ->
                assertEquals(ControlValue.Text("visual-a"), arguments["id"])
            SOURCE_SET -> assertEquals(ControlValue.Text("all"), arguments["source"])
            SETTINGS_SET -> assertEquals(mapOf("key" to ControlValue.Text("autostart"),
                "value" to ControlValue.Text("true")), arguments)
            SETTINGS_SHOW, UPDATES_STATUS, CAPABILITIES, SSH_KEY_STATUS, ROUTING_SHOW -> {
                assertTrue(arguments.isEmpty())
                if (probe.id == CAPABILITIES) await("No capabilities list") { has("capabilities-list") }
                assertTrue(fixture.requests.none { ControlOperationRegistry[it.command.operation].mutates })
            }
            LOCATIONS_EXPORT, ROUTING_EXPORT, DIAGNOSTICS_EXPORT -> {
                assertTrue(arguments.isEmpty())
                await("Missing saved export") { Files.exists(fixture.output) }
                if (probe.id == DIAGNOSTICS_EXPORT) assertEquals("redacted report", Files.readString(fixture.output))
                else assertEquals(assertNotNull(fixture.exported), DesktopQrImage.read(fixture.output.toString()).getOrThrow())
            }
            UPDATES_CHECK, UPDATES_DOWNLOAD, UPDATES_INSTALL, UPDATES_CANCEL, UPDATES_DISMISS -> {
                if (probe.id == UPDATES_INSTALL) {
                    val update = (fixture.frame.values.getValue("update") as ControlValue.ObjectValue).values
                    assertEquals(mapOf("if-prepared" to update.getValue("preparedAssetId")), arguments)
                } else assertTrue(arguments.isEmpty())
                assertEquals(UPDATES_STATUS, fixture.requests.first().command.operation)
                val writes = fixture.requests.filter { ControlOperationRegistry[it.command.operation].mutates }
                assertEquals(listOf(probe.id), writes.map { it.command.operation })
            }
            else -> Unit
        }
    }
}
