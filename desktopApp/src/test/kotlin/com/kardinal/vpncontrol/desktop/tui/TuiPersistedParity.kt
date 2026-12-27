@file:OptIn(androidx.compose.ui.test.ExperimentalTestApi::class)

package com.kardinal.vpncontrol.desktop.tui

import androidx.compose.ui.test.*
import com.kardinal.vpncontrol.control.ControlDocumentCodec
import com.kardinal.vpncontrol.control.ControlSession
import com.kardinal.vpncontrol.data.LocationConfigs
import com.kardinal.vpncontrol.desktop.*
import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.model.ControlOperationId.*
import com.kardinal.vpncontrol.shared.storageapi.SubscriptionContentFetcher
import com.kardinal.vpncontrol.shared.ui.VpnControlTheme
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.test.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout

/** Replay the same offline user intent on two fresh owners and compare their cold reads with
 * the workspace written through Compose. No command object is passed from one client to another. */
internal fun comparePersistedClients(
    directory: Path,
    initialize: (DesktopAppService) -> Unit,
    gui: ControlCommand,
    expected: DesktopWorkspace,
) {
    val operation = gui.operation
    val input = (gui.arguments["input"] as? ControlValue.Text)?.value
    val qr = operation == LOCATIONS_IMPORT || operation == ROUTING_IMPORT
    for (client in listOf("cli", "terminal")) {
        val root = Files.createDirectory(directory.resolve("$client-${operation.wireName}"))
        val state = root.resolve("state")
        val store = DesktopStateStore(state)
        val service = DesktopAppServiceFactory.createForTesting(store)
        initialize(service)
        val path = root.resolve(if (qr) "code.png" else "settings.json")
        if (input != null) {
            if (qr) Files.write(path, DesktopQrImage.encode(input).getOrThrow()) else Files.writeString(path, input)
        }
        DesktopControllerOwner(service).use { owner ->
            val driver = TuiTestDriver(root, store, owner)
            val actual = if (client == "cli") driver.cli(operation, path) else driver.terminal(operation, path)
            assertEquals(gui, actual, "$client command for $operation")
        }
        val cold = DesktopStateStore(state).loadWorkspace(DesktopWorkspace(PersistedState(), emptyList()))
        assertEquals(expected.resumeConnectionOnLaunch, cold.resumeConnectionOnLaunch)
        assertFalse(cold.persistedState.isVpnRunning)
        assertEquals(expected.locations, cold.locations, "$client locations after $operation")
        val saved = cold.persistedState
        val reference = expected.persistedState
        assertEquals(reference.appMode, saved.appMode)
        assertEquals(reference.validationSettings, saved.validationSettings)
        assertEquals(reference.routingRules, saved.routingRules)
        assertEquals(reference.currentLocations, saved.currentLocations)
        assertEquals(reference.profileSourceMode, saved.profileSourceMode)
        assertEquals(reference.selectedProfileRawLink, saved.selectedProfileRawLink)
    }
}

private fun TuiTestDriver.cli(operation: ControlOperationId, path: Path): ControlCommand {
    val intent = when (operation) {
        LOCATIONS_IMPORT -> listOf("locations", "import", "--qr-image", path.toString())
        ROUTING_IMPORT -> listOf("routing", "import", "--qr-image", path.toString())
        SETTINGS_APPLY -> listOf("settings", "apply", "--input", path.toString())
        ROUTING_SET -> listOf("routing", "set", "block-quic-udp443", "true")
        else -> error("Missing CLI intent $operation")
    }
    return cli(intent).first.command
}

private fun TuiTestDriver.cli(intent: List<String>): Pair<ControlRequest, ControlResult> {
    val args = listOf("--json", "--controller-id", owner.controllerId, "--if-revision", app.guard.revision.toString()) + intent
    val requests = mutableListOf<ControlRequest>()
    val lines = mutableListOf<String>()
    val exit = DesktopCli.handleArgs(args.toTypedArray(), printLine = lines::add,
        requestCommand = {
            requests.add(assertIs<DesktopCliCommand.ControlSubmit>(it).request)
            runBlocking { owner.execute(it) }
        },
        startHeadlessController = { error("Unexpected owner bootstrap") })
    assertEquals(0, exit)
    val result = ControlDocumentCodec.decodeResult(lines.single())
    assertEquals(ControlCode.OK, result.code)
    assertTrue(result.final)
    return requests.single() to result
}

private fun TuiTestDriver.fileRow(path: Path): String {
    val screen = TuiLayoutScreen(size).draw(frame())
    return frame().targets.single { it.id.startsWith("file.") && path.fileName.toString() in screen.text(it) }.id
}

private fun TuiTestDriver.terminal(operation: ControlOperationId, path: Path): ControlCommand {
    when (operation) {
        LOCATIONS_IMPORT -> { click("tab.2"); click("import.qr") }
        ROUTING_IMPORT -> { click("tab.4"); click("import.qr") }
        SETTINGS_APPLY -> { click("settings"); click("settings.import") }
        ROUTING_SET -> { click("tab.4"); click("quic") }
        else -> error("Missing terminal intent $operation")
    }
    if (operation != ROUTING_SET) {
        click(fileRow(path))
        click("confirm")
    }
    val work = assertNotNull(app.pending)
    runBlocking {
        withTimeout(10_000) {
            val result = settle(operation, if (work.request.asynchronous) ControlCode.ACCEPTED else ControlCode.OK)
            if (!result.final) {
                val id = assertNotNull(result.operationId)
                val wait = app.guard.request(tuiCommand(OPERATIONS_WAIT, "id" to id))
                assertEquals(ControlCode.OK, owner.submit(wait).code)
            }
        }
    }
    return work.request.command
}

/** Each frontend edits a freshly seeded owner. The URL and the location configuration are private
 * editor inputs. A successful write returns only the target identity to the submitting client. */
class TuiPersistedParityTest {
    private enum class Client { CLI, GUI, KEYBOARD, MOUSE, MIXED }

    @Test fun subscriptionQrUpdateRetainsActiveIdAndInvalidatesOnlyItsCache() {
        val replacement = "https://new.example.invalid/subscription?token=qr-private"
        val rows = visualLocations()
        val state = visualState("profile-populated").copy(appLanguage = AppLanguage.ENGLISH)
        compareQrEdits(SUBSCRIPTIONS_UPDATE, replacement, DesktopWorkspace(state.toPersistedState(rows), rows)) { cold ->
            val saved = cold.persistedState
            val active = saved.subscriptions.single { it.id == "visual-a" }
            assertEquals(active.id, saved.activeSubscriptionId)
            assertEquals("Work", active.customName)
            assertTrue(active.url == replacement && saved.profileUrl == replacement)
            assertTrue(active.cachedLocations.isEmpty() && saved.currentLocations.isEmpty())
            assertEquals(0L, active.lastRefreshedAtEpochMillis)
            assertTrue(saved.selectedProfileRawLink.isEmpty() && saved.selectedProfileSourceUrl.isEmpty())
            assertEquals(listOf(rows.last()), cold.locations)
            assertEquals(state.subscriptions.last(), saved.subscriptions.single { it.id == "visual-b" })
        }
    }

    @Test fun manualLocationQrUpdateReplacesSelectedRowAndKeepsItsName() {
        val replacement = "socks://fixture:qr-private@127.0.0.7:1080#Berlin"
        val row = visualLocations().first().copy(sourceUrl = "")
        val initial = PersistedState(appLanguage = AppLanguage.ENGLISH, profileSourceMode = ProfileSourceMode.CURRENT_LOCATIONS,
            currentLocations = listOf(row.rawLink), savedLocations = listOf(row.rawLink),
            selectedProfileName = row.name, selectedProfileServer = row.server, selectedProfileRawLink = row.rawLink)
        compareQrEdits(LOCATIONS_UPDATE, replacement, DesktopWorkspace(initial, listOf(row))) { cold ->
            val saved = cold.persistedState
            val edited = cold.locations.single()
            assertTrue(edited.isSelected && edited.sourceUrl.isEmpty())
            assertEquals(row.index, edited.index)
            assertEquals(row.name, edited.name)
            assertEquals("127.0.0.7", edited.server)
            assertEquals(edited.server, saved.selectedProfileServer)
            assertTrue(edited.rawLink == LocationConfigs.normalizeStoredReference(replacement))
            assertTrue(saved.selectedProfileRawLink == edited.rawLink && saved.selectedProfileJson == edited.rawLink)
            assertTrue(saved.currentLocations == listOf(edited.rawLink) && saved.savedLocations == saved.currentLocations)
        }
    }

    private fun compareQrEdits(operation: ControlOperationId, payload: String, initial: DesktopWorkspace,
        verify: (DesktopWorkspace) -> Unit) {
        val directory = Files.createTempDirectory("vpn-qr-edit")
        try {
            val image = DesktopQrImage.encode(payload).getOrThrow()
            var reference: DesktopWorkspace? = null
            for (client in Client.entries) {
                val root = Files.createDirectory(directory.resolve(client.name))
                val path = Files.write(root.resolve("edit 東京.png"), image)
                val state = root.resolve("state")
                val store = DesktopStateStore(state)
                store.writeWorkspace(initial).getOrThrow()
                val service = DesktopAppServiceFactory.createForTesting(store,
                    subscriptionContentFetcher = object : SubscriptionContentFetcher {
                        override suspend fun fetch(url: String, subscriptionHwid: String): Nothing =
                            error("A QR edit must not fetch the subscription")
                    })
                DesktopControllerOwner(service).use { owner ->
                    TuiTestDriver(root, store, owner).checkEdit(client, operation, path, payload)
                }
                val cold = DesktopStateStore(state).loadWorkspace(DesktopWorkspace(PersistedState(), emptyList()))
                assertFalse(cold.resumeConnectionOnLaunch || cold.persistedState.isVpnRunning)
                assertEquals(initial.persistedState.profileSourceMode, cold.persistedState.profileSourceMode)
                verify(cold)
                if (reference == null) reference = cold
                else {
                    assertTrue(reference.locations == cold.locations, "$client location records differ from CLI")
                    val saved = cold.persistedState
                    val expected = reference.persistedState
                    assertTrue(expected.subscriptions == saved.subscriptions && expected.profileHistory == saved.profileHistory &&
                        expected.profileHistoryNames == saved.profileHistoryNames && expected.savedLocations == saved.savedLocations &&
                        expected.currentLocations == saved.currentLocations && expected.selectedProfileRawLink == saved.selectedProfileRawLink,
                        "$client saved different sources or selections from CLI")
                }
            }
        } finally { directory.toFile().deleteRecursively() }
    }

    private fun TuiTestDriver.checkEdit(client: Client, operation: ControlOperationId, path: Path, payload: String) {
        val subscription = operation == SUBSCRIPTIONS_UPDATE
        val target = if (subscription) "visual-a" else assertNotNull(app.state.locations.single().id)
        val revision = app.guard.revision
        val (request, result) = when (client) {
            Client.CLI -> cli(if (subscription)
                listOf("subscriptions", "update", target, "--qr-image", path.toString(), "--name", "Work")
                else listOf("locations", "update", "Berlin", "--qr-image", path.toString()))
            Client.GUI -> guiEdit(subscription, path, payload)
            else -> terminalEdit(client, operation, path)
        }
        val text = if (subscription && client != Client.CLI) "source" else "input"
        val args = if (subscription) mapOf("id" to target, text to payload, "name" to "Work")
            else if (client == Client.CLI) mapOf("selector" to "Berlin", text to payload)
            else mapOf("id" to target, text to payload)
        assertEquals(operation, request.command.operation)
        assertTrue(request.command.arguments == args.mapValues { ControlValue.Text(it.value) }, "$client edit arguments")
        assertEquals(owner.controllerId, request.controllerId)
        assertEquals(revision, request.ifRevision)
        assertFalse(request.interactive || request.asynchronous)
        assertEquals(request.requestId, result.requestId)
        assertEquals(owner.controllerId, result.controllerId)
        assertEquals(ControlCode.OK, result.code)
        assertTrue(result.final && result.configurationRevision > revision)
        val savedId = if (subscription) target else assertNotNull(snapshot().frontend.locations.single().id)
        assertEquals(setOf("id"), result.data.keys)
        assertEquals(ControlValue.Text(savedId), result.data["id"])
        assertFalse("qr-private" in ControlDocumentCodec.encodeResult(result))
        assertFalse("qr-private" in ControlDocumentCodec.encodeValues(snapshot().values))
    }

    private fun TuiTestDriver.terminalEdit(client: Client, operation: ControlOperationId, path: Path) = runBlocking {
        var step = 0
        fun act(id: String) {
            when {
                client == Client.MOUSE || client == Client.MIXED && step++ % 2 == 0 -> click(id)
                id.startsWith("tab.") -> event(TuiEvent.Text((id.last().digitToInt() + 1).toString()))
                else -> press(id)
            }
        }
        withTimeout(10_000) {
            val subscription = operation == SUBSCRIPTIONS_UPDATE
            act(if (subscription) "tab.1" else "tab.2")
            act(if (subscription) "subscription.visual-a" else frame().targets.single { it.id.startsWith("location.1.") }.id)
            act("edit")
            settle(if (subscription) SUBSCRIPTIONS_SHOW else LOCATIONS_SHOW)
            act(if (subscription) "source.qr" else "location.qr")
            assertEquals("files", app.pane.name)
            act(fileRow(path))
            assertNull(app.pending)
            assertFalse("qr-private" in frame().ansi)
            act("save")
            val request = assertNotNull(app.pending).request
            val result = settle(operation)
            assertFalse("qr-private" in frame().ansi)
            request to result
        }
    }

    private fun TuiTestDriver.guiEdit(subscription: Boolean, path: Path, payload: String): Pair<ControlRequest, ControlResult> {
        val calls = CopyOnWriteArrayList<Pair<ControlRequest, ControlResult>>()
        val session = object : ControlSession by owner {
            override suspend fun submit(request: ControlRequest): ControlResult =
                owner.submit(request).also { calls += request to it }
        }
        val frontend = DesktopFrontendClient(session, MutableStateFlow(snapshot()), MutableStateFlow(null))
        val documents = DesktopGuiDocuments({ Result.success(path) }, { _, _ -> error("Unexpected export") })
        runDesktopComposeUiTest(width = 1280, height = 900) {
            setContent {
                VpnControlTheme {
                    DesktopVpnControlApp(windowProvider = { error("Unexpected native dialog") }, frontend = frontend,
                        onCheckAndDownloadUpdate = {}, onDismissOrCancelUpdate = {}, onInstallUpdate = {}, documents = documents)
                }
            }
            onNodeWithTag(if (subscription) "tab-profile" else "tab-locations").performClick()
            onNodeWithTag(if (subscription) "profile-rename" else "location-edit-0").performClick()
            waitUntil(timeoutMillis = 10_000) { onAllNodesWithTag("dialog-save").fetchSemanticsNodes().isNotEmpty() }
            onNodeWithTag(if (subscription) "profile-rename-qr" else "location-import-qr").assertIsEnabled().performClick()
            waitUntil(timeoutMillis = 10_000) {
                onAllNodesWithText(payload, useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty()
            }
            onNodeWithTag("dialog-save").assertIsEnabled().performClick()
            waitUntil(timeoutMillis = 10_000) { onAllNodesWithTag("dialog-save").fetchSemanticsNodes().isEmpty() }
            onNodeWithText("qr-private", substring = true, useUnmergedTree = true).assertDoesNotExist()
        }
        assertEquals(if (subscription) listOf(SUBSCRIPTIONS_SHOW, SUBSCRIPTIONS_UPDATE) else listOf(LOCATIONS_SHOW, LOCATIONS_UPDATE),
            calls.map { it.first.command.operation })
        return calls.last()
    }
}
