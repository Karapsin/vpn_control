@file:OptIn(androidx.compose.ui.test.ExperimentalTestApi::class)

package com.kardinal.vpncontrol.desktop.tui

import androidx.compose.ui.test.*
import com.kardinal.vpncontrol.AppUpdatePhase
import com.kardinal.vpncontrol.AppUpdateState
import com.kardinal.vpncontrol.control.ControlDocumentCodec
import com.kardinal.vpncontrol.control.ControlSession
import com.kardinal.vpncontrol.desktop.*
import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.model.ControlOperationId.*
import com.kardinal.vpncontrol.shared.storageapi.FetchedSubscriptionContent
import com.kardinal.vpncontrol.shared.storageapi.SubscriptionContentFetcher
import com.kardinal.vpncontrol.shared.ui.VpnControlTheme
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.test.*
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.first

/** Each client gets a fresh workspace and owner. No listeners, live downloads or runtime launches. */
class DesktopTransferClientParityTest {
    private enum class Client { CLI, GUI, KEYBOARD, MIXED, MOUSE }
    private data class Effect(val code: ControlCode, val revision: Long, val data: Map<String, ControlValue>,
        val selectedSource: String, val locations: List<Pair<String, String>>)

    private class Fixture(private val root: Path, private val download: Boolean) : AutoCloseable {
        private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        private val store = DesktopStateStore(root.resolve("workspace"))
        private val shared = "socks://127.0.0.1:1080#Shared"
        private val fresh = "socks://127.0.0.2:1080#Fresh"
        private val a = SubscriptionSource("source-a", "https://a.example.invalid/feed", "A", cachedLocations = listOf(shared))
        private val b = SubscriptionSource("source-b", "https://b.example.invalid/feed", "B", cachedLocations = listOf(shared))
        private val sources = listOf(a, b)
        private val rows = sources.flatMapIndexed { index, source ->
            source.cachedLocations.toDesktopLocationRecords(index + 1).map { it.copy(sourceUrl = source.url) }
        }
        private val initial = DesktopWorkspace(PersistedState(
            appLanguage = AppLanguage.ENGLISH, appMode = AppMode.PROXY_ONLY,
            profileSourceMode = ProfileSourceMode.SUBSCRIPTION, subscriptions = sources, activeSubscriptionId = b.id,
            profileUrl = b.url, selectedProfileSourceUrl = b.url, selectedProfileRawLink = shared,
            selectedProfileName = "Shared", selectedProfileServer = "127.0.0.1",
            validationSettings = BenchmarkValidationSettings(subscriptionRefreshConcurrency = 2),
        ), rows)
        private val entered = CompletableDeferred<Unit>()
        private val overlap = CompletableDeferred<Unit>()
        private val allowSuccess = CompletableDeferred<Unit>()
        private val allowFailure = CompletableDeferred<Unit>()
        private val calls = CopyOnWriteArrayList<String>()
        private val partial = root.resolve("fixture.part")
        private val fetcher = object : SubscriptionContentFetcher {
            override suspend fun fetch(url: String, subscriptionHwid: String): FetchedSubscriptionContent {
                check(!download)
                calls += url
                return when (url) {
                    a.url -> {
                        check(entered.complete(Unit))
                        allowSuccess.await()
                        FetchedSubscriptionContent(body = "$fresh\n$shared", contentType = "text/plain")
                    }
                    b.url -> {
                        check(overlap.complete(Unit))
                        allowFailure.await()
                        throw IOException("private-marker $url")
                    }
                    else -> error("Unrecognized fixture source")
                }
            }
        }
        init { store.writeWorkspace(initial).getOrThrow() }

        private val service = DesktopAppServiceFactory.createForTesting(store, subscriptionContentFetcher = fetcher)
        private val owner = if (download) null else DesktopControllerOwner(service)
        private val session = owner?.session ?: DesktopHeadlessSession(scope, { service.state }, ::updateCommand,
            refresh = {}, metadataProvider = service::controlMetadata, inspectRead = service::controlReadSnapshot,
            inspectStatus = service::controlSnapshot, inspectPresentation = service::controlPresentationSnapshot)
        private val revision = service.configurationRevision
        private val replies = CopyOnWriteArrayList<Pair<ControlRequest, ControlResult>>()
        private lateinit var job: String
        private lateinit var result: ControlResult

        // Only the package transfer is synthetic. The native updater acceptance covers HTTP and
        // package verification. Exercise the real session's admission, progress, wait and cancellation.
        private suspend fun updateCommand(command: DesktopCliCommand): DesktopCliResponse = when (command) {
            DesktopCliCommand.UpdatesDownload -> {
                calls += "download"
                Files.write(partial, ByteArray(3072))
                service.replaceStateForVisualCapture(service.state.copy(appUpdate = AppUpdateState(
                    phase = AppUpdatePhase.DOWNLOADING, availableVersion = "1.1.1",
                    downloadedBytes = Files.size(partial), totalBytes = 4096)), service.desktopLocations)
                checkNotNull(currentCoroutineContext()[DesktopOperationProgress])
                    .completed(UPDATES_DOWNLOAD, Files.size(partial), 4096)
                check(entered.complete(Unit))
                try { awaitCancellation() } finally {
                    Files.delete(partial)
                    calls += "cleaned"
                }
            }
            DesktopCliCommand.UpdatesDismiss -> {
                check(!Files.exists(partial) && calls.last() == "cleaned")
                calls += "dismiss"
                service.executeCliCommand(command)
            }
            else -> error("Unexpected update command")
        }

        private suspend fun execute(command: DesktopCliCommand) = owner?.execute(command) ?: session.execute(command)
        private fun <T> bounded(call: suspend () -> T) = runBlocking { withTimeout(10_000) { call() } }
        private val remote by lazy {
            bounded { DesktopRemoteControlSession.connect(scope, request = { command ->
                // Keep owner work and cancellation waits off the Compose virtual clock.
                withContext(Dispatchers.Default) { execute(command) }
            }, pollMillis = 60_000).getOrThrow() }
        }
        private fun refresh() = bounded { remote.refresh().getOrThrow(); remote.presentation().getOrThrow() }
        private fun cold() = DesktopStateStore(root.resolve("workspace")).loadWorkspace(DesktopWorkspace(PersistedState(), emptyList()))

        override fun close() {
            allowSuccess.complete(Unit)
            allowFailure.complete(Unit)
            owner?.close() ?: session.close()
            bounded { scope.coroutineContext.job.cancelAndJoin() }
        }

        private fun cli(vararg args: String, expected: ControlCode = ControlCode.OK): ControlResult {
            val lines = mutableListOf<String>()
            val code = DesktopCli.handleArgs(arrayOf("--json", "--controller-id", session.controllerId, *args),
                printLine = lines::add, requestCommand = { bounded { execute(it) } },
                startHeadlessController = { error("Owner already attached") })
            assertEquals(expected.exitCode, code)
            val line = lines.single()
            assertFalse("private-marker" in line || ".example.invalid" in line || "socks://" in line)
            return ControlDocumentCodec.decodeResult(line).also {
                assertEquals(session.controllerId, it.controllerId)
                assertEquals(expected, it.code)
                assertEquals(expected != ControlCode.ACCEPTED, it.final)
            }
        }

        private fun inspect(operation: ControlOperationId, completed: Long, total: Long) {
            val held = session.operationSnapshot().single { it.operation == operation }
            job = held.id
            assertEquals(ControlOperationPhase.RUNNING, held.phase)
            assertTrue(held.cancellable)
            assertEquals(completed, held.completedUnits)
            assertEquals(total, held.totalUnits)
            val status = cli("operations", "status", job, expected = ControlCode.ACCEPTED)
            assertEquals(job, status.operationId)
            assertEquals(ControlValue.IntegerValue(completed), status.data["completedUnits"])
            assertEquals(ControlValue.IntegerValue(total), status.data["totalUnits"])
            assertEquals(ControlValue.Text(operation.wireName), status.data["operation"])
            assertEquals(revision, status.configurationRevision)
        }

        private fun refreshAll(during: () -> Unit = {}) {
            // Neither worker can finish until both are inside fetch(). Hold B after A succeeds.
            bounded {
                entered.await()
                overlap.await()
                allowSuccess.complete(Unit)
                session.operationChanges.first { session.operationSnapshot().any {
                    it.operation == SUBSCRIPTIONS_REFRESH && it.completedUnits == 1L
                } }
            }
            inspect(SUBSCRIPTIONS_REFRESH, 1, 2)
            assertTrue(service.state.isRefreshing && service.state.isBusy)
            cli("subscriptions", "refresh", a.id, expected = ControlCode.BUSY)
            assertEquals(sources, cold().persistedState.subscriptions)
            assertEquals(sources, service.state.subscriptions)
            during()
            allowFailure.complete(Unit)
            result = cli("operations", "wait", job, expected = ControlCode.RUNTIME_FAILED)
            assertEquals(job, result.operationId)
            assertEquals(ControlValue.Text("PARTIAL_FAILURE"), result.data["code"])
            fun outcome(source: SubscriptionSource, ok: Boolean, count: ControlValue, reason: ControlValue) =
                ControlValue.ObjectValue(mapOf("id" to ControlValue.Text(source.id), "ok" to ControlValue.BooleanValue(ok),
                    "locationCount" to count, "failureReason" to reason))
            assertEquals(ControlValue.ArrayValue(listOf(
                outcome(a, true, ControlValue.IntegerValue(2), ControlValue.Null),
                outcome(b, false, ControlValue.Null, ControlValue.Text("CONNECTIVITY")),
            )), result.data["sources"])
            assertEquals(listOf(a.url, b.url), calls.sorted())
            val saved = cold()
            val subscriptions = saved.persistedState.subscriptions
            assertEquals(service.state.subscriptions, subscriptions)
            assertEquals(2, subscriptions.single { it.id == a.id }.cachedLocations.size)
            assertEquals(b.cachedLocations, subscriptions.single { it.id == b.id }.cachedLocations)
            assertEquals(listOf("127.0.0.1", "127.0.0.2"), saved.locations.filter { it.sourceUrl == a.url }.map { it.server }.sorted())
            assertEquals(rows.last().index, saved.locations.single { it.sourceUrl == b.url }.index)
            assertEquals(rows.first().index, saved.locations.single { it.sourceUrl == a.url && it.server == "127.0.0.1" }.index)
        }

        private fun holdDownload() {
            val accepted = cli("--async", "updates", "download", expected = ControlCode.ACCEPTED)
            bounded { entered.await() }
            inspect(UPDATES_DOWNLOAD, 3072, 4096)
            assertEquals(job, accepted.operationId)
            assertEquals(3072L, Files.size(partial))
            val current = cli("updates", "status")
            assertEquals(ControlValue.Text("downloading"), current.data["phase"])
            assertEquals(ControlValue.IntegerValue(3072), current.data["downloadedBytes"])
        }

        private fun verifyCancellation() {
            assertEquals(listOf("download", "cleaned", "dismiss"), calls.toList())
            assertFalse(Files.exists(partial))
            result = cli("operations", "wait", job, expected = ControlCode.CANCELLED)
            assertEquals(job, result.operationId)
            assertEquals(revision, result.configurationRevision)
            val status = cli("updates", "status")
            assertEquals(ControlValue.Text("idle"), status.data["phase"])
            assertEquals(ControlValue.IntegerValue(0), status.data["downloadedBytes"])
            assertEquals(sources, cold().persistedState.subscriptions)
        }

        private fun gui() = runDesktopComposeUiTest(width = 1100, height = 1080) {
            refresh()
            val recorded = object : ControlSession by remote {
                override suspend fun submit(request: ControlRequest) = remote.submit(request).also { replies += request to it }
            }
            val frontend = DesktopFrontendClient(recorded, remote.presentations, remote.connectionFailure)
            setContent { VpnControlTheme { DesktopVpnControlApp({ error("No picker") }, frontend, {}, {}, {}) } }
            fun click(tag: String) {
                val node = onNodeWithTag(tag)
                if (tag == "settings-update-status") node.performScrollTo()
                node.assertIsEnabled().performClick()
                waitForIdle()
            }
            fun reply(operation: ControlOperationId): ControlResult {
                waitUntil(timeoutMillis = 10_000) { replies.any { it.first.command.operation == operation } }
                return replies.single { it.first.command.operation == operation }.second
            }
            if (download) {
                click("main-settings")
                click("settings-update-status")
                assertEquals(ControlCode.OK, reply(UPDATES_STATUS).code)
                onNodeWithText("3 KiB / 4 KiB").assertExists()
                onNodeWithTag("update-install").assertDoesNotExist()
                click("update-cancel")
                assertEquals(ControlCode.OK, reply(UPDATES_CANCEL).code)
                waitForIdle()
                onNodeWithTag("update-cancel").assertDoesNotExist()
            } else {
                click("tab-profile")
                click("profile-refresh-all")
                refreshAll {
                    refresh()
                    waitForIdle()
                    onNodeWithTag("profile-refresh-all").assertIsNotEnabled()
                }
                val response = reply(SUBSCRIPTIONS_REFRESH)
                assertEquals(job, response.operationId)
                assertEquals(result.data, response.data)
                refresh()
                waitForIdle()
                onNodeWithTag("profile-refresh-all").assertIsEnabled()
            }
        }

        private fun terminal(client: Client) {
            val app = TuiApp(refresh(), root)
            val size = TuiSize(128, 45)
            fun frame() = app.render(size)
            fun sync() = app.observe(refresh(), remote.snapshots.value.operations, null)
            fun text() = TuiLayoutScreen(size).draw(frame()).toString()
            var index = 0
            fun act(id: String) {
                frame()
                if (client == Client.MOUSE || client == Client.MIXED && index++ % 2 == 0) {
                    val target = frame().targets.single { it.id == id }
                    app.event(TuiEvent.Click(target.x + target.width / 2, target.y))
                } else {
                    val visited = mutableSetOf<String?>()
                    while (app.pane.focus != id) {
                        assertTrue(visited.add(app.pane.focus), "Cannot focus $id")
                        app.event(TuiEvent.Key(TuiKey.TAB))
                        frame()
                    }
                    app.event(TuiEvent.Key(TuiKey.ENTER))
                }
                frame()
            }
            fun submit(operation: ControlOperationId, code: ControlCode): ControlResult {
                val work = assertNotNull(app.pending)
                assertEquals(operation, work.request.command.operation)
                val response = bounded { remote.submit(work.request) }
                assertEquals(code, response.code)
                app.complete(work, response)
                sync()
                return response
            }
            sync()
            if (download) {
                act("updates")
                act("status")
                submit(UPDATES_STATUS, ControlCode.OK)
                assertTrue("75%" in text() && "3072 / 4096" in text())
                assertTrue(frame().targets.any { it.id == "job.$job" })
                act("cancel")
                submit(UPDATES_CANCEL, ControlCode.OK)
                assertFalse("3072 / 4096" in text())
                assertTrue(frame().targets.none { it.id in setOf("cancel", "install", "job.$job") })
            } else {
                act("tab.1")
                act("all.refresh")
                val accepted = submit(SUBSCRIPTIONS_REFRESH, ControlCode.ACCEPTED)
                refreshAll {
                    sync()
                    assertEquals(job, accepted.operationId)
                    assertTrue(app.state.activity.refreshing)
                    assertTrue(frame().targets.none { it.id == "all.refresh" })
                }
                sync()
                assertFalse(app.state.activity.refreshing)
                assertTrue(frame().targets.any { it.id == "all.refresh" })
                assertEquals(app.operationFeedback(SUBSCRIPTIONS_REFRESH, result).label, app.notice?.label)
            }
        }

        fun run(client: Client): Effect {
            if (download) holdDownload()
            when (client) {
                Client.CLI -> if (download) cli("updates", "cancel") else {
                    val accepted = cli("--async", "subscriptions", "refresh", "all", expected = ControlCode.ACCEPTED)
                    refreshAll()
                    assertEquals(job, accepted.operationId)
                }
                Client.GUI -> gui()
                else -> terminal(client)
            }
            if (download) verifyCancellation()
            val retained = session.operationSnapshot().single { it.operation == if (download) UPDATES_DOWNLOAD else SUBSCRIPTIONS_REFRESH }
            assertEquals(job, retained.id)
            assertFalse(retained.cancellable)
            assertEquals(if (download) ControlOperationPhase.CANCELLED else ControlOperationPhase.FAILED, retained.phase)
            assertEquals(result.data, retained.result?.data)
            assertFalse(service.state.isBusy || service.state.isRefreshing || service.state.isVpnRunning)
            val saved = cold()
            assertEquals(b.id, saved.persistedState.activeSubscriptionId)
            assertEquals(b.url, saved.persistedState.selectedProfileSourceUrl)
            assertEquals("127.0.0.1", saved.persistedState.selectedProfileServer)
            return Effect(result.code, result.configurationRevision, result.data,
                saved.persistedState.selectedProfileSourceUrl, saved.locations.map { it.sourceUrl to it.server })
        }
    }

    private fun compare(download: Boolean) {
        val root = Files.createTempDirectory("transfer-parity").toRealPath()
        try {
            var reference: Effect? = null
            for (client in Client.entries) {
                try {
                    val actual = Fixture(Files.createDirectory(root.resolve(client.name)), download).use { it.run(client) }
                    if (reference == null) reference = actual else assertEquals(reference, actual)
                } catch (failure: Throwable) {
                    throw AssertionError("Transfer client $client", failure)
                }
            }
        } finally { root.toFile().deleteRecursively() }
    }

    @Test fun overlappingRefreshCommitsOnlyTheSuccessfulSourceAcrossClients() = compare(download = false)
    @Test fun clientsObserveAndCancelAnotherClientsHeldDownload() = compare(download = true)
}
