@file:OptIn(androidx.compose.ui.test.ExperimentalTestApi::class)

package com.kardinal.vpncontrol.desktop.tui

import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.*
import com.kardinal.vpncontrol.control.ControlDocumentCodec
import com.kardinal.vpncontrol.control.ControlSession
import com.kardinal.vpncontrol.desktop.*
import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.model.ControlOperationId.*
import com.kardinal.vpncontrol.shared.storageapi.SubscriptionContentFetcher
import com.kardinal.vpncontrol.shared.ui.VpnControlTheme
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.test.*
import kotlinx.coroutines.*

/** Independent workspaces, public CLI parsing, actual Compose and terminal actions. Only the
 * transport, runtime and probe are in-process. No service is shared between client traces. */
class DesktopRuntimeClientParityTest {
    private enum class Client { CLI, GUI, KEYBOARD, MIXED, MOUSE }
    private enum class Step { START, REATTACH, SELECT_B, REVERT_A, EDIT_B, SAVE_STALE, RESTART_PROXY, STOP, CANCEL_PROBE }
    private data class Effect(val revision: Long, val selected: String, val running: String?, val pending: Boolean,
        val starts: Int, val stops: Int, val resume: Boolean)

    private class Proxy : DesktopRuntimeController {
        val starts = CopyOnWriteArrayList<String>()
        @Volatile var stops = 0
        @Volatile private var running = false
        override suspend fun start(profile: ProxyProfile, routingRules: RoutingRules, dnsSettings: DnsSettings,
            appMode: AppMode, activeVerificationPort: Int?, homeSshRouteSettings: HomeSshRouteSettings): Result<DesktopRuntimeSession> {
            check(appMode == AppMode.PROXY_ONLY && !homeSshRouteSettings.enabled)
            starts += profile.server
            running = true
            return Result.success(DesktopRuntimeSession(appMode = appMode, listenPort = 1080, interfaceName = null,
                configJson = "{}", logFile = Path.of("inert.log"), processId = 1L))
        }
        override suspend fun stop(): Result<Unit> { stops++; running = false; return Result.success(Unit) }
        override fun isRunning() = running
        override fun currentMode() = AppMode.PROXY_ONLY.takeIf { running }
        override fun currentPort() = 1080.takeIf { running }
    }

    private class Fixture(private val root: Path) : AutoCloseable {
        private val fresh = DesktopWorkspace(PersistedState(), emptyList())
        private val directory = root.resolve("state")
        private val store = DesktopStateStore(directory)
        private val rows = listOf("socks://127.0.0.1:1080#A", "socks://127.0.0.2:1080#B").toDesktopLocationRecords(1)
        private val draft = "socks://127.0.0.9:1080#B"
        private val input = Files.writeString(root.resolve("edit.txt"), draft)
        private val proxy = Proxy()
        private val entered = CompletableDeferred<Unit>()
        private val cancelled = CompletableDeferred<Unit>()
        private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        init {
            store.writeWorkspace(DesktopWorkspace(PersistedState(
                appLanguage = AppLanguage.ENGLISH, appMode = AppMode.PROXY_ONLY,
                profileSourceMode = ProfileSourceMode.CURRENT_LOCATIONS,
                savedLocations = rows.map { it.rawLink }, currentLocations = rows.map { it.rawLink },
                selectedProfileRawLink = rows.first().rawLink, selectedProfileName = "A",
                selectedProfileServer = rows.first().server,
            ), rows, resumeConnectionOnLaunch = true)).getOrThrow()
        }
        private val service = DesktopAppServiceFactory.createForTesting(store, runtimeController = proxy,
            subscriptionContentFetcher = object : SubscriptionContentFetcher {
                override suspend fun fetch(url: String, subscriptionHwid: String): Nothing = error("Unexpected fetch")
            },
            locationBenchmarker = { profile, _, _, _ ->
                check(profile.server == rows[1].server && entered.complete(Unit))
                try { awaitCancellation() } finally { cancelled.complete(Unit) }
            })
        private val owner = DesktopControllerOwner(service)
        private var session: DesktopRemoteControlSession? = null
        private val remote get() = requireNotNull(session)
        private var editRevision = -1L
        private lateinit var job: String
        private val effects = mutableListOf<Effect>()

        override fun close() { session?.close(); scope.cancel(); owner.close() }
        private fun <T> bounded(call: suspend () -> T): T = runBlocking { withTimeout(10_000) { call() } }
        private fun cli(vararg args: String, expected: ControlCode = ControlCode.OK): ControlResult {
            val lines = mutableListOf<String>()
            val exit = DesktopCli.handleArgs(arrayOf("--json", "--controller-id", owner.controllerId, *args),
                printLine = lines::add, requestCommand = { bounded { owner.execute(it) } },
                startHeadlessController = { error("Unexpected owner bootstrap") })
            assertEquals(expected.exitCode, exit)
            return ControlDocumentCodec.decodeResult(lines.single()).also {
                assertEquals(owner.controllerId, it.controllerId)
                assertEquals(expected, it.code)
                assertEquals(expected != ControlCode.ACCEPTED, it.final)
            }
        }

        /** Compare persisted intent, actual running identity and the external status envelope at each step. */
        private fun observe(selected: String, active: String?, starts: Int, stops: Int = 0): String? {
            val status = cli("status")
            val view = service.controlPresentationSnapshot(owner.controllerId).frontend
            val live = view.runtime
            val cold = DesktopStateStore(directory).loadWorkspace(fresh)
            val saved = cold.persistedState
            val pending = active != null && active != selected
            assertEquals(selected, view.locations.single { it.selected }.name)
            assertEquals(active, view.locations.singleOrNull { it.active }?.name)
            assertEquals(pending, live.restartRequired)
            assertEquals(pending, status.restartRequired)
            assertEquals(live.configurationRevision, status.configurationRevision)
            fun field(key: String) = (status.data[key] as? ControlValue.Text)?.value
            assertEquals(live.selectedLocationId, field("selectedLocationId"))
            assertEquals(live.activeLocationId, field("activeLocationId"))
            assertEquals(live.runtimeId, field("runtimeId"))
            assertEquals(active != null, live.runtimeRunning)
            assertEquals(active != null, live.runtimeId != null)
            assertEquals(live.activeMode, proxy.currentMode())
            assertEquals(selected, saved.selectedProfileName)
            assertEquals(rows.single { it.name == selected }.server, saved.selectedProfileServer)
            assertEquals(rows.map { it.server }, cold.locations.map { it.server })
            assertEquals(rows.take(starts).map { it.server }, proxy.starts.toList())
            assertEquals(starts, saved.successfulStarts)
            assertEquals(stops, saved.successfulStops)
            assertEquals(stops, proxy.stops)
            assertEquals(stops == 0, cold.resumeConnectionOnLaunch)
            assertFalse(owner.exitRequested || service.state.isBusy)
            effects += Effect(status.configurationRevision, selected, active, pending, starts, stops, cold.resumeConnectionOnLaunch)
            return live.runtimeId
        }

        fun trace(client: Client, cancellation: Boolean): List<Effect> {
            fun sequence(act: (Step) -> Unit) {
                // A saved resume intent alone does not authorize an attaching terminal to start a connection.
                observe("A", null, 0)
                act(Step.START)
                val first = assertNotNull(observe("A", "A", 1))
                if (cancellation) {
                    val revision = service.configurationRevision
                    val accepted = cli("--async", "locations", "benchmark", "B", expected = ControlCode.ACCEPTED)
                    job = assertNotNull(accepted.operationId)
                    bounded { entered.await() }
                    val running = owner.session.operationSnapshot().single { it.id == job }
                    assertTrue(running.cancellable && !running.phase.terminal)
                    assertEquals(LOCATIONS_BENCHMARK, running.operation)
                    act(Step.CANCEL_PROBE)
                    bounded { cancelled.await() }
                    val result = cli("operations", "wait", job, expected = ControlCode.CANCELLED)
                    assertEquals(job, result.operationId)
                    assertEquals(revision, result.configurationRevision)
                    val retained = owner.session.operationSnapshot().single { it.operation == LOCATIONS_BENCHMARK }
                    assertEquals(job, retained.id)
                    assertEquals(ControlOperationPhase.CANCELLED, retained.phase)
                    assertFalse(retained.cancellable)
                    assertEquals(first, observe("A", "A", 1))
                    return
                }

                act(Step.REATTACH)
                assertEquals(first, observe("A", "A", 1))
                act(Step.SELECT_B)
                assertEquals(first, observe("B", "A", 1))
                act(Step.REVERT_A)
                assertEquals(first, observe("A", "A", 1))

                // Change only the selection in another client. The draft's row ID is still valid,
                // so the original revision must be the reason this stale overwrite fails.
                editRevision = service.configurationRevision
                act(Step.EDIT_B)
                val winner = cli("--if-revision", editRevision.toString(), "locations", "select", "B")
                assertTrue(winner.configurationRevision > editRevision)
                act(Step.SAVE_STALE)
                assertEquals(winner.configurationRevision, service.configurationRevision)
                assertEquals(first, observe("B", "A", 1))
                act(Step.RESTART_PROXY)
                assertNotEquals(first, assertNotNull(observe("B", "B", 2)))
                act(Step.STOP)
                observe("B", null, 2, 1)
            }
            when (client) {
                Client.CLI -> sequence(::cliAction)
                Client.GUI -> gui(::sequence)
                else -> terminal(client, ::sequence)
            }
            return effects
        }

        private fun cliAction(step: Step) {
            when (step) {
                Step.START -> cli("on")
                Step.REATTACH -> cli("status")
                Step.SELECT_B, Step.REVERT_A -> cli("locations", "select", if (step == Step.SELECT_B) "B" else "A")
                Step.EDIT_B -> assertEquals(editRevision, cli("locations", "show", "B").configurationRevision)
                Step.SAVE_STALE -> cli("--if-revision", editRevision.toString(), "locations", "update", "B",
                    "--input", input.toString(), expected = ControlCode.CONFLICT)
                Step.RESTART_PROXY -> cli("restart")
                Step.STOP -> cli("off")
                Step.CANCEL_PROBE -> assertEquals(ControlValue.Text(job), cli("operations", "cancel", job).data["id"])
            }
        }

        private fun refresh() = bounded {
            remote.refresh().getOrThrow()
            remote.presentation().getOrThrow()
        }

        private fun gui(sequence: ((Step) -> Unit) -> Unit) = runDesktopComposeUiTest(width = 1100, height = 1080) {
            val displayed = mutableStateOf<DesktopFrontendClient?>(null)
            val replies = CopyOnWriteArrayList<Pair<ControlRequest, ControlResult>>()
            setContent {
                displayed.value?.let { frontend ->
                    key(frontend) {
                        VpnControlTheme {
                            DesktopVpnControlApp({ error("No native picker") }, frontend, {}, {}, {})
                        }
                    }
                }
            }
            fun attach() {
                // Explicit frame reads avoid periodic work on the Compose virtual clock.
                session = bounded { DesktopRemoteControlSession.connect(scope, owner::execute, 60_000).getOrThrow() }
                refresh()
                val connection = remote
                val recorded = object : ControlSession by connection {
                    override suspend fun submit(request: ControlRequest) =
                        connection.submit(request).also { replies += request to it }
                }
                runOnIdle { displayed.value = DesktopFrontendClient(recorded, connection.presentations, connection.connectionFailure) }
                waitForIdle()
            }
            fun click(tag: String) {
                val node = onNodeWithTag(tag)
                if (tag == "settings-operations") node.performScrollTo()
                node.assertIsEnabled().performClick()
                waitForIdle()
            }
            fun invoke(tag: String, operation: ControlOperationId, code: ControlCode = ControlCode.OK) {
                val before = replies.size
                click(tag)
                waitUntil(timeoutMillis = 10_000) { replies.size > before }
                val (request, result) = replies[before]
                assertEquals(operation, request.command.operation)
                assertEquals(code, result.code)
                if (operation == LOCATIONS_UPDATE) assertEquals(editRevision, request.ifRevision)
                if (operation == OPERATIONS_CANCEL) assertEquals(ControlValue.Text(job), result.data["id"])
                refresh()
                waitForIdle()
            }
            attach()
            sequence { step ->
                when (step) {
                    Step.START -> invoke("start-proxy", ON)
                    Step.REATTACH -> {
                        runOnIdle { displayed.value = null }
                        waitForIdle()
                        remote.close()
                        attach()
                        onNodeWithTag("stop-proxy").assertIsEnabled()
                    }
                    Step.SELECT_B -> { click("tab-locations"); invoke("location-select-1", LOCATIONS_SELECT) }
                    Step.REVERT_A -> invoke("location-select-0", LOCATIONS_SELECT)
                    Step.EDIT_B -> {
                        invoke("location-edit-1", LOCATIONS_SHOW)
                        onNodeWithTag("location-draft").performTextReplacement(draft)
                    }
                    Step.SAVE_STALE -> {
                        refresh()
                        waitForIdle()
                        invoke("dialog-save", LOCATIONS_UPDATE, ControlCode.CONFLICT)
                        onNodeWithTag("location-editor-error").assertTextContains("CONFLICT", substring = true)
                        onNodeWithTag("location-draft").assertTextContains(draft)
                        click("dialog-cancel")
                        click("tab-main")
                    }
                    Step.RESTART_PROXY -> invoke("main-restart", RESTART)
                    Step.STOP -> invoke("stop-proxy", OFF)
                    Step.CANCEL_PROBE -> {
                        refresh()
                        waitForIdle()
                        click("main-settings")
                        click("settings-operations")
                        onNodeWithText(job).assertExists()
                        invoke("operation-cancel", OPERATIONS_CANCEL)
                    }
                }
            }
        }

        private fun terminal(client: Client, sequence: ((Step) -> Unit) -> Unit) {
            var count = 0
            fun attach(): TuiTestDriver {
                session = bounded { connectTerminal(scope, request = owner::execute, bootstrap = { error("Missing owner") }) }
                assertEquals(owner.controllerId, remote.snapshots.value.controllerId)
                return TuiTestDriver(root, store, owner)
            }
            var driver = attach()
            fun sync() = driver.app.observe(refresh(), remote.snapshots.value.operations, null)
            fun act(id: String) {
                when {
                    client == Client.MOUSE || client == Client.MIXED && count++ % 2 == 0 -> driver.click(id)
                    id.startsWith("tab.") -> driver.event(TuiEvent.Text((id.last().digitToInt() + 1).toString()))
                    else -> driver.press(id)
                }
            }
            fun submit(operation: ControlOperationId) {
                val work = assertNotNull(driver.app.pending)
                assertEquals(operation, work.request.command.operation)
                val reply = bounded { remote.submit(work.request) }
                driver.app.complete(work, reply)
                if (!reply.final) {
                    assertEquals(ControlCode.ACCEPTED, reply.code)
                    val id = assertNotNull(reply.operationId)
                    assertEquals(id, cli("operations", "wait", id).operationId)
                } else assertEquals(ControlCode.OK, reply.code)
                if (operation == OPERATIONS_CANCEL) assertEquals(ControlValue.Text(job), reply.data["id"])
                sync()
            }
            fun row(index: Int) = driver.frame().targets.single { it.id.startsWith("location.$index.") }.id
            sync()
            sequence { step ->
                when (step) {
                    Step.START, Step.STOP -> { act("connection"); submit(if (step == Step.START) ON else OFF) }
                    Step.REATTACH -> {
                        act("exit")
                        assertTrue(driver.app.done)
                        remote.close()
                        driver = attach()
                        sync()
                        assertTrue(driver.app.state.runtime.runtimeRunning)
                    }
                    Step.SELECT_B, Step.REVERT_A -> {
                        if (step == Step.SELECT_B) act("tab.2")
                        act(row(if (step == Step.SELECT_B) 2 else 1))
                        act("select")
                        submit(LOCATIONS_SELECT)
                    }
                    Step.EDIT_B -> {
                        act(row(2))
                        act("edit")
                        submit(LOCATIONS_SHOW)
                        act("location.file")
                        val screen = TuiLayoutScreen(driver.size).draw(driver.frame())
                        act(driver.frame().targets.single { it.id.startsWith("file.") && "edit.txt" in screen.text(it) }.id)
                        assertTrue(driver.app.pane.dirty())
                    }
                    Step.SAVE_STALE -> {
                        sync()
                        act("save")
                        assertNull(driver.app.pending)
                        assertTrue(driver.app.pane.blocked && driver.app.pane.dirty())
                        assertEquals(driver.app.problem(ControlCode.CONFLICT).label, driver.app.pane.error?.label)
                        act("back")
                        act("confirm")
                        act("back")
                        act("tab.0")
                    }
                    Step.RESTART_PROXY -> { act("restart"); submit(RESTART) }
                    Step.CANCEL_PROBE -> {
                        sync()
                        act("operations")
                        act("job.$job")
                        act("cancel")
                        assertNull(driver.app.pending)
                        act("confirm")
                        submit(OPERATIONS_CANCEL)
                    }
                }
            }
        }
    }

    private fun compare(cancellation: Boolean) {
        val directory = Files.createTempDirectory("runtime-client-parity")
        try {
            var reference: List<Effect>? = null
            for (client in Client.entries) {
                try {
                    val effects = Fixture(Files.createDirectory(directory.resolve(client.name))).use { it.trace(client, cancellation) }
                    if (reference == null) reference = effects else assertEquals(reference, effects)
                } catch (failure: Throwable) {
                    throw AssertionError("Runtime client $client", failure)
                }
            }
        } finally { directory.toFile().deleteRecursively() }
    }

    @Test fun connectionSelectionConflictAndRestartHaveTheSameEffects() = compare(cancellation = false)
    @Test fun cancellingAnotherClientsHeldBenchmarkLeavesTheSameLiveProxy() = compare(cancellation = true)
}
