package com.kardinal.vpncontrol.desktop.tui

import com.kardinal.vpncontrol.AppUpdatePhase
import com.kardinal.vpncontrol.control.ControlActionKind
import com.kardinal.vpncontrol.control.ControlOperationRegistry
import com.kardinal.vpncontrol.data.LocationConfigs
import com.kardinal.vpncontrol.data.RoutingRulesTransfer
import com.kardinal.vpncontrol.desktop.*
import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.model.ControlOperationId.*
import java.nio.file.Files
import kotlin.test.*

/** Only executed argv, Compose and terminal probes count. A new registry entry fails this test
 * unless the platform adapter and the corresponding behavioral checks agree on its scope. */
class TuiParityTest {
    private val registry = ControlOperationRegistry.operations
    private val linux = registry.filter { descriptor ->
        descriptor.requiredCapability?.let { ControlOperationRegistry.platformSupports(it, ControlPlatform.LINUX) } != false
    }.associate { it.id to (it.guiAction ?: it.id.wireName) }
    private val infrastructure = setOf(SERVE, UPDATES_TRANSPORT_PROBE)
    private val visibility = setOf(GUI_SHOW, GUI_HIDE)

    @Test fun everyLinuxActionRunsThroughControlsAndMatchesTheCliAndGuiInventory() = withTerminal {
        assertEquals(ControlOperationId.entries.toSet(), registry.map { it.id }.toSet())
        assertEquals(DesktopControlSupport.jsonOperations + SERVE, linux.keys)
        assertEquals(linux, desktopCliOperationBindings)
        assertEquals(linux - infrastructure - visibility, desktopGuiOperationBindings)
        assertEquals(infrastructure + QUIT, registry.filter { it.kind == ControlActionKind.SERVICE }.map { it.id }.toSet())
        assertEquals(visibility, registry.filter { it.kind == ControlActionKind.PRESENTATION }.map { it.id }.toSet())
        for (method in Input.entries) {
            val probes = Probes(this, method)
            probes.exercise()
            assertEquals(linux - infrastructure, probes.covered, method.name)
        }
    }

    private enum class Input { KEYBOARD, MIXED, MOUSE }

    private class Probes(val fixture: TuiTestDriver, val method: Input) {
        private val owner = fixture.owner
        private val controller = owner.controllerId
        private val jobId = "sample-refresh"
        private val entry = "socks://127.0.0.7:1080#Example"
        private val url = "https://new.example.invalid/subscription"
        private val input = fixture.directory.resolve("Example 東京.txt")
        private var count = 0
        val covered = mutableMapOf<ControlOperationId, String>()
        private lateinit var driver: TuiTestDriver
        private val app get() = driver.app
        private val currentFrame get() = driver.frame()
        private val text get() = TuiLayoutScreen(driver.size).draw(currentFrame).toString()

        private fun open(running: Boolean = false, phase: AppUpdatePhase = AppUpdatePhase.IDLE) {
            fixture.service.replaceStateForVisualCapture(visualState("profile-current-locations").let { state ->
                state.copy(appLanguage = AppLanguage.ENGLISH,
                    appUpdate = state.appUpdate.copy(phase = phase, availableVersion = "2.0.1",
                        preparedAsset = if (phase == AppUpdatePhase.READY) preparedUpdateFixture("2.0.1") else null))
            }, visualLocations())
            driver = TuiTestDriver(fixture.directory, fixture.store, owner)
            if (running) app.observe(app.presentation.withTestRuntime(), emptyList(), null)
            driver.frame()
        }

        private fun act(vararg steps: String) {
            for (id in steps) {
                val mouse = method == Input.MOUSE || method == Input.MIXED && count++ % 2 == 0
                when {
                    mouse -> driver.click(id)
                    id.startsWith("tab.") -> driver.event(TuiEvent.Text((id.last().digitToInt() + 1).toString()))
                    id == "actions" -> driver.key(TuiKey.ACTIONS)
                    else -> driver.press(id)
                }
            }
        }

        private fun record(id: ControlOperationId) {
            covered[id] = ControlOperationRegistry[id].guiAction ?: id.wireName
        }

        /** Mutations stop at their real dispatch boundary. Owner readbacks are exercised below. */
        private fun request(
            id: ControlOperationId,
            vararg arguments: Pair<String, String>,
            export: Boolean = id in setOf(LOCATIONS_EXPORT, ROUTING_EXPORT, DIAGNOSTICS_EXPORT),
        ) {
            val work = assertNotNull(app.pending, "$method $id on ${app.pane.name}")
            val request = work.request
            assertEquals(id, request.command.operation)
            assertEquals(controller, request.controllerId)
            assertFalse(request.interactive)
            assertEquals(app.guard.revision.takeIf { id in DesktopControlSupport.revisionGuardOperations }, request.ifRevision)
            assertEquals(export, work.output != null)
            for ((name, expected) in arguments) {
                assertEquals(ControlValue.Text(expected), request.command.arguments[name], "$id $name")
            }
            record(id)
        }

        private suspend fun read(id: ControlOperationId) {
            request(id)
            driver.settle(id)
        }

        private fun file(contents: String) {
            Files.writeString(input, contents)
            val screen = TuiLayoutScreen(driver.size).draw(currentFrame)
            val row = currentFrame.targets.single { it.id.startsWith("file.") && input.fileName.toString() in screen.text(it) }
            act(row.id)
        }

        private fun location() {
            act("tab.2")
            val item = currentFrame.targets.first { it.id.startsWith("location.1.") }
            act(item.id)
        }

        suspend fun exercise() {
            open()
            val status = assertNotNull(app.backgroundRequest(STATUS))
            assertTrue(owner.submit(status).ok)
            assertTrue("Disconnected" in text && "Berlin" in text)
            record(STATUS)
            assertNull(app.backgroundRequest(LOGS))
            act("connection")
            request(ON)
            open(running = true)
            assertTrue("Connected" in text)
            act("connection")
            request(OFF)
            open(running = true)
            act("restart")
            request(RESTART)
            open()
            act("best")
            request(FIND_BEST)
            sources()
            locations()
            settings()
            monitoring()
            updates()
            for ((control, operation) in listOf("gui.show" to GUI_SHOW, "gui.hide" to GUI_HIDE, "shutdown" to QUIT)) {
                open()
                act("actions", control)
                if (operation == QUIT) {
                    assertNull(app.pending)
                    act("confirm")
                }
                request(operation)
            }
        }

        private suspend fun sources() {
            open()
            act("tab.1")
            assertTrue("Saved Locations" in text)
            record(SOURCE_SHOW)
            assertTrue("Work" in text && "Travel" in text)
            record(SUBSCRIPTIONS_LIST)
            act("all")
            request(SOURCE_SET, "source" to "all")
            open()
            act("tab.1", "subscription.add")
            driver.type(url)
            assertFalse(url in text)
            act("save")
            request(SUBSCRIPTIONS_ADD, "source" to url)
            open()
            act("tab.1", "subscription.visual-a", "edit")
            read(SUBSCRIPTIONS_SHOW)
            act("url.clear")
            driver.type(url)
            act("save")
            request(SUBSCRIPTIONS_UPDATE, "id" to "visual-a", "source" to url)
            open()
            act("tab.1", "subscription.visual-a", "delete", "confirm")
            request(SUBSCRIPTIONS_DELETE, "id" to "visual-a")
            open()
            act("tab.1", "subscription.visual-b", "refresh")
            request(SUBSCRIPTIONS_REFRESH, "id" to "visual-b")
        }

        private suspend fun locations() {
            open()
            act("tab.2")
            assertTrue("Berlin" in text)
            record(LOCATIONS_LIST)
            act("location.add")
            driver.type(entry)
            act("save")
            request(LOCATIONS_ADD, "input" to entry)
            open()
            location()
            val id = assertNotNull(app.state.locations.first().id)
            act("edit")
            read(LOCATIONS_SHOW)
            act("content.clear")
            driver.type(entry)
            act("save")
            request(LOCATIONS_UPDATE, "input" to entry, "id" to id)
            for ((target, op) in listOf("benchmark" to LOCATIONS_BENCHMARK, "select" to LOCATIONS_SELECT,
                    "delete" to LOCATIONS_DELETE)) {
                open()
                location()
                act(target)
                if (op == LOCATIONS_DELETE) act("confirm")
                request(op, "id" to id)
            }
            for (manual in listOf(true, false)) {
                open()
                val tab = if (manual) "tab.2" else "tab.4"
                val document = if (manual) LocationConfigs.export(listOf(entry)).content
                    else RoutingRulesTransfer.export(RoutingRules()).content
                Files.writeString(input, document)
                act(tab, "import")
                file(document)
                act("confirm")
                request(if (manual) LOCATIONS_IMPORT else ROUTING_IMPORT, "input" to document)
                open()
                act(tab, "export", "save")
                request(if (manual) LOCATIONS_EXPORT else ROUTING_EXPORT)
            }
            open()
            act("tab.4", "domains")
            read(ROUTING_SHOW)
            open()
            act("tab.4", "quic")
            request(ROUTING_SET, "key" to "block-quic-udp443", "value" to "true")
        }

        private suspend fun settings() {
            open()
            act("settings", "validation")
            read(SETTINGS_SHOW)
            open()
            act("settings", "language")
            read(SETTINGS_LANGUAGES)
            assertTrue("English" in text)
            open()
            act("settings", "autostart")
            request(SETTINGS_SET, "key" to "autostart")
            val settings = """{"mode":"proxy-only","validation.batch-size":12}"""
            open()
            act("settings", "settings.import")
            file(settings)
            act("confirm")
            request(SETTINGS_APPLY, "input" to settings)
            open()
            act("settings", "ssh.key")
            read(SSH_KEY_STATUS)
            act("import.key")
            file("fixture-only-credential")
            act("confirm")
            request(SSH_KEY_IMPORT, "input" to "fixture-only-credential")
            open()
            act("settings", "capabilities")
            read(CAPABILITIES)
            assertTrue("mode.vpn" in text && "routing.apps" in text)
        }

        private suspend fun monitoring() {
            open()
            act("tab.3")
            assertTrue("Session" in text)
            record(STATS)
            val log = assertNotNull(app.backgroundRequest(LOGS))
            app.completeRead(log, owner.submit(log))
            assertTrue("Connection Log" in text)
            record(LOGS)
            act("diagnostics", "save")
            request(DIAGNOSTICS_EXPORT)
            for ((button, operation) in listOf("cancel" to OPERATIONS_CANCEL, "wait" to OPERATIONS_WAIT,
                    "status" to OPERATIONS_STATUS)) {
                open()
                val done = operation == OPERATIONS_WAIT
                val job = ControlOperation(jobId, "test", SUBSCRIPTIONS_REFRESH,
                    if (done) ControlOperationPhase.SUCCEEDED else ControlOperationPhase.RUNNING, !done, 1, 2,
                    if (done) ControlResult(controller, "test", ControlCode.OK, 0, operationId = jobId) else null)
                app.observe(app.presentation, listOf(job), null)
                act("operations")
                assertTrue("50%" in text && jobId in text)
                record(OPERATIONS_LIST)
                act("job.$jobId", button)
                if (operation == OPERATIONS_CANCEL) act("confirm")
                request(operation, "id" to jobId)
            }

            // Saving an earlier report must fetch its original ID, not start a new export.
            open()
            val retained = ControlOperation("retained", "test", DIAGNOSTICS_EXPORT, ControlOperationPhase.SUCCEEDED,
                false, 1, 1, ControlResult(controller, "test", ControlCode.OK, 0, operationId = "retained"))
            app.observe(app.presentation, listOf(retained), null)
            act("operations", "job.retained", "export")
            assertTrue("diagnostics.txt" in text)
            act("save")
            request(OPERATIONS_WAIT, "id" to retained.id, export = true)
            assertFalse(assertNotNull(app.pending?.output).qr)
        }

        private fun updates() {
            for ((id, operation) in listOf("status" to UPDATES_STATUS, "check" to UPDATES_CHECK,
                    "download" to UPDATES_DOWNLOAD, "install" to UPDATES_INSTALL, "cancel" to UPDATES_CANCEL,
                    "dismiss" to UPDATES_DISMISS)) {
                open(phase = when (operation) {
                    UPDATES_INSTALL -> AppUpdatePhase.READY
                    UPDATES_CANCEL -> AppUpdatePhase.DOWNLOADING
                    else -> AppUpdatePhase.IDLE
                })
                act("updates", id)
                if (operation == UPDATES_INSTALL) {
                    assertNull(app.pending)
                    act("confirm")
                }
                request(operation)
            }
        }
    }
}
