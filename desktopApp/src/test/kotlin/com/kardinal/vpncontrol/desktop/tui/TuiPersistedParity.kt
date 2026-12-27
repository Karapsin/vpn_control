package com.kardinal.vpncontrol.desktop.tui

import com.kardinal.vpncontrol.control.ControlDocumentCodec
import com.kardinal.vpncontrol.desktop.*
import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.model.ControlOperationId.*
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.*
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
    val args = listOf("--json", "--controller-id", owner.controllerId, "--if-revision", app.guard.revision.toString()) +
        when (operation) {
            LOCATIONS_IMPORT -> listOf("locations", "import", "--qr-image", path.toString())
            ROUTING_IMPORT -> listOf("routing", "import", "--qr-image", path.toString())
            SETTINGS_APPLY -> listOf("settings", "apply", "--input", path.toString())
            ROUTING_SET -> listOf("routing", "set", "block-quic-udp443", "true")
            else -> error("Missing CLI intent $operation")
        }
    val commands = mutableListOf<ControlCommand>()
    val lines = mutableListOf<String>()
    val exit = DesktopCli.handleArgs(args.toTypedArray(), printLine = lines::add,
        requestCommand = {
            commands.add(assertIs<DesktopCliCommand.ControlSubmit>(it).request.command)
            runBlocking { owner.execute(it) }
        },
        startHeadlessController = { error("Unexpected owner bootstrap") })
    assertEquals(0, exit)
    val result = ControlDocumentCodec.decodeResult(lines.single())
    assertEquals(ControlCode.OK, result.code)
    assertTrue(result.final)
    return commands.single()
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
        val screen = TuiLayoutScreen(size).draw(frame())
        click(frame().targets.single { it.id.startsWith("file.") && path.fileName.toString() in screen.text(it) }.id)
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
