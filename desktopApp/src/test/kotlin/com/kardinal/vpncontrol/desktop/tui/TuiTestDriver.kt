package com.kardinal.vpncontrol.desktop.tui

import com.kardinal.vpncontrol.control.toControlValues
import com.kardinal.vpncontrol.desktop.*
import com.kardinal.vpncontrol.model.*
import java.nio.file.Files
import java.nio.file.Path
import kotlinx.coroutines.runBlocking
import kotlin.test.*

/** Same controller, workspace and action dispatch as a disposable local session. Never starts a live runtime. */
internal class TuiTestDriver(
    val directory: Path,
    val store: DesktopStateStore,
    val owner: DesktopControllerOwner,
) {
    val service get() = owner.service
    private var clock = 0L
    val app = TuiApp(snapshot(), directory) { clock }
    var size = TuiSize(128, 45)
    fun snapshot() = service.controlPresentationSnapshot(owner.controllerId)
    fun observe() = app.observe(snapshot(), owner.session.operationSnapshot(), null)
    fun frame() = app.render(size)
    fun event(event: TuiEvent) {
        frame()
        clock += 500
        app.event(event)
        frame()
    }
    fun key(key: TuiKey) = event(TuiEvent.Key(key))
    fun type(text: String) = event(TuiEvent.Text(text, paste = true))
    fun click(id: String) {
        val target = frame().targets.firstOrNull { it.id == id }
            ?: fail("Missing $id on ${app.pane.name}, available ${frame().targets.map { it.id }}")
        event(TuiEvent.Click(target.x + target.width / 2, target.y))
    }
    fun press(id: String) {
        frame()
        val seen = mutableSetOf<String?>()
        while (app.pane.focus != id) {
            if (!seen.add(app.pane.focus)) fail("Unreachable $id on ${app.pane.name}, visited $seen")
            key(TuiKey.TAB)
        }
        assertTrue(frame().targets.any { it.id == id }, "Hidden focus $id")
        key(TuiKey.ENTER)
    }
    suspend fun settle(expected: ControlOperationId, code: ControlCode = ControlCode.OK) =
        submitPending(expected) { assertEquals(code, it.code, expected.wireName) }

    /** The operation can finish between starting its job and reading the first reply. */
    suspend fun settleAsync(expected: ControlOperationId): ControlResult {
        val request = assertNotNull(app.pending).request
        assertTrue(request.asynchronous)
        return submitPending(expected) { result ->
            assertEquals(request.controllerId, result.controllerId)
            assertEquals(request.requestId, result.requestId)
            assertNotNull(result.operationId)
            assertEquals(if (result.final) ControlCode.OK else ControlCode.ACCEPTED, result.code, expected.wireName)
        }
    }

    private suspend fun submitPending(expected: ControlOperationId, verify: (ControlResult) -> Unit): ControlResult {
        val work = assertNotNull(app.pending, "No request from ${app.pane.name} for $expected")
        assertEquals(expected, work.request.command.operation)
        val result = owner.submit(work.request)
        verify(result)
        observe()
        app.complete(work, result)
        frame()
        return result
    }
}

internal fun withTerminal(block: suspend TuiTestDriver.() -> Unit) = runBlocking {
    val directory = Files.createTempDirectory("terminal 東京 ")
    try {
        val store = DesktopStateStore(directory)
        val service = DesktopAppServiceFactory.createForTesting(store, DesktopWorkspace(PersistedState(), emptyList()))
        DesktopControllerOwner(service).use { owner ->
            TuiTestDriver(directory, store, owner).block()
        }
    } finally {
        directory.toFile().deleteRecursively()
    }
}

internal fun DesktopPresentationSnapshot.withTestRuntime(): DesktopPresentationSnapshot {
    val live = frontend.runtime.copy(runtimeRunning = true, activeMode = AppMode.VPN,
        runtimeId = "fixture", runtimeStartedAt = 100, activeLocationId = frontend.runtime.selectedLocationId)
    val stats = (values.getValue("statistics") as ControlValue.ObjectValue).values
    val rows = (values.getValue("locations") as ControlValue.ArrayValue).values.map { value ->
        val row = (value as ControlValue.ObjectValue).values
        ControlValue.ObjectValue(row + ("active" to row.getValue("selected")))
    }
    return copy(values = values + mapOf(
        "runtime" to ControlValue.ObjectValue(live.toControlValues()),
        "statistics" to ControlValue.ObjectValue(stats + ("running" to ControlValue.BooleanValue(true))),
        "locations" to ControlValue.ArrayValue(rows),
    ))
}
