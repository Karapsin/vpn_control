package com.kardinal.vpncontrol.desktop.tui

import com.kardinal.vpncontrol.desktop.*
import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.model.ControlOperationId.*
import java.nio.file.Files
import kotlinx.coroutines.*
import kotlin.test.*

class TuiControllerTest {
    @Test fun mergedSourceRequiresTwoSubscriptionsAndPersistsTheSelectedMode() = withTerminal {
        val first = service.saveControlSubscription("https://first.example.invalid", "First", null).getOrThrow()
        service.activateSelection(first).getOrThrow()
        observe()
        event(TuiEvent.Text("2"))
        val initialRevision = service.configurationRevision
        val result = owner.submit(app.guard.request(tuiCommand(SOURCE_SET, "source" to "all")))
        assertTrue(result.ok)
        assertEquals(first, service.state.activeSubscriptionId)
        assertEquals(initialRevision, service.configurationRevision)
        assertFalse(frame().targets.any { it.id == "all" }, "A single subscription cannot activate the merged view")
        service.saveControlSubscription("https://second.example.invalid", "Second", null).getOrThrow()
        observe()
        click("all")
        settle(SOURCE_SET)
        assertEquals(ALL_SUBSCRIPTIONS_ID, service.state.activeSubscriptionId)
        assertEquals(ALL_SUBSCRIPTIONS_ID, store.loadWorkspace(defaultDesktopWorkspace()).persistedState.activeSubscriptionId)
        press("saved")
        settle(SOURCE_SET)
        assertEquals(ProfileSourceMode.CURRENT_LOCATIONS, service.state.profileSourceMode)
        press("subscription")
        settle(SOURCE_SET)
        assertEquals(ProfileSourceMode.SUBSCRIPTION, service.state.profileSourceMode)
    }

    @Test fun clearingAPageDoesNotMakeHiddenRowsOrModalBackgroundReachable() = withTerminal {
        click("settings")
        click("search")
        type("q123? ")
        assertEquals("q123? ", app.pane.search.value)
        assertFalse(frame().targets.any { it.id == "language" })
        click("clear-filter")
        click("mode")
        settle(SETTINGS_SHOW)
        click("mode")
        click("choice.proxy-only")
        assertTrue(app.pane.dirty())
        click("back")
        assertEquals("confirm", app.pane.name)
        assertFalse(frame().targets.any { it.id in listOf("save", "mode", "actions", "diagnostics", "tab.0") })
        key(TuiKey.ACTIONS)
        assertEquals("confirm", app.pane.name)
        key(TuiKey.ESCAPE)
        click("exit")
        click("back")
        assertTrue(app.pane.dirty())
        assertFalse(app.done)
        click("save")
        settle(SETTINGS_APPLY)
        assertEquals(AppMode.PROXY_ONLY, service.state.appMode)
    }

    @Test fun terminalLaunchAndHelpAreLinuxOnlyAndSideEffectFree() = withTerminal {
        // macOS may alias its temporary directory through /var. Exercise the
        // same resolution on every POSIX host without creating a workspace.
        val parent = Files.createDirectory(directory.resolve("existing"))
        val input = if ("posix" in directory.fileSystem.supportedFileAttributeViews())
            Files.createSymbolicLink(directory.resolve("alias"), parent.fileName)
        else parent
        val path = input.resolve("new state")
        val argv = listOf("--state-dir", path.toString(), "tui")
        val invocation = DesktopWorkspacePaths.parse(argv).getOrThrow()
        assertEquals(parent.toRealPath().resolve("new state"), invocation.directory)
        assertEquals(listOf("tui"), invocation.arguments)
        assertEquals(42, DesktopTui.handleArgs(arrayOf("tui"), true, run = { 42 }))
        for (args in listOf(emptyArray(), arrayOf("serve"), arrayOf("tui", "--json"), arrayOf("tui", "--android"))) {
            assertNull(DesktopTui.handleArgs(args, true, run = { fail() }))
        }
        assertNull(DesktopTui.handleArgs(arrayOf("tui"), false, run = { fail() }))
        var usage = ""
        val help = DesktopWorkspacePaths.parse(argv + "--help").getOrThrow()
        assertEquals(0, DesktopTui.handleArgs(help.arguments.toTypedArray(), true, print = { usage = it }, run = { fail() }))
        assertTrue("Ctrl+P" in usage && "vpn-control [--state-dir PATH] tui" in usage)
        assertFalse(Files.exists(path))
        if (input != parent) Files.delete(input)
    }

    @Test fun independentTerminalLeasesBootstrapOnlyAbsentOwnerAndNeverResumeIntent() = withTerminal {
        val scope = CoroutineScope(Dispatchers.Default + SupervisorJob())
        try {
            var starts = 0
            var absent = true
            val attachments = java.util.concurrent.CopyOnWriteArrayList<DesktopCliCommand.ControlServe>()
            suspend fun attach() = connectTerminal(scope, request = { command ->
                if (command is DesktopCliCommand.ControlServe) attachments.add(command)
                if (absent) DesktopCliResponse.notRunning() else owner.execute(command)
            }, bootstrap = { first ->
                assertNull(assertIs<DesktopCliCommand.ControlSnapshotRead>(first).controllerId)
                absent = false
                starts++
                owner.execute(first)
            })
            assertFalse(owner.keepAliveRequested)
            attach().use { first ->
                attach().use { second ->
                    assertEquals(first.snapshots.value.controllerId, second.snapshots.value.controllerId)
                    assertTrue(owner.keepAliveRequested)
                }
                assertTrue(first.refresh().isSuccess)
                absent = true
                assertTrue(first.refresh().isFailure)
                assertNotNull(first.connectionFailure.value)
                assertEquals(1, starts)
            }
            assertTrue(owner.keepAliveRequested && !owner.exitRequested)
            assertEquals(2, attachments.size)
            assertTrue(attachments.all { !it.restoreIntent && it.controllerId == owner.controllerId })
            assertFalse(service.state.isVpnRunning)
        } finally { scope.cancel() }
    }

    @Test fun staleEditorIsNeverRebasedOrResubmittedOnAnUnknownOutcome() = withTerminal {
        click("settings")
        click("mode")
        settle(SETTINGS_SHOW)
        click("mode")
        click("choice.proxy-only")
        val revision = app.guard.revision
        val setting = tuiCommand(SETTINGS_SET, "key" to "language", "value" to "de")
        assertTrue(owner.submit(app.guard.request(setting)).ok)
        observe()
        assertTrue(app.guard.revision > revision)
        click("save")
        assertNull(app.pending)
        assertTrue(app.pane.blocked && app.pane.dirty())
        assertEquals(AppMode.VPN, service.state.appMode)
        click("back")
        click("confirm")
        click("mode")
        settle(SETTINGS_SHOW)
        click("mode")
        click("choice.proxy-only")
        click("save")
        val unknown = assertNotNull(app.pending)
        app.complete(unknown, unknown.error(ControlCode.OUTCOME_UNKNOWN))
        observe()
        assertTrue(app.pane.blocked && app.pane.dirty())
        assertFalse(frame().targets.any { it.id == "save" })
        assertNull(app.pending)
        app.observe(snapshot().copy(controllerId = "replacement"), emptyList(), null)
        assertEquals(ControlCode.CONFLICT, app.failure)
        assertEquals(owner.controllerId, app.guard.owner)
    }
}
