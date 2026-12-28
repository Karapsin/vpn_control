package com.kardinal.vpncontrol.desktop.tui

import com.kardinal.vpncontrol.data.LocationConfigs
import com.kardinal.vpncontrol.desktop.*
import com.kardinal.vpncontrol.model.*
import java.nio.file.Files
import kotlinx.coroutines.runBlocking
import kotlin.test.*

class TuiSubscriptionExportTest {
    @Test fun changingSourcesWhileChoosingADestinationCannotExportTheReplacementSource() = withExportServer {
        openSubscription()
        val result = export(qr = false) {
            service.activateSelection("two").getOrThrow()
            observe()
        }
        assertEquals(ControlCode.CONFLICT, result.code)
        assertFalse(Files.exists(directory.resolve("locations.json")))
        assertTrue(app.pane.blocked)
        assertNotNull(app.pane.error)
    }

    @Test fun changingSourcesAfterSaveCannotLeakTheReplacementSourceIntoAQrImage() = withExportServer {
        openSubscription()
        click("export.qr")
        click("save")
        val work = assertNotNull(app.pending)
        service.activateSelection("two").getOrThrow()
        // The controller can finish a different client's command before our next poll.
        val result = assertNotNull(work.output).export(work.request, owner)
        app.complete(work, result)
        assertEquals(ControlCode.CONFLICT, result.code)
        assertFalse(Files.exists(directory.resolve("locations.png")))
        assertTrue(app.pane.blocked)
        assertFalse("content" in result.data)
    }

    private val saved = "socks://127.0.0.1:1080#Saved"
    private val remote = "socks://example:private-marker@127.0.0.2:1081#Remote"
    private val other = "socks://127.0.0.3:1082#Other"

    private fun TuiTestDriver.updateCache(id: String = "one", empty: Boolean = false) {
        val first = SubscriptionSource("one", "https://one.invalid/source-token", "First")
        val second = SubscriptionSource("two", "https://two.invalid/source-token", "Second")
        val rows = listOf(saved).toDesktopLocationRecords(1) +
            (if (empty) emptyList() else listOf(remote)).toDesktopLocationRecords(2).map { it.copy(sourceUrl = first.url) } +
            listOf(other).toDesktopLocationRecords(3).map { it.copy(sourceUrl = second.url) }
        service.replaceStateForVisualCapture(service.state.copy(subscriptions = listOf(first, second)), rows)
        service.activateSelection(id).getOrThrow()
        observe()
    }

    private fun TuiTestDriver.openSubscription(id: String = "one") {
        updateCache(id)
        click("tab.2")
        val actions = frame().targets.map { it.id }
        assertTrue(actions.containsAll(listOf("saved", "export", "export.qr")))
        assertTrue(actions.none { it in setOf("location.add", "import", "import.qr") })
        assertTrue(app.state.locations.none { it.editable })
    }

    private suspend fun TuiTestDriver.export(qr: Boolean, beforeSave: () -> Unit = {}): ControlResult {
        if (qr) {
            press("export.qr")
            beforeSave()
            press("save")
        } else {
            click("export")
            beforeSave()
            click("save")
        }
        val work = assertNotNull(app.pending)
        assertEquals(tuiCommand(ControlOperationId.LOCATIONS_EXPORT), work.request.command)
        assertEquals(owner.controllerId, work.request.controllerId)
        assertNull(work.request.ifRevision)
        assertTrue(work.freezeDraft)
        val result = assertNotNull(work.output).export(work.request, owner)
        app.complete(work, result)
        assertFalse("source-token" in frame().ansi || "private-marker" in frame().ansi)
        return result
    }

    private fun withExportServer(block: suspend TuiTestDriver.() -> Unit) = withTerminal {
        val previous = DesktopWorkspacePaths.overrideDirectory()
        val server = assertNotNull(DesktopActivationServer.start(
            onShowWindow = { DesktopActivationShowResult.HEADLESS },
            onCliCommand = { runBlocking { owner.execute(it) } },
            portFile = directory.resolve("activation.port"), controllerId = owner.controllerId,
        ))
        server.use {
            DesktopWorkspacePaths.configure(DesktopWorkspaceInvocation(emptyList(), directory))
            try {
                block()
            } finally {
                DesktopWorkspacePaths.configure(DesktopWorkspaceInvocation(emptyList(), previous))
            }
        }
    }

    @Test fun jsonAndQrContainOnlyTheActiveSubscriptionAndDoNotChangeTheWorkspace() = withExportServer {
        openSubscription()
        val revision = service.configurationRevision
        val workspace = directory.resolve("workspace.json")
        val before = Files.readAllBytes(workspace)
        for (qr in listOf(false, true)) {
            val result = export(qr)
            assertEquals(ControlCode.OK, result.code)
            assertEquals("tab.2", app.pane.name)
            val path = directory.resolve(if (qr) "locations.png" else "locations.json")
            val content = if (qr) DesktopQrImage.read(path.toString()).getOrThrow() else Files.readString(path)
            assertEquals(LocationConfigs.import(LocationConfigs.export(listOf(remote)).content),
                LocationConfigs.import(content))
            assertEquals(ControlValue.Text(if (qr) "qr-png" else "json"), result.data["format"])
            assertEquals(ControlValue.IntegerValue(Files.size(path)), result.data["bytes"])
            assertFalse("content" in result.data)
            assertEquals(revision, service.configurationRevision)
            assertEquals("one", service.state.activeSubscriptionId)
            assertEquals(ProfileSourceMode.SUBSCRIPTION, service.state.profileSourceMode)
            assertContentEquals(before, Files.readAllBytes(workspace))
        }
    }

    @Test fun allSubscriptionsExportsTheMergedListWithoutManualRows() = withExportServer {
        openSubscription(ALL_SUBSCRIPTIONS_ID)
        assertEquals(ControlCode.OK, export(qr = false).code)
        val document = Files.readString(directory.resolve("locations.json"))
        assertEquals(listOf("Remote", "Other"), LocationConfigs.import(document).map {
            LocationConfigs.decodeStoredLocation(it).remarks
        })
        assertEquals(ALL_SUBSCRIPTIONS_ID, service.state.activeSubscriptionId)
    }

    @Test fun emptyCacheDoesNotExportOtherSources() = withTerminal {
        openSubscription()
        // The current source can lose all its rows while a destination is being chosen.
        assertEquals(ControlCode.NOT_FOUND, export(qr = true) { updateCache(empty = true) }.code)
        assertFalse(Files.exists(directory.resolve("locations.png")))
        assertEquals("files", app.pane.name)
        assertNotNull(app.pane.error)
    }

    @Test fun emptyActiveSubscriptionOffersNoExportOfOtherSources() = withTerminal {
        updateCache(empty = true)
        click("tab.2")
        assertTrue(app.state.locations.isEmpty())
        assertTrue(frame().targets.any { it.id == "saved" })
        assertTrue(frame().targets.none { it.id.startsWith("export") })
    }

    @Test fun emptyManualListAllowsImportsAndInhibitsOnlyLocationExports() = withTerminal {
        service.replaceStateForVisualCapture(visualState("locations-empty-desktop"), emptyList())
        observe()
        click("tab.2")
        val ids = frame().targets.map { it.id }
        assertTrue(ids.containsAll(listOf("location.add", "import", "import.qr")))
        assertTrue(ids.none { it.startsWith("export") })
        click("tab.4")
        assertTrue(frame().targets.map { it.id }.containsAll(listOf("export", "export.qr")))
    }

    @Test fun aggregateSubscriptionAppearsWithTheListAndSeparateFromTheModeSwitch() = withTerminal {
        updateCache(ALL_SUBSCRIPTIONS_ID)
        click("tab.1")
        val page = TuiBuilder(app, app.pane).compose()
        val mode = page.rows.single { line -> line.any { it.id == "saved" } }
        assertEquals(listOf("subscription"), mode.filter { it.selected }.map { it.id })
        val group = frame().targets.single { it.id == "all" }
        val single = frame().targets.single { it.id == "subscription.one" }
        val source = frame().targets.single { it.id == "subscription" }
        assertTrue(group.y > source.y && group.y + 1 == single.y)
        assertTrue(page.rows.flatten().single { it.id == "all" }.selected)
        assertFalse(page.rows.flatten().any { it.id?.startsWith("subscription.") == true && it.selected })
    }

    @Test fun existingDestinationRemainsIntactBeforeDispatch() = withTerminal {
        openSubscription()
        val path = Files.writeString(directory.resolve("locations.json"), "existing")
        click("export")
        click("save")
        assertNull(app.pending)
        assertNotNull(app.pane.error)
        assertEquals("existing", Files.readString(path))
    }
}
