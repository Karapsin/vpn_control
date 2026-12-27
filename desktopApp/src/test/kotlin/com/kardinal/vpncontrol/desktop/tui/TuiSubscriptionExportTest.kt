package com.kardinal.vpncontrol.desktop.tui

import com.kardinal.vpncontrol.data.LocationConfigs
import com.kardinal.vpncontrol.desktop.*
import com.kardinal.vpncontrol.model.*
import java.nio.file.Files
import kotlinx.coroutines.runBlocking
import kotlin.test.*

class TuiSubscriptionExportTest {
    private val saved = "socks://127.0.0.1:1080#Saved"
    private val remote = "socks://example:private-marker@127.0.0.2:1081#Remote"
    private val other = "socks://127.0.0.3:1082#Other"

    private fun TuiTestDriver.openSubscription(id: String = "one", empty: Boolean = false) {
        val first = SubscriptionSource("one", "https://one.invalid/source-token", "First")
        val second = SubscriptionSource("two", "https://two.invalid/source-token", "Second")
        val rows = listOf(saved).toDesktopLocationRecords(1) +
            (if (empty) emptyList() else listOf(remote)).toDesktopLocationRecords(2).map { it.copy(sourceUrl = first.url) } +
            listOf(other).toDesktopLocationRecords(3).map { it.copy(sourceUrl = second.url) }
        service.replaceStateForVisualCapture(service.state.copy(subscriptions = listOf(first, second)), rows)
        service.activateSelection(id).getOrThrow()
        observe()
        click("tab.2")
        val actions = frame().targets.map { it.id }
        assertTrue(actions.containsAll(listOf("saved", "export", "export.qr")))
        assertTrue(actions.none { it in setOf("location.add", "import", "import.qr") })
        assertTrue(app.state.locations.none { it.editable })
    }

    private suspend fun TuiTestDriver.export(qr: Boolean): ControlResult {
        if (qr) {
            press("export.qr")
            press("save")
        } else {
            click("export")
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
        openSubscription(empty = true)
        assertEquals(ControlCode.NOT_FOUND, export(qr = true).code)
        assertFalse(Files.exists(directory.resolve("locations.png")))
        assertEquals("files", app.pane.name)
        assertNotNull(app.pane.error)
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
