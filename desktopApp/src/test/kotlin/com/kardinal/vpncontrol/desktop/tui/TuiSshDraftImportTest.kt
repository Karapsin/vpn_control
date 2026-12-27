package com.kardinal.vpncontrol.desktop.tui

import com.kardinal.vpncontrol.desktop.*
import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.model.ControlOperationId.*
import java.nio.file.Files
import kotlin.test.*
import kotlinx.coroutines.flow.MutableStateFlow

class TuiSshDraftImportTest {
    @Test fun portSteppersStayInRangeAndInvalidTypedPortsKeepTheSshDraft() = withTerminal {
        editSsh()
        fun replace(field: String, value: String) {
            click(field)
            key(TuiKey.CLEAR)
            type(value)
        }
        replace("ssh.port", "1")
        click("ssh.port.less")
        replace("ssh.relay-port", "65535")
        click("ssh.relay-port.more")
        click("save")
        settle(SETTINGS_APPLY)
        val saved = service.state.homeSshRouteSettings
        assertFalse(saved.enabled)
        assertEquals(1, saved.port)
        assertEquals(65535, saved.relayPort)

        click("ssh")
        settle(SETTINGS_SHOW)
        replace("ssh.port", "0")
        click("save")
        settle(SETTINGS_APPLY, ControlCode.INVALID_ARGUMENT)
        assertEquals("ssh", app.pane.name)
        assertTrue(app.pane.dirty())
        assertFalse(app.pane.blocked)
        replace("ssh.port", "2222")
        click("save")
        settle(SETTINGS_APPLY)
        assertEquals(2222, service.state.homeSshRouteSettings.port)
        assertFalse(service.state.isVpnRunning)
    }

    private suspend fun TuiTestDriver.editSsh() {
        click("settings")
        click("ssh")
        settle(SETTINGS_SHOW)
        click("ssh.host")
        key(TuiKey.CLEAR)
        type("terminal.example")
    }

    private suspend fun TuiTestDriver.beginImport(): TuiWork {
        Files.writeString(directory.resolve("fixture.key"),
            "-----BEGIN OPENSSH PRIVATE KEY-----\nSYNTHETIC-DRAFT-TEST\n-----END OPENSSH PRIVATE KEY-----\n")
        click("key")
        settle(SSH_KEY_STATUS)
        click("import.key")
        click("filename")
        type("fixture.key")
        click("open")
        click("confirm")
        val work = assertNotNull(app.pending)
        assertEquals(SSH_KEY_IMPORT, work.request.command.operation)
        return work
    }

    private suspend fun TuiTestDriver.changeHostFromGui(): Long {
        val gui = DesktopFrontendClient(owner, MutableStateFlow(snapshot()), MutableStateFlow(null))
        val draft = DesktopSettingsDraft.from(DesktopSettingsDraftGroup.SSH, gui.read(SETTINGS_SHOW))
        val saved = gui.submit(draft.edit("ssh.host", "gui.example").request().getOrThrow())
        assertEquals(ControlCode.OK, saved.code)
        observe()
        return saved.configurationRevision
    }

    private fun TuiTestDriver.expectStaleDraft() {
        click("save")
        assertNull(app.pending)
        assertTrue(app.pane.blocked)
        assertTrue(app.pane.dirty())
        assertEquals(app.problem(ControlCode.CONFLICT), app.pane.error)
        assertTrue("terminal.example" in frame().ansi)
        assertEquals("gui.example", service.state.homeSshRouteSettings.host)
    }

    @Test fun ownImportRestoresTheEditorAndSaveUsesTheExactCommitRevision() = withTerminal {
        editSsh()
        val editor = app.pane
        val work = beginImport()
        val imported = settle(SSH_KEY_IMPORT)
        assertTrue(imported.configurationRevision > assertNotNull(work.request.ifRevision))
        assertSame(editor, app.pane)
        assertTrue(editor.dirty())
        click("save")
        assertEquals(imported.configurationRevision, assertNotNull(app.pending).request.ifRevision)
        settle(SETTINGS_APPLY)
        assertEquals("settings", app.pane.name)
        assertEquals("terminal.example", service.state.homeSshRouteSettings.host)
        assertEquals(1L, service.state.homeSshRouteSettings.credentialVersion)
    }

    @Test fun importAcknowledgedAfterBackRetainsMoreEditsAndLeavesHelpOpen() = withTerminal {
        editSsh()
        val work = beginImport()
        click("back")
        click("ssh.user")
        key(TuiKey.CLEAR)
        type("late-edit")
        click("help")
        val help = app.pane
        val imported = settle(SSH_KEY_IMPORT)
        assertSame(help, app.pane)
        key(TuiKey.ESCAPE)
        click("save")
        assertEquals(imported.configurationRevision, assertNotNull(app.pending).request.ifRevision)
        settle(SETTINGS_APPLY)
        assertEquals("terminal.example", service.state.homeSshRouteSettings.host)
        assertEquals("late-edit", service.state.homeSshRouteSettings.user)
        assertEquals(1L, service.state.homeSshRouteSettings.credentialVersion)
        assertNotSame(work.pane, app.pane)
    }

    @Test fun keyStatusOpenedAfterAnotherClientsWriteCannotRefreshAnOlderDraft() = withTerminal {
        editSsh()
        val otherRevision = changeHostFromGui()
        assertEquals(otherRevision, beginImport().request.ifRevision)
        settle(SSH_KEY_IMPORT)
        expectStaleDraft()
    }

    @Test fun presentationNewerThanTheReceiptCannotAuthorizeAnOverwrite() = withTerminal {
        editSsh()
        val work = beginImport()
        val imported = owner.submit(work.request)
        assertEquals(ControlCode.OK, imported.code)
        assertTrue(changeHostFromGui() > imported.configurationRevision)
        app.complete(work, imported)
        expectStaleDraft()
    }

    @Test fun lateReceiptCannotReopenADiscardedEditorOrDismissAnotherPage() = withTerminal {
        editSsh()
        beginImport()
        click("back")
        click("back")
        click("confirm")
        assertEquals("settings", app.pane.name)
        click("help")
        val help = app.pane
        settle(SSH_KEY_IMPORT)
        assertSame(help, app.pane)
        key(TuiKey.ESCAPE)
        assertEquals("settings", app.pane.name)
        assertFalse(app.stack.any { it.name == "ssh" })
        assertEquals("", service.state.homeSshRouteSettings.host)
    }
}
