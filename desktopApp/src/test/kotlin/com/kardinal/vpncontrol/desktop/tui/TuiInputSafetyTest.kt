package com.kardinal.vpncontrol.desktop.tui

import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.shared.ui.UiText
import kotlin.test.*

class TuiInputSafetyTest {
    @Test fun directDomainsButtonShowsTheLocalizedNameAndCountOnce() = withTerminal {
        click("tab.4")
        for (language in listOf(AppLanguage.ENGLISH, AppLanguage.ARABIC)) {
            service.replaceStateForVisualCapture(service.state.copy(
                appLanguage = language,
                routingRules = RoutingRules(directDomainSuffixes = listOf("first.example", "second.example")),
            ), emptyList())
            observe()
            val frame = frame()
            val target = frame.targets.single { it.id == "domains" }
            val label = TuiLayoutScreen(size).draw(frame).text(target).trim().removeSurrounding("[", "]").trim()
            assertEquals(app.strings.get(UiText.BYPASS_DOMAINS) + " · 2", label)
        }
    }

    @Test fun existingSubscriptionEditorIdentifiesTheUrlAndNameEditAndKeepsItsHelp() = withTerminal {
        val state = com.kardinal.vpncontrol.desktop.visualState("profile-populated")
        service.replaceStateForVisualCapture(state.copy(appLanguage = AppLanguage.GERMAN), emptyList())
        observe()
        click("tab.1")
        click("subscription.visual-a")
        click("edit")
        settle(ControlOperationId.SUBSCRIPTIONS_SHOW)
        assertEquals(UiText.EDIT_SUBSCRIPTION, app.pane.title)
        val frame = frame()
        assertTrue(frame.targets.map { it.id }.containsAll(listOf("url", "name", "source.file", "source.qr")))
        assertFalse("/subscription-a" in frame.ansi)
        click("help")
        val labels = TuiBuilder(app, app.pane).compose().rows.flatten().map { it.label }
        assertContains(labels, app.strings.get(UiText.DESKTOP_SUBSCRIPTION_URL_HELP))
    }

    @Test fun cursorAndDeletionRespectTheGraphemesThatTheTerminalPaints() {
        for (glyph in listOf("কি", "ｶﾞ", "👩🏽‍💻", "🇩🇪", "e\u0301")) {
            val field = TuiField("A${glyph}Z")
            field.key(TuiKey.LEFT)
            field.key(TuiKey.LEFT)
            assertEquals("A│${glyph}Z", field.display(true))
            field.key(TuiKey.RIGHT)
            assertEquals("A$glyph│Z", field.display(true))
            field.key(TuiKey.BACKSPACE)
            assertEquals("AZ", field.value)
            field.replace("A${glyph}Z")
            field.key(TuiKey.HOME)
            field.key(TuiKey.RIGHT)
            field.key(TuiKey.DELETE)
            assertEquals("AZ", field.value)
        }
    }

    @Test fun clearPromptIdentifiesAllAffectedDirectDomainsEvenDuringSearch() = withTerminal {
        service.replaceStateForVisualCapture(service.state.copy(
            routingRules = RoutingRules(directDomainSuffixes = listOf("first.example", "second.example"))), emptyList())
        observe()
        click("tab.4")
        click("domains")
        settle(ControlOperationId.ROUTING_SHOW)
        click("search")
        type("first")
        click("clear")
        val screen = TuiLayoutScreen(size).draw(frame()).toString()
        assertTrue(app.strings.format(UiText.DOMAIN_RULE_COUNTS, 2) in screen)
        assertEquals("back", app.pane.focus)
        key(TuiKey.ENTER)
        assertEquals("domains", app.pane.name)
        assertNull(app.pending)
    }

    @Test fun profileCannotRequestRefreshWhenNoSubscriptionExists() = withTerminal {
        click("tab.1")
        assertTrue(frame().targets.none { it.id in setOf("active.refresh", "all.refresh") })
        assertNull(app.pending)
    }

    @Test fun enterOnHelpReturnsToTheScreenThatOpenedIt() = withTerminal {
        click("tab.2")
        click("help")
        key(TuiKey.ENTER)
        assertFalse(app.done)
        assertEquals("tab.2", app.pane.name)
    }

    @Test fun exitFromADiscardConfirmationHonoursTheChosenDestination() = withTerminal {
        click("tab.1")
        click("subscription.add")
        type("https://example.invalid/unsaved")
        click("back")
        assertEquals("confirm", app.pane.name)
        click("exit")
        click("back")
        assertFalse(app.done)
        assertTrue(app.pane.dirty())
        click("back")
        key(TuiKey.INTERRUPT)
        assertFalse(app.done)
        click("confirm")
        assertTrue(app.done)
        assertNull(app.pending)
    }

    @Test fun disabledClickDoesNotSwallowTheFollowingHelpClickFromTheSameRead() = withTerminal {
        val frame = frame()
        val connect = frame.targets.single { it.id == "connection" }
        val screen = TuiLayoutScreen(size).draw(frame)
        val label = screen.toString().lines()[connect.y]
        val disabled = TuiEvent.Click(label.indexOf("Restart Now"), connect.y)
        assertTrue(disabled.x > 0)
        val help = frame.clickAt("help")
        app.dispatchInput(listOf(disabled, help, help), size, { size }, { frame() }, { fail() })
        assertEquals("help", app.pane.name)
        assertNull(app.pending)
    }

    @Test fun queuedPointerCannotFallThroughDismissedModalOntoAConnection() = withTerminal {
        val behind = frame().clickAt("connection")
        click("help")
        val close = frame().clickAt("back")
        assertNotEquals(close, behind)
        app.dispatchInput(listOf(close, behind), size, { size }, { frame() }, { fail() })
        assertEquals("tab.0", app.pane.name)
        assertNull(app.pending)
    }

    @Test fun closingAPromptDiscardsSubsequentInputFromTheSameRead() = withTerminal {
        val behind = frame().clickAt("connection")
        var suspended = false
        app.dispatchInput(listOf(TuiEvent.Key(TuiKey.SUSPEND), behind), size, { size }, { frame() }, { suspended = true })
        assertTrue(suspended)
        assertNull(app.pending)
    }

    @Test fun acknowledgedSaveCannotEraseEditsMadeWhileAwaitingTheOwner() = withTerminal {
        click("tab.1")
        click("subscription.add")
        type("https://example.invalid/fixture")
        click("save")
        val work = assertNotNull(app.pending)
        click("name")
        type("Second edit")
        assertFalse("Second edit" in frame().ansi, "The draft must be frozen until its exact response arrives")
        app.complete(work, work.error(ControlCode.INVALID_ARGUMENT))
        click("name")
        type("Corrected")
        assertTrue("Corrected" in frame().ansi)
    }

    @Test fun immediateDetachCannotSwallowAConfirmedShutdown() = withTerminal {
        click("actions")
        click("shutdown")
        val confirm = frame().clickAt("confirm")
        app.dispatchInput(listOf(confirm, TuiEvent.Text("q")), size, { size }, { frame() }, { fail() })
        val request = assertNotNull(app.pending)
        assertEquals(ControlOperationId.QUIT, request.request.command.operation)
        assertFalse(app.done, "The confirmed request must reach the dispatcher")
        app.complete(request, ControlResult(app.guard.owner, request.request.requestId, ControlCode.OK, app.guard.revision))
        assertTrue(app.done)
    }

    private fun TuiFrame.clickAt(id: String): TuiEvent.Click = targets.first { it.id == id }.let {
        TuiEvent.Click(it.x + it.width / 2, it.y)
    }
}
