package com.kardinal.vpncontrol.desktop.tui

import com.kardinal.vpncontrol.desktop.visualLocations
import com.kardinal.vpncontrol.desktop.visualState
import com.kardinal.vpncontrol.model.AppLanguage
import com.kardinal.vpncontrol.model.ControlOperationId
import com.kardinal.vpncontrol.model.ControlValue
import com.kardinal.vpncontrol.model.SubscriptionSource
import com.kardinal.vpncontrol.shared.ui.UiText
import kotlin.test.*

class TuiLongFieldTest {
    private suspend fun TuiTestDriver.openUrl(url: String, language: AppLanguage = AppLanguage.ENGLISH) {
        service.replaceStateForVisualCapture(service.state.copy(appLanguage = language,
            subscriptions = listOf(SubscriptionSource("sample", url, "Sample"))), emptyList())
        observe()
        click("tab.1")
        click("subscription.sample")
        click("edit")
        settle(ControlOperationId.SUBSCRIPTIONS_SHOW)
    }

    /** Scroll by rendered arrows only. The field and its controls can occupy separate viewports. */
    private fun TuiTestDriver.touch(id: String) {
        if (frame().targets.none { it.id == id }) {
            repeat(frame().offset) { click("scroll.up") }
            repeat(frame().maxOffset) {
                if (frame().targets.any { it.id == id }) return click(id)
                click("scroll.down")
            }
        }
        click(id)
    }

    private fun TuiTestDriver.noPager() {
        val controls = TuiBuilder(app, app.pane).compose().rows.flatten().mapNotNull { it.id }
        assertEquals(setOf("url.reveal", "url.clear"), controls.filter { it.startsWith("url.") }.toSet())
    }

    @Test fun anExistingLongSubscriptionCanBeInspectedAndHiddenWithOnlyPointerReports() = withTerminal {
        val url = "https://head.invalid/" + "a".repeat(65_536) + "/private-tail"
        openUrl(url)
        val guard = app.guard
        fun screen() = TuiLayoutScreen(size).draw(frame()).toString()
        noPager()
        assertTrue("••••••••" in screen() && "private-tail" !in screen())
        click("url.reveal")
        assertTrue("private-tail" in screen() && "head.invalid" !in screen())
        click("url.first")
        assertEquals("url", app.pane.focus)
        assertTrue("head.invalid" in screen())
        assertFalse(frame().targets.any { it.id == "url.previous" || it.id == "url.first" })
        click("url.last")
        assertEquals("url", app.pane.focus)
        assertTrue("private-tail" in screen())
        assertFalse(frame().targets.any { it.id == "url.next" || it.id == "url.last" })
        click("url.reveal")
        noPager()
        assertTrue("••••••••" in screen() && "private-tail" !in screen() && "head.invalid" !in screen())
        assertFalse(app.pane.dirty())
        assertNull(app.pending)
        val cancel = TuiBuilder(app, app.pane).compose().footer.single { it.label == app.strings.get(UiText.CANCEL) }
        click(assertNotNull(cancel.id))
        assertEquals("subscription", app.pane.name)
        assertEquals(guard, app.guard)
    }

    @Test fun narrowRtlClicksPageAcrossEveryGraphemeInBothDirectionsWithoutEditing() = withTerminal {
        val url = "https://test.invalid/" + "a".repeat(77) + "👩🏽‍💻🇩🇪e\u0301東京কিｶﾞ".repeat(24)
        openUrl(url, AppLanguage.ARABIC)
        size = TuiSize(44, 9)
        touch("url.reveal")
        touch("url.first")
        val boundaries = Regex("\\X").findAll(url).map { it.range.last + 1 }.toSet() + 0
        // Inspect the complete rendered field label, independent of wrapping and clipping to terminal rows.
        fun field(): String {
            assertEquals("url", app.pane.focus)
            assertFalse(app.pane.dirty())
            assertNull(app.pending)
            val row = TuiBuilder(app, app.pane).compose().rows.flatten().single { it.id == "url" }
            return row.label.removePrefix(app.strings.get(UiText.SUBSCRIPTION_URL) + "  ")
        }
        var offset = 0
        while (offset < url.length) {
            val part = field().substringAfter('│').removeSuffix("…")
            assertTrue(part.isNotEmpty() && url.startsWith(part, offset))
            offset += part.length
            assertTrue(offset in boundaries)
            touch("url.next")
        }
        while (offset > 0) {
            val part = field().substringBefore('│').removePrefix("…")
            offset -= part.length
            assertTrue(part.isNotEmpty() && offset in boundaries && url.startsWith(part, offset))
            touch("url.previous")
        }
        assertEquals(0, offset)
        touch("url.reveal")
        assertEquals("••••••••", TuiBuilder(app, app.pane).compose().rows.flatten()
            .single { it.id == "url" }.label.substringAfter("  "))
    }

    @Test fun existingManualConfigurationCanBeReadFromTheBeginningWithoutAnEdit() = withTerminal {
        service.replaceStateForVisualCapture(visualState("profile-current-locations"), visualLocations())
        observe()
        click("tab.2")
        click(frame().targets.first { it.id.startsWith("location.1.") }.id)
        click("edit")
        val response = settle(ControlOperationId.LOCATIONS_SHOW)
        val content = (response.data.getValue("configuration") as ControlValue.Text).value.replace('\n', '↵')
        assertTrue(content.length > 100)
        click("content.reveal")
        click("content.first")
        assertEquals("content", app.pane.focus)
        val label = TuiBuilder(app, app.pane).compose().rows.flatten().single { it.id == "content" }.label
        assertTrue(label.substringAfter('│').startsWith(content.take(100)))
        click("content.reveal")
        assertFalse(app.pane.dirty())
        assertNull(app.pending)
        click("back")
        assertEquals("location", app.pane.name)
    }

    @Test fun shortRevealedInputKeepsOnlyItsExistingControls() = withTerminal {
        openUrl("https://short.invalid/subscription")
        click("url.reveal")
        noPager()
        assertTrue(frame().targets.any { it.id == "url.clear" })
    }
}
