package com.kardinal.vpncontrol.desktop.tui

import com.kardinal.vpncontrol.desktop.DesktopStateStore
import com.kardinal.vpncontrol.desktop.DesktopWorkspace
import com.kardinal.vpncontrol.desktop.visualLocations
import com.kardinal.vpncontrol.desktop.visualState
import com.kardinal.vpncontrol.model.AppLanguage
import com.kardinal.vpncontrol.model.ControlOperationId
import com.kardinal.vpncontrol.model.MIN_SUBSCRIPTION_REFRESH_MINUTES
import com.kardinal.vpncontrol.model.PersistedState
import com.kardinal.vpncontrol.model.SubscriptionRefreshPolicy
import com.kardinal.vpncontrol.model.SubscriptionStatusMessages
import com.kardinal.vpncontrol.model.subscriptionRefreshIntervalMinutes
import com.kardinal.vpncontrol.model.effective
import com.kardinal.vpncontrol.shared.ui.UiText
import java.util.Locale
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class TuiLocalizationTest {
    @Test fun spacingMarksAndWideSyllablesHaveTheirActualTerminalAdvance() {
        val samples = mapOf(
            "か\u3099" to 2, "ｶﾞ" to 2, "ガ" to 2, "각" to 2, "각" to 2, "ᄃᄃ" to 4, "𠀀" to 2,
            "e\u0301" to 1, "מַ" to 1, "مَرْحَبًا" to 5, "می\u200cروم" to 5,
            "का" to 2, "কি" to 2, "மே" to 2, "កា" to 2, "ກຳ" to 2, "တော" to 3,
        )
        assertEquals(samples.map { (label, cells) -> TuiCells.Piece(label, cells) },
            samples.keys.map { TuiCells.wrap(it, 16).single() })
        for ((label, cells) in samples) {
            val lines = TuiCells.wrap("A${label}B", cells)
            assertEquals("A${label}B", lines.joinToString("") { it.text })
            for (line in lines) assertEquals(columns(line.text), line.width, label)
        }
        assertEquals(listOf(TuiCells.Piece("◌\u3099", 1)), TuiCells.wrap("\u3099", 2))
        assertEquals(listOf(TuiCells.Piece("�", 1)), TuiCells.wrap("ᄃᄃ", 2))
        assertEquals(listOf(TuiCells.Piece("↔️", 2)), TuiCells.wrap("↔️", 2))
    }

    @Test fun everyCatalogKeepsItsActionsReachableAcrossScrollingAndResize() = withTerminal {
        val locations = visualLocations().mapIndexed { i, row ->
            if (i == 0) row.copy(name = "قاهرة · 東京 か\u3099 ｶﾞ 한글 가 · Cafe\u0301 𠀀") else row
        }
        val state = visualState("profile-current-locations").let { original ->
            original.copy(selectedProfileName = locations.first().name,
                subscriptions = original.subscriptions.map {
                    it.copy(lastRefreshStatus = SubscriptionStatusMessages.locationsRefreshed(it.cachedLocations.size))
                })
        }
        for (language in AppLanguage.entries.filterNot { it == AppLanguage.SYSTEM }) {
            service.replaceStateForVisualCapture(state.copy(appLanguage = language), locations)
            val ui = TuiApp(snapshot().withTestRuntime(), directory)
            assertEquals(language, ui.strings.language)
            assertEquals(language.code in setOf("ar", "fa", "he", "ps", "ur"), ui.rtl)
            for (tab in tabKeys.indices) {
                ui.event(TuiEvent.Text((tab + 1).toString()))
                assertEquals(tab, ui.tab)
                verifyPage(ui)
            }
            ui.settings()
            verifyPage(ui)
            ui.event(TuiEvent.Key(TuiKey.ACTIONS))
            verifyPage(ui)
            ui.help()
            verifyPage(ui)
        }
    }

    @Test fun languageRowDistinguishesSystemFromTheSameExplicitLanguage() = withTerminal {
        val locale = Locale.getDefault().language
        val effective = AppLanguage.SYSTEM.effective(locale)
        val state = visualState("profile-current-locations")
        fun languageRow(language: AppLanguage): String {
            service.replaceStateForVisualCapture(state.copy(appLanguage = language), visualLocations())
            observe()
            val frame = frame()
            return TuiLayoutScreen(size).draw(frame).text(frame.targets.single { it.id == "language" })
        }
        click("settings")
        val system = languageRow(AppLanguage.SYSTEM)
        val explicit = languageRow(effective)
        assertTrue(app.strings.languageDisplayName(AppLanguage.SYSTEM, locale) in system)
        assertTrue(app.strings.languageDisplayName(effective, locale) in explicit)
        assertTrue(system != explicit)
    }

    @Test fun mouseAdjustsAndPersistsCustomRefreshMinutesIncludingTheMinimum() = withTerminal {
        fun persistedMinutes(): Int {
            val state = DesktopStateStore(directory).loadWorkspace(DesktopWorkspace(PersistedState(), emptyList())).persistedState
            assertEquals(SubscriptionRefreshPolicy.CUSTOM, state.subscriptionRefreshPolicy)
            return subscriptionRefreshIntervalMinutes(state.subscriptionRefreshCustomHours)
        }
        click("settings")
        click("refresh")
        settle(ControlOperationId.SETTINGS_SHOW)
        click("refresh.policy")
        click("choice.custom")
        click("refresh.custom-hours.less-day")
        click("save")
        settle(ControlOperationId.SETTINGS_APPLY)
        assertEquals(MIN_SUBSCRIPTION_REFRESH_MINUTES, persistedMinutes())

        click("refresh")
        settle(ControlOperationId.SETTINGS_SHOW)
        repeat(2) { click("refresh.custom-hours.more") }
        click("refresh.custom-hours.less")
        click("refresh.custom-hours.more-hour")
        click("refresh.custom-hours.more-day")
        click("save")
        settle(ControlOperationId.SETTINGS_APPLY)
        assertEquals(MIN_SUBSCRIPTION_REFRESH_MINUTES + 1 + 60 + 1440, persistedMinutes())
    }

    @Test fun refreshDescriptionTracksUnsavedFindBestChoice() = withTerminal {
        service.replaceStateForVisualCapture(visualState("settings-refresh-policy").copy(
            appLanguage = AppLanguage.ENGLISH, findBestAfterSubscriptionRefresh = true), visualLocations())
        observe()
        click("settings")
        click("refresh")
        settle(ControlOperationId.SETTINGS_SHOW)
        val findBest = app.strings.get(UiText.FIND_BEST_AFTER_REFRESH_DESCRIPTION)
        val keepCurrent = app.strings.get(UiText.KEEP_CURRENT_LOCATION_AFTER_REFRESH_DESCRIPTION)
        assertTrue(findBest in frame().ansi)
        click("refresh.find-best-after-refresh")
        assertTrue(keepCurrent in frame().ansi && findBest !in frame().ansi)
        click("refresh.find-best-after-refresh")
        assertTrue(findBest in frame().ansi && keepCurrent !in frame().ansi)
    }

    @Test fun customRefreshStillAcceptsDecimalCommasAndCursorKeys() = withTerminal {
        press("settings")
        press("refresh")
        settle(ControlOperationId.SETTINGS_SHOW)
        press("refresh.policy")
        press("choice.custom")
        click("refresh.custom-hours")
        key(TuiKey.CLEAR)
        type("15")
        key(TuiKey.LEFT)
        type(",")
        press("save")
        settle(ControlOperationId.SETTINGS_APPLY)
        assertEquals(1.5, service.state.subscriptionRefreshCustomHours)
    }

    @Test fun languagePickerExposesEveryNativeNameEvenWithAnRtlSelection() = withTerminal {
        service.replaceStateForVisualCapture(visualState("profile-current-locations").copy(appLanguage = AppLanguage.PERSIAN),
            visualLocations())
        observe()
        press("settings")
        press("language")
        settle(ControlOperationId.SETTINGS_LANGUAGES)
        val controls = verifyPage(app, TuiSize(17, 7), TuiSize(47, 10))
        val choices = controls.filter { it.startsWith("language.") }.toSet()
        assertEquals(AppLanguage.selectable.map { "language." + it.code.ifEmpty { "system" } }.toSet(), choices)
    }

    @Test fun pastedSearchAndLastCellClickFindTheSameLocationInBothDirections() = withTerminal {
        val name = "か\u3099き ｶﾞ 東京 한글 Cafe\u0301 ייִדיש"
        val locations = visualLocations().mapIndexed { i, row -> if (i == 0) row.copy(name = name) else row }
        for (language in listOf(AppLanguage.ARABIC, AppLanguage.JAPANESE, AppLanguage.GERMAN)) {
            service.replaceStateForVisualCapture(visualState("profile-current-locations").copy(appLanguage = language), locations)
            val ui = TuiApp(snapshot(), directory)
            val size = TuiSize(19, 6)
            val decoder = TuiInputDecoder()
            val wire = "3/\u001b[200~$name\u001b[201~".encodeToByteArray()
            for (byte in wire) for (event in decoder.feed(byteArrayOf(byte), nowMillis = 0)) {
                ui.render(size)
                ui.event(event)
            }
            assertEquals(name, ui.pane.search.value)
            assertEquals("filter", ui.pane.focus)
            val result = verifyPage(ui, size).single { it.startsWith("location.1.") }
            val visited = mutableSetOf<String?>()
            while (ui.pane.focus != result) {
                check(visited.add(ui.pane.focus)) { "Unreachable search result in $language" }
                ui.event(TuiEvent.Key(TuiKey.TAB))
                val frame = ui.render(size)
                assertTrue(frame.targets.any { it.id == ui.pane.focus }, "Hidden focus in $language")
            }
            val hit = ui.render(size).targets.first { it.id == result }
            ui.event(TuiEvent.Click(hit.x + hit.width - 1, hit.y))
            assertEquals("location", ui.pane.name)
            verifyPage(ui, size)
        }
    }

    private fun verifyPage(ui: TuiApp, vararg sizes: TuiSize = arrayOf(TuiSize(24, 7), TuiSize(73, 15))): Set<String> {
        val seen = mutableSetOf<String>()
        for (size in sizes) {
            seen.clear()
            val context = "${ui.strings.language} ${ui.pane.name} $size"
            ui.event(TuiEvent.Scroll(-ui.render(size).maxOffset))
            val builder = TuiBuilder(ui, ui.pane)
            val page = builder.compose()
            var offset = 0
            while (true) {
                val frame = ui.render(size)
                assertEquals(offset, frame.offset, context)
                val labels = mutableMapOf<Pair<Int, Int>, String>()
                val used = BooleanArray(size.columns * size.rows)
                for (span in painted.findAll(frame.ansi)) {
                    val (row, column, text) = span.destructured
                    val x = column.toInt() - 1
                    val y = row.toInt() - 1
                    val width = columns(text)
                    check(x >= 0 && x + width <= size.columns && y in 0 until size.rows) { "$context overflow $text" }
                    for (i in y * size.columns + x until y * size.columns + x + width) {
                        check(!used[i]) { "$context overlap $text" }
                        used[i] = true
                    }
                    labels[x to y] = text
                }
                for (target in frame.targets) {
                    val text = labels.getValue(target.x to target.y)
                    check(text.isNotBlank() && columns(text) == target.width) { "$context $target $text" }
                    if (!target.id.startsWith("scroll.") && text.any(Char::isLetterOrDigit)) seen += target.id
                }
                if (page.rtl) {
                    val ltr = TuiLayout.render(page.copy(rtl = false), size, null, frame.offset, false)
                    assertEquals(ltr.targets.map { it.copy(x = size.columns - it.x - it.width) }, frame.targets, context)
                }
                if (frame.offset == frame.maxOffset) break
                check(frame.viewportHeight > 0 && frame.targets.any { it.id == "scroll.down" })
                ui.event(TuiEvent.Scroll(frame.viewportHeight))
                offset = minOf(frame.offset + frame.viewportHeight, frame.maxOffset)
            }
            assertEquals(builder.actions.keys, seen, context)
        }
        return seen
    }

    // Read the actual CUP + style + text runs. Measure the fixture scripts independently
    // using Linux UTF-8 character widths, including spacing vowel signs and halfwidth kana.
    private val painted = Regex("""\x1b\[(\d+);(\d+)H\x1b\[[0-9;]+m([^\x1b]+)""")
    private fun columns(text: String): Int = text.codePoints().map { cp ->
        when {
            cp in 0x1160..0x11ff || cp in 0x200c..0x200d -> 0
            Character.getType(cp) == Character.NON_SPACING_MARK.toInt() -> 0
            cp in 0x1100..0x115f || cp in 0x3000..0x30ff || cp in 0x4e00..0x9fff ||
                cp in 0xac00..0xd7a3 || cp in 0xff01..0xff60 || cp in 0x20000..0x2a6df -> 2
            else -> {
                check(!Character.isISOControl(cp) && Character.getType(cp) != Character.FORMAT.toInt())
                1
            }
        }
    }.sum()
}
