package com.kardinal.vpncontrol.desktop.tui

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class TuiLayoutTest {
    @Test fun editorTallerThanViewportRevealsTheActualCaretAcrossWrappingAndSanitization() {
        val size = TuiSize(18, 6)
        val before = "Name │ " + "\u202e東京 e\u0301 ".repeat(25)
        val field = TuiItem(before + "│X" + " body".repeat(30), "field", caret = before.length)
        val page = TuiPage("Edit", listOf(listOf(field)), footer = listOf(TuiItem("Save", "save")))
        for (offset in listOf(0, Int.MAX_VALUE)) {
            val frame = TuiLayout.render(page, size, "field", offset, true)
            val display = TuiLayoutScreen(size).draw(frame)
            assertTrue(frame.targets.any { it.id == "field" && "│X" in display.text(it).drop(1) })
            assertTrue(frame.targets.any { it.id == "save" })
            assertTrue(frame.offset in 1 until frame.maxOffset)
        }
        assertEquals(0, TuiLayout.render(page, size, "field", 0, false).offset)
    }

    @Test fun reviewedScreensMatchRenderedBytesAndUseOnlySyntheticData() {
        for ((name, scene) in TuiLayoutScenes.all) {
            val expected = requireNotNull(javaClass.getResource("/tui/$name.txt")).readText().replace("\r\n", "\n")
            assertEquals(expected, scene.draw().toString() + "\n", name)
        }
    }

    @Test fun focusAndSurfaceColorsUseTheFixedThemeAndNeverEnableDisabledControls() {
        val scene = TuiLayoutScenes.home
        val frame = TuiLayout.render(scene.page, scene.size, scene.focus, Int.MAX_VALUE, true)
        val screen = TuiLayoutScreen(scene.size).draw(frame)
        val restart = frame.targets.single { it.id == "restart" }
        assertEquals("[ Restart ]", screen.text(restart))
        assertEquals("0;1;4;38;2;8;17;31;48;2;158;214;255", screen.style(restart))
        assertTrue("38;2;255;107;107" in frame.ansi) // destructive action
        assertTrue("48;2;43;128;88" in frame.ansi) // active connection
        assertTrue("[ Find Best ]" in screen.toString())
        assertFalse(frame.targets.any { it.id == "best" })
        assertEquals(0, frame.maxOffset)
        assertEquals(0, frame.offset)
        assertFalse(frame.targets.any { it.id.startsWith("scroll.") })
        val modal = TuiLayout.render(scene.page.copy(modal = true), scene.size, null, 0, false)
        assertTrue("48;2;20;31;45" in modal.ansi)
        assertFalse("48;2;8;17;31" in modal.ansi)
    }

    @Test fun rtlMirrorsPhysicalControlsAndPreservesMixedContentAndDoubleWidthCharacters() {
        val scene = TuiLayoutScenes.arabic
        val ltr = TuiLayout.render(scene.page.copy(rtl = false), scene.size, null, 0, false)
        val rtl = TuiLayout.render(scene.page, scene.size, null, 0, false)
        val display = TuiLayoutScreen(scene.size).draw(rtl)
        for (target in rtl.targets) {
            val before = ltr.targets.single { it.id == target.id }
            assertEquals(before.copy(x = scene.size.columns - before.x - before.width), target)
        }
        val tokyo = rtl.targets.single { it.id == "tokyo" }
        assertEquals("[ طوكيو · 東京 ]", display.text(tokyo))
        assertEquals(16, tokyo.width)
        val adjacent = rtl.targets.single { it.id == "test" }
        assertEquals(tokyo.x - 1, adjacent.x + adjacent.width)
    }

    @Test fun clickingScrollButtonsCanExposeEveryActionEvenWhenChromeItselfMustScroll() {
        val page = TuiLayoutScenes.home.page.copy(
            rows = listOf(
                listOf(TuiItem("東京", "tokyo"), TuiItem("e\u0301", "acute"), TuiItem("👩🏽‍💻", "developer")),
                listOf(TuiItem("LanggestreckteSchaltfläche", "german")),
                listOf(TuiItem("Disabled", "disabled", enabled = false), TuiItem("", "blank")),
            ),
            notice = TuiItem("تنبيه", "notice"),
        )
        val expected = (page.header + page.tabs + page.rows.flatten() + page.footer + requireNotNull(page.notice))
            .filter { it.enabled }.mapNotNull { it.id }.toSet()
        val sizes = listOf(
            TuiSize(1, 3), TuiSize(2, 2), TuiSize(3, 1), TuiSize(7, 2), TuiSize(10, 4),
            TuiSize(12, 4), TuiSize(18, 7), TuiSize(22, 8), TuiSize(31, 9), TuiSize(40, 10),
            TuiSize(60, 12), TuiSize(80, 24), TuiSize(132, 32),
        )
        for (rtl in listOf(false, true)) for (size in sizes) {
            val actual = mutableSetOf<String>()
            val display = TuiLayoutScreen(size)
            var offset = 0
            do {
                val frame = TuiLayout.render(page.copy(rtl = rtl), size, null, offset, false)
                assertTrue(frame.viewportHeight in 1..size.rows)
                assertEquals(offset, frame.offset)
                assertEquals(offset > 0, frame.targets.any { it.id == "scroll.up" })
                assertEquals(offset < frame.maxOffset, frame.targets.any { it.id == "scroll.down" })
                display.draw(frame)
                val occupied = mutableSetOf<Pair<Int, Int>>()
                for (target in frame.targets) {
                    assertTrue(target.width > 0 && target.y in 0 until size.rows)
                    assertTrue(target.x >= 0 && target.x + target.width <= size.columns)
                    for (x in target.x until target.x + target.width) assertTrue(occupied.add(x to target.y))
                    assertTrue(display.text(target).isNotBlank(), "$size $target")
                    if (!target.id.startsWith("scroll.")) actual.add(target.id)
                }
                if (offset == frame.maxOffset) break
                offset = minOf(offset + frame.viewportHeight, frame.maxOffset)
            } while (true)
            assertEquals(expected, actual, "$size rtl=$rtl")
        }
    }

    @Test fun focusRevealAndExplicitScrollingAreIndependentAndResizeRemapsEachFragment() {
        val page = TuiPage(
            title = "Locations",
            rows = List(60) { index -> listOf(TuiItem("Location $index", "row.$index")) },
            footer = listOf(TuiItem("Back", "back")),
        )
        val narrow = TuiSize(12, 7)
        val bottom = TuiLayout.render(page, narrow, "row.59", Int.MIN_VALUE, true)
        assertEquals(bottom.maxOffset, bottom.offset)
        assertEquals(2, bottom.targets.count { it.id == "row.59" })
        assertFalse(bottom.targets.any { it.id == "row.0" })
        val scrolled = TuiLayout.render(page, narrow, "row.59", 0, false)
        assertEquals(0, scrolled.offset)
        assertFalse(scrolled.targets.any { it.id == "row.59" })
        val pinned = TuiLayout.render(page, narrow, "back", Int.MAX_VALUE, true)
        assertEquals(bottom.offset, pinned.offset)
        val wider = TuiLayout.render(page, TuiSize(80, 24), "row.30", bottom.offset, true)
        assertEquals(1, wider.targets.count { it.id == "row.30" })
        assertTrue(wider.offset < bottom.offset)
        assertTrue(wider.targets.none { it.id == "row.59" })
        assertEquals(wider, TuiLayout.render(page, TuiSize(80, 24), "row.30", wider.offset, true))
    }

    @Test fun everyExternalTextSurfaceIsSanitizedAndASecondFrameClearsTheOldDialog() {
        val size = TuiSize(72, 14)
        val unsafe = "before\u001b[2J\u001b]0;title\u0007\u009b31m\r\n\u202Eafter"
        val item = TuiItem(unsafe, "choice")
        val page = TuiPage(unsafe, listOf(listOf(item)), listOf(item), listOf(item), listOf(item), notice = item)
        val frame = TuiLayout.render(page, size, null, 0, false)
        val display = TuiLayoutScreen(size).draw(frame)
        assertFalse(frame.ansi.contains('\u202e'))
        assertFalse(frame.ansi.contains('\u009b'))
        assertEquals(6, Regex("before").findAll(display.toString()).count())
        val next = TuiLayout.render(TuiPage("Modal", emptyList(), modal = true), size, "choice", 0, true)
        assertTrue(next.targets.isEmpty())
        assertFalse("before" in display.draw(next).toString())
    }

    @Test fun wrappedActionsHaveOneContinuousOutlineAndConsistentClickableWidth() {
        val scene = TuiLayoutScenes.narrow
        val frame = TuiLayout.render(scene.page, scene.size, scene.focus, 0, true)
        val screen = TuiLayoutScreen(scene.size).draw(frame)
        for (id in listOf("subscriptions", "validation")) {
            val parts = frame.targets.filter { it.id == id }
            assertTrue(parts.size >= 2)
            assertEquals(listOf(2), parts.map { it.x }.distinct())
            assertEquals(listOf(scene.size.columns - 4), parts.map { it.width }.distinct())
            assertEquals((parts.first().y..parts.last().y).toList(), parts.map { it.y })
            val edges = parts.map { screen.text(it).let { text -> "${text.first()}${text.last()}" } }
            assertEquals("╭╮", edges.first())
            assertEquals("╰╯", edges.last())
            assertTrue(edges.drop(1).dropLast(1).all { it == "││" })
            assertTrue(parts.all { screen.style(it).contains(";4;") == (id == scene.focus) })
        }
    }
}
