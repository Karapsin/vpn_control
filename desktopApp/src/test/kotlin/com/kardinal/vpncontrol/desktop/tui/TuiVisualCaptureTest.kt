package com.kardinal.vpncontrol.desktop.tui

import com.kardinal.vpncontrol.desktop.*
import com.kardinal.vpncontrol.model.*
import java.awt.Color
import java.awt.Font
import java.awt.RenderingHints
import java.awt.image.BufferedImage
import java.nio.file.Files
import java.nio.file.Path
import java.util.Locale
import java.util.TimeZone
import javax.imageio.ImageIO
import kotlin.math.pow
import kotlin.test.Test
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.*

/** Capture the bytes emitted by the real controller-facing pages in a fixed-cell truecolor terminal.
 * Native xterm input, resize, cleanup and package behavior are exercised separately. */
class TuiVisualCaptureTest {
    @Test fun rightToLeftTextIsPaintedAtItsCursorPositionEvenWhenPaddingHasTheSameStyle() {
        val size = TuiSize(48, 9)
        val page = TuiPage("VPN", listOf(listOf(TuiItem("تحقق من الاتصال", tone = TuiTone.MUTED))), rtl = true)
        val frame = TuiLayout.render(page, size, null, 0, false)
        val screen = TuiLayoutScreen(size).draw(frame)
        val line = screen.toString().lines().indexOfFirst { "تحقق" in it }
        val start = (2 until size.columns - 2).first { screen.text(TuiTarget("", it, line, 1)).isNotBlank() }
        check(start > size.columns / 2)
        val rendered = image(screen, size)
        // Border pixels are outside this range. On the dark background only the label is light.
        val ink = (2 * W until (size.columns - 2) * W).filter { x ->
            (line * H until (line + 1) * H).any { y -> Color(rendered.getRGB(x, y)).red > 80 }
        }
        check(ink.isNotEmpty() && ink.first() >= start * W - 1) {
            "Expected RTL ink at column $start, found pixels at ${ink.firstOrNull()}"
        }
    }

    @Test fun installingSceneBindsAValidWindowsResourceOwner() {
        val directory = Files.createTempDirectory("vpn-terminal-windows-owner")
        try {
            val service = DesktopAppServiceFactory.createForTesting(
                DesktopStateStore(directory), DesktopWorkspace(PersistedState(), emptyList()),
                controlPlatform = ControlPlatform.WINDOWS,
            )
            val frame = runBlocking { TuiVisualFixture("updates-installing").render(service) }
            check(frame.targets.any { it.id == "status" })
        } finally {
            directory.toFile().deleteRecursively()
        }
    }

    @Test fun installingSceneInspectsStatusBeforePaintingWithoutEnablingUpdateActions() {
        val directory = Files.createTempDirectory("vpn-terminal-update-scene")
        try {
            val service = DesktopAppServiceFactory.createForTesting(DesktopStateStore(directory),
                DesktopWorkspace(PersistedState(), emptyList()))
            val fixture = TuiVisualFixture("updates-installing")
            val frame = runBlocking { fixture.render(service) }
            val screen = TuiLayoutScreen(fixture.size).draw(frame)
            val ids = geometry(screen, frame, fixture).getValue("elements").jsonArray.map {
                it.jsonObject.getValue("id").jsonPrimitive.content
            }.toSet()
            check(ids.containsAll(setOf("update-state", "disabled.check", "disabled.cancel", "status", "back")))
            check(frame.targets.none { it.id in setOf("install", "check", "cancel", "dismiss") })
        } finally {
            directory.toFile().deleteRecursively()
        }
    }

    @Test fun captureRequestedScenes() {
        if (System.getenv("VPN_CONTROL_VISUAL_PLATFORM") != "linux") return
        val output = Path.of(System.getenv("VPN_CONTROL_VISUAL_OUTPUT") ?: return)
        val manifest = Path.of(requireNotNull(System.getenv("VPN_CONTROL_VISUAL_MANIFEST")))
        val requested = System.getenv("VPN_CONTROL_VISUAL_SCENES").orEmpty().split(',')
            .map(String::trim).filter(String::isNotEmpty)
        val scenes = Json.parseToJsonElement(Files.readString(manifest)).jsonObject.getValue("scenes").jsonArray
        val locale = Locale.getDefault()
        val zone = TimeZone.getDefault()
        try {
            Locale.setDefault(Locale.US)
            TimeZone.setDefault(TimeZone.getTimeZone("UTC"))
            for (scene in scenes) {
                val id = scene.jsonObject.getValue("id").jsonPrimitive.content
                if (!id.startsWith("terminal-") || requested.isNotEmpty() && id !in requested) continue
                val state = Files.createDirectories(output.resolve("state/$id"))
                val service = DesktopAppServiceFactory.createForTesting(DesktopStateStore(state),
                    DesktopWorkspace(PersistedState(), emptyList()))
                val fixture = TuiVisualFixture(id.removePrefix("terminal-"))
                val frame = runBlocking { fixture.render(service) }
                val screen = TuiLayoutScreen(fixture.size).draw(frame)
                ImageIO.write(image(screen, fixture.size), "png", output.resolve("$id.png").toFile())
                Files.writeString(output.resolve("$id.geometry.json"), geometry(screen, frame, fixture).toString())
            }
        } finally {
            TimeZone.setDefault(zone)
            Locale.setDefault(locale)
        }
    }

    private fun geometry(screen: TuiLayoutScreen, frame: TuiFrame, fixture: TuiVisualFixture) = buildJsonObject {
        val size = fixture.size
        put("viewport", JsonArray(listOf(JsonPrimitive(size.columns * W), JsonPrimitive(size.rows * H))))
        put("density", 1)
        val fragments = mutableMapOf<String, Int>()
        put("elements", buildJsonArray {
            fun element(target: TuiTarget, interactive: Boolean) {
                val (id, x, y, width) = target
                val n = fragments.merge(id, 1, Int::plus)
                val style = Style(screen.style(target))
                add(buildJsonObject {
                    put("id", if (n == 1) id else "$id.$n")
                    put("label", screen.text(target))
                    put("bounds", JsonArray(listOf(x * W, y * H, (x + width) * W, (y + 1) * H).map(::JsonPrimitive)))
                    put("visible", true)
                    put("interactive", interactive)
                    // A terminal pointer addresses one character cell. Verify each actual fragment.
                    check(width > 0 && x >= 0 && x + width <= size.columns && y in 0 until size.rows)
                    if (interactive) put("allow_small", true)
                    put("text", true)
                    put("contrast_ratio", style.contrast)
                })
            }
            val targets = frame.targets.associateBy { it.copy(id = "") }.toMutableMap()
            check(targets.size == frame.targets.size)
            // Include passive text, disabled controls and notices in the same contrast
            // measurement. Exclude only the decorative border and empty cells.
            for (y in 0 until size.rows) {
                for (span in screen.runs(y)) {
                    val target = targets.remove(span)
                    if (target != null) {
                        element(target.copy(id = stableTerminalId(target.id)), true)
                        continue
                    }
                    val text = screen.text(span)
                    if (text.all { it in " ─│╭╮╰╯├┤" }) continue
                    element(span.copy(id = fixture.passiveId(text, span.x, span.y)), false)
                }
            }
            check(targets.isEmpty()) { "A hit target does not coincide with its painted cells" }
        })
    }

    private class Style(ansi: String) {
        private val codes = ansi.split(';').map(String::toInt)
        private fun color(channel: Int): Color {
            val index = codes.indexOf(channel)
            check(index > 0 && codes[index + 1] == 2)
            return Color(codes[index + 2], codes[index + 3], codes[index + 4])
        }
        val fg = color(38)
        val bg = Color(codes[codes.size - 3], codes[codes.size - 2], codes.last())
        val bold = 1 in codes.takeWhile { it != 38 }
        val underline = 4 in codes.takeWhile { it != 38 }
        val contrast: Double get() {
            fun luminance(c: Color): Double {
                fun value(v: Int) = (v / 255.0).let { if (it <= 0.04045) it / 12.92 else ((it + .055) / 1.055).pow(2.4) }
                return .2126 * value(c.red) + .7152 * value(c.green) + .0722 * value(c.blue) + .05
            }
            val (a, b) = luminance(fg) to luminance(bg)
            return maxOf(a, b) / minOf(a, b)
        }
    }

    private fun image(screen: TuiLayoutScreen, size: TuiSize): BufferedImage {
        val image = BufferedImage(size.columns * W, size.rows * H, BufferedImage.TYPE_INT_ARGB)
        val g = image.createGraphics()
        val font = Font(Font.MONOSPACED, Font.PLAIN, 16)
        val bold = font.deriveFont(Font.BOLD)
        try {
            g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON)
            for (y in 0 until size.rows) {
                for (span in screen.runs(y)) {
                    val style = Style(screen.style(span))
                    val x = span.x * W
                    g.color = style.bg
                    g.fillRect(x, y * H, span.width * W, H)
                    g.font = if (style.bold) bold else font
                    g.color = style.fg
                    g.drawString(screen.text(span), x, y * H + 15)
                    if (style.underline) g.drawLine(x, y * H + 17, x + span.width * W - 1, y * H + 17)
                }
            }
        } finally {
            g.dispose()
        }
        return image
    }

    private companion object {
        const val W = 10
        const val H = 20
    }
}
