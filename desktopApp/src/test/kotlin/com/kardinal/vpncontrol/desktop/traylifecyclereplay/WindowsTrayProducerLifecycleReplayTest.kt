package com.kardinal.vpncontrol.desktop.traylifecyclereplay

import com.kardinal.vpncontrol.desktop.WindowsTrayFixtureState
import java.awt.Rectangle
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import javax.swing.SwingUtilities
import kotlinx.serialization.json.*
import kotlin.test.*

/** The same positive lifecycle oracle is run on preserved actual before/fixed consumer bodies. */
class WindowsTrayProducerLifecycleReplayTest {
    private data class Result(val captures: List<ReplayCapture>, val installed: List<ReplayTrayIcon>, val removed: List<ReplayTrayIcon>)

    @Test fun samePositiveLifecycleOracle() {
        val before = java.lang.System.getProperty("vpn.control.trayReplay.arm") == "before"
        val result = replay(before)
        assertCorrectCurrentMenusAndBalancedCleanup(result)
        assertEquals(1, result.installed.size, "one production registration must survive both requested states")
        assertEquals(1, result.removed.size)
        assertSame(result.captures[0].registration, result.captures[1].registration,
            "both actual menu captures must use the same installed registration")
        if (!before) {
            result.captures.forEach { capture ->
                val evidence = assertNotNull(capture.fixtureEvidence)
                assertTrue(evidence.getValue("compose_applied").jsonPrimitive.boolean)
                assertEquals(capture.registration.uid, evidence.getValue("uid").jsonPrimitive.int)
                assertEquals(capture.actualMenu.labels, evidence.getValue("menu_labels").jsonArray.map { it.jsonPrimitive.content })
            }
        }
    }

    @Test fun preservedOldConsumerActuallyRendersBothStatesThenReplacesTheRegistration() {
        val result = replay(before = true)
        assertCorrectCurrentMenusAndBalancedCleanup(result)
        assertEquals(2, result.installed.size)
        assertEquals(2, result.removed.size)
        assertNotSame(result.captures[0].registration, result.captures[1].registration)
        assertSame(result.installed[0], result.removed[0])
        assertSame(result.installed[1], result.removed[1])
    }

    @Test fun currentConsumerAndProductionDeclarationsMatchMechanicallyRetainedBodies() {
        val root = sourceRoot()
        val resource = javaClass.getResourceAsStream("/windows-tray-replay-custody.json")
            ?: error("missing mandatory source custody resource")
        val metadata = Json.parseToJsonElement(resource.bufferedReader().use { it.readText() }).jsonObject
        val currentProducer = Files.readString(root.resolve("desktopApp/src/test/kotlin/com/kardinal/vpncontrol/desktop/DesktopNativeVisualCaptureTest.kt"))
        val production = Files.readString(root.resolve("desktopApp/src/main/kotlin/com/kardinal/vpncontrol/desktop/DesktopTray.kt"))
        for (entry in metadata.getValue("retained_spans").jsonArray) {
            val span = entry.jsonObject
            val origin = span.getValue("origin").jsonPrimitive.content
            val projectedName = when (origin) {
                "before" -> "BeforeProducerReplay.kt"
                "fixed" -> "FixedProducerReplay.kt"
                "production" -> "WindowsTrayReplayProduction.kt"
                else -> error("unknown replay source origin")
            }
            val projected = Files.readString(root.resolve(
                "desktopApp/src/test/kotlin/com/kardinal/vpncontrol/desktop/traylifecyclereplay/$projectedName"))
            val marker = span.getValue("marker").jsonPrimitive.content
            val noBody = span.getValue("no_body").jsonPrimitive.boolean
            val expected = span.getValue("sha256").jsonPrimitive.content
            assertEquals(expected, sha256(exactDeclaration(projected, marker, noBody)),
                "retained $origin consumer/production body changed")
            if (origin != "before") {
                val current = if (origin == "production") production else currentProducer
                assertEquals(expected, sha256(exactDeclaration(current, marker, noBody)),
                    "current $origin source changed; regenerate and review the mechanical replay")
            }
        }
        val batch = root.resolve("desktopApp/src/test/kotlin/com/kardinal/vpncontrol/desktop/WindowsTrayFixtureBatch.kt")
        assertEquals(metadata.getValue("batch_sha256").jsonPrimitive.content, sha256(Files.readString(batch)))
    }

    private fun replay(before: Boolean): Result {
        TrayReplayOs.reset()
        val property = "vpn.control.trayPopupAutoHideMillis"
        val backendProperty = "vpn.control.linux.trayBackend"
        val priorPopup = java.lang.System.getProperty(property)
        val priorBackend = java.lang.System.getProperty(backendProperty)
        val priorDorkbox = ReplayDorkboxSystemTray.FORCE_TRAY_TYPE
        val output = Files.createTempDirectory("tray-consumer-replay-")
        try {
            val scenes = listOf("windows-tray-disconnected", "windows-tray-connected")
            if (before) BeforeProducerReplay().run(scenes, output, Rectangle(0, 0, 1280, 800))
            else FixedProducerReplay().run(scenes, output, Rectangle(0, 0, 1280, 800))
            assertTrue(TrayReplayOs.icons().isEmpty(), "the real composition must dispose its registration")
            assertTrue(ReplayWindow.getWindows().none { it.isDisplayable }, "window/popup peer remains live")
            assertEquals(priorPopup, java.lang.System.getProperty(property))
            assertEquals(priorBackend, java.lang.System.getProperty(backendProperty))
            assertEquals(priorDorkbox, ReplayDorkboxSystemTray.FORCE_TRAY_TYPE)
            return Result(TrayReplayOs.captures.toList(), TrayReplayOs.installed.toList(), TrayReplayOs.removed.toList())
        } finally {
            SwingUtilities.invokeAndWait { ReplayWindow.getWindows().filter { it.isDisplayable }.forEach { it.dispose() } }
            output.toFile().deleteRecursively()
        }
    }

    private fun assertCorrectCurrentMenusAndBalancedCleanup(result: Result) {
        assertEquals(listOf("windows-tray-disconnected", "windows-tray-connected"), result.captures.map { it.scene })
        assertEquals(listOf("Connect", "Disconnect"), result.captures.map { it.actualMenu.labels[2] })
        assertEquals(listOf(true, false), result.captures.map { it.actualMenu.findBestEnabled })
        result.captures.forEach { capture ->
            val expected = assertNotNull(WindowsTrayFixtureState.forScene(capture.scene))
            assertEquals(expected.expectedLabels, capture.actualMenu.labels)
            assertEquals("VPN Control", capture.registration.toolTip)
            assertTrue(result.installed.any { it === capture.registration })
            assertTrue(result.removed.any { it === capture.registration })
        }
        assertEquals(result.installed.size, result.removed.size)
    }

    private fun sourceRoot(): Path {
        java.lang.System.getProperty("vpn.control.trayReplay.sourceRoot")?.let { return Path.of(it) }
        var candidate: Path? = Path.of(java.lang.System.getProperty("user.dir")).toAbsolutePath()
        while (candidate != null) {
            if (Files.isRegularFile(candidate.resolve("desktopApp/src/test/kotlin/com/kardinal/vpncontrol/desktop/DesktopNativeVisualCaptureTest.kt"))) return candidate
            candidate = candidate.parent
        }
        error("checkout sources unavailable; source custody must not be skipped")
    }
    private fun sha256(value: String): String = MessageDigest.getInstance("SHA-256")
        .digest(value.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }

    /** Fail-closed lexical brace/parenthesis custody; strings/comments cannot terminate a body. */
    private fun exactDeclaration(source: String, marker: String, noBody: Boolean): String {
        val start = source.indexOf(marker)
        check(start >= 0 && source.indexOf(marker, start + marker.length) < 0) { "ambiguous declaration $marker" }
        var i = start
        var parentheses = 0
        var body = 0
        var started = false
        while (i < source.length) {
            when {
                source.startsWith("//", i) -> { val end = source.indexOf('\n', i); i = if (end < 0) source.length else end + 1; continue }
                source.startsWith("/*", i) -> {
                    var depth = 1; i += 2
                    while (depth > 0 && i < source.length) {
                        if (source.startsWith("/*", i)) { depth++; i += 2 }
                        else if (source.startsWith("*/", i)) { depth--; i += 2 }
                        else i++
                    }
                    check(depth == 0); continue
                }
                source.startsWith("\"\"\"", i) -> { val end = source.indexOf("\"\"\"", i + 3); check(end >= 0); i = end + 3; continue }
                source[i] == '"' || source[i] == '\'' -> {
                    val quote = source[i++]
                    while (i < source.length) {
                        if (source[i] == '\\') i += 2
                        else if (source[i++] == quote) break
                    }
                    continue
                }
            }
            when (source[i]) {
                '(' -> if (!started) parentheses++
                ')' -> if (!started) { parentheses--; if (noBody && parentheses == 0) return source.substring(start, i + 1) }
                '{' -> if (started) body++ else if (parentheses == 0) { started = true; body = 1 }
                '}' -> if (started && --body == 0) return source.substring(start, i + 1)
            }
            i++
        }
        error("incomplete declaration $marker")
    }
}
