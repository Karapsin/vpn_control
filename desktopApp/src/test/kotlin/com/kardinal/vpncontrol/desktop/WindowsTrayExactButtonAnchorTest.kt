package com.kardinal.vpncontrol.desktop

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertContains
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/**
 * e380 / run46340950088 disconnected geometry is copied exactly from retained refusal details.
 * Runtime IDs, Image name/path placement and helper phase/exit fields below are explicitly synthetic
 * positive policy preconditions: the refusal artifact did not retain their complete raw receipts.
 * This is an actual policy API regression, never a fabricated positive native/helper receipt.
 */
class WindowsTrayExactButtonAnchorTest {
    private val shell = RegionRect(1046, 752, 1078, 800)
    private val imageRect = RegionRect(1054, 768, 1070, 784)
    private val owner = TrayAccessibilityProcess(2444, 134404804750198453L,
        "C:\\hostedtoolcache\\windows\\Java_Temurin-Hotspot_jdk\\17.0.21-100000002\\x64\\bin\\java.exe")
    private val explorer = TrayAccessibilityProcess(4844, 134404791727677652L, "C:\\Windows\\explorer.exe")
    private val taskbar = NativeWindow(0x3007A, explorer.processId, WindowsRegionScenes.TASKBAR_CLASS,
        "", true, false, false, RegionRect(0, 752, 1280, 800))
    private val binding = NotifyIconCaptureBinding(owner, 0x2016A, 1, "VPN Control", shell, taskbar, explorer.executablePath)
    // Opaque IDs and virtual/native UIA path placements were not retained; synthetic fixture only.
    private val image = TrayUiaElement(listOf(777, 1), "", UIA_IMAGE_CONTROL_TYPE, true, false, imageRect, 4844, 0)
    private val button = TrayUiaElement(listOf(777, 2), "VPN Control", UIA_BUTTON_CONTROL_TYPE, true, false, shell, 4844, 0)
    private val nativeParent = TrayUiaElement(listOf(777, 3), "fixture native parent", 50033,
        true, false, taskbar.bounds, 4844, 0x1019C)
    private val nativePath = listOf(
        TrayAccessibilityWindow(0x1019C, 0x1019A, "Windows.UI.Input.InputSite.WindowClass", explorer),
        TrayAccessibilityWindow(0x1019A, 0x3007A, "Windows.UI.Composition.DesktopWindowContentBridge", explorer),
        TrayAccessibilityWindow(0x3007A, 0, WindowsRegionScenes.TASKBAR_CLASS, explorer),
    )
    private val syntheticPhases = listOf(TrayHelperPhase.JVM_ENTRY, TrayHelperPhase.UIA_POINT,
        TrayHelperPhase.NATIVE_ANCESTRY, TrayHelperPhase.COM_RELEASE, TrayHelperPhase.COM_UNINITIALIZE, TrayHelperPhase.DONE)

    private fun facts(point: TrayUiaElement = image, anchor: TrayUiaElement = button,
        physical: RegionRect = point.bounds): TrayAccessibilityFacts =
        TrayAccessibilityFacts(anchor.name, 0, 0, physical, 0x1019C, 0x3007A, 4844,
            nativePath, owner,
            TrayAccessibilityProcess(9001, 134404804750198454L, owner.executablePath), // synthetic helper identity
            owner, 0, 10, 20, emptyList(), helperExited = true, helperOutputDrained = true,
            helperTimeoutMillis = 5000, uia = TrayUiaPointEvidence(listOf(point, anchor, nativeParent), 2),
            helperPhases = syntheticPhases)

    @Test
    fun theActualImageInsideExactOwnedButtonShapeUsesTheButtonWithoutChangingThePoint() {
        // This exact call and raw point-bounds input reach e380's real overrestrictive predicate.
        val observed = facts()
        val result = VerifiedNotifyIconVisibility.verify(binding, observed)
        val proof = assertNotNull(result.proof, result.diagnostics)
        assertEquals(shell, proof.facts.physicalBounds)
        assertEquals(imageRect, observed.physicalBounds) // input is not rewritten
        assertEquals(imageRect, proof.facts.uia!!.point.bounds)
        assertEquals(shell, proof.facts.uia!!.button!!.bounds)
        val json = proof.json()
        assertEquals(shell.json(), json["rect"])
        assertEquals(shell.json(), json["uia_capture_anchor"]!!.jsonObject["rect"])
        assertEquals("50000", json["uia_capture_anchor"]!!.jsonObject["control_type"]!!.jsonPrimitive.content)
        assertEquals(imageRect.json(), json["uia_point_path"]!!.jsonArray[0].jsonObject["rect"])
        val promotion = NotifyIconPromotion(emptyList(), shell, proof) {}.use { it.json() }
        assertEquals("native-visible-uia", promotion["method"]!!.jsonPrimitive.content)
        assertEquals("uia-visible-owned-notification-icon", promotion["visible_icon"]!!.jsonObject["kind"]!!.jsonPrimitive.content)

        // Exercise the actual existing binary codec. Parent-only receipts are deliberately not
        // asserted after decoding; only truthful accepted anchor and untouched UIA data roundtrip.
        val encode = WindowsTrayAccessibility::class.java.getDeclaredMethod("encode", TrayAccessibilityReadResult::class.java)
            .apply { isAccessible = true }
        val decode = WindowsTrayAccessibility::class.java.getDeclaredMethod("decode", ByteArray::class.java)
            .apply { isAccessible = true }
        val bytes = encode.invoke(WindowsTrayAccessibility, TrayAccessibilityReadResult.Observed(proof.facts)) as ByteArray
        val decoded = decode.invoke(WindowsTrayAccessibility, bytes) as TrayAccessibilityReadResult.Observed
        assertEquals(shell, decoded.facts.physicalBounds)
        assertEquals(imageRect, decoded.facts.uia!!.point.bounds)
        assertEquals(shell, decoded.facts.uia!!.button!!.bounds)
        assertEquals(observed.uia, decoded.facts.uia)
    }

    @Test fun alreadyAnchoredHelperFactsRemainTruthfulAndAccepted() {
        val result = VerifiedNotifyIconVisibility.verify(binding, facts(physical = shell))
        val proof = assertNotNull(result.proof, result.diagnostics)
        assertEquals(shell, proof.facts.physicalBounds)
        assertEquals(imageRect, proof.facts.uia!!.point.bounds)
    }

    @Test fun aLargerContainingButtonCannotAnchorASmallerPointImage() {
        assertNull(VerifiedNotifyIconVisibility.verify(binding,
            facts(anchor = button.copy(bounds = RegionRect(1040, 748, 1080, 800)))).proof)
    }

    @Test fun outsideOrNonCenterHitImagesDoNotProveTheExactButton() {
        val points = listOf(
            image.copy(bounds = RegionRect(1045, 768, 1062, 784)),
            image.copy(bounds = RegionRect(1048, 756, 1058, 766)),
            image.copy(bounds = RegionRect(1062, 776, 1062, 784)),
        )
        points.forEach { assertNull(VerifiedNotifyIconVisibility.verify(binding, facts(point = it)).proof) }
    }

    @Test fun arbitraryPointControlsAndWholeTaskbarContainersRemainRefused() {
        assertNull(VerifiedNotifyIconVisibility.verify(binding, facts(point = image.copy(controlType = 50033))).proof)
        assertNull(VerifiedNotifyIconVisibility.verify(binding, facts(point = image.copy(bounds = taskbar.bounds))).proof)
    }

    @Test fun ownedNameNativeBirthReceiptAndPhysicalCrossChecksRemainMandatory() {
        val good = facts()
        val bad = listOf(
            facts(anchor = button.copy(name = "Show Hidden Icons")),
            facts(point = image.copy(enabled = false)),
            facts(point = image.copy(offscreen = true)),
            facts(anchor = button.copy(enabled = false)),
            facts(anchor = button.copy(processId = 99)),
            facts(physical = RegionRect(1047, 752, 1078, 800)),
            good.copy(nativeHwnd = 999),
            good.copy(ownerProcess = owner.copy(creationFileTime = 1)),
            good.copy(ancestry = nativePath.map { it.copy(process = explorer.copy(creationFileTime = 0)) }),
            good.copy(helperExited = false),
        )
        bad.forEach { assertNull(VerifiedNotifyIconVisibility.verify(binding, it).proof) }
    }

    @Test fun theConnectedChevronAtUid2ShellRectIsStillNotTheOwnedIcon() {
        val chevron = button.copy(name = "Show Hidden Icons")
        val raw = facts(point = chevron, anchor = chevron.copy(runtimeId = listOf(777, 4)), physical = shell)
        val result = VerifiedNotifyIconVisibility.verify(binding.copy(uid = 2, messageWindow = 0x3016C), raw)
        assertNull(result.proof)
        assertContains(result.diagnostics, "Show Hidden Icons")
    }
}
