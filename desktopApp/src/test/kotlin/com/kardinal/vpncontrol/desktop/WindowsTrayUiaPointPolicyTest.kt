package com.kardinal.vpncontrol.desktop

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertFalse

class WindowsTrayUiaPointPolicyTest {
    private val owner = TrayAccessibilityProcess(31, 1001, "C:\\fixture\\java.exe")
    private val explorer = TrayAccessibilityProcess(41, 2001, "C:\\Windows\\explorer.exe")
    private val taskbar = NativeWindow(700, 41, WindowsRegionScenes.TASKBAR_CLASS, "", true, false, false,
        RegionRect(0, 752, 1280, 800))
    private val rect = RegionRect(1048, 764, 1064, 780)
    private val binding = NotifyIconCaptureBinding(owner, 101, 2, "fixture exact tooltip", rect, taskbar, explorer.executablePath)
    private val nativePath = listOf(
        TrayAccessibilityWindow(701, 700, "DesktopWindowXamlSource", explorer),
        TrayAccessibilityWindow(700, 0, WindowsRegionScenes.TASKBAR_CLASS, explorer),
    )
    private val phases = listOf(TrayHelperPhase.JVM_ENTRY, TrayHelperPhase.UIA_POINT,
        TrayHelperPhase.NATIVE_ANCESTRY, TrayHelperPhase.COM_RELEASE, TrayHelperPhase.COM_UNINITIALIZE, TrayHelperPhase.DONE)
    private val button = TrayUiaElement(listOf(42, 1), binding.tooltip, UIA_BUTTON_CONTROL_TYPE, true, false, rect, 41, 0)
    private val nativeParent = TrayUiaElement(listOf(42, 3), "DesktopWindowXamlSource", 50033, true, false, taskbar.bounds, 41, 701)

    private fun facts(path: List<TrayUiaElement>, join: Int = path.lastIndex): TrayAccessibilityFacts {
        val evidence = TrayUiaPointEvidence(path, join)
        return TrayAccessibilityFacts(
            evidence.button?.name ?: evidence.point.name, 0, 0, evidence.point.bounds, 701, 700, 41,
            nativePath, owner, TrayAccessibilityProcess(32, 1002, owner.executablePath), owner,
            0, 10, 20, emptyList(), helperExited = true, helperOutputDrained = true,
            helperTimeoutMillis = 5000, uia = evidence, helperPhases = phases,
        )
    }

    @Test fun exactPointButtonRequiresBothNativeAndUiaIdentity() {
        val proof = assertNotNull(VerifiedNotifyIconVisibility.verify(binding, facts(listOf(button, nativeParent))).proof)
        val promotion = NotifyIconPromotion(emptyList(), rect, proof) {}.use { it.json() }
        assertEquals("native-visible-uia", promotion["method"]?.jsonPrimitive?.content)
        assertEquals("uia-visible-owned-notification-icon", promotion["visible_icon"]?.jsonObject?.get("kind")?.jsonPrimitive?.content)
    }

    @Test fun msaaPromotionRetainsItsProviderLabelAndKind() {
        val msaa = facts(listOf(button, nativeParent)).copy(uia = null, role = 43, state = 0, childId = 1,
            helperPhases = emptyList())
        val proof = assertNotNull(VerifiedNotifyIconVisibility.verify(binding, msaa).proof)
        val promotion = NotifyIconPromotion(emptyList(), rect, proof) {}.use { it.json() }
        assertEquals("native-visible-msaa", promotion["method"]?.jsonPrimitive?.content)
        assertEquals("msaa-visible-owned-notification-icon", promotion["visible_icon"]?.jsonObject?.get("kind")?.jsonPrimitive?.content)
    }

    @Test fun exactIconImageMayHaveAnObservedLargerButtonWithoutChangingTheCrop() {
        val image = button.copy(runtimeId = listOf(42, 0), name = "", controlType = UIA_IMAGE_CONTROL_TYPE)
        val wholeButton = button.copy(bounds = RegionRect(1040, 756, 1072, 792))
        val proof = assertNotNull(VerifiedNotifyIconVisibility.verify(binding, facts(listOf(image, wholeButton, nativeParent))).proof)
        kotlin.test.assertEquals(rect, proof.binding.rect)
        kotlin.test.assertEquals(rect, proof.facts.physicalBounds)
    }

    @Test fun aLargerButtonWithoutAnExactIconImageIsRefused() {
        assertNull(VerifiedNotifyIconVisibility.verify(binding,
            facts(listOf(button.copy(bounds = RegionRect(1040, 756, 1072, 792)), nativeParent))).proof)
    }

    @Test fun fullTaskbarContainersAndContainingOnlyImagesNeverCountAsTheIcon() {
        assertNull(VerifiedNotifyIconVisibility.verify(binding, facts(listOf(nativeParent), 0)).proof)
        val image = button.copy(runtimeId = listOf(42, 0), controlType = UIA_IMAGE_CONTROL_TYPE, bounds = taskbar.bounds)
        assertNull(VerifiedNotifyIconVisibility.verify(binding, facts(listOf(image, button, nativeParent))).proof)
        assertNull(VerifiedNotifyIconVisibility.verify(binding,
            facts(listOf(button.copy(bounds = taskbar.bounds), nativeParent))).proof)
    }

    @Test fun wrongTooltipProviderStateProcessGeometryAndMixedPropertiesAreRefused() {
        val good = facts(listOf(button, nativeParent))
        val bad = listOf(
            facts(listOf(button.copy(name = "Show hidden icons"), nativeParent)),
            facts(listOf(button.copy(enabled = false), nativeParent)),
            facts(listOf(button.copy(offscreen = true), nativeParent)),
            facts(listOf(button.copy(processId = 99), nativeParent)),
            facts(listOf(button.copy(bounds = RegionRect(1047, 764, 1064, 780)), nativeParent)),
            facts(listOf(button.copy(runtimeId = emptyList()), nativeParent)),
            facts(listOf(button, nativeParent.copy(nativeWindow = 999))),
            good.copy(role = 43),
            good.copy(helperPhases = phases.dropLast(1)),
            good.copy(ownerProcess = owner.copy(creationFileTime = 999)),
            good.copy(ancestry = nativePath.map { it.copy(process = explorer.copy(creationFileTime = 0)) }),
            good.copy(helperExited = false),
        )
        bad.forEach { assertNull(VerifiedNotifyIconVisibility.verify(binding, it).proof) }
    }

    @Test fun perFrameProofPinsOpaqueUiaRuntimeIdsAndBothObservedRectangles() {
        val first = assertNotNull(VerifiedNotifyIconVisibility.verify(binding, facts(listOf(button, nativeParent))).proof)
        val replaced = assertNotNull(VerifiedNotifyIconVisibility.verify(binding,
            facts(listOf(button.copy(runtimeId = listOf(42, 99)), nativeParent))).proof)
        assertFalse(first.sameTarget(replaced))
    }
}
