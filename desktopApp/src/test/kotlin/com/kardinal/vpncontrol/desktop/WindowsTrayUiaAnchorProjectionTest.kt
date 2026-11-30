package com.kardinal.vpncontrol.desktop

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals

/** Additional GREEN coverage of the exact pure projection called by the native helper's readUia. */
class WindowsTrayUiaAnchorProjectionTest {
    private val shell = RegionRect(1046, 752, 1078, 800)
    private val imageRect = RegionRect(1054, 768, 1070, 784)
    private val image = TrayUiaElement(listOf(1, 1), "", UIA_IMAGE_CONTROL_TYPE, true, false, imageRect, 41, 0)
    private val button = image.copy(runtimeId = listOf(1, 2), name = "VPN Control",
        controlType = UIA_BUTTON_CONTROL_TYPE, bounds = shell)
    private fun evidence(point: TrayUiaElement, target: TrayUiaElement) =
        TrayUiaPointEvidence(listOf(point, target), 1)

    @Test fun nativeHelperProjectionUsesTheObservedExactButtonAnchor() {
        val raw = evidence(image, button)
        assertEquals(shell, trayUiaCaptureBounds(raw, shell))
        assertEquals(1, trayUiaCaptureAnchorIndex(raw, shell))
        assertEquals(imageRect, raw.point.bounds)
        assertEquals(shell, raw.button!!.bounds)
    }

    @Test fun nativeHelperProjectionPreservesPriorPointAnchorsAndDoesNotInventInvalidShellBounds() {
        val direct = TrayUiaPointEvidence(listOf(button), 0)
        assertEquals(0, trayUiaCaptureAnchorIndex(direct, shell))
        assertEquals(shell, trayUiaCaptureBounds(direct, shell))
        val exactImage = image.copy(bounds = shell)
        val largerButton = button.copy(bounds = RegionRect(1040, 748, 1080, 800))
        assertEquals(0, trayUiaCaptureAnchorIndex(evidence(exactImage, largerButton), shell))
        assertEquals(shell, trayUiaCaptureBounds(evidence(exactImage, largerButton), shell))
        val unproved = evidence(image, largerButton)
        assertEquals(null, trayUiaCaptureAnchorIndex(unproved, shell))
        assertEquals(imageRect, trayUiaCaptureBounds(unproved, shell))
        assertNotEquals(shell, trayUiaCaptureBounds(unproved, shell))
    }
}
