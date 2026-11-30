package com.kardinal.vpncontrol.desktop

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue

class WindowsTrayFixtureContinuationHoldTest {
    @Test fun untypedCaptureRefusalHoldsIndependentCustodyAfterSuccessfulOwnerDisposal() {
        val currentRegistration = Any()
        val unresolvedHelperCustody = Any()
        val registrations = linkedSetOf<Any>()
        val popups = linkedSetOf<String>()
        val applied = mutableListOf<WindowsTrayFixtureState>()
        val captures = mutableListOf<String>()
        var activeHelper: Any? = null
        var popupProperty = "prior"
        var ownerDisposals = 0
        var registrationsCreated = 0
        val refusal = RegionCaptureRefusedException("windows-tray-disconnected",
            RegionCaptureRefusal.TRAY_ICON_UNAVAILABLE, "visibility not proved")
        val owner = object : WindowsTrayFixtureOwner {
            override fun initialize(initial: WindowsTrayFixtureState) {
                registrationsCreated++
                registrations += currentRegistration
                popupProperty = "capture"
            }
            override fun keepingRefusedMoment(sceneId: String, block: () -> Unit) = block()
            override fun applyAndAwait(state: WindowsTrayFixtureState) { applied += state }
            override fun readIdentity() = WindowsTrayFixtureIdentity(currentRegistration, 7, 9, 11, 13, "VPN Control")
            override fun openMenuAndObserve(sceneId: String): WindowsTrayMenuObservation {
                popups += sceneId
                val state = checkNotNull(WindowsTrayFixtureState.forScene(sceneId))
                return WindowsTrayMenuObservation(state.expectedLabels, state.findBestEnabled)
            }
            override fun capture(sceneId: String) {
                captures += sceneId
                activeHelper = unresolvedHelperCustody
                // Actual source review establishes this plain exception loses helper closure facts.
                // No diagnostic text, cause, or suppressed exception is used as a closure oracle.
                throw refusal
            }
            override fun dismissPopup() { popups.clear() }
            override fun close() {
                ownerDisposals++
                registrations.clear()
                popups.clear()
                popupProperty = "prior"
                // This production composition's cleanup cannot close the independent helper custody.
            }
        }
        val batch = WindowsTrayFixtureBatch(listOf("windows-tray-disconnected",
            "windows-tray-connected", "windows-window-frame")) { owner }
        val first = assertFailsWith<RegionCaptureRefusedException> { batch.capture("windows-tray-disconnected") }
        assertSame(refusal, first)
        assertTrue(first.suppressed.isEmpty())
        assertSame(unresolvedHelperCustody, activeHelper)
        val nextTrayFailure = runCatching { batch.capture("windows-tray-connected") }.exceptionOrNull()
        val unrelatedFailure = runCatching { batch.beforeUnrelatedScene("windows-window-frame") }.exceptionOrNull()
        // These are positive cleanup observations, yet they do not imply helper closure.
        assertEquals(1, ownerDisposals)
        assertTrue(registrations.isEmpty())
        assertTrue(popups.isEmpty())
        assertEquals("prior", popupProperty)
        assertEquals(listOf(WindowsTrayFixtureState.Disconnected), applied,
            "unsettled independent custody must prevent the second state application")
        assertTrue(nextTrayFailure is WindowsTrayFixtureRefused)
        assertTrue(unrelatedFailure is WindowsTrayFixtureRefused)
        assertFailsWith<WindowsTrayFixtureRefused> { batch.close() }
        assertEquals(listOf("windows-tray-disconnected"), captures)
        assertEquals(1, registrationsCreated)
        assertEquals(1, ownerDisposals)
        assertFalse(activeHelper == null)
    }
}
