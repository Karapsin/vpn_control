package com.kardinal.vpncontrol.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DefaultNetworkMonitorTest {
    private val both = listOf("radio0", "wlan0", "tun0")

    private fun preferred(active: String?, previous: String?, links: List<String> = both) =
        preferredUnderlyingNetwork(active, previous, { links }) { it in links && !it.startsWith("tun") }

    @Test fun vpnBecomingDefaultDoesNotInterruptAnExistingWifiHandshake() {
        val before = preferred("wlan0", null)
        assertEquals("wlan0", before)
        assertEquals(before, preferred("tun0", before))
    }

    @Test fun followARealNetworkSwitchAndNeverSelectTheTunnelAsFallback() {
        assertEquals("radio0", preferred("radio0", "wlan0"))
        assertEquals("radio0", preferred("tun0", "wlan0", listOf("radio0", "tun0")))
        assertNull(preferred("tun0", "wlan0", listOf("tun0")))
        assertNull(preferred(null, "wlan0", emptyList()))
    }

    @Test fun cachedCapabilitiesCannotAuthorizeAWithdrawnUnderlay() {
        // A lost link can have a readable capabilities snapshot even after it
        // has disappeared from the set of available networks.
        val available = listOf("tun0", "radio0")
        val stale = { name: String -> name != "tun0" }
        assertEquals("radio0", preferredUnderlyingNetwork("tun0", "wlan0", { available }, stale))
        assertNull(preferredUnderlyingNetwork("wlan0", "wlan0", { listOf("tun0") }, stale))
    }

    @Test fun physicalEventsAreScopedToTheLiveCallbackAndUnderlay() {
        val callbacks = UnderlyingNetworkCallbacks<Any>()
        val primary = Any()
        val physical = Any()
        callbacks.register(primary) {}
        callbacks.register(physical) {}
        assertTrue(callbacks.accepts(primary, false, "tun0", "wlan0"))
        assertFalse(callbacks.accepts(physical, true, "radio0", "wlan0"))
        assertTrue(callbacks.accepts(physical, true, "wlan0", "wlan0"))
        assertTrue(callbacks.accepts(physical, true, "radio0", null))
        val retired = mutableListOf<Any>()
        callbacks.retire {
            retired += it
            if (it === primary) error("already unregistered")
        }
        assertEquals(listOf(primary, physical), retired)
        val next = Any()
        callbacks.register(next) {}
        assertFalse(callbacks.accepts(primary, false, "wlan0", "wlan0"))
        assertFalse(callbacks.accepts(physical, true, "wlan0", "wlan0"))
        assertTrue(callbacks.accepts(next, true, "wlan0", "wlan0"))
    }

    @Test fun failedRegistrationCannotReceiveEventsOrASecondRetirement() {
        val callbacks = UnderlyingNetworkCallbacks<Any>()
        val rejected = Any()
        val accepted = Any()
        runCatching { callbacks.register(rejected) { error("callback unavailable") } }
        callbacks.register(accepted) {}
        assertFalse(callbacks.accepts(rejected, false, "wlan0", null))
        val retired = mutableListOf<Any>()
        repeat(2) { callbacks.retire { retired += it } }
        assertEquals(listOf(accepted), retired)
    }
}
