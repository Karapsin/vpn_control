package com.kardinal.vpncontrol.vpn

import java.net.InetAddress
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class AndroidTunnelPublicationTest {
    private val link = AndroidTunnelLink("tun0", 18)
    private val address = InetAddress.getByAddress(byteArrayOf(172.toByte(), 19, 250.toByte(), 1))
    private val current = AndroidVpnPublication(23L, true, link.name, listOf(address to 30))
    private var index = link.index
    private var now = 0L

    private fun open(
        advance: (Long) -> Unit = { now += it },
        read: () -> List<AndroidVpnPublication>,
    ) = awaitTunnelPublication(link, address, 30, setOf(22L), { index }, { now }, advance, read)

    @Test fun mixedTcpListenerSurvivesAddressRetirementBeforeTheVpnConnects() {
        // API 29 published CONNECTING before establish returned. The address
        // teardown followed at +1 ms and CONNECTED was observed at +39 ms.
        var listener = false
        val events = mutableListOf<String>()
        fun advance(delta: Long) {
            val end = now + delta
            if (now < 1 && end >= 1) {
                events += "retire address sockets"
                listener = false
            }
            if (now < 39 && end >= 39) events += "connected"
            now = end
        }
        open(::advance) { listOf(current.copy(connected = now >= 39)) }
        listener = true
        events += "bind"
        advance(4_000L)
        assertEquals(listOf("retire address sockets", "connected", "bind"), events)
        assertTrue(listener)
    }

    @Test fun onlyTheNewNetworkWithTheSameLinkAddressAndPrefixCanAuthorizeTheListener() {
        val stale = listOf(
            current.copy(handle = 22L),
            current.copy(interfaceName = "tun1"),
            current.copy(addresses = listOf(InetAddress.getLoopbackAddress() to 30)),
            current.copy(addresses = listOf(address to 24)),
            current.copy(connected = false),
        )
        open { if (now < 650L) stale else stale + current }
        assertTrue(now in 650L..800L)
    }

    @Test fun aReadyVpnRequiresNoDelay() {
        open({ error("Connected tunnel must not wait") }) { listOf(current) }
        assertEquals(0L, now)
    }

    @Test fun reuseOrRevocationDuringObservationFailsStartup() {
        for (changed in listOf(link.index + 1, 0)) {
            index = link.index
            assertThrows(IllegalStateException::class.java) {
                open {
                    index = changed
                    listOf(current)
                }
            }
        }
    }

    @Test fun unpublishedOrLateVpnCannotBeHandedOff() {
        assertThrows(IllegalStateException::class.java) { open { emptyList() } }
        assertTrue(now in 1L..2_000L)
        assertThrows(IllegalStateException::class.java) {
            open {
                now += 3_000L
                listOf(current)
            }
        }
    }

    @Test fun unreadableStateDoesNotAuthorizeTraffic() {
        assertThrows(SecurityException::class.java) { open { throw SecurityException() } }
    }
}
