package com.kardinal.vpncontrol.vpn

import java.net.InetAddress

internal data class AndroidVpnPublication(
    val handle: Long,
    val connected: Boolean,
    val interfaceName: String?,
    val addresses: List<Pair<InetAddress, Int>>,
)

/**
 * On Android 10 netd can still destroy sockets on the newly assigned address
 * when establish() returns. Do not let the mixed TCP stack bind its listener
 * until the framework has connected this activation of the tunnel.
 */
internal fun awaitTunnelPublication(
    tunnel: AndroidTunnelLink,
    address: InetAddress,
    prefix: Int,
    previous: Set<Long>,
    indexOf: (String) -> Int,
    nowMillis: () -> Long = { System.nanoTime() / 1_000_000L },
    pause: (Long) -> Unit = Thread::sleep,
    vpns: () -> List<AndroidVpnPublication>,
) {
    val deadline = nowMillis() + 2_000L
    val expected = address to prefix
    while (nowMillis() < deadline) {
        check(indexOf(tunnel.name) == tunnel.index) { "android: VPN interface changed during startup" }
        val connected = vpns().any {
            it.handle !in previous && it.connected && it.interfaceName == tunnel.name && expected in it.addresses
        }
        if (connected) {
            check(indexOf(tunnel.name) == tunnel.index) { "android: VPN interface changed during startup" }
            if (nowMillis() < deadline) return
        }
        val remaining = deadline - nowMillis()
        if (remaining > 0L) pause(minOf(20L, remaining))
    }
    error("android: VPN network was not published during startup")
}
