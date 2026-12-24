package com.kardinal.vpncontrol.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.util.Log
import com.kardinal.vpncontrol.data.DiagnosticsLogger
import io.nekohasekai.libbox.InterfaceUpdateListener
import java.net.NetworkInterface

object DefaultNetworkMonitor {
    @Volatile
    private var connectivityManager: ConnectivityManager? = null

    @Volatile
    private var defaultNetwork: Network? = null

    @Volatile
    private var listener: InterfaceUpdateListener? = null

    private val callbacks = UnderlyingNetworkCallbacks<Callback>()

    private class Callback(val physical: Boolean) : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) = updatePreferred(this, network)
        override fun onLost(network: Network) = updatePreferred(this, network, lost = physical)
        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) =
            updatePreferred(this, network)
        override fun onLinkPropertiesChanged(network: Network, linkProperties: android.net.LinkProperties) =
            updatePreferred(this, network)
    }

    @Synchronized
    fun start(context: Context) {
        if (connectivityManager != null) return
        val manager = context.getSystemService(ConnectivityManager::class.java)
        connectivityManager = manager
        defaultNetwork = preferredNetwork(manager)
        // A default callback alone cannot report every underlying loss while
        // the VPN remains the default. Observe existing physical Internet
        // networks without requesting or bringing up a cellular connection.
        for (physical in listOf(false, true)) {
            runCatching {
                callbacks.register(Callback(physical)) { callback ->
                    if (physical) {
                        val request = NetworkRequest.Builder()
                            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                            .build()
                        manager.registerNetworkCallback(request, callback)
                    } else {
                        manager.registerDefaultNetworkCallback(callback)
                    }
                }
            }.onFailure { error ->
                Log.e(TAG, "Failed to register network callback", error)
                DiagnosticsLogger.append(context, "DefaultNetworkMonitor registration failed", error)
            }
        }
        notifyListener(defaultNetwork)
    }

    @Synchronized
    fun stop() {
        val manager = connectivityManager
        callbacks.retire { manager?.unregisterNetworkCallback(it) }
        connectivityManager = null
        defaultNetwork = null
        listener = null
    }

    fun requireNetwork(): Network {
        return connectivityManager?.let { preferredNetwork(it) }
            ?: error("android: no default network")
    }

    @Synchronized
    fun setListener(listener: InterfaceUpdateListener?) {
        this.listener = listener
        if (listener != null) connectivityManager?.let { update(preferredNetwork(it)) }
    }

    private fun update(network: Network?) {
        defaultNetwork = network
        notifyListener(network)
    }

    @Synchronized
    private fun updatePreferred(source: Callback, changed: Network, lost: Boolean = false) {
        val manager = connectivityManager ?: return
        if (!callbacks.accepts(source, source.physical, changed, defaultNetwork)) return
        // Android's default callback reports onLost when a VPN takes over.
        // Only a physical callback can confirm that the underlay itself left.
        update(preferredNetwork(manager, if (lost) changed else null))
    }

    private fun notifyListener(network: Network?) {
        val listener = listener ?: return
        val manager = connectivityManager ?: return
        if (network == null) {
            listener.updateDefaultInterface("", -1, false, false)
            return
        }
        val linkProperties = manager.getLinkProperties(network) ?: return
        val networkCapabilities = manager.getNetworkCapabilities(network)
        val interfaceName = linkProperties.interfaceName ?: return
        val interfaceIndex = runCatching {
            NetworkInterface.getByName(interfaceName)?.index ?: -1
        }.getOrDefault(-1)
        val isExpensive = networkCapabilities?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)?.not() ?: false
        val isConstrained =
            networkCapabilities?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED)?.not() ?: false
        listener.updateDefaultInterface(interfaceName, interfaceIndex, isExpensive, isConstrained)
    }

    private fun preferredNetwork(manager: ConnectivityManager, lost: Network? = null): Network? {
        return preferredUnderlyingNetwork(manager.activeNetwork, defaultNetwork, { manager.allNetworks.filter { it != lost } }) {
            isUsableUnderlyingNetwork(manager, it)
        }
    }

    private fun isUsableUnderlyingNetwork(manager: ConnectivityManager, network: Network): Boolean {
        val capabilities = manager.getNetworkCapabilities(network) ?: return false
        if (!capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
            return false
        }
        if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
            return false
        }
        val interfaceName = manager.getLinkProperties(network)?.interfaceName ?: return false
        if (interfaceName == "vpn-control" || interfaceName.startsWith("tun")) {
            return false
        }
        return true
    }

    private const val TAG = "DefaultNetworkMonitor"
}

internal fun <T : Any> preferredUnderlyingNetwork(
    active: T?,
    previous: T?,
    available: () -> List<T>,
    usable: (T) -> Boolean,
): T? {
    val networks = available()
    if (active != null && active in networks && usable(active)) return active
    // Establishing the VPN can make it this UID's default. Picking the
    // first enumerated network then invents a Wi-Fi to cellular switch
    // and libbox closes ongoing handshakes. Retain the actual underlay
    // while it is still available. Never fall back to the tunnel itself.
    if (previous != null && previous in networks && usable(previous)) return previous
    return networks.firstOrNull(usable)
}

/** Accessed under the monitor lock. Android can deliver events after
 * unregistering a callback, including during the next runtime generation. */
internal class UnderlyingNetworkCallbacks<C : Any> {
    private val registered = mutableListOf<C>()

    fun register(callback: C, observe: (C) -> Unit) {
        observe(callback)
        registered.add(callback)
    }

    fun <N : Any> accepts(callback: C, physical: Boolean, changed: N, current: N?): Boolean =
        registered.any { it === callback } && (!physical || current == null || current == changed)

    fun retire(unregister: (C) -> Unit) {
        val previous = registered.toList()
        registered.clear()
        previous.forEach { runCatching { unregister(it) } }
    }
}
