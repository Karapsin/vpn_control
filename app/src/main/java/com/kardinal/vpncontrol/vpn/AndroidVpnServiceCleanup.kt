package com.kardinal.vpncontrol.vpn

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull

internal data class AndroidTunnelLink(val name: String, val index: Int)

/** A native reader can retain the kernel link after both application descriptors close. */
internal suspend fun confirmNativeClose(
    closed: Boolean,
    hadTunnel: Boolean,
    tunnel: AndroidTunnelLink?,
    timeoutMillis: Long = 8_000L,
    indexOf: (String) -> Int,
): Boolean {
    if (!closed || !hadTunnel) return closed
    if (tunnel == null || tunnel.index <= 0 || tunnel.name.isBlank()) return false
    // A reused name belongs to another interface.
    return withTimeoutOrNull(timeoutMillis) {
        var index: Int
        do {
            index = try {
                indexOf(tunnel.name)
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                return@withTimeoutOrNull false
            }
            if (index == tunnel.index) delay(50L)
        } while (index == tunnel.index)
        index >= 0
    } ?: false
}

/** Serializes final service cleanup with an already admitted native command. */
internal class AndroidVpnServiceCleanup(
    private val scope: CoroutineScope,
    private val mutex: Mutex,
    private val cleanup: suspend (String?) -> Unit,
) {
    // These two hooks are called while holding the same command mutex.
    private var stopAcknowledged = false
    fun runtimeWorkStarted() { stopAcknowledged = false }
    fun stopped() { stopAcknowledged = true }

    @Volatile var finishing: Boolean = false
        private set

    @Synchronized fun finish(status: String?) {
        if (finishing) return
        finishing = true
        // Android invokes destruction/revocation on main. A DataStore transaction
        // can already be waiting to resume its owner caller there. Blocking main
        // while acquiring the command mutex or writing stop telemetry deadlocks it.
        // Keep cleanup alive through service cancellation, then release the scope.
        scope.launch(NonCancellable) {
            try {
                mutex.withLock {
                    // A stopped instance can be destroyed after another instance
                    // has restored the runtime. Never repeat its completed stop.
                    if (!stopAcknowledged) cleanup(status)
                }
            } finally {
                scope.cancel()
            }
        }
    }
}
