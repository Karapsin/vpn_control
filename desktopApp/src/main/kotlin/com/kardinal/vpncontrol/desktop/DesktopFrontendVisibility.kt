package com.kardinal.vpncontrol.desktop

import com.kardinal.vpncontrol.model.ControlCode
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.CountDownLatch
import javax.swing.SwingUtilities

internal const val DESKTOP_FRONTEND_VISIBILITY_TIMEOUT_MILLIS = 15_000L

/** Acknowledgement is produced by the actual window adapter, never by enqueueing work. */
internal class DesktopFrontendVisibility(
    private val dispatch: (() -> Unit) -> Unit = { SwingUtilities.invokeLater(it) },
    private val timeoutMillis: Long = DESKTOP_FRONTEND_VISIBILITY_TIMEOUT_MILLIS,
) {
    @Volatile var ownerId: String? = null
    val installExit = DesktopFrontendInstallExit({ ownerId }, dispatch)
    @Volatile var available: () -> Boolean = { false }
    @Volatile private var handler: ((Boolean) -> ControlCode)? = null
    private val ready = CountDownLatch(1)

    fun install(handler: ((Boolean) -> ControlCode)?) {
        this.handler = handler
        if (handler != null) ready.countDown()
    }

    // A second launch can reach the new frontend endpoint before its first owner is bound.
    // A typed request always needs its explicit owner, even during that startup window.
    fun request(visible: Boolean): ControlCode = request(visible, ownerId, allowInitialBinding = true)

    fun request(visible: Boolean, expectedOwner: String?): ControlCode =
        request(visible, expectedOwner, allowInitialBinding = false)

    private fun request(visible: Boolean, expectedOwner: String?, allowInitialBinding: Boolean): ControlCode {
        val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis)
        if (!ready.await(timeoutMillis, TimeUnit.MILLISECONDS)) return ControlCode.TIMEOUT
        val pinned = expectedOwner ?: if (allowInitialBinding) ownerId else null
        if (pinned == null || ownerId != pinned) return ControlCode.CONFLICT
        val result = CompletableFuture<ControlCode>()
        dispatch {
            if (!result.isDone) {
                result.complete(when {
                    System.nanoTime() >= deadline -> ControlCode.TIMEOUT
                    ownerId != pinned -> ControlCode.CONFLICT
                    !available() -> ControlCode.UNAVAILABLE
                    else -> runCatching { handler?.invoke(visible) ?: ControlCode.UNAVAILABLE }
                        .getOrDefault(ControlCode.UNAVAILABLE)
                })
            }
        }
        return try { result.get((deadline - System.nanoTime()).coerceAtLeast(1), TimeUnit.NANOSECONDS) }
        catch (_: Exception) { result.cancel(false); ControlCode.TIMEOUT }
    }
}
