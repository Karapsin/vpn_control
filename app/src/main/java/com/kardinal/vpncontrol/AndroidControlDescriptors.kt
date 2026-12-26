package com.kardinal.vpncontrol

import java.io.FileNotFoundException
import java.util.concurrent.Semaphore
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Android 10's FuseAppLoop stages proxy I/O in a byte array keyed by callback
 * thread. A second descriptor can overwrite that array before onWrite runs.
 * Give every open its own worker, including while an older release unwinds.
 */
internal class AndroidControlDescriptors<W : Any>(
    private val start: () -> W,
    private val stop: (W) -> Unit,
) {
    private val slots = Semaphore(8)

    inner class Lease(val worker: W) {
        private val closed = AtomicBoolean()
        val active get() = !closed.get()

        fun release(): Boolean {
            if (!closed.compareAndSet(false, true)) return false
            try { stop(worker) } finally { slots.release() }
            return true
        }
    }

    fun <T> open(register: (Lease) -> T): T {
        if (!slots.tryAcquire()) throw FileNotFoundException("BUSY")
        val lease = try {
            Lease(start())
        } catch (failure: Throwable) {
            slots.release()
            throw failure
        }
        try {
            return register(lease)
        } catch (failure: Throwable) {
            lease.release()
            throw failure
        }
    }
}
