package com.kardinal.vpncontrol

import com.kardinal.vpncontrol.vpn.AndroidVpnServiceCleanup
import com.kardinal.vpncontrol.vpn.AndroidTunnelLink
import com.kardinal.vpncontrol.vpn.confirmNativeClose
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.isActive
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.sync.Mutex
import org.junit.Assert.*
import org.junit.Test

@OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
class AndroidVpnServiceCleanupTest {
    private val original = AndroidTunnelLink("tun0", 15)

    @Test fun retainedVpnReplacementCanObserveLateKernelReleaseWithinItsOwnReceiptDeadline() = runTest {
        val commands = AndroidRuntimeCommands(clockMillis = { testScheduler.currentTime })
        val ticket = commands.register(AndroidRuntimeAction.START, "candidate", timeoutMillis = 300_000L)
        assertTrue(commands.claim(ticket.id, AndroidRuntimeAction.START, "candidate"))
        val observer = AndroidRuntimeObserver(initiallyStopped = true)
        observer.started(Any(), com.kardinal.vpncontrol.model.AppMode.VPN, "A")
        observer.resetCompleted(confirmNativeClose(true, true, original, commands.closeBudgetMillis(ticket.id)) {
            // API 29 removed this interface 12.88 seconds after the replacement began.
            if (testScheduler.currentTime < 12_880L) original.index else 0
        })
        assertEquals(AndroidRuntimeKnowledge.STOPPED, observer.state.value.knowledge)
        assertTrue(testScheduler.currentTime in 12_880L..13_000L)
    }

    @Test fun aLateReleaseOutsideTheRemainingStopBudgetCannotBeReportedAsStopped() = runTest {
        val commands = AndroidRuntimeCommands(clockMillis = { testScheduler.currentTime })
        val ticket = commands.register(AndroidRuntimeAction.STOP, timeoutMillis = 10_000L)
        assertTrue(commands.claim(ticket.id, AndroidRuntimeAction.STOP))
        advanceTimeBy(3_000L)
        val closed = confirmNativeClose(true, true, original, commands.closeBudgetMillis(ticket.id)) {
            if (testScheduler.currentTime < 10_500L) original.index else 0
        }
        assertFalse(closed)
        assertTrue(testScheduler.currentTime < 10_000L)
    }

    @Test fun closingBothDescriptorsDoesNotPublishStoppedWhileTheOriginalKernelLinkStillRoutes() = runTest {
        val observer = AndroidRuntimeObserver(initiallyStopped = true)
        observer.started(Any(), com.kardinal.vpncontrol.model.AppMode.VPN, "active")
        var index = original.index
        val released = async {
            observer.resetCompleted(confirmNativeClose(true, true, original) { name ->
                assertEquals("tun0", name)
                index
            })
        }
        advanceTimeBy(2_700)
        assertFalse(released.isCompleted)
        assertEquals(AndroidRuntimeKnowledge.RUNNING, observer.state.value.knowledge)
        index = 0
        released.await()
        assertEquals(AndroidRuntimeKnowledge.STOPPED, observer.state.value.knowledge)
    }

    @Test fun lingeringKernelLinkKeepsCleanupUnknownWithinTheNativeStopDeadline() = runTest {
        val observer = AndroidRuntimeObserver(initiallyStopped = true)
        observer.started(Any(), com.kardinal.vpncontrol.model.AppMode.VPN, "active")
        observer.resetCompleted(confirmNativeClose(true, true, original) { original.index })
        assertEquals(AndroidRuntimeKnowledge.UNKNOWN, observer.state.value.knowledge)
        assertTrue(testScheduler.currentTime in 2_700L until 10_000L)
        observer.resetCompleted(true)
        assertEquals(AndroidRuntimeKnowledge.UNKNOWN, observer.state.value.knowledge)
    }

    @Test fun missingIdentityAndFailedProbesDoNotProveRelease() = runTest {
        assertFalse(confirmNativeClose(true, true, null) { error("Missing identity must never be queried") })
        assertFalse(confirmNativeClose(true, true, original) { throw SecurityException() })
        assertFalse(confirmNativeClose(true, true, original) { -1 })
    }

    @Test fun proxyTeardownAndAlreadyFailedCloseSkipPollingAndReusedNamesDoNotBlock() = runTest {
        assertTrue(confirmNativeClose(true, false, null) { error("Proxy has no kernel tunnel") })
        assertFalse(confirmNativeClose(false, true, original) { error("A close already failed") })
        assertTrue(confirmNativeClose(true, true, original) { 16 })
        assertEquals(0L, testScheduler.currentTime)
    }

    @Test fun destructionOfAcknowledgedStoppedInstanceDoesNotResetRestoredRuntime() = runTest {
        val scope = CoroutineScope(SupervisorJob() + StandardTestDispatcher(testScheduler))
        val observer = AndroidRuntimeObserver(initiallyStopped = true)
        val lifecycle = AndroidVpnServiceCleanup(scope, Mutex()) { observer.resetCompleted(true) }
        observer.started(Any(), com.kardinal.vpncontrol.model.AppMode.VPN, "original")
        observer.resetCompleted(true)
        lifecycle.stopped()
        observer.started(Any(), com.kardinal.vpncontrol.model.AppMode.VPN, "restored")
        val restored = observer.state.value
        lifecycle.finish(null)
        runCurrent()
        assertEquals(restored, observer.state.value)
        assertFalse(scope.isActive)
    }

    @Test fun newRuntimeWorkInSameInstanceRequiresCleanupAgain() = runTest {
        val scope = CoroutineScope(SupervisorJob() + StandardTestDispatcher(testScheduler))
        var stops = 0
        val lifecycle = AndroidVpnServiceCleanup(scope, Mutex()) { stops++ }
        lifecycle.stopped()
        lifecycle.runtimeWorkStarted()
        lifecycle.finish(null)
        runCurrent()
        assertEquals(1, stops)
    }

    @Test fun revokeThenDestroyQueuesOneCleanupAfterCommandAndCancelsOnlyAfterDurableStop() = runTest {
        val scope = CoroutineScope(SupervisorJob() + StandardTestDispatcher(testScheduler))
        val mutex = Mutex(locked = true) // An admitted command is still completing.
        val telemetry = CompletableDeferred<Unit>()
        val statuses = mutableListOf<String?>()
        val lifecycle = AndroidVpnServiceCleanup(scope, mutex) {
            statuses += it
            telemetry.await()
        }
        lifecycle.finish("revoked")
        lifecycle.finish(null)
        runCurrent()
        assertTrue(lifecycle.finishing)
        assertTrue(statuses.isEmpty())
        assertTrue(scope.isActive)
        mutex.unlock()
        runCurrent()
        assertEquals(listOf("revoked"), statuses)
        assertTrue(scope.isActive)
        telemetry.complete(Unit)
        runCurrent()
        assertFalse(scope.isActive)
    }

    @Test fun cancelledServiceScopeCannotAbandonQueuedNativeCleanup() = runTest {
        val scope = CoroutineScope(SupervisorJob() + StandardTestDispatcher(testScheduler))
        val mutex = Mutex(locked = true)
        var cleaned = false
        val lifecycle = AndroidVpnServiceCleanup(scope, mutex) { cleaned = true }
        lifecycle.finish(null)
        scope.cancel()
        runCurrent()
        assertFalse(cleaned)
        mutex.unlock()
        runCurrent()
        assertTrue(cleaned)
    }
    @Test fun destructionReturnsToMainWhileStorageWaitsForMainThreadCommit() {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val storeCommit = CompletableDeferred<Unit>()
        val cleanupEntered = CountDownLatch(1)
        val callbackReturned = CountDownLatch(1)
        val cleanupDone = CountDownLatch(1)
        val lifecycle = AndroidVpnServiceCleanup(scope, Mutex()) {
            cleanupEntered.countDown()
            storeCommit.await() // DataStore is processing another caller's main-dispatched transform.
            cleanupDone.countDown()
        }
        val main = Thread {
            lifecycle.finish(null)
            callbackReturned.countDown()
        }
        main.start()
        try {
            assertTrue(cleanupEntered.await(2, TimeUnit.SECONDS))
            assertTrue("onDestroy must return so the main-dispatched storage transaction can finish",
                callbackReturned.await(300, TimeUnit.MILLISECONDS))
        } finally {
            storeCommit.complete(Unit)
            main.join(2000)
        }
        assertTrue(cleanupDone.await(2, TimeUnit.SECONDS))
    }
}
