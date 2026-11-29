package com.kardinal.vpncontrol.desktop

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

private class FakeOwnedProcess(private val fakePid: Long) : Process() {
    @Volatile var alive = true
    @Volatile var pipesClosed = false
    var throwOnKill = false
    var throwOnPipeRead = false
    var killCount = 0
    var burnedBeforeKill: () -> Boolean = { false }
    override fun getOutputStream(): OutputStream = ByteArrayOutputStream()
    override fun getInputStream(): InputStream = ByteArrayInputStream(byteArrayOf())
    override fun getErrorStream(): InputStream = ByteArrayInputStream(byteArrayOf())
    override fun waitFor(): Int { check(!alive); return 0 }
    override fun waitFor(timeout: Long, unit: TimeUnit): Boolean = !alive
    override fun exitValue(): Int { check(!alive); return 0 }
    override fun destroy() = error("must use the exact owned forced termination path")
    override fun destroyForcibly(): Process {
        check(burnedBeforeKill()) { "termination attempt was not burned before OS operation" }
        killCount++
        if (throwOnKill) error("unknown termination outcome")
        return this // Models a child which remained alive after the finite cleanup wait.
    }
    override fun isAlive(): Boolean = alive
    override fun pid(): Long = fakePid
}

private class FakeLease(val exactProcess: FakeOwnedProcess, val birth: Long? = 123_456_789L) : TrayOwnedAccessibilityHelper() {
    override val processId: Long get() = exactProcess.pid()
    override val nativeBirthFileTime: Long? get() = birth
    init { exactProcess.burnedBeforeKill = { terminationAttempted } }
    override fun terminateExactOwnedProcess() { exactProcess.destroyForcibly() }
    override fun observeExit(waitMillis: Long): Boolean = exactProcess.waitFor(waitMillis, TimeUnit.MILLISECONDS)
    override fun finishOwnedPipes(waitMillis: Long): Boolean {
        if (exactProcess.throwOnPipeRead) error("pipe closure outcome unknown")
        return exactProcess.pipesClosed
    }
}

private fun hold(status: TrayAccessibilityCleanup): String = "REFUSED: " + status.diagnostic()

private fun assertHeldNoReplayAndEventuallyClosed() {
    val policy = TrayAccessibilityHelperOwnership()
    val originalProcess = FakeOwnedProcess(40_001)
    val original = FakeLease(originalProcess)
    var launches = 0
    var reads = 0
    fun call(): String = policy.run(
        launch = { launches++; original },
        read = { reads++; "OBSERVED" },
        refused = ::hold,
    )
    check(call().contains("cleanupUnknown=true"))
    check(launches == 1 && reads == 1 && originalProcess.killCount == 1)
    repeat(3) {
        val held = call()
        check(held.contains("cleanupUnknown=true") && held.contains("originalPID=40001"))
        check(held.contains("originalBirth=123456789"))
    }
    check(launches == 1 && reads == 1 && originalProcess.killCount == 1)
    originalProcess.alive = false
    check(call().contains("cleanupUnknown=true")) // Exit alone does not prove drained/closed pipes.
    check(launches == 1 && originalProcess.killCount == 1)
    originalProcess.pipesClosed = true
    val resolved = call()
    check(resolved.contains("cleanupUnknown=false"))
    check(launches == 1 && reads == 1) // The resolving call cannot replace the original.
    val fresh = FakeLease(FakeOwnedProcess(40_002).apply { alive = false; pipesClosed = true })
    val next = policy.run(launch = { launches++; fresh }, read = { reads++; "FRESH" }, refused = ::hold)
    check(next == "FRESH" && launches == 2 && reads == 2 && fresh.exactProcess.killCount == 0)
}

private fun assertUnknownTerminationIsNotReplayed() {
    val policy = TrayAccessibilityHelperOwnership()
    val process = FakeOwnedProcess(40_003).apply { throwOnKill = true }
    val original = FakeLease(process)
    var launches = 0
    fun call(): String = policy.run(
        launch = { launches++; original },
        read = { throw IllegalStateException("read failed before its result was known") },
        refused = ::hold,
    )
    check(call().contains("cleanupUnknown=true"))
    repeat(4) { check(call().contains("originalPID=40003")) }
    check(launches == 1 && process.killCount == 1 && original.terminationAttempted)
    process.alive = false
    process.pipesClosed = true
    check(call().contains("cleanupUnknown=false"))
    check(launches == 1 && process.killCount == 1)
}

private fun assertUnknownPipesAndUnboundBirthRetainOriginal() {
    val policy = TrayAccessibilityHelperOwnership()
    val process = FakeOwnedProcess(40_004).apply { alive = false; throwOnPipeRead = true }
    val original = FakeLease(process, birth = null) // Failure before native birth acquisition.
    var launches = 0
    fun call() = policy.run(
        launch = { launches++; original },
        read = { "OBSERVED" },
        refused = ::hold,
    )
    val first = call()
    check(first.contains("cleanupUnknown=true") && first.contains("originalBirth=unavailable"))
    repeat(3) { check(call().contains("originalPID=40004")) }
    check(launches == 1 && process.killCount == 0)
    process.throwOnPipeRead = false
    process.pipesClosed = true
    check(call().contains("cleanupUnknown=false"))
    check(launches == 1)
}

private fun assertOverflowAndCleanupShareOneTerminationAttempt() {
    val policy = TrayAccessibilityHelperOwnership()
    val process = FakeOwnedProcess(40_005)
    val original = FakeLease(process)
    val result = policy.run(
        launch = { original },
        read = { lease ->
            // Models stdout and stderr concurrently reaching an output bound.
            val errors = java.util.concurrent.ConcurrentLinkedQueue<Throwable>()
            val start = CountDownLatch(1)
            val attempts = List(2) {
                Thread {
                    try { check(start.await(2, TimeUnit.SECONDS)); lease.requestTerminationOnce() }
                    catch (failure: Throwable) { errors.add(failure) }
                }.apply { start() }
            }
            start.countDown()
            attempts.forEach { it.join(2_000); check(!it.isAlive) }
            check(errors.isEmpty())
            "UNKNOWN"
        },
        refused = ::hold,
    )
    check(result.contains("cleanupUnknown=true") && process.killCount == 1)
    check(policy.pollOutstanding()!!.originalProcessId == 40_005L)
    check(process.killCount == 1)
}

private fun assertConcurrentCallsCannotReplaceHeldProcess() {
    val policy = TrayAccessibilityHelperOwnership()
    val process = FakeOwnedProcess(40_006)
    val original = FakeLease(process)
    val entered = CountDownLatch(1)
    val release = CountDownLatch(1)
    val launches = AtomicInteger()
    val reads = AtomicInteger()
    val errors = java.util.concurrent.ConcurrentLinkedQueue<Throwable>()
    fun call(block: Boolean) {
        try {
            val result = policy.run(
                launch = { launches.incrementAndGet(); original },
                read = {
                    reads.incrementAndGet()
                    entered.countDown()
                    if (block) check(release.await(2, TimeUnit.SECONDS))
                    "OBSERVED"
                },
                refused = ::hold,
            )
            check(result.contains("cleanupUnknown=true"))
        } catch (failure: Throwable) { errors.add(failure) }
    }
    val first = Thread { call(true) }
    first.start()
    check(entered.await(2, TimeUnit.SECONDS))
    val second = Thread { call(false) }
    second.start()
    release.countDown()
    first.join(2_000); second.join(2_000)
    check(!first.isAlive && !second.isAlive && errors.isEmpty())
    check(launches.get() == 1 && reads.get() == 1 && process.killCount == 1)
}

private class CountingInput : ByteArrayInputStream(byteArrayOf()) {
    var closes = 0
    override fun close() { closes++; super.close() }
}
private class CountingOutput(var throwsAfterClose: Boolean = false) : ByteArrayOutputStream() {
    var closes = 0
    override fun close() {
        closes++
        super.close()
        if (throwsAfterClose) error("stdin closure unknown after close")
    }
}
private class PipeProcess(private val ownPid: Long) : Process() {
    val stdout = CountingInput()
    val stderr = CountingInput()
    val stdin = CountingOutput()
    override fun getOutputStream(): OutputStream = stdin
    override fun getInputStream(): InputStream = stdout
    override fun getErrorStream(): InputStream = stderr
    override fun waitFor(): Int = 0
    override fun waitFor(timeout: Long, unit: TimeUnit): Boolean = true
    override fun exitValue(): Int = 0
    override fun destroy() = error("already-exited fake must never be killed")
    override fun destroyForcibly(): Process = error("already-exited fake must never be killed")
    override fun isAlive(): Boolean = false
    override fun pid(): Long = ownPid
}
private fun realLease(process: Process): TrayOwnedAccessibilityHelper {
    val klass = Class.forName("com.kardinal.vpncontrol.desktop.WindowsTrayAccessibility" + "$" + "NativeHelperLease")
    val constructor = klass.getDeclaredConstructor(Process::class.java)
    constructor.isAccessible = true
    return constructor.newInstance(process) as TrayOwnedAccessibilityHelper
}

private fun assertActualLeaseClosesPipesOnEarlyFailureAndRetainsUnknownClose() {
    val policy = TrayAccessibilityHelperOwnership()
    val process = PipeProcess(40_007)
    var reads = 0
    val failure = runCatching {
        policy.run(
            launch = { realLease(process) },
            read = { reads++; throw IllegalArgumentException("early read failure before pipe initialization") },
            refused = ::hold,
        )
    }.exceptionOrNull()
    check(failure is IllegalArgumentException)
    check(reads == 1 && process.stdout.closes == 1 && process.stderr.closes == 1 && process.stdin.closes == 1)
    check(policy.pollOutstanding() == null)

    val unknownProcess = PipeProcess(40_008).apply { stdin.throwsAfterClose = true }
    val lease = realLease(unknownProcess)
    var launches = 0
    fun call(): String = policy.run(
        launch = { launches++; lease },
        read = { "OBSERVED" },
        refused = ::hold,
    )
    check(call().contains("cleanupUnknown=true"))
    repeat(3) { check(call().contains("originalPID=40008")) }
    check(launches == 1)
    check(unknownProcess.stdin.closes == 1 && unknownProcess.stdout.closes == 1 && unknownProcess.stderr.closes == 1)
}


class WindowsTrayAccessibilityOwnershipTest {
    @kotlin.test.Test
    fun heldNoReplayAndEventuallyClosed() = assertHeldNoReplayAndEventuallyClosed()

    @kotlin.test.Test
    fun unknownTerminationIsNotReplayed() = assertUnknownTerminationIsNotReplayed()

    @kotlin.test.Test
    fun unknownPipesAndUnboundBirthRetainOriginal() = assertUnknownPipesAndUnboundBirthRetainOriginal()

    @kotlin.test.Test
    fun overflowAndCleanupShareOneTerminationAttempt() = assertOverflowAndCleanupShareOneTerminationAttempt()

    @kotlin.test.Test
    fun concurrentCallsCannotReplaceHeldProcess() = assertConcurrentCallsCannotReplaceHeldProcess()

    @kotlin.test.Test
    fun actualLeaseClosesPipesOnEarlyFailureAndRetainsUnknownClose() = assertActualLeaseClosesPipesOnEarlyFailureAndRetainsUnknownClose()

}
