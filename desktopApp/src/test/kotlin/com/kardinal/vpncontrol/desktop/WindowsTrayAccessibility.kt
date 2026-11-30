package com.kardinal.vpncontrol.desktop

import com.sun.jna.Platform
import com.sun.jna.Pointer
import com.sun.jna.platform.win32.Kernel32
import com.sun.jna.platform.win32.User32
import com.sun.jna.platform.win32.WinBase
import com.sun.jna.platform.win32.WinDef
import com.sun.jna.platform.win32.WinNT
import com.sun.jna.ptr.IntByReference
import com.sun.jna.ptr.PointerByReference
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.InputStream
import java.util.Collections
import java.util.concurrent.TimeUnit

/** Observations only. Exact tooltip, Shell rectangle, role/state and taskbar policy belong to the caller. */
internal data class TrayAccessibilityProcess(
    val processId: Int,
    /** Raw GetProcessTimes creation FILETIME (100 ns since 1601), never a rounded Java startInstant. */
    val creationFileTime: Long,
    val executablePath: String,
)

internal data class TrayAccessibilityWindow(
    val hwnd: Long,
    val parentHwnd: Long,
    val className: String,
    val process: TrayAccessibilityProcess,
)

internal data class TrayAccessibilityFacts(
    val accessibleName: String,
    /** MSAA-only; zero sentinel when [uia] supplies its distinct UIA properties. */
    val role: Int,
    val state: Int,
    val physicalBounds: RegionRect,
    val nativeHwnd: Long,
    val rootHwnd: Long,
    val processId: Int,
    /** GA_PARENT chain, inclusive of the accessible HWND and GA_ROOT; no owner-window substitution. */
    val ancestry: List<TrayAccessibilityWindow>,
    val ownerProcess: TrayAccessibilityProcess,
    val helperProcess: TrayAccessibilityProcess,
    val helperParent: TrayAccessibilityProcess,
    val childId: Int,
    val nativeReadElapsedMillis: Long,
    val boundedReadElapsedMillis: Long,
    val diagnostics: List<String>,
    /** Set only by the parent wrapper after its exact owned helper has exited and both pipes drained. */
    val helperExited: Boolean = false,
    val helperOutputDrained: Boolean = false,
    val helperTimeoutMillis: Long = 0,
    val uia: TrayUiaPointEvidence? = null,
    /** Parsed by the parent from this exact owned helper PID; never supplied in the binary fact wire. */
    val helperPhases: List<TrayHelperPhase> = emptyList(),
)

internal sealed interface TrayAccessibilityReadResult {
    data class Observed(val facts: TrayAccessibilityFacts) : TrayAccessibilityReadResult
    data class Refused(val diagnostics: List<String>) : TrayAccessibilityReadResult
}


/** Portable ownership policy: an unclear previous helper always consumes this call as a refusal. */
internal abstract class TrayOwnedAccessibilityHelper {
    abstract val processId: Long
    abstract val nativeBirthFileTime: Long?
    private val terminationBurned = java.util.concurrent.atomic.AtomicBoolean(false)
    @Volatile var terminationFailure: String? = null
        private set
    val terminationAttempted: Boolean get() = terminationBurned.get()

    /** The flag is burned before the OS operation, including when it throws or its outcome is unknown. */
    fun requestTerminationOnce() {
        if (!terminationBurned.compareAndSet(false, true)) return
        try {
            terminateExactOwnedProcess()
        } catch (failure: Throwable) {
            terminationFailure = failure.javaClass.simpleName
        }
    }

    protected abstract fun terminateExactOwnedProcess()
    abstract fun observeExit(waitMillis: Long): Boolean
    /** Must positively establish closure of stdin and both output drains, within the supplied bound. */
    abstract fun finishOwnedPipes(waitMillis: Long): Boolean
    open fun retainedDiagnostics(): List<String> = emptyList()
}

internal data class TrayAccessibilityCleanup(
    val originalProcessId: Long,
    val nativeBirthFileTime: Long?,
    val exited: Boolean,
    val pipesClosed: Boolean,
    val terminationAttempted: Boolean,
    val errors: List<String>,
) {
    val closed: Boolean get() = exited && pipesClosed
    fun diagnostic(): String =
        "cleanupUnknown=${!closed}; originalPID=$originalProcessId; originalBirth=${nativeBirthFileTime ?: "unavailable"}; " +
            "exited=$exited; pipesClosed=$pipesClosed; terminationAttempted=$terminationAttempted" +
            errors.joinToString("; ", prefix = if (errors.isEmpty()) "" else "; ")
}

internal class TrayAccessibilityHelperOwnership {
    private var outstanding: TrayOwnedAccessibilityHelper? = null

    /** A read of a retained helper never launches another helper or retries termination. */
    @Synchronized
    fun pollOutstanding(): TrayAccessibilityCleanup? {
        val original = outstanding ?: return null
        return settle(original, mayTerminate = false).also { if (it.closed) outstanding = null }
    }

    @Synchronized
    fun <T> run(
        launch: () -> TrayOwnedAccessibilityHelper,
        read: (TrayOwnedAccessibilityHelper) -> T,
        refused: (TrayAccessibilityCleanup) -> T,
        closed: (T) -> T = { it },
    ): T {
        outstanding?.let { original ->
            val cleanup = settle(original, mayTerminate = false)
            if (cleanup.closed) outstanding = null
            // Even a newly confirmed closure is a refusal for this call, never a replacement launch.
            return refused(cleanup)
        }
        // launch must return a lease whose constructor only stores the exact Process. No IO/native
        // initialization may happen between ProcessBuilder.start() and this ownership registration.
        val helper = launch()
        outstanding = helper
        val result = runCatching { read(helper) }
        if (result.exceptionOrNull() is InterruptedException) Thread.currentThread().interrupt()
        val cleanup = settle(helper, mayTerminate = true)
        if (cleanup.closed) outstanding = null
        else return refused(cleanup)
        return closed(result.getOrThrow())
    }

    private fun settle(helper: TrayOwnedAccessibilityHelper, mayTerminate: Boolean): TrayAccessibilityCleanup {
        val errors = mutableListOf<String>()
        fun exit(waitMillis: Long): Boolean = try {
            helper.observeExit(waitMillis)
        } catch (failure: Throwable) {
            if (failure is InterruptedException) Thread.currentThread().interrupt()
            errors += "exit observation unavailable: ${failure.javaClass.simpleName}"
            false
        }
        var exited = exit(0)
        if (!exited && mayTerminate) {
            helper.requestTerminationOnce()
            exited = exit(500)
        }
        val pipesClosed = try {
            helper.finishOwnedPipes(500)
        } catch (failure: Throwable) {
            if (failure is InterruptedException) Thread.currentThread().interrupt()
            errors += "pipe closure unavailable: ${failure.javaClass.simpleName}"
            false
        }
        helper.terminationFailure?.let { errors += "single termination attempt outcome unavailable: $it" }
        errors += helper.retainedDiagnostics()
        return TrayAccessibilityCleanup(
            helper.processId, helper.nativeBirthFileTime, exited, pipesClosed,
            helper.terminationAttempted, Collections.unmodifiableList(ArrayList(errors)),
        )
    }
}

/**
 * Exact owned tray rectangle reader. UIA COM calls occur only in an owned bounded helper JVM.
 * The parent retains one outstanding Process through unknown exit/pipe closure; progress is bounded
 * custody, not a timeout cause. WindowsTrayUiaPoint owns the verified UIA ABI and COM memory.
 * The selector independently joins these facts to native AWT HWND/uID, owner birth, Shell geometry,
 * exact tooltip and Explorer ancestry before any frame. No input or accessibility actions occur.
 */
internal object WindowsTrayAccessibility {
    const val TEST_RUNTIME_CLASSPATH_PROPERTY = "vpncontrol.nativeVisualCapture.testRuntimeClasspath"
    private const val CHILD_MODE = "--uia-read"
    private const val WIRE_SCHEMA = 2
    private const val MAX_WIRE_BYTES = 65_536
    private const val MAX_STDERR_BYTES = MAX_TRAY_HELPER_PHASE_BYTES
    private const val MAX_NAME_CHARS = 4_096
    private const val MAX_ANCESTORS = 32
    private const val CLEANUP_WAIT_MILLIS = 500L
    private const val PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    private const val SYNCHRONIZE = 0x00100000
    private const val WAIT_TIMEOUT = 258
    private const val GA_PARENT = 1
    private const val GA_ROOT = 2

    /**
     * Internal fixed-purpose entry point. ownerProcessId must identify this very JVM.
     * The trusted runtime classpath must be supplied by the test task, never java.class.path from
     * a Gradle worker (which may contain only gradle-worker.jar).
     */
    private val helperOwnership = TrayAccessibilityHelperOwnership()

    fun readAtNativeTrayRect(
        rect: RegionRect,
        ownerProcessId: Int,
        timeoutMillis: Long = 5_000,
    ): TrayAccessibilityReadResult {
        if (!Platform.isWindows()) return refused("tray accessibility unavailable: this host is not Windows")
        // Poll the original before inspecting or launching any replacement, including on bad input.
        helperOwnership.pollOutstanding()?.let {
            return refused("previous tray accessibility helper retained; ${it.diagnostic()}; no replacement launched")
        }
        if (ownerProcessId.toLong() != ProcessHandle.current().pid()) {
            return refused("owner PID is not the calling capture JVM")
        }
        if (rect.isEmpty || timeoutMillis !in 1..30_000) return refused("invalid rectangle or timeout")
        val classpath = System.getProperty(TEST_RUNTIME_CLASSPATH_PROPERTY)
            ?.takeIf { it.isNotBlank() } ?: return refused("trusted test runtime classpath is absent")
        val started = System.nanoTime()
        return try {
            HeldProcesses().use { ownerProof ->
                val owner = ownerProof.read(ownerProcessId)
                val java = File(System.getProperty("java.home"), "bin/java.exe")
                if (!java.isFile) return refused("current JVM's Windows java.exe is unavailable")
                val command = listOf(
                    java.absolutePath, "-cp", classpath, WindowsTrayAccessibility::class.java.name,
                    CHILD_MODE, rect.left.toString(), rect.top.toString(), rect.right.toString(),
                    rect.bottom.toString(), ownerProcessId.toString(), owner.creationFileTime.toString(),
                )
                val builder = ProcessBuilder(command)
                for (key in listOf("JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "JAVA_OPTS", "CLASSPATH")) {
                    builder.environment().remove(key)
                }
                helperOwnership.run(
                    // NativeHelperLease's constructor only stores the Process; registration precedes
                    // stdin closure, pipe/thread setup, PID/birth lookup, and every native read.
                    launch = { NativeHelperLease(builder.start()) },
                    read = { lease ->
                        readOwnedHelper(lease as NativeHelperLease, rect, owner, ownerProof, started, timeoutMillis)
                    },
                    refused = { cleanup -> refused("tray accessibility helper cleanup held; ${cleanup.diagnostic()}") },
                    closed = { result ->
                        if (result is TrayAccessibilityReadResult.Observed) {
                            val elapsed = elapsedMillis(started)
                            if (elapsed > timeoutMillis) refused("tray accessibility helper proof exceeded its deadline")
                            else TrayAccessibilityReadResult.Observed(
                                result.facts.copy(
                                    boundedReadElapsedMillis = elapsed, helperExited = true,
                                    helperOutputDrained = true, helperTimeoutMillis = timeoutMillis,
                                ),
                            )
                        } else result
                    },
                )
            }
        } catch (failure: InterruptedException) {
            Thread.currentThread().interrupt()
            refused("tray accessibility read interrupted")
        } catch (failure: Exception) {
            refused("tray accessibility proof unavailable: ${failure.javaClass.simpleName}: ${failure.message.orEmpty().take(300)}")
        } catch (failure: LinkageError) {
            refused("tray accessibility native binding unavailable: ${failure.javaClass.simpleName}")
        }
    }

    private fun readOwnedHelper(
        lease: NativeHelperLease,
        rect: RegionRect,
        owner: TrayAccessibilityProcess,
        ownerProof: HeldProcesses,
        started: Long,
        timeoutMillis: Long,
    ): TrayAccessibilityReadResult {
        lease.bindRequest(rect)
        lease.startPipes()
        HeldProcesses().use { childProof ->
            val expectedChild = childProof.read(Math.toIntExact(lease.processId))
            lease.bindNativeBirth(expectedChild.creationFileTime)
            val remaining = timeoutMillis - elapsedMillis(started)
            if (remaining <= 0 || !lease.observeExit(remaining)) {
                return refused("tray accessibility helper timed out; requestedRect=$rect; owned helper pid=${lease.processId}; ${lease.progressDiagnostic()}")
            }
            if (!lease.finishOwnedPipes(CLEANUP_WAIT_MILLIS)) return refused("helper pipes did not positively close")
            val stdout = lease.stdout ?: return refused("helper stdout unavailable")
            val stderr = lease.stderr ?: return refused("helper stderr unavailable")
            if (stdout.overflow || stderr.overflow) return refused("helper output exceeded its bound")
            if (stdout.failure != null || stderr.failure != null) return refused("helper output read failed")
            if (lease.child.exitValue() != 0) return refused(
                "tray accessibility helper exited with code ${lease.child.exitValue()}; stderr=" +
                    String(stderr.bytes(), Charsets.UTF_8).take(1_024),
            )
            val progress = parseTrayHelperProgress(stderr.bytes(), lease.processId, streamClosed = true)
            if (!progress.valid || !progress.complete || progress.phases.lastOrNull() != TrayHelperPhase.DONE) {
                return refused("helper has no complete bounded phase custody: ${progress.diagnostic()}")
            }
            if (elapsedMillis(started) > timeoutMillis) return refused("tray accessibility helper exceeded its deadline")
            val decoded = decode(stdout.bytes())
            ownerProof.verify()
            if (decoded is TrayAccessibilityReadResult.Observed) {
                val facts = decoded.facts
                if (facts.helperProcess != expectedChild || facts.helperParent != owner || facts.ownerProcess != owner) {
                    return refused("helper or parent PID/birth/executable identity did not match")
                }
            }
            return if (decoded is TrayAccessibilityReadResult.Observed) decoded.copy(
                facts = decoded.facts.copy(helperPhases = progress.phases),
            ) else decoded
        }
    }

    /** Exact Process ownership survives every return/exception until exit and all pipe closures prove. */
    private class NativeHelperLease(val child: Process) : TrayOwnedAccessibilityHelper() {
        override val processId: Long get() = child.pid()
        @Volatile private var birth: Long? = null
        private var requestedRect: RegionRect? = null
        override val nativeBirthFileTime: Long? get() = birth
        var stdout: BoundedDrain? = null
            private set
        var stderr: BoundedDrain? = null
            private set
        @Volatile private var stdinClosed = false
        private var stdinClose: Thread? = null
        private var stdinCloseAttempted = false

        fun bindRequest(rectangle: RegionRect) {
            check(requestedRect == null || requestedRect == rectangle)
            requestedRect = rectangle
        }

        fun progressDiagnostic(): String =
            parseTrayHelperProgress(stderr?.snapshot() ?: byteArrayOf(), processId,
                stderr?.finishedAndClosed == true).diagnostic()

        override fun retainedDiagnostics(): List<String> =
            listOf("requestedRect=${requestedRect ?: "unavailable"}", progressDiagnostic())

        fun bindNativeBirth(value: Long) {
            check(birth == null || birth == value)
            birth = value
        }

        fun startPipes() {
            if (stdinClose == null) {
                stdinClose = Thread {
                    try {
                        child.outputStream.close()
                        stdinClosed = true
                    } catch (_: Exception) {
                        // Unknown closure is retained, never replayed as a new helper.
                    }
                }.apply { isDaemon = true; name = "vpn-control-msaa-proof-stdin-close" }
            }
            if (!stdinCloseAttempted) {
                stdinCloseAttempted = true
                stdinClose!!.start()
            }
            if (stdout == null) stdout = BoundedDrain(child.inputStream, MAX_WIRE_BYTES, ::requestTerminationOnce)
            stdout!!.startOnce()
            if (stderr == null) stderr = BoundedDrain(child.errorStream, MAX_STDERR_BYTES, ::requestTerminationOnce)
            stderr!!.startOnce()
        }

        override fun terminateExactOwnedProcess() { child.destroyForcibly() }

        override fun observeExit(waitMillis: Long): Boolean {
            if (!child.isAlive) {
                child.exitValue()
                return true
            }
            if (waitMillis <= 0 || !child.waitFor(waitMillis, TimeUnit.MILLISECONDS)) return false
            child.exitValue()
            return true
        }

        override fun finishOwnedPipes(waitMillis: Long): Boolean {
            startPipes()
            val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(waitMillis)
            fun remaining(): Long = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime()).coerceAtLeast(0)
            val inputWait = remaining()
            if (inputWait > 0) stdinClose!!.join(inputWait)
            val outputWait = remaining()
            if (outputWait > 0) stdout!!.join(outputWait)
            val errorWait = remaining()
            if (errorWait > 0) stderr!!.join(errorWait)
            return stdinClosed && !stdinClose!!.isAlive && stdout!!.finishedAndClosed && stderr!!.finishedAndClosed
        }
    }

    /** Fixed internal child mode, never an arbitrary command, file path or stdin protocol. */
    @JvmStatic
    fun main(args: Array<String>) {
        val progress = TrayHelperPhaseWriter(ProcessHandle.current().pid())
        progress.enter(TrayHelperPhase.JVM_ENTRY)
        val result = try {
            require(Platform.isWindows()) { "Windows tray accessibility unavailable" }
            require(args.size == 7 && args[0] == CHILD_MODE) { "invalid internal helper invocation" }
            val rect = RegionRect(args[1].toInt(), args[2].toInt(), args[3].toInt(), args[4].toInt())
            require(!rect.isEmpty) { "empty native rectangle" }
            val expectedOwnerPid = args[5].toInt()
            val expectedOwnerBirth = args[6].toLong()
            progress.enter(TrayHelperPhase.PARENT_CHECK)
            require(ProcessHandle.current().parent().orElseThrow().pid() == expectedOwnerPid.toLong()) {
                "helper parent does not match capture owner"
            }
            HeldProcesses().use { processes ->
                progress.enter(TrayHelperPhase.PARENT_NATIVE_PROOF)
                val parent = processes.read(expectedOwnerPid)
                require(parent.creationFileTime == expectedOwnerBirth) { "capture owner process birth changed" }
                progress.enter(TrayHelperPhase.SELF_NATIVE_PROOF)
                val self = processes.read(Kernel32.INSTANCE.GetCurrentProcessId())
                val facts = readUia(rect, parent, self, processes, progress)
                progress.enter(TrayHelperPhase.VERIFY_PROCESSES)
                processes.verify()
                TrayAccessibilityReadResult.Observed(facts)
            }
        } catch (failure: Exception) {
            refused("tray accessibility proof unavailable: ${failure.javaClass.simpleName}: ${failure.message.orEmpty().take(300)}")
        } catch (failure: LinkageError) {
            refused("tray accessibility native binding unavailable: ${failure.javaClass.simpleName}")
        }
        progress.enter(TrayHelperPhase.WIRE_ENCODE)
        val wire = encode(result)
        progress.enter(TrayHelperPhase.WIRE_WRITE)
        System.out.write(wire)
        System.out.flush()
        progress.enter(TrayHelperPhase.DONE)
    }

    private fun readUia(
        rect: RegionRect,
        owner: TrayAccessibilityProcess,
        helper: TrayAccessibilityProcess,
        processes: HeldProcesses,
        progress: TrayHelperPhaseWriter,
    ): TrayAccessibilityFacts {
        val started = System.nanoTime()
        var nativeHwnd = 0L
        var rootHwnd = 0L
        var ancestry: List<TrayAccessibilityWindow> = emptyList()
        val uia = WindowsTrayUiaPoint.read(rect, progress::enter) { point ->
            progress.enter(TrayHelperPhase.NATIVE_ANCESTRY)
            nativeHwnd = point.nativeJoin.nativeWindow
            rootHwnd = handleValue(User32.INSTANCE.GetAncestor(asHwnd(nativeHwnd), GA_ROOT))
            check(rootHwnd != 0L) { "UIA native taskbar root unavailable" }
            ancestry = readAncestry(nativeHwnd, rootHwnd, processes)
            check(readAncestry(nativeHwnd, rootHwnd, processes) == ancestry &&
                handleValue(User32.INSTANCE.GetAncestor(asHwnd(nativeHwnd), GA_ROOT)) == rootHwnd
            ) { "UIA/native ancestry changed during observation" }
        }
        return TrayAccessibilityFacts(
            uia.button?.name ?: uia.point.name, 0, 0, trayUiaCaptureBounds(uia, rect), nativeHwnd, rootHwnd,
            uia.point.processId, immutable(ancestry), owner, helper, owner, 0, elapsedMillis(started), 0,
            immutable(listOf("UIA point and raw-parent facts; exact Shell/icon/button policy remains required")),
            uia = uia,
        )
    }

    private fun readAncestry(hwnd: Long, root: Long, processes: HeldProcesses): List<TrayAccessibilityWindow> {
        val chain = mutableListOf<TrayAccessibilityWindow>()
        val seen = mutableSetOf<Long>()
        var current = hwnd
        while (true) {
            check(chain.size < MAX_ANCESTORS && seen.add(current)) { "native ancestry is cyclic or exceeds bound" }
            val window = asHwnd(current)
            check(User32.INSTANCE.IsWindow(window)) { "native window disappeared" }
            val pid = IntByReference()
            check(User32.INSTANCE.GetWindowThreadProcessId(window, pid) != 0 && pid.value > 0) { "window PID unavailable" }
            val process = processes.read(pid.value)
            val classChars = CharArray(256)
            val length = User32.INSTANCE.GetClassName(window, classChars, classChars.size)
            check(length in 1 until classChars.lastIndex) { "window class unavailable or truncated" }
            val parent = if (current == root) 0L else handleValue(User32.INSTANCE.GetAncestor(window, GA_PARENT))
            check(current == root || parent != 0L) { "native ancestry ended before root" }
            chain += TrayAccessibilityWindow(current, parent, String(classChars, 0, length), process)
            if (current == root) return chain
            current = parent
        }
    }

    private class HeldProcesses : AutoCloseable {
        private data class Held(val handle: WinNT.HANDLE, val identity: TrayAccessibilityProcess)
        private val held = linkedMapOf<Int, Held>()

        fun read(pid: Int): TrayAccessibilityProcess {
            held[pid]?.let { return it.identity }
            check(pid > 0) { "invalid process PID" }
            val handle = Kernel32.INSTANCE.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION or SYNCHRONIZE, false, pid)
            check(handle != null && Pointer.nativeValue(handle.pointer) != 0L) { "cannot hold process pid=$pid" }
            try {
                check(Kernel32.INSTANCE.GetProcessId(handle) == pid) { "process PID changed" }
                check(Kernel32.INSTANCE.WaitForSingleObject(handle, 0) == WAIT_TIMEOUT) { "process pid=$pid exited" }
                val birth = birth(handle)
                val buffer = CharArray(4_097)
                val length = IntByReference(buffer.size)
                check(Kernel32.INSTANCE.QueryFullProcessImageName(handle, 0, buffer, length)) { "process image unavailable pid=$pid" }
                check(length.value in 1 until buffer.size) { "process image absent or truncated" }
                val identity = TrayAccessibilityProcess(pid, birth, String(buffer, 0, length.value))
                held[pid] = Held(handle, identity)
                return identity
            } catch (failure: Throwable) {
                Kernel32.INSTANCE.CloseHandle(handle)
                throw failure
            }
        }

        fun verify() {
            for ((pid, process) in held) {
                check(Kernel32.INSTANCE.GetProcessId(process.handle) == pid &&
                    Kernel32.INSTANCE.WaitForSingleObject(process.handle, 0) == WAIT_TIMEOUT &&
                    birth(process.handle) == process.identity.creationFileTime
                ) { "held process identity changed/exited pid=$pid" }
            }
        }

        override fun close() {
            var failed = false
            for (process in held.values) if (!Kernel32.INSTANCE.CloseHandle(process.handle)) failed = true
            held.clear()
            check(!failed) { "held process handle cleanup failed" }
        }

        private fun birth(handle: WinNT.HANDLE): Long {
            val creation = WinBase.FILETIME()
            check(Kernel32.INSTANCE.GetProcessTimes(handle, creation, WinBase.FILETIME(), WinBase.FILETIME(), WinBase.FILETIME())) {
                "GetProcessTimes unavailable"
            }
            return (creation.dwHighDateTime.toLong() shl 32) or (creation.dwLowDateTime.toLong() and 0xffffffffL)
        }
    }

    /** Both pipes drain concurrently; output overflow destroys only the exact owned helper. */
    private class BoundedDrain(
        private val input: InputStream,
        private val limit: Int,
        private val onOverflow: () -> Unit,
    ) {
        private val output = ByteArrayOutputStream()
        @Volatile private var pipeClosed = false
        private var startAttempted = false
        @Volatile var overflow = false
            private set
        @Volatile var failure: Exception? = null
            private set
        private val thread = Thread {
            try {
                val stream = input
                run {
                    val buffer = ByteArray(1_024)
                    while (true) {
                        val count = stream.read(buffer)
                        if (count < 0) break
                        if (output.size() + count > limit) {
                            overflow = true
                            onOverflow()
                            break
                        }
                        synchronized(output) { output.write(buffer, 0, count) }
                    }
                }
            } catch (error: Exception) {
                failure = error
            } finally {
                try { input.close(); pipeClosed = true } catch (error: Exception) { failure = error }
            }
        }.apply { isDaemon = true; name = "vpn-control-msaa-proof-output" }
        val finishedAndClosed: Boolean get() = startAttempted && !thread.isAlive && pipeClosed
        fun startOnce() {
            if (startAttempted) return
            startAttempted = true
            thread.start()
        }
        fun join(millis: Long) = thread.join(millis)
        fun snapshot(): ByteArray = synchronized(output) { output.toByteArray() }
        fun bytes(): ByteArray { check(finishedAndClosed); return snapshot() }
    }

    private fun encode(result: TrayAccessibilityReadResult): ByteArray {
        val output = ByteArrayOutputStream()
        DataOutputStream(output).use { wire ->
            wire.writeInt(WIRE_SCHEMA)
            wire.writeBoolean(result is TrayAccessibilityReadResult.Observed)
            when (result) {
                is TrayAccessibilityReadResult.Refused -> wire.writeUTF(result.diagnostics.joinToString("; ").take(1_024))
                is TrayAccessibilityReadResult.Observed -> with(result.facts) {
                    wire.writeUTF(accessibleName)
                    wire.writeInt(role); wire.writeInt(state)
                    wire.writeInt(physicalBounds.left); wire.writeInt(physicalBounds.top)
                    wire.writeInt(physicalBounds.right); wire.writeInt(physicalBounds.bottom)
                    wire.writeLong(nativeHwnd); wire.writeLong(rootHwnd); wire.writeInt(processId)
                    writeProcess(wire, ownerProcess); writeProcess(wire, helperProcess); writeProcess(wire, helperParent)
                    wire.writeInt(childId); wire.writeLong(nativeReadElapsedMillis)
                    wire.writeBoolean(uia != null)
                    if (uia != null) {
                        wire.writeInt(uia.nativeJoinIndex)
                        wire.writeInt(uia.path.size)
                        for (element in uia.path) {
                            wire.writeInt(element.runtimeId.size)
                            element.runtimeId.forEach(wire::writeInt)
                            wire.writeUTF(element.name); wire.writeInt(element.controlType)
                            wire.writeBoolean(element.enabled); wire.writeBoolean(element.offscreen)
                            wire.writeInt(element.bounds.left); wire.writeInt(element.bounds.top)
                            wire.writeInt(element.bounds.right); wire.writeInt(element.bounds.bottom)
                            wire.writeInt(element.processId); wire.writeLong(element.nativeWindow)
                        }
                    }
                    wire.writeInt(ancestry.size)
                    for (window in ancestry) {
                        wire.writeLong(window.hwnd); wire.writeLong(window.parentHwnd)
                        wire.writeUTF(window.className); writeProcess(wire, window.process)
                    }
                }
            }
        }
        val bytes = output.toByteArray()
        return if (bytes.size <= MAX_WIRE_BYTES) bytes else encode(refused("tray accessibility proof exceeded wire bound"))
    }

    private fun decode(bytes: ByteArray): TrayAccessibilityReadResult {
        check(bytes.size <= MAX_WIRE_BYTES)
        DataInputStream(ByteArrayInputStream(bytes)).use { wire ->
            check(wire.readInt() == WIRE_SCHEMA) { "invalid helper wire version" }
            val result = if (!wire.readBoolean()) {
                refused(wire.readUTF())
            } else {
                val name = wire.readUTF()
                check(name.length in 1..MAX_NAME_CHARS)
                val role = wire.readInt()
                val state = wire.readInt()
                val rect = RegionRect(wire.readInt(), wire.readInt(), wire.readInt(), wire.readInt())
                val hwnd = wire.readLong()
                val root = wire.readLong()
                val pid = wire.readInt()
                val owner = readProcess(wire)
                val helper = readProcess(wire)
                val parent = readProcess(wire)
                val childId = wire.readInt()
                val elapsed = wire.readLong()
                val uia = if (wire.readBoolean()) {
                    val join = wire.readInt()
                    val pathCount = wire.readInt()
                    check(pathCount in 1..16 && join in 0 until pathCount)
                    val path = List(pathCount) {
                        val runtimeCount = wire.readInt()
                        check(runtimeCount in 1..64)
                        val runtimeId = immutable(List(runtimeCount) { wire.readInt() })
                        TrayUiaElement(runtimeId, wire.readUTF(), wire.readInt(), wire.readBoolean(), wire.readBoolean(),
                            RegionRect(wire.readInt(), wire.readInt(), wire.readInt(), wire.readInt()),
                            wire.readInt(), wire.readLong()).also {
                            check(it.name.length <= 4_096 && it.processId > 0)
                        }
                    }
                    TrayUiaPointEvidence(immutable(path), join)
                } else null
                val count = wire.readInt()
                check(count in 1..MAX_ANCESTORS)
                val ancestry = List(count) {
                    TrayAccessibilityWindow(wire.readLong(), wire.readLong(), wire.readUTF(), readProcess(wire))
                }
                check(!rect.isEmpty && hwnd != 0L && root != 0L && pid > 0 && elapsed >= 0)
                check(ancestry.first().hwnd == hwnd && ancestry.last().hwnd == root && ancestry.first().process.processId == pid)
                TrayAccessibilityReadResult.Observed(
                    TrayAccessibilityFacts(name, role, state, rect, hwnd, root, pid, immutable(ancestry),
                        owner, helper, parent, childId, elapsed, 0,
                        immutable(listOf("read-only tray accessibility observation; exact tray policy is caller-owned")), uia = uia),
                )
            }
            check(wire.available() == 0) { "trailing helper output" }
            return result
        }
    }

    private fun writeProcess(wire: DataOutputStream, process: TrayAccessibilityProcess) {
        wire.writeInt(process.processId); wire.writeLong(process.creationFileTime); wire.writeUTF(process.executablePath)
    }

    private fun readProcess(wire: DataInputStream): TrayAccessibilityProcess =
        TrayAccessibilityProcess(wire.readInt(), wire.readLong(), wire.readUTF()).also {
            check(it.processId > 0 && it.creationFileTime > 0 && it.executablePath.length in 1..4_096)
        }

    private fun asHwnd(value: Long): WinDef.HWND = WinDef.HWND(Pointer.createConstant(value))
    private fun handleValue(value: WinDef.HWND?): Long = Pointer.nativeValue(value?.pointer)
    private fun elapsedMillis(started: Long): Long = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started)
    private fun refused(message: String): TrayAccessibilityReadResult.Refused =
        TrayAccessibilityReadResult.Refused(immutable(listOf(message)))
    private fun <T> immutable(values: Collection<T>): List<T> = Collections.unmodifiableList(ArrayList(values))
}
