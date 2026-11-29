package com.kardinal.vpncontrol.desktop

import com.sun.jna.Function
import com.sun.jna.Native
import com.sun.jna.Platform
import com.sun.jna.Pointer
import com.sun.jna.platform.win32.Kernel32
import com.sun.jna.platform.win32.Ole32
import com.sun.jna.platform.win32.OleAuto
import com.sun.jna.platform.win32.User32
import com.sun.jna.platform.win32.Variant
import com.sun.jna.platform.win32.WinBase
import com.sun.jna.platform.win32.WinDef
import com.sun.jna.platform.win32.WinNT
import com.sun.jna.platform.win32.WTypes
import com.sun.jna.ptr.IntByReference
import com.sun.jna.ptr.PointerByReference
import com.sun.jna.win32.StdCallLibrary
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
        return TrayAccessibilityCleanup(
            helper.processId, helper.nativeBirthFileTime, exited, pipesClosed,
            helper.terminationAttempted, Collections.unmodifiableList(ArrayList(errors)),
        )
    }
}

/**
 * Read-only MSAA adapter for an exact Shell_NotifyIconGetRect rectangle supplied by our capture.
 *
 * There is no timeout argument to AccessibleObjectFromPoint or IAccessible. All COM activity,
 * including Release/CoUninitialize, therefore runs in an owned, bounded JVM subprocess. Only that
 * exact Process is destroyed on timeout/overflow. No clicks, focus, accessibility actions, registry
 * reads/writes, Shell promotion or guessed rectangles occur here. A returned observation is not an
 * accepted tray identity: the caller must check its exact current tooltip, pushbutton role (43),
 * visible/enabled/non-offscreen state, exact rectangle and independently known Explorer ancestry,
 * and re-read the native AWT HWND/uID/process birth and Shell rectangle around frame capture.
 *
 * ABI sources:
 * https://learn.microsoft.com/en-us/windows/win32/api/oleacc/nf-oleacc-accessibleobjectfrompoint
 * https://learn.microsoft.com/en-us/windows/win32/api/oleacc/nn-oleacc-iaccessible
 * https://github.com/microsoft/win32metadata/blob/main/generation/WinSDK/RecompiledIdlHeaders/um/oleacc.h
 * https://github.com/java-native-access/jna/blob/5.13.0/contrib/platform/src/com/sun/jna/platform/win32/Variant.java
 *
 * POINT and input VARIANTs are by value, output VARIANTs by pointer, Win32 long is 32 bits, and COM
 * vtable methods use stdcall. The SDK's IAccessible vtable defines name=10, role=13, state=14,
 * location=22 and Release=2 after IUnknown/IDispatch. Returned BSTR/VARIANT/interface ownership
 * is released in finally blocks on every completed path. Forced termination bounds an unavailable
 * COM server; it cannot promise that a hung server completed its own cleanup.
 */
internal object WindowsTrayAccessibility {
    const val TEST_RUNTIME_CLASSPATH_PROPERTY = "vpncontrol.nativeVisualCapture.testRuntimeClasspath"
    private const val CHILD_MODE = "--msaa-read"
    private const val WIRE_SCHEMA = 1
    private const val MAX_WIRE_BYTES = 65_536
    private const val MAX_STDERR_BYTES = 8_192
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
        if (!Platform.isWindows()) return refused("MSAA unavailable: this host is not Windows")
        // Poll the original before inspecting or launching any replacement, including on bad input.
        helperOwnership.pollOutstanding()?.let {
            return refused("previous MSAA helper retained; ${it.diagnostic()}; no replacement launched")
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
                        readOwnedHelper(lease as NativeHelperLease, owner, ownerProof, started, timeoutMillis)
                    },
                    refused = { cleanup -> refused("MSAA helper cleanup held; ${cleanup.diagnostic()}") },
                    closed = { result ->
                        if (result is TrayAccessibilityReadResult.Observed) {
                            val elapsed = elapsedMillis(started)
                            if (elapsed > timeoutMillis) refused("MSAA helper proof exceeded its deadline")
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
            refused("MSAA read interrupted")
        } catch (failure: Exception) {
            refused("MSAA proof unavailable: ${failure.javaClass.simpleName}: ${failure.message.orEmpty().take(300)}")
        } catch (failure: LinkageError) {
            refused("MSAA native binding unavailable: ${failure.javaClass.simpleName}")
        }
    }

    private fun readOwnedHelper(
        lease: NativeHelperLease,
        owner: TrayAccessibilityProcess,
        ownerProof: HeldProcesses,
        started: Long,
        timeoutMillis: Long,
    ): TrayAccessibilityReadResult {
        lease.startPipes()
        HeldProcesses().use { childProof ->
            val expectedChild = childProof.read(Math.toIntExact(lease.processId))
            lease.bindNativeBirth(expectedChild.creationFileTime)
            val remaining = timeoutMillis - elapsedMillis(started)
            if (remaining <= 0 || !lease.observeExit(remaining)) {
                return refused("MSAA helper timed out; owned helper pid=${lease.processId}")
            }
            if (!lease.finishOwnedPipes(CLEANUP_WAIT_MILLIS)) return refused("helper pipes did not positively close")
            val stdout = lease.stdout ?: return refused("helper stdout unavailable")
            val stderr = lease.stderr ?: return refused("helper stderr unavailable")
            if (stdout.overflow || stderr.overflow) return refused("helper output exceeded its bound")
            if (stdout.failure != null || stderr.failure != null) return refused("helper output read failed")
            if (lease.child.exitValue() != 0) return refused(
                "MSAA helper exited with code ${lease.child.exitValue()}; stderr=" +
                    String(stderr.bytes(), Charsets.UTF_8).take(1_024),
            )
            if (stderr.bytes().isNotEmpty()) return refused(
                "MSAA helper emitted stderr: " + String(stderr.bytes(), Charsets.UTF_8).take(1_024),
            )
            if (elapsedMillis(started) > timeoutMillis) return refused("MSAA helper exceeded its deadline")
            val decoded = decode(stdout.bytes())
            ownerProof.verify()
            if (decoded is TrayAccessibilityReadResult.Observed) {
                val facts = decoded.facts
                if (facts.helperProcess != expectedChild || facts.helperParent != owner || facts.ownerProcess != owner) {
                    return refused("helper or parent PID/birth/executable identity did not match")
                }
            }
            return decoded
        }
    }

    /** Exact Process ownership survives every return/exception until exit and all pipe closures prove. */
    private class NativeHelperLease(val child: Process) : TrayOwnedAccessibilityHelper() {
        override val processId: Long get() = child.pid()
        @Volatile private var birth: Long? = null
        override val nativeBirthFileTime: Long? get() = birth
        var stdout: BoundedDrain? = null
            private set
        var stderr: BoundedDrain? = null
            private set
        @Volatile private var stdinClosed = false
        private var stdinClose: Thread? = null
        private var stdinCloseAttempted = false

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
        val result = try {
            require(Platform.isWindows()) { "Windows MSAA unavailable" }
            require(args.size == 7 && args[0] == CHILD_MODE) { "invalid internal helper invocation" }
            val rect = RegionRect(args[1].toInt(), args[2].toInt(), args[3].toInt(), args[4].toInt())
            require(!rect.isEmpty) { "empty native rectangle" }
            val expectedOwnerPid = args[5].toInt()
            val expectedOwnerBirth = args[6].toLong()
            require(ProcessHandle.current().parent().orElseThrow().pid() == expectedOwnerPid.toLong()) {
                "helper parent does not match capture owner"
            }
            HeldProcesses().use { processes ->
                val parent = processes.read(expectedOwnerPid)
                require(parent.creationFileTime == expectedOwnerBirth) { "capture owner process birth changed" }
                val self = processes.read(Kernel32.INSTANCE.GetCurrentProcessId())
                val facts = readMsaa(rect, parent, self, processes)
                processes.verify()
                TrayAccessibilityReadResult.Observed(facts)
            }
        } catch (failure: Exception) {
            refused("MSAA proof unavailable: ${failure.javaClass.simpleName}: ${failure.message.orEmpty().take(300)}")
        } catch (failure: LinkageError) {
            refused("MSAA native binding unavailable: ${failure.javaClass.simpleName}")
        }
        val wire = encode(result)
        System.out.write(wire)
        System.out.flush()
    }

    private fun readMsaa(
        rect: RegionRect,
        owner: TrayAccessibilityProcess,
        helper: TrayAccessibilityProcess,
        processes: HeldProcesses,
    ): TrayAccessibilityFacts {
        val started = System.nanoTime()
        val initialized = Ole32.INSTANCE.CoInitializeEx(null, Ole32.COINIT_APARTMENTTHREADED).toInt()
        check(initialized == 0 || initialized == 1) { "CoInitializeEx HRESULT=$initialized" }
        try {
            val objectOut = PointerByReference()
            val child = Variant.VARIANT()
            OleAuto.INSTANCE.VariantInit(child)
            try {
                val x = Math.toIntExact(rect.left.toLong() + (rect.right.toLong() - rect.left) / 2)
                val y = Math.toIntExact(rect.top.toLong() + (rect.bottom.toLong() - rect.top) / 2)
                // The outer finally also covers a binding exception after an out-pointer was assigned.
                val hr = oleacc.AccessibleObjectFromPoint(WinDef.POINT.ByValue(x, y), objectOut, child).toInt()
                val pointer = objectOut.value
                run {
                    check(hr == 0 && pointer != null) { "AccessibleObjectFromPoint HRESULT=$hr or null interface" }
                    check(child.varType.toInt() == Variant.VT_I4) { "point child is not VT_I4" }
                    val childId = child.intValue()
                    val input = Variant.VARIANT.ByValue(child)
                    val name = readName(pointer, input)
                    val role = readIntegerVariant(pointer, 13, input, "get_accRole")
                    val state = readIntegerVariant(pointer, 14, input, "get_accState")
                    val bounds = readLocation(pointer, input)
                    val hwnd = accessibleWindow(pointer)
                    val root = handleValue(User32.INSTANCE.GetAncestor(asHwnd(hwnd), GA_ROOT))
                    check(root != 0L) { "accessible native root unavailable" }
                    val ancestry = readAncestry(hwnd, root, processes)
                    // Do not return a mixed observation if accessibility or native ancestry changes mid-read.
                    check(readName(pointer, input) == name &&
                        readIntegerVariant(pointer, 13, input, "get_accRole") == role &&
                        readIntegerVariant(pointer, 14, input, "get_accState") == state &&
                        readLocation(pointer, input) == bounds && accessibleWindow(pointer) == hwnd &&
                        handleValue(User32.INSTANCE.GetAncestor(asHwnd(hwnd), GA_ROOT)) == root &&
                        readAncestry(hwnd, root, processes) == ancestry
                    ) { "MSAA/native identity changed during observation" }
                    return TrayAccessibilityFacts(
                        name, role, state, bounds, hwnd, root, ancestry.first().process.processId,
                        immutable(ancestry), owner, helper, owner, childId, elapsedMillis(started), 0,
                        immutable(listOf("read-only MSAA point observation; caller must validate exact tray policy")),
                    )
                }
            } finally {
                try {
                    objectOut.value?.let { invoke(it, 2) }
                } finally {
                    check(OleAuto.INSTANCE.VariantClear(child).toInt() == 0) { "point VARIANT cleanup failed" }
                }
            }
        } finally {
            Ole32.INSTANCE.CoUninitialize()
        }
    }

    private fun readName(pointer: Pointer, child: Variant.VARIANT.ByValue): String {
        val out = PointerByReference()
        try {
            check(invoke(pointer, 10, child, out) == 0) { "get_accName failed" }
            val value = out.value ?: error("accessible name unavailable")
            val bstr = WTypes.BSTR(value)
            val length = OleAuto.INSTANCE.SysStringLen(bstr)
            check(length in 1..MAX_NAME_CHARS) { "accessible name absent or exceeds bound" }
            return bstr.value
        } finally {
            out.value?.let { OleAuto.INSTANCE.SysFreeString(WTypes.BSTR(it)) }
        }
    }

    private fun readIntegerVariant(pointer: Pointer, slot: Int, child: Variant.VARIANT.ByValue, label: String): Int {
        val out = Variant.VARIANT()
        OleAuto.INSTANCE.VariantInit(out)
        try {
            check(invoke(pointer, slot, child, out) == 0) { "$label failed" }
            check(out.varType.toInt() == Variant.VT_I4) { "$label did not return VT_I4" }
            return out.intValue()
        } finally {
            check(OleAuto.INSTANCE.VariantClear(out).toInt() == 0) { "$label VARIANT cleanup failed" }
        }
    }

    private fun readLocation(pointer: Pointer, child: Variant.VARIANT.ByValue): RegionRect {
        val left = IntByReference()
        val top = IntByReference()
        val width = IntByReference()
        val height = IntByReference()
        check(invoke(pointer, 22, left, top, width, height, child) == 0) { "accLocation failed" }
        check(width.value > 0 && height.value > 0) { "accessible physical bounds unavailable" }
        return RegionRect(left.value, top.value, Math.addExact(left.value, width.value), Math.addExact(top.value, height.value))
    }

    private fun accessibleWindow(pointer: Pointer): Long {
        val out = PointerByReference()
        check(oleacc.WindowFromAccessibleObject(pointer, out).toInt() == 0) { "WindowFromAccessibleObject failed" }
        return Pointer.nativeValue(out.value).also { check(it != 0L) { "accessible HWND unavailable" } }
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

    interface OleaccApi : StdCallLibrary {
        fun AccessibleObjectFromPoint(point: WinDef.POINT.ByValue, accessible: PointerByReference, child: Variant.VARIANT): WinNT.HRESULT
        fun WindowFromAccessibleObject(accessible: Pointer, window: PointerByReference): WinNT.HRESULT
    }

    // None of these DLLs is loaded when this adapter is merely compiled/loaded on macOS or Linux.
    private val oleacc: OleaccApi by lazy { Native.load("Oleacc", OleaccApi::class.java) }

    private fun invoke(pointer: Pointer, slot: Int, vararg arguments: Any): Int {
        val function = Function.getFunction(
            pointer.getPointer(0).getPointer(slot.toLong() * Native.POINTER_SIZE), Function.ALT_CONVENTION,
        )
        return function.invokeInt(arrayOf(pointer, *arguments))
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
                        output.write(buffer, 0, count)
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
        fun bytes(): ByteArray { check(finishedAndClosed); return output.toByteArray() }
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
                    wire.writeInt(ancestry.size)
                    for (window in ancestry) {
                        wire.writeLong(window.hwnd); wire.writeLong(window.parentHwnd)
                        wire.writeUTF(window.className); writeProcess(wire, window.process)
                    }
                }
            }
        }
        val bytes = output.toByteArray()
        return if (bytes.size <= MAX_WIRE_BYTES) bytes else encode(refused("MSAA proof exceeded wire bound"))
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
                        immutable(listOf("read-only MSAA observation; exact tray policy is caller-owned"))),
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
