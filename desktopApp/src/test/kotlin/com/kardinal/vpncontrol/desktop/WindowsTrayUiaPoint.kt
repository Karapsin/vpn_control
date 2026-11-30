package com.kardinal.vpncontrol.desktop

import com.sun.jna.Function
import com.sun.jna.Native
import com.sun.jna.Pointer
import com.sun.jna.platform.win32.Guid
import com.sun.jna.platform.win32.OaIdl
import com.sun.jna.platform.win32.Ole32
import com.sun.jna.platform.win32.OleAuto
import com.sun.jna.platform.win32.Variant
import com.sun.jna.platform.win32.WTypes
import com.sun.jna.platform.win32.WinDef
import com.sun.jna.ptr.IntByReference
import com.sun.jna.ptr.PointerByReference
import java.util.Collections

/** UIA values retain their own meaning; none is represented as an invented MSAA role or state. */
internal data class TrayUiaElement(
    val runtimeId: List<Int>,
    val name: String,
    val controlType: Int,
    val enabled: Boolean,
    val offscreen: Boolean,
    val bounds: RegionRect,
    val processId: Int,
    val nativeWindow: Long,
)

internal data class TrayUiaPointEvidence(
    /** The actual ElementFromPoint result followed only by its RawView parents; no descendant search. */
    val path: List<TrayUiaElement>,
    /** First real native HWND on that observed path. Virtual UIA children commonly have HWND=0. */
    val nativeJoinIndex: Int,
) {
    val point: TrayUiaElement get() = path.first()
    val button: TrayUiaElement? get() = path.firstOrNull { it.controlType == UIA_BUTTON_CONTROL_TYPE }
    val nativeJoin: TrayUiaElement get() = path[nativeJoinIndex]
}

internal const val UIA_BUTTON_CONTROL_TYPE = 50_000
internal const val UIA_IMAGE_CONTROL_TYPE = 50_006

/**
 * Select only an observed exact Shell anchor. An Image may be smaller than its actual Button:
 * e380's center-hit 16x16 Image is inside a 32x48 Button that exactly equals Shell's rectangle.
 * Keep the prior exact-point Image case; never admit a smaller Image in a merely larger Button.
 * This chooses geometry only; owned name, enabled/visible state, runtime/native identity and births
 * are independently mandatory in VerifiedNotifyIconVisibility.
 */
internal fun trayUiaCaptureAnchorIndex(uia: TrayUiaPointEvidence, shell: RegionRect): Int? {
    val point = uia.path.firstOrNull() ?: return null
    val buttonIndex = uia.path.indexOfFirst { it.controlType == UIA_BUTTON_CONTROL_TYPE }
    if (buttonIndex < 0 || shell.isEmpty) return null
    val button = uia.path[buttonIndex]
    if (point.controlType == UIA_BUTTON_CONTROL_TYPE) return 0.takeIf { point.bounds == shell }
    if (point.controlType != UIA_IMAGE_CONTROL_TYPE || buttonIndex == 0) return null
    if (point.bounds == shell && button.bounds.contains(shell)) return 0
    val centerX = Math.toIntExact(shell.left.toLong() + (shell.right.toLong() - shell.left) / 2)
    val centerY = Math.toIntExact(shell.top.toLong() + (shell.bottom.toLong() - shell.top) / 2)
    return buttonIndex.takeIf {
        button.bounds == shell && button.bounds.contains(point.bounds) && point.bounds.contains(centerX, centerY)
    }
}

/** Actual helper fact projection; neither this function nor the selector rewrites the raw UIA path. */
internal fun trayUiaCaptureBounds(uia: TrayUiaPointEvidence, shell: RegionRect): RegionRect =
    trayUiaCaptureAnchorIndex(uia, shell)?.let { uia.path[it].bounds } ?: uia.point.bounds

/**
 * Narrow read-only UIA projection, called only in the already owned bounded helper JVM.
 *
 * Microsoft SDK UIAutomationClient.h defines IUIAutomation ElementFromPoint=7/RawViewWalker=16;
 * IUIAutomationElement RuntimeId=4, ProcessId=20, ControlType=21, Name=23, Enabled=28,
 * NativeWindowHandle=36, Offscreen=38, BoundingRectangle=43; TreeWalker GetParentElement=3.
 * POINT is by value; RECT, BOOL/int, BSTR and UIA_HWND(void*) outputs are by pointer. Runtime IDs
 * are opaque SAFEARRAY(VT_I4) values; their content is only compared, never interpreted.
 *
 * Sources:
 * https://github.com/microsoft/win32metadata/blob/main/generation/WinSDK/RecompiledIdlHeaders/um/UIAutomationClient.h
 * https://learn.microsoft.com/en-us/windows/win32/winauto/uiauto-threading
 * https://learn.microsoft.com/en-us/windows/win32/winauto/uiauto-supportbuttoncontroltype
 * https://learn.microsoft.com/en-us/windows/win32/api/shellapi/nf-shellapi-shell_notifyicongetrect
 *
 * Shell's icon rectangle and the whole UIA Button rectangle are distinct observations. This reader
 * reports both. The policy requires an exact Shell anchor on the point Button/Image, or on its
 * observed Button containing the center-hit Image. Merely containing Shell never proves an icon.
 * No UIA patterns, invocation, focus, input, provider actions, global searches or event hooks occur.
 */
internal object WindowsTrayUiaPoint {
    private const val MAX_PATH = 16
    private const val MAX_RUNTIME_ID = 64
    private const val MAX_NAME = 4_096
    private const val CLSID_UI_AUTOMATION = "{FF48DBA4-60EF-4201-AA87-54103EEF594E}"
    private const val IID_UI_AUTOMATION = "{30CBE57D-D9D0-452A-AB13-7AC5AC4825EE}"

    fun read(rect: RegionRect, phase: (TrayHelperPhase) -> Unit, join: (TrayUiaPointEvidence) -> Unit): TrayUiaPointEvidence {
        require(!rect.isEmpty)
        phase(TrayHelperPhase.COM_INITIALIZE)
        val initialized = Ole32.INSTANCE.CoInitializeEx(null, Ole32.COINIT_MULTITHREADED).toInt()
        check(initialized == 0 || initialized == 1) { "UIA CoInitializeEx HRESULT=$initialized" }
        try {
            References(phase).use { references ->
                phase(TrayHelperPhase.UIA_CREATE)
                val automation = references.receive { out ->
                    Ole32.INSTANCE.CoCreateInstance(
                        Guid.GUID(CLSID_UI_AUTOMATION), null, 1, Guid.GUID(IID_UI_AUTOMATION), out,
                    ).toInt()
                }
                val walker = references.receive { out -> invoke(automation, 16, out) }
                val x = Math.toIntExact(rect.left.toLong() + (rect.right.toLong() - rect.left) / 2)
                val y = Math.toIntExact(rect.top.toLong() + (rect.bottom.toLong() - rect.top) / 2)
                fun atPoint(): TrayUiaPointEvidence {
                    phase(TrayHelperPhase.UIA_POINT)
                    val element = references.receive { out ->
                        invoke(automation, 7, WinDef.POINT.ByValue(x, y), out)
                    }
                    return path(element, walker, references, phase)
                }
                val first = atPoint()
                join(first)
                phase(TrayHelperPhase.UIA_REREAD)
                check(atPoint() == first) { "UIA point/runtime/name/geometry/native path changed during read" }
                return first
            }
        } finally {
            phase(TrayHelperPhase.COM_UNINITIALIZE)
            Ole32.INSTANCE.CoUninitialize()
        }
    }

    private fun path(
        first: Pointer,
        walker: Pointer,
        references: References,
        phase: (TrayHelperPhase) -> Unit,
    ): TrayUiaPointEvidence {
        val path = mutableListOf<TrayUiaElement>()
        var pointer = first
        repeat(MAX_PATH) {
            val element = snapshot(pointer, phase)
            check(path.none { it.runtimeId == element.runtimeId }) { "UIA parent path is cyclic" }
            path += element
            val nativeJoin = path.indexOfFirst { it.nativeWindow != 0L }
            val eligiblePoint = path.first().controlType in listOf(UIA_BUTTON_CONTROL_TYPE, UIA_IMAGE_CONTROL_TYPE)
            if (nativeJoin >= 0 && (!eligiblePoint || path.any { it.controlType == UIA_BUTTON_CONTROL_TYPE })) {
                return TrayUiaPointEvidence(immutable(path), nativeJoin)
            }
            phase(TrayHelperPhase.UIA_PARENT)
            val parent = references.receiveOrNull { out -> invoke(walker, 3, pointer, out) }
            if (parent == null) {
                check(nativeJoin >= 0) { "UIA point has no observed native ancestor" }
                return TrayUiaPointEvidence(immutable(path), nativeJoin)
            }
            pointer = parent
        }
        error("UIA parent path exceeded $MAX_PATH observations")
    }

    private fun snapshot(pointer: Pointer, phase: (TrayHelperPhase) -> Unit): TrayUiaElement {
        phase(TrayHelperPhase.UIA_RUNTIME_ID)
        val runtimeId = runtimeId(pointer)
        phase(TrayHelperPhase.UIA_NAME)
        val name = name(pointer)
        phase(TrayHelperPhase.UIA_CONTROL_TYPE)
        val type = integer(pointer, 21)
        phase(TrayHelperPhase.UIA_PROCESS_ID)
        val processId = integer(pointer, 20)
        phase(TrayHelperPhase.UIA_ENABLED)
        val enabled = integer(pointer, 28) != 0
        phase(TrayHelperPhase.UIA_OFFSCREEN)
        val offscreen = integer(pointer, 38) != 0
        phase(TrayHelperPhase.UIA_BOUNDS)
        val bounds = WinDef.RECT()
        check(invoke(pointer, 43, bounds) == 0) { "UIA CurrentBoundingRectangle failed" }
        phase(TrayHelperPhase.UIA_NATIVE_WINDOW)
        val nativeWindow = PointerByReference()
        check(invoke(pointer, 36, nativeWindow) == 0) { "UIA CurrentNativeWindowHandle failed" }
        check(processId > 0) { "UIA process identity unavailable" }
        return TrayUiaElement(
            runtimeId, name, type, enabled, offscreen,
            RegionRect(bounds.left, bounds.top, bounds.right, bounds.bottom),
            processId, Pointer.nativeValue(nativeWindow.value),
        )
    }

    private fun integer(pointer: Pointer, slot: Int): Int {
        val out = IntByReference()
        check(invoke(pointer, slot, out) == 0) { "UIA getter slot=$slot failed" }
        return out.value
    }

    private fun name(pointer: Pointer): String {
        val out = PointerByReference()
        try {
            check(invoke(pointer, 23, out) == 0) { "UIA CurrentName failed" }
            val value = out.value ?: return ""
            val string = WTypes.BSTR(value)
            check(OleAuto.INSTANCE.SysStringLen(string) in 0..MAX_NAME) { "UIA name exceeded bound" }
            return string.value
        } finally {
            out.value?.let { OleAuto.INSTANCE.SysFreeString(WTypes.BSTR(it)) }
        }
    }

    private fun runtimeId(pointer: Pointer): List<Int> {
        val out = PointerByReference()
        try {
            check(invoke(pointer, 4, out) == 0) { "UIA GetRuntimeId failed" }
            val array = OaIdl.SAFEARRAY(out.value ?: error("UIA runtime ID unavailable"))
            check(array.dimensionCount == 1 && array.varType.toInt() == Variant.VT_I4) {
                "UIA runtime ID is not a one-dimensional VT_I4 SAFEARRAY"
            }
            val lower = array.getLBound(0)
            val upper = array.getUBound(0)
            val count = upper.toLong() - lower + 1
            check(count in 1..MAX_RUNTIME_ID.toLong()) { "UIA runtime ID absent or exceeds bound" }
            return immutable(List(count.toInt()) { (array.getElement(Math.addExact(lower, it)) as Number).toInt() })
        } finally {
            out.value?.let { OaIdl.SAFEARRAY(it).destroy() }
        }
    }

    private class References(private val phase: (TrayHelperPhase) -> Unit) : AutoCloseable {
        private val owned = mutableListOf<Pointer>()

        fun receive(call: (PointerByReference) -> Int): Pointer =
            receiveOrNull(call) ?: error("UIA returned no interface")

        fun receiveOrNull(call: (PointerByReference) -> Int): Pointer? {
            val out = PointerByReference()
            var transferred = false
            try {
                check(call(out) == 0) { "UIA interface query failed" }
                val pointer = out.value ?: return null
                owned += pointer
                transferred = true
                return pointer
            } finally {
                if (!transferred) out.value?.let { invoke(it, 2) }
            }
        }

        override fun close() {
            phase(TrayHelperPhase.COM_RELEASE)
            var failure: Throwable? = null
            for (pointer in owned.asReversed()) {
                try { invoke(pointer, 2) } catch (error: Throwable) {
                    if (failure == null) failure = error else failure.addSuppressed(error)
                }
            }
            owned.clear()
            failure?.let { throw it }
        }
    }

    private fun invoke(pointer: Pointer, slot: Int, vararg arguments: Any): Int =
        Function.getFunction(
            pointer.getPointer(0).getPointer(slot.toLong() * Native.POINTER_SIZE), Function.ALT_CONVENTION,
        ).invokeInt(arrayOf(pointer, *arguments))

    private fun <T> immutable(values: Collection<T>): List<T> = Collections.unmodifiableList(ArrayList(values))
}
