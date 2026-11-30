package com.kardinal.vpncontrol.desktop

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.intOrNull

/** The native icon identity this fixture owns; the rectangle comes only from Shell_NotifyIconGetRect. */
internal data class NotifyIconCaptureBinding(
    val owner: TrayAccessibilityProcess,
    val messageWindow: Long,
    val uid: Int,
    val tooltip: String,
    val rect: RegionRect,
    val taskbar: NativeWindow,
    val explorerPath: String,
)

internal data class NotifyIconVisibilityRead(
    val proof: VerifiedNotifyIconVisibility? = null,
    val diagnostics: String = "native accessibility proof unavailable",
)

/** Only the Windows native adapter supplies this additional read-only boundary. */
internal interface NotificationIconVisibilitySource {
    fun readNotifyIconVisibility(uid: Int, timeoutMillis: Long = 5_000): NotifyIconVisibilityRead
    fun nativeNotifyIconDiagnostics(): List<String> = emptyList()
}

/**
 * A visible app icon, independently distinguished from the overflow chevron at the native API rect.
 * Construction is closed: a name, rectangle, or registry entry alone is never sufficient.
 */
internal class VerifiedNotifyIconVisibility private constructor(
    val binding: NotifyIconCaptureBinding,
    val facts: TrayAccessibilityFacts,
) {
    fun isFor(rect: RegionRect, area: NotificationArea): Boolean =
        rect == binding.rect && area.taskbar.handle == binding.taskbar.handle &&
            area.taskbar.processId == binding.taskbar.processId && area.taskbar.bounds.contains(rect)

    fun matchesLocation(location: NotifyIconLocation, uid: Int): Boolean {
        val identity = location.identity
        val message = identity["message_window"]?.jsonPrimitive?.content.orEmpty()
            .removePrefix("0x").toULongOrNull(16)?.toLong()
        return uid == binding.uid && location.rect == binding.rect &&
            identity["uid"]?.jsonPrimitive?.intOrNull == uid &&
            identity["process_id"]?.jsonPrimitive?.intOrNull == binding.owner.processId &&
            identity["process_birth"]?.jsonPrimitive?.content == binding.owner.creationFileTime.toString() &&
            message == binding.messageWindow
    }

    /** Pin both process generations and the exact accessible native child throughout the frame pair. */
    fun sameTarget(other: VerifiedNotifyIconVisibility): Boolean =
        binding.owner == other.binding.owner && binding.messageWindow == other.binding.messageWindow &&
            binding.uid == other.binding.uid && binding.tooltip == other.binding.tooltip &&
            binding.rect == other.binding.rect && binding.taskbar.handle == other.binding.taskbar.handle &&
            binding.taskbar.processId == other.binding.taskbar.processId && facts.nativeHwnd == other.facts.nativeHwnd &&
            facts.rootHwnd == other.facts.rootHwnd && facts.childId == other.facts.childId &&
            facts.ancestry == other.facts.ancestry && facts.uia == other.facts.uia

    fun json(): JsonObject = buildJsonObject {
        put("kind", if (facts.uia == null) "msaa-visible-owned-notification-icon" else "uia-visible-owned-notification-icon")
        put("message_window", hexHandle(binding.messageWindow))
        put("uid", binding.uid)
        put("tooltip", binding.tooltip)
        put("rect", binding.rect.json())
        put("owner_pid", binding.owner.processId)
        put("owner_birth", binding.owner.creationFileTime.toString())
        put("owner_image", binding.owner.executablePath)
        put("name", facts.accessibleName)
        if (facts.uia == null) {
            put("role", facts.role)
            put("state", facts.state)
        } else {
            put("uia_native_join_index", facts.uia.nativeJoinIndex)
            val anchorIndex = checkNotNull(trayUiaCaptureAnchorIndex(facts.uia, binding.rect))
            val anchor = facts.uia.path[anchorIndex]
            put("uia_capture_anchor", buildJsonObject {
                put("path_index", anchorIndex)
                put("control_type", anchor.controlType)
                put("rect", anchor.bounds.json())
                put("runtime_id", JsonArray(anchor.runtimeId.map { JsonPrimitive(it) }))
            })
            put("uia_point_path", JsonArray(facts.uia.path.map { element ->
                buildJsonObject {
                    put("runtime_id", JsonArray(element.runtimeId.map { JsonPrimitive(it) }))
                    put("name", element.name)
                    put("control_type", element.controlType)
                    put("enabled", element.enabled)
                    put("offscreen", element.offscreen)
                    put("rect", element.bounds.json())
                    put("pid", element.processId)
                    put("native_window", hexHandle(element.nativeWindow))
                }
            }))
        }
        put("helper_phases", JsonArray(facts.helperPhases.map { JsonPrimitive(it.name) }))
        put("accessible_window", hexHandle(facts.nativeHwnd))
        put("taskbar", hexHandle(facts.rootHwnd))
        put("child_id", facts.childId)
        put("ancestry", JsonArray(facts.ancestry.map { window ->
            buildJsonObject {
                put("handle", hexHandle(window.hwnd))
                put("parent", hexHandle(window.parentHwnd))
                put("class", window.className)
                put("pid", window.process.processId)
                put("birth", window.process.creationFileTime.toString())
                put("image", window.process.executablePath)
            }
        }))
        put("reader", buildJsonObject {
            put("pid", facts.helperProcess.processId)
            put("birth", facts.helperProcess.creationFileTime.toString())
            put("image", facts.helperProcess.executablePath)
            put("parent_pid", facts.helperParent.processId)
            put("parent_birth", facts.helperParent.creationFileTime.toString())
            put("exited", facts.helperExited)
            put("output_drained", facts.helperOutputDrained)
            put("timeout_ms", facts.helperTimeoutMillis)
            put("elapsed_ms", facts.boundedReadElapsedMillis)
        })
    }

    companion object {
        private const val ROLE_SYSTEM_PUSHBUTTON = 43
        private const val HIDDEN_OR_UNAVAILABLE = 0x18001

        fun verify(binding: NotifyIconCaptureBinding, facts: TrayAccessibilityFacts): NotifyIconVisibilityRead {
            fun refused(reason: String) = NotifyIconVisibilityRead(diagnostics =
                "requested ownedPID=${binding.owner.processId} birth=${binding.owner.creationFileTime}" +
                " message=${hexHandle(binding.messageWindow)} UID=${binding.uid} tooltip='${binding.tooltip.take(256)}'" +
                " ShellRect=${binding.rect} taskbar=${hexHandle(binding.taskbar.handle)} taskbarPID=${binding.taskbar.processId}; " + reason +
                "; observed name='${facts.accessibleName.take(256)}'" +
                (if (facts.uia == null) " msaaRole=${facts.role} msaaState=${facts.state}" else " provider=UIA") +
                " rect=${facts.physicalBounds}" +
                " hwnd=${hexHandle(facts.nativeHwnd)} root=${hexHandle(facts.rootHwnd)} pid=${facts.processId}" +
                " owner=${facts.ownerProcess.processId}/${facts.ownerProcess.creationFileTime}" +
                (facts.uia?.let { uia ->
                    "; UIA pointType=${uia.path.firstOrNull()?.controlType} pointRect=${uia.path.firstOrNull()?.bounds}" +
                        " buttonName='${uia.button?.name?.take(256)}' buttonRect=${uia.button?.bounds}"
                } ?: "") + "; ancestry=" + facts.ancestry.take(16).joinToString { window ->
                    "${hexHandle(window.hwnd)}:${window.className.take(128)} parent=${hexHandle(window.parentHwnd)} " +
                        "pid=${window.process.processId}/${window.process.creationFileTime} image='${window.process.executablePath.take(260)}'"
                })
            val owner = binding.owner
            if (owner.processId <= 0 || owner.creationFileTime <= 0 || owner.executablePath.isBlank() ||
                binding.messageWindow == 0L || binding.uid <= 0 || binding.tooltip.isBlank() || binding.tooltip.length > 256) {
                return refused("owned notification icon identity is incomplete")
            }
            if (facts.ownerProcess != owner || facts.helperParent != owner) return refused("owned process generation changed")
            if (!facts.helperExited || !facts.helperOutputDrained || facts.helperTimeoutMillis !in 1L..10_000L ||
                facts.boundedReadElapsedMillis !in 0..facts.helperTimeoutMillis || facts.nativeReadElapsedMillis < 0 ||
                facts.helperProcess.processId <= 0 || facts.helperProcess.processId == owner.processId ||
                facts.helperProcess.creationFileTime <= 0 ||
                normalizeWindowsPath(facts.helperProcess.executablePath) != normalizeWindowsPath(owner.executablePath)) {
                return refused("accessibility reader has no complete bounded exit proof")
            }
            if (facts.accessibleName != binding.tooltip) return refused("native icon rect names '${facts.accessibleName.take(256)}', not the owned tooltip")
            if (facts.uia == null) {
                if (facts.role != ROLE_SYSTEM_PUSHBUTTON || facts.state and HIDDEN_OR_UNAVAILABLE != 0) {
                    return refused("native icon rect is not a visible enabled MSAA button")
                }
            } else {
                uiaPointFailure(binding, facts)?.let { return refused(it) }
            }
            val captureBounds = facts.uia?.let { trayUiaCaptureBounds(it, binding.rect) } ?: facts.physicalBounds
            if (captureBounds != binding.rect || binding.rect.width !in 8..96 || binding.rect.height !in 8..96 ||
                !binding.taskbar.bounds.contains(binding.rect)) return refused("accessibility bounds do not equal the native icon rect")
            val chain = facts.ancestry
            if (chain.isEmpty() || chain.size > 64 || chain.map { it.hwnd }.toSet().size != chain.size ||
                facts.nativeHwnd == 0L || facts.rootHwnd != binding.taskbar.handle || chain.first().hwnd != facts.nativeHwnd ||
                chain.last().hwnd != facts.rootHwnd || chain.last().className != WindowsRegionScenes.TASKBAR_CLASS ||
                chain.zipWithNext().any { (child, parent) -> child.parentHwnd != parent.hwnd }) {
                return refused("accessible object has no exact native taskbar ancestry")
            }
            val explorer = chain.last().process
            if (explorer.processId != binding.taskbar.processId || facts.processId != explorer.processId ||
                explorer.creationFileTime <= 0 || normalizeWindowsPath(explorer.executablePath) != normalizeWindowsPath(binding.explorerPath) ||
                chain.any { it.process != explorer }) return refused("native taskbar process generation or image does not match Explorer")
            // Old raw point facts and already anchored helper facts are both cross-checked against
            // actual observed UIA values above. The accepted proof truthfully names its exact anchor.
            val acceptedFacts = if (facts.physicalBounds == captureBounds) facts else facts.copy(physicalBounds = captureBounds)
            return NotifyIconVisibilityRead(VerifiedNotifyIconVisibility(binding, acceptedFacts), "verified visible owned icon")
        }

        /**
         * Shell describes the icon; UIA describes whole controls. Containment alone is insufficient:
         * point Button/Image must match exactly, or the Button must match exactly and contain the
         * center-hit Image. A smaller Image with only a larger containing Button still refuses.
         */
        private fun uiaPointFailure(binding: NotifyIconCaptureBinding, facts: TrayAccessibilityFacts): String? {
            val uia = facts.uia ?: return "UIA point evidence absent"
            val path = uia.path
            if (facts.role != 0 || facts.state != 0 || facts.childId != 0) return "mixed UIA/MSAA properties"
            if (path.isEmpty() || path.size > 16 || uia.nativeJoinIndex !in path.indices ||
                path.map { it.runtimeId }.toSet().size != path.size ||
                path.any { it.runtimeId.size !in 1..64 || it.processId != facts.processId } ||
                path.indexOfFirst { it.nativeWindow != 0L } != uia.nativeJoinIndex ||
                uia.nativeJoin.nativeWindow != facts.nativeHwnd
            ) return "UIA point has no complete unique runtime/native process path"
            if (facts.helperPhases.firstOrNull() != TrayHelperPhase.JVM_ENTRY ||
                facts.helperPhases.lastOrNull() != TrayHelperPhase.DONE ||
                facts.helperPhases.size > MAX_TRAY_HELPER_PHASES ||
                !facts.helperPhases.containsAll(listOf(TrayHelperPhase.UIA_POINT, TrayHelperPhase.NATIVE_ANCESTRY,
                    TrayHelperPhase.COM_RELEASE, TrayHelperPhase.COM_UNINITIALIZE)) ||
                facts.nativeReadElapsedMillis > facts.boundedReadElapsedMillis
            ) return "UIA helper has no complete parent-bound phase custody"
            val point = uia.point
            val buttonIndex = path.indexOfFirst { it.controlType == UIA_BUTTON_CONTROL_TYPE }
            if (buttonIndex < 0 || point.controlType !in listOf(UIA_BUTTON_CONTROL_TYPE, UIA_IMAGE_CONTROL_TYPE) ||
                (point.controlType == UIA_BUTTON_CONTROL_TYPE && buttonIndex != 0) ||
                (point.controlType == UIA_IMAGE_CONTROL_TYPE && buttonIndex == 0)
            ) return "UIA point is neither the exact icon Button nor its exact Image child"
            val button = path[buttonIndex]
            val anchorIndex = trayUiaCaptureAnchorIndex(uia, binding.rect)
                ?: return "UIA point/Button does not prove an exact Shell capture anchor"
            val anchor = path[anchorIndex]
            if (facts.physicalBounds != point.bounds && facts.physicalBounds != anchor.bounds) {
                return "physical bounds are neither the actual point nor the observed capture anchor"
            }
            if (button.name != binding.tooltip || facts.accessibleName != button.name ||
                button.bounds.width !in 8..96 || button.bounds.height !in 8..96 || !button.bounds.contains(binding.rect)
            ) return "UIA icon has no exact owned tooltip and bounded Button ancestor"
            if (path.withIndex().any { (index, node) ->
                !node.enabled || node.offscreen || if (index < buttonIndex) {
                    !node.bounds.contains(point.bounds) || !button.bounds.contains(node.bounds)
                } else !node.bounds.contains(binding.rect)
            }) return "UIA icon/button/native parent path is hidden, disabled or has inconsistent bounds"
            val nativeIndices = path.filter { it.nativeWindow != 0L }.map { node ->
                facts.ancestry.indexOfFirst { it.hwnd == node.nativeWindow }
            }
            if (nativeIndices.any { it < 0 } || nativeIndices.zipWithNext().any { (a, b) -> a > b }) {
                return "UIA parent HWNDs do not join the exact native taskbar ancestry"
            }
            return null
        }
    }
}

/** Checks are retained alongside the full frame; every frame is bracketed by the same native identity. */
internal class NotifyIconVisibilityProbe(
    initial: VerifiedNotifyIconVisibility,
    private val read: () -> NotifyIconVisibilityRead,
) {
    private val identity = initial
    private val checks = mutableListOf<JsonObject>()

    fun check(sceneId: String, phase: String): VerifiedNotifyIconVisibility {
        val observed = read()
        val proof = observed.proof ?: refuseRegion(sceneId, RegionCaptureRefusal.TRAY_ICON_NOT_PROMOTED, "$phase: ${observed.diagnostics}")
        if (!identity.sameTarget(proof)) refuseRegion(sceneId, RegionCaptureRefusal.TRAY_ICON_NOT_PROMOTED, "native icon identity changed $phase")
        if (checks.size >= 128) refuseRegion(sceneId, RegionCaptureRefusal.TRAY_ICON_NOT_PROMOTED, "native icon proof exceeded its observation bound")
        checks += buildJsonObject { put("phase", phase); put("proof", proof.json()) }
        return proof
    }

    fun evidence(): JsonArray = JsonArray(checks.toList())
}
