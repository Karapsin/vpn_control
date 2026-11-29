package com.kardinal.vpncontrol.desktop

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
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
            facts.ancestry == other.facts.ancestry

    fun json(): JsonObject = buildJsonObject {
        put("kind", "msaa-visible-owned-notification-icon")
        put("message_window", hexHandle(binding.messageWindow))
        put("uid", binding.uid)
        put("tooltip", binding.tooltip)
        put("rect", binding.rect.json())
        put("owner_pid", binding.owner.processId)
        put("owner_birth", binding.owner.creationFileTime.toString())
        put("owner_image", binding.owner.executablePath)
        put("name", facts.accessibleName)
        put("role", facts.role)
        put("state", facts.state)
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
            fun refused(reason: String) = NotifyIconVisibilityRead(diagnostics = reason +
                "; observed name='${facts.accessibleName.take(256)}' role=${facts.role} state=${facts.state} rect=${facts.physicalBounds}" +
                " hwnd=${hexHandle(facts.nativeHwnd)} root=${hexHandle(facts.rootHwnd)} pid=${facts.processId}" +
                " owner=${facts.ownerProcess.processId}/${facts.ownerProcess.creationFileTime}" +
                "; ancestry=" + facts.ancestry.take(16).joinToString { window ->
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
            if (facts.role != ROLE_SYSTEM_PUSHBUTTON || facts.state and HIDDEN_OR_UNAVAILABLE != 0) {
                return refused("native icon rect is not a visible enabled accessibility button")
            }
            if (facts.physicalBounds != binding.rect || binding.rect.width !in 8..96 || binding.rect.height !in 8..96 ||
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
            return NotifyIconVisibilityRead(VerifiedNotifyIconVisibility(binding, facts), "verified visible owned icon")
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
