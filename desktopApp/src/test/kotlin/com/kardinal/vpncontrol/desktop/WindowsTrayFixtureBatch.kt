package com.kardinal.vpncontrol.desktop

import java.awt.Container
import java.awt.Cursor
import javax.swing.JLabel

internal enum class WindowsTrayFixtureState(val sceneId: String, val connectionLabel: String, val findBestEnabled: Boolean) {
    Disconnected("windows-tray-disconnected", "Connect", true),
    Connected("windows-tray-connected", "Disconnect", false);

    val expectedLabels: List<String> get() = listOf("Show window", "Hide window", connectionLabel, "Find best", "Exit")

    companion object {
        fun forScene(sceneId: String): WindowsTrayFixtureState? = entries.firstOrNull { it.sceneId == sceneId }
    }
}

internal class WindowsTrayFixtureRefused(message: String) : IllegalStateException(message)

internal data class WindowsTrayMenuObservation(val labels: List<String>, val findBestEnabled: Boolean)

/** Read the actual production Swing rows, not the requested Compose model or an availability latch. */
internal fun observeWindowsTrayMenu(root: Container): WindowsTrayMenuObservation {
    val labels = mutableListOf<JLabel>()
    fun visit(container: Container) {
        for (component in container.components) {
            if (component is JLabel) labels += component
            if (component is Container) visit(component)
        }
    }
    visit(root)
    val findBest = labels.singleOrNull { it.text == "Find best" }
        ?: throw WindowsTrayFixtureRefused("production tray menu has no unique Find best row")
    // TrayMenuRow uses its public cursor to reflect the same enabled constructor state as its
    // paint/action guard. JLabel/JPanel.isEnabled is not that production state.
    return WindowsTrayMenuObservation(labels.map { it.text }, findBest.parent.cursor.type == Cursor.HAND_CURSOR)
}

internal data class WindowsTrayFixtureIdentity(
    val icon: Any,
    val uid: Int,
    val messageWindow: Long,
    val processId: Int,
    val processBirth: Long,
    val tooltip: String,
) {
    fun sameRegistration(other: WindowsTrayFixtureIdentity): Boolean =
        icon === other.icon && uid == other.uid && messageWindow == other.messageWindow &&
            processId == other.processId && processBirth == other.processBirth && tooltip == other.tooltip

    fun complete(): Boolean = uid > 0 && messageWindow != 0L && processId > 0 && processBirth > 0 && tooltip == "VPN Control"
}

/**
 * Constructing this owner must be side-effect free. The batch registers ownership before initialize
 * can create a Compose window/backend, so partial initialization still has exactly one close owner.
 */
internal interface WindowsTrayFixtureOwner : AutoCloseable {
    fun initialize(initial: WindowsTrayFixtureState)
    fun keepingRefusedMoment(sceneId: String, block: () -> Unit)
    fun applyAndAwait(state: WindowsTrayFixtureState)
    fun readIdentity(): WindowsTrayFixtureIdentity
    fun openMenuAndObserve(sceneId: String): WindowsTrayMenuObservation
    fun capture(sceneId: String)
    fun dismissPopup()
}

/** One production registration for the contiguous requested Windows tray-state group. */
internal class WindowsTrayFixtureBatch(
    requestedScenes: List<String>,
    private val createOwner: () -> WindowsTrayFixtureOwner,
) : AutoCloseable {
    private val scenes = requestedScenes.toList()
    private val trayScenes = scenes.filter { WindowsTrayFixtureState.forScene(it) != null }
    private var sceneIndex = 0
    private var finishedTrays = 0
    private var creationAttempted = false
    private var initialized = false
    private var owner: WindowsTrayFixtureOwner? = null
    private var initialIdentity: WindowsTrayFixtureIdentity? = null
    private var broken: Throwable? = null
    private var closeAttempted = false
    private var closeFailure: Throwable? = null

    init {
        require(scenes.distinct().size == scenes.size) { "duplicate native scene requests are unsupported" }
        val indices = scenes.indices.filter { WindowsTrayFixtureState.forScene(scenes[it]) != null }
        require(indices.isEmpty() || indices.last() - indices.first() + 1 == indices.size) {
            "requested Windows tray scenes must be contiguous; a fixture cannot persist into unrelated scenes"
        }
    }

    fun capture(sceneId: String) {
        consume(sceneId)
        val state = WindowsTrayFixtureState.forScene(sceneId)
            ?: throw WindowsTrayFixtureRefused("not a Windows tray scene: $sceneId")
        if (broken != null || closeAttempted) throw WindowsTrayFixtureRefused("tray fixture is closed after a prior failure")
        var failure: Throwable? = null
        var captureStarted = false
        try {
            if (!creationAttempted) {
                creationAttempted = true
                owner = createOwner()
            }
            val current = owner ?: throw WindowsTrayFixtureRefused("tray owner creation did not complete")
            current.keepingRefusedMoment(sceneId) {
                if (!initialized) {
                    current.initialize(state)
                    initialized = true
                }
                current.applyAndAwait(state)
                val before = current.readIdentity()
                verifyIdentity(before)
                val menu = current.openMenuAndObserve(sceneId)
                if (menu.labels != state.expectedLabels || menu.findBestEnabled != state.findBestEnabled) {
                    throw WindowsTrayFixtureRefused("production tray menu did not apply $state: $menu")
                }
                captureStarted = true
                current.capture(sceneId)
                verifyIdentity(current.readIdentity())
            }
        } catch (error: Throwable) {
            failure = error
            // No capture failure carries a typed settled helper/promotion closure proof here.
            // Disposing the composition does not settle that independent custody. Hold every
            // following tray/unrelated scene without inferring closure from exception details.
            broken = error
            if (captureStarted) closeFailure = error
        }
        try {
            owner?.dismissPopup()
        } catch (error: Throwable) {
            broken = error
            failure = combine(failure, error)
        }
        finishedTrays++
        if (finishedTrays == trayScenes.size || broken != null) {
            try { close() } catch (error: Throwable) { failure = combine(failure, error) }
        }
        failure?.let { throw it }
    }

    fun beforeUnrelatedScene(sceneId: String) {
        consume(sceneId)
        if (WindowsTrayFixtureState.forScene(sceneId) != null) throw WindowsTrayFixtureRefused("tray scene bypassed its owner")
        if (owner != null && !closeAttempted) throw WindowsTrayFixtureRefused("live tray fixture reached an unrelated scene")
        closeFailure?.let { throw WindowsTrayFixtureRefused("tray owner cleanup remains unknown: ${it.javaClass.simpleName}") }
    }

    private fun consume(sceneId: String) {
        if (scenes.getOrNull(sceneIndex) != sceneId) throw WindowsTrayFixtureRefused("native scene order changed at $sceneId")
        sceneIndex++
    }

    private fun verifyIdentity(observed: WindowsTrayFixtureIdentity) {
        if (!observed.complete()) {
            broken = WindowsTrayFixtureRefused("owned tray identity is incomplete")
            throw checkNotNull(broken)
        }
        val initial = initialIdentity
        if (initial == null) initialIdentity = observed
        else if (!initial.sameRegistration(observed)) {
            broken = WindowsTrayFixtureRefused("production tray registration changed across state captures")
            throw checkNotNull(broken)
        }
    }

    override fun close() {
        if (closeAttempted) {
            closeFailure?.let { throw WindowsTrayFixtureRefused("tray owner cleanup remains unknown; close is not replayed") }
            return
        }
        closeAttempted = true
        try {
            owner?.close()
        } catch (error: Throwable) {
            closeFailure = combine(closeFailure, error)
            throw error
        }
    }

    private fun combine(primary: Throwable?, cleanup: Throwable): Throwable =
        primary?.also { it.addSuppressed(cleanup) } ?: cleanup
}
