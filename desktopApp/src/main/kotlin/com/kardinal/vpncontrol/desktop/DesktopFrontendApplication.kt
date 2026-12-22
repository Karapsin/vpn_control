package com.kardinal.vpncontrol.desktop

import androidx.compose.runtime.Composable
import androidx.compose.ui.window.ApplicationScope
import androidx.compose.ui.window.application
import java.awt.GraphicsEnvironment
import javax.swing.UIManager
import kotlin.system.exitProcess

/** Product frontend application boundary; its exit policy is part of frontend teardown semantics. */
internal fun runDesktopFrontendApplication(content: @Composable ApplicationScope.() -> Unit) {
    if (desktopTrayPlatform() == DesktopTrayPlatform.Linux && !GraphicsEnvironment.isHeadless()) {
        // Load the system GTK font stack before Skiko. Loading it later can crash
        // FileDialog while drawing a color emoji. Probe only, without changing
        // Swing's look and feel or requiring GTK on systems that lack it.
        runCatching { UIManager.createLookAndFeel("GTK+").isSupportedLookAndFeel }
    }
    // Main must detach the frontend and release its endpoint before the JVM exits.
    application(exitProcessOnExit = false, content = content)
}

/** Runs the frontend as a process boundary: cleanup finishes before this frontend JVM terminates. */
internal fun runDesktopFrontendProcess(content: @Composable ApplicationScope.() -> Unit, teardown: () -> Unit) {
    finishDesktopFrontendProcess({ runDesktopFrontendApplication(content) }, teardown)
}

/** Pure lifecycle ordering behind the product process boundary. */
internal fun finishDesktopFrontendProcess(
    runFrontend: () -> Unit,
    teardown: () -> Unit,
    reportFailure: (Throwable) -> Unit = { it.printStackTrace(System.err) },
    terminate: (Int) -> Unit = ::exitProcess,
) {
    var failure: Throwable? = null
    try {
        runFrontend()
    } catch (error: Throwable) {
        failure = error
    }
    try {
        teardown()
    } catch (error: Throwable) {
        failure?.addSuppressed(error) ?: run { failure = error }
    }
    val terminalFailure = failure
    if (terminalFailure != null) {
        reportFailure(terminalFailure)
        terminate(1)
        throw terminalFailure
    }
    terminate(0)
}
