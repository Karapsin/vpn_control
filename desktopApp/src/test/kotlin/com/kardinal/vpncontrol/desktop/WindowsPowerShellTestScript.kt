package com.kardinal.vpncontrol.desktop

import java.nio.file.Files
import java.nio.file.StandardOpenOption

/** Transports a captured test script without placing its body on the Windows command line. */
internal class WindowsPowerShellTestScript(
    script: String,
    noLogo: Boolean = false,
    private val launch: (ProcessBuilder) -> Process = { it.start() },
) : AutoCloseable {
    private val directory = Files.createTempDirectory("vpn-control powershell-fixture-")
    internal val scriptFile = directory.resolve("fixture.ps1")
    internal val command: List<String> = buildList {
        add("powershell.exe")
        if (noLogo) add("-NoLogo")
        addAll(listOf("-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", scriptFile.toString()))
    }
    private var started = false
    private var child: Process? = null
    private var closed = false

    init {
        try {
            // Windows PowerShell 5.1 needs the BOM to interpret future non-ASCII fixtures as UTF-8.
            Files.writeString(scriptFile, "\uFEFF" + script, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)
        } catch (error: Throwable) {
            try { Files.deleteIfExists(scriptFile) } catch (cleanup: Throwable) { error.addSuppressed(cleanup) }
            try { Files.deleteIfExists(directory) } catch (cleanup: Throwable) { error.addSuppressed(cleanup) }
            throw error
        }
    }

    fun start(): Process {
        check(!closed && !started) { "Captured PowerShell fixture is single-use" }
        started = true
        return launch(ProcessBuilder(command).redirectErrorStream(true)).also { child = it }
    }

    override fun close() {
        if (closed) return
        // A lost start reply or a still-live child cannot authorize removal of its source file.
        if (started && (child == null || child!!.isAlive)) return
        Files.deleteIfExists(scriptFile)
        Files.deleteIfExists(directory)
        closed = true
    }
}
