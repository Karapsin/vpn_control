package com.kardinal.vpncontrol.desktop

import com.kardinal.vpncontrol.control.ControlProtocolCodec
import com.kardinal.vpncontrol.model.*
import java.nio.file.Path
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.withContext

/** Owner presentation lane: it has no runtime or configuration mutation capability. */
internal class DesktopGuiVisibilityControl(
    private val ownerId: String,
    private val metadata: () -> DesktopControlMetadata,
    private val registration: () -> String?,
    private val directory: Path = DesktopWorkspacePaths.root(),
    private val launch: (Path, String) -> ControlCode = ::launchDesktopFrontend,
    private val request: (DesktopCliCommand, Path) -> DesktopCliResponse = DesktopActivationServer::requestCliCommand,
    private val pause: suspend () -> Unit = { delay(100) },
    private val attempts: Int = 150,
    private val revokeRegistration: (String) -> Boolean = { false },
) {
    private val mutex = Mutex()
    private val completed = LinkedHashMap<String, Pair<ControlOperationId, ControlResult>>()

    suspend fun execute(input: ControlRequest): DesktopCliResponse {
        fun result(code: ControlCode): ControlResult {
            val current = metadata()
            return ControlResult(ownerId, input.requestId, code, current.configurationRevision,
                restartRequired = current.restartRequired, final = code !in uncertainVisibilityCodes)
        }
        fun response(value: ControlResult) = DesktopCliResponse(value.ok, ControlProtocolCodec.encodeResult(value), value.code.exitCode)
        if (input.controllerId != ownerId) return response(result(ControlCode.CONFLICT))
        if (input.command.operation !in operations || input.command.arguments.isNotEmpty() || input.ifRevision != null ||
            input.asynchronous || input.interactive) return response(result(ControlCode.INVALID_ARGUMENT))
        if (!mutex.tryLock()) return response(result(ControlCode.BUSY))
        try {
            completed[input.requestId]?.let { (operation, previous) ->
                return response(if (operation == input.command.operation) previous else result(ControlCode.CONFLICT))
            }
            var frontend = registration()
            var code = ControlCode.OK
            var recoveredStaleFrontend = false
            while (code == ControlCode.OK) {
                if (frontend == null) {
                    if (input.command.operation == ControlOperationId.GUI_HIDE) {
                        code = ControlCode.NOT_FOUND
                        break
                    }
                    code = withContext(Dispatchers.IO) { launch(directory, ownerId) }
                    if (code == ControlCode.OK) {
                        for (ignored in 0 until attempts) {
                            frontend = registration()
                            if (frontend != null) break
                            pause()
                        }
                        if (frontend == null) code = ControlCode.TIMEOUT
                    }
                }
                if (code != ControlCode.OK) break
                val pinned = requireNotNull(frontend)
                val probe = DesktopCliCommand.ControlFrontendIdentityRead(java.util.UUID.randomUUID().toString(), pinned)
                val probeAnswer = withContext(Dispatchers.IO) { request(probe, DesktopFrontendInstance.endpoint(directory)) }
                val probeCode = desktopFrontendIdentityProbeCode(probe, probeAnswer, pinned)
                when {
                    probeCode == ControlCode.OK && registration() == pinned -> Unit
                    probeCode == ControlCode.OK -> {
                        code = ControlCode.CONFLICT
                        break
                    }
                    probeAnswer.isDesktopAppNotRunning -> {
                        // The identity probe has no visibility effect. Only its closed/missing endpoint result may
                        // retire the exact stale lease before the first UI command is admitted.
                        if (input.command.operation == ControlOperationId.GUI_SHOW && !recoveredStaleFrontend && revokeRegistration(pinned)) {
                            recoveredStaleFrontend = true
                            frontend = null
                            continue
                        }
                        val current = registration()
                        if (input.command.operation == ControlOperationId.GUI_SHOW && !recoveredStaleFrontend && current == null) {
                            recoveredStaleFrontend = true
                            frontend = null
                            continue
                        }
                        code = if (current == pinned) ControlCode.UNAVAILABLE else ControlCode.CONFLICT
                        break
                    }
                    else -> {
                        code = probeCode
                        break
                    }
                }
                val command = DesktopCliCommand.ControlSubmit(input.copy(controllerId = pinned,
                    command = ControlCommand(input.command.operation, mapOf("owner" to ControlValue.Text(ownerId)))),
                    DESKTOP_FRONTEND_VISIBILITY_TIMEOUT_MILLIS / 1000 + 3)
                val answer = withContext(Dispatchers.IO) { request(command, DesktopFrontendInstance.endpoint(directory)) }
                code = if (registration() != pinned) ControlCode.CONFLICT
                    else desktopFrontendVisibilityCode(answer, pinned, input.requestId)
                break
            }
            val terminal = result(code)
            // A lost response retries the same admitted action, never a replacement frontend.
            completed[input.requestId] = input.command.operation to terminal
            if (completed.size > 256) completed.remove(completed.keys.first())
            return response(terminal)
        } finally { mutex.unlock() }
    }

    companion object { val operations = setOf(ControlOperationId.GUI_SHOW, ControlOperationId.GUI_HIDE) }
}

private fun DesktopCliResponse.visibilityTransportFailure(): ControlCode {
    if (success || exitCode == 0) return ControlCode.INCOMPATIBLE_PROTOCOL
    return ControlCode.entries.firstOrNull { it.wireName == message && it.exitCode == exitCode }
        ?: ControlCode.INCOMPATIBLE_PROTOCOL
}

/** A show or hide succeeds only with a completed, identity-bound window acknowledgement. */
internal fun desktopFrontendVisibilityCode(answer: DesktopCliResponse, pinned: String, requestId: String): ControlCode {
    if (answer.isDesktopAppNotRunning) return ControlCode.UNAVAILABLE
    val decoded = runCatching { ControlProtocolCodec.decodeResult(answer.message) }.getOrNull()
        ?: return answer.visibilityTransportFailure()
    return when {
        decoded.controllerId != pinned -> ControlCode.CONFLICT
        decoded.requestId != requestId || decoded.final != (decoded.code !in uncertainVisibilityCodes) || decoded.operationId != null ||
            decoded.configurationRevision != 0L || decoded.restartRequired || decoded.data.isNotEmpty() || decoded.warnings.isNotEmpty() ||
            decoded.ok != answer.success || decoded.code.exitCode != answer.exitCode -> ControlCode.INCOMPATIBLE_PROTOCOL
        else -> decoded.code
    }
}

/** A successful identity reply binds the fixed frontend endpoint without any visibility effect. */
private fun desktopFrontendIdentityProbeCode(command: DesktopCliCommand.ControlFrontendIdentityRead,
    answer: DesktopCliResponse, pinned: String): ControlCode {
    if (answer.isDesktopAppNotRunning) return ControlCode.UNAVAILABLE
    val decoded = runCatching { ControlProtocolCodec.decodeResult(answer.message) }.getOrNull()
        ?: return answer.visibilityTransportFailure()
    if (decoded.controllerId != pinned || decoded.requestId != command.requestId || decoded.code != ControlCode.OK ||
        !decoded.final || decoded.operationId != null || decoded.configurationRevision != 0L || decoded.restartRequired ||
        decoded.warnings.isNotEmpty() || !decoded.ok || !answer.success || answer.exitCode != 0 ||
        decoded.data.keys != setOf("pid", "startedAtEpochMillis") ||
        (decoded.data["pid"] as? ControlValue.IntegerValue)?.value?.let { it > 0 } != true ||
        (decoded.data["startedAtEpochMillis"] as? ControlValue.IntegerValue)?.value?.let { it > 0 } != true)
        return ControlCode.INCOMPATIBLE_PROTOCOL
    return ControlCode.OK
}

internal const val DESKTOP_FRONTEND_OWNER_ARGUMENT = "--frontend-owner"
internal val uncertainVisibilityCodes = setOf(ControlCode.TIMEOUT, ControlCode.OUTCOME_UNKNOWN)

internal fun desktopFrontendLaunchCommand(ownerId: String, directory: Path,
    currentCommand: String? = ProcessHandle.current().info().command().orElse(null),
    packagedLauncher: String? = System.getProperty("jpackage.app-path"),
    classPath: String = System.getProperty("java.class.path"),
    osName: String = System.getProperty("os.name"),
): List<String>? {
    val ownerCommand = DesktopHeadlessController.launchCommand(currentCommand, packagedLauncher, classPath) ?: return null
    // The builder's final argument selects owner mode. Only the known JVM-option slot
    // is removed; a literal classpath equal to either token must remain untouched.
    val launcher = ownerCommand.dropLast(1)
    val graphicalLauncher = if (ownerCommand.size == 6 && ownerCommand[1] == "-Djava.awt.headless=true")
        listOf(launcher.first()) + launcher.drop(2) else launcher
    val arguments = listOf(DESKTOP_FRONTEND_OWNER_ARGUMENT, ownerId, "--state-dir", directory.toString())
    val executable = graphicalLauncher.singleOrNull()
    val bundleSuffix = "/Contents/MacOS/vpn-control"
    if (desktopTrayPlatform(osName) == DesktopTrayPlatform.MacOs && executable != null &&
        executable.endsWith(bundleSuffix)) {
        val bundle = executable.removeSuffix(bundleSuffix)
        if (bundle.endsWith(".app") && Path.of(bundle).isAbsolute) {
            // Launch Services supplies the logged-in desktop session even when the owner
            // originated in SSH. -n creates this workspace's authenticated frontend.
            return listOf("/usr/bin/open", "-n", "-a", bundle, "--args") + arguments
        }
    }
    return graphicalLauncher + arguments
}

private fun launchDesktopFrontend(directory: Path, ownerId: String): ControlCode {
    // Owner JVM is deliberately headless; inspect the inherited display environment, not its AWT flag.
    if (!isDesktopDisplayAvailable(isHeadless = false)) return ControlCode.UNAVAILABLE
    val command = desktopFrontendLaunchCommand(ownerId, directory) ?: return ControlCode.UNAVAILABLE
    return runCatching {
        desktopAppChildProcess(command).redirectOutput(ProcessBuilder.Redirect.DISCARD)
            .redirectError(ProcessBuilder.Redirect.DISCARD).start()
        ControlCode.OK
    }.getOrDefault(ControlCode.UNAVAILABLE)
}
