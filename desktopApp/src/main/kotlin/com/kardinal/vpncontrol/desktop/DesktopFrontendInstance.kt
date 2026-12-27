package com.kardinal.vpncontrol.desktop

import com.kardinal.vpncontrol.model.*
import java.nio.file.Path
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean

/** Single presentation process per workspace, independent of the controller lock/lifetime. */
internal class DesktopFrontendInstance private constructor(
    val identity: String,
    private val lock: DesktopSingleInstanceLock,
    private val server: DesktopActivationServer,
) : AutoCloseable {
    private val closed = AtomicBoolean()

    override fun close() {
        if (closed.compareAndSet(false, true)) {
            try { server.close() } finally { lock.close() }
        }
    }

    companion object {
        fun start(directory: Path, visibility: DesktopFrontendVisibility,
            quitExit: DesktopFrontendQuitExit = DesktopFrontendQuitExit({ visibility.ownerId }),
            expectedOwnerId: String? = null,
        ): DesktopFrontendInstance? {
            val lock = DesktopSingleInstanceLock.acquire(directory.resolve("frontend.lock")) ?: return null
            val identity = UUID.randomUUID().toString()
            val server = DesktopActivationServer.start(
                onShowWindow = {
                    if (visibility.request(true) == ControlCode.OK) DesktopActivationShowResult.SHOWN
                    else DesktopActivationShowResult.UNAVAILABLE
                },
                onCliCommand = { command ->
                    if (command is DesktopCliCommand.ControlFrontendIdentityRead) {
                        DesktopFrontendProcessIdentity.response(command, identity)
                    } else {
                    // Window control and self-identity only; no runtime/configuration forwarding.
                    val request = (command as? DesktopCliCommand.ControlSubmit)?.request
                    when {
                        request == null -> DesktopCliResponse.failure("UNSUPPORTED")
                        request.controllerId != identity -> DesktopCliResponse.failure("CONFLICT")
                        request.command.operation == ControlOperationId.QUIT -> runCatching {
                            val submit = command as DesktopCliCommand.ControlSubmit
                            val process = DesktopFrontendProcessIdentity.current(identity)
                            when (request.command.arguments.keys) {
                                installExitArgumentKeys -> visibility.installExit.execute(submit, process)
                                quitExitArgumentKeys -> quitExit.execute(submit, process)
                                else -> DesktopCliResponse.failure("INVALID_ARGUMENT")
                            }
                        }.getOrElse { DesktopCliResponse.failure("UNAVAILABLE", 2) }
                        request.command.operation in setOf(ControlOperationId.GUI_SHOW, ControlOperationId.GUI_HIDE) -> {
                            val owner = (request.command.arguments["owner"] as? ControlValue.Text)?.value
                            val code = if (request.command.arguments.keys != setOf("owner") || request.ifRevision != null ||
                                request.asynchronous || request.interactive) ControlCode.INVALID_ARGUMENT
                            else visibility.request(request.command.operation == ControlOperationId.GUI_SHOW, owner)
                            DesktopCliResponse(code == ControlCode.OK,
                                com.kardinal.vpncontrol.control.ControlProtocolCodec.encodeResult(ControlResult(identity,
                                    request.requestId, code, 0, final = code !in uncertainVisibilityCodes)), code.exitCode)
                        }
                        else -> DesktopCliResponse.failure("UNSUPPORTED")
                    }
                    }
                },
                onCliResponseFlushed = { command, response ->
                    visibility.installExit.responseFlushed(command, response)
                    quitExit.responseFlushed(command, response)
                },
                portFile = endpoint(directory),
                controllerId = identity,
            )
            if (server == null) {
                lock.close()
                return null
            }
            if (expectedOwnerId == null) DesktopLinuxLegacyActivation.retireIfStale(directory)
            return DesktopFrontendInstance(identity, lock, server)
        }

        private const val SHOW_TIMEOUT_MILLIS = DESKTOP_FRONTEND_VISIBILITY_TIMEOUT_MILLIS + 3_000

        fun show(directory: Path): DesktopActivationShowResult =
            DesktopActivationServer.requestShow(endpoint(directory), SHOW_TIMEOUT_MILLIS)

        fun activateExisting(directory: Path, ownerId: String?): ControlCode {
            if (ownerId == null) {
                return if (show(directory) == DesktopActivationShowResult.SHOWN) ControlCode.OK else ControlCode.UNAVAILABLE
            }
            val target = runCatching { DesktopControlEndpoint.read(endpoint(directory)) }
                .getOrElse { return ControlCode.UNAVAILABLE }
            val request = ControlRequest(UUID.randomUUID().toString(),
                ControlCommand(ControlOperationId.GUI_SHOW, mapOf("owner" to ControlValue.Text(ownerId))),
                controllerId = target.controllerId)
            val answer = DesktopActivationServer.requestCliCommandAtEndpoint(
                DesktopCliCommand.ControlSubmit(request, SHOW_TIMEOUT_MILLIS / 1_000), target, SHOW_TIMEOUT_MILLIS)
            return desktopFrontendVisibilityCode(answer, target.controllerId, request.requestId)
        }

        fun hide(directory: Path, ownerId: String): DesktopCliResponse = DesktopActivationServer.requestCliCommand(
            DesktopCliCommand.ControlSubmit(ControlRequest(UUID.randomUUID().toString(),
                ControlCommand(ControlOperationId.GUI_HIDE, mapOf("owner" to ControlValue.Text(ownerId)))), clientTimeoutSeconds = 3), endpoint(directory))

        internal fun endpoint(directory: Path): Path = directory.resolve("frontend.port")

        private val installExitArgumentKeys = setOf("owner", "installOperation", "jobId", "pid", "startedAtEpochMillis")
        private val quitExitArgumentKeys = setOf("owner", "quitRequestId", "pid", "startedAtEpochMillis")
    }
}
