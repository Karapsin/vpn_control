package com.kardinal.vpncontrol

import com.kardinal.vpncontrol.control.ControlCommitted
import com.kardinal.vpncontrol.model.*
import java.util.UUID
import kotlinx.coroutines.CancellationException

/** The ViewModel holds the gesture through consent. The owner admits and executes it. */
internal class AndroidConnectionActionsService(
    private val controller: MainController,
    private val observation: () -> AndroidRuntimeObservation,
    private val launch: (suspend () -> Unit) -> Unit,
    private val snapshot: suspend () -> ControlCommitted<PersistedState>,
    private val execute: suspend (ControlRequest, AndroidRuntimeObservation) -> ControlResult,
    private val updateStatus: suspend (String) -> Unit,
) {
    private data class Displayed(
        val guard: AndroidGuiRevision,
        val configured: AppMode,
        val runtime: AndroidRuntimeObservation,
    )
    private data class Action(val request: ControlRequest, val mode: AppMode, val runtime: AndroidRuntimeObservation) {
        val operation get() = request.command.operation
        fun failure() = when (operation) {
            ControlOperationId.FIND_BEST -> BenchmarkStatusMessages.locationSearchFailed()
            ControlOperationId.OFF -> ConnectionStatusMessages.connectionStopFailed(mode)
            else -> ConnectionStatusMessages.connectionStartFailed(mode)
        }
    }

    private var displayed: Displayed? = null
    private var awaitingConsent: Action? = null
    private var awaitingResume: Action? = null
    private var pending: Action? = null
    private var inFlight = false

    fun observe(committed: ControlCommitted<PersistedState>, observation: AndroidRuntimeObservation) {
        displayed = Displayed(AndroidGuiRevision(committed), committed.value.appMode, observation)
    }

    fun onVpnPermissionGranted() = controller.onVpnPermissionGranted()

    fun toggleVpn(requestConsent: () -> Boolean = { false }) = begin(findBest = false, requestConsent)
    fun findBest(requestConsent: () -> Boolean) = begin(findBest = true, requestConsent)

    private fun begin(findBest: Boolean, requestConsent: () -> Boolean) {
        if (inFlight || awaitingConsent != null || awaitingResume != null) return
        pending?.let { previous ->
            // Never turn a lost ON response into a new OFF, or vice versa.
            if (findBest == (previous.operation == ControlOperationId.FIND_BEST)) dispatch(previous, recovering = true)
            return
        }
        val rendered = displayed ?: return
        val operation = when {
            findBest -> ControlOperationId.FIND_BEST
            rendered.runtime.knowledge == AndroidRuntimeKnowledge.RUNNING -> ControlOperationId.OFF
            else -> ControlOperationId.ON
        }
        val mode = if (operation == ControlOperationId.OFF) rendered.runtime.activeMode ?: rendered.configured
            else rendered.configured
        val action = Action(ControlRequest(UUID.randomUUID().toString(), ControlCommand(operation),
            controllerId = rendered.guard.owner, ifRevision = rendered.guard.revision), mode, rendered.runtime)
        if (rendered.runtime.knowledge == AndroidRuntimeKnowledge.UNKNOWN || observation() != rendered.runtime) {
            launch { updateStatus(action.failure()) }
            return
        }
        if (operation != ControlOperationId.OFF && mode == AppMode.VPN) {
            awaitingConsent = action
            try {
                if (requestConsent() || awaitingConsent !== action) return
            } catch (_: Exception) {
                awaitingConsent = null
                launch { updateStatus(action.failure()) }
                return
            }
            awaitingConsent = null
        }
        dispatch(action)
    }

    fun onConsentResult(granted: Boolean, prepared: Boolean, resumed: Boolean = true) {
        val action = awaitingConsent ?: return
        awaitingConsent = null
        if (!granted || !prepared) return
        onVpnPermissionGranted()
        // ActivityResult can arrive before the foreground owner has observed onResume.
        if (resumed) dispatch(action) else awaitingResume = action
    }

    fun onHostResumed(prepared: Boolean) {
        if (prepared) onVpnPermissionGranted() else controller.update { it.copy(hasVpnPermission = false) }
        val action = awaitingResume ?: return
        awaitingResume = null
        if (prepared) dispatch(action)
    }

    private fun dispatch(action: Action, recovering: Boolean = false) {
        inFlight = true
        launch {
            val request = action.request
            try {
                if (!recovering) {
                    val current = snapshot()
                    if (current.controllerId != request.controllerId || current.revision != request.ifRevision ||
                        observation() != action.runtime) {
                        updateStatus(action.failure())
                        return@launch
                    }
                    pending = action
                }
                val result = execute(request, action.runtime).correlatedGuiReply(request, recovering)
                if (!result.isUnresolvedGuiReply()) pending = null
                if (!result.final) return@launch
                updateStatus(when (action.operation) {
                    ControlOperationId.FIND_BEST -> when (result.code) {
                        ControlCode.OK -> ConnectionOrchestrationLogic.refreshSelectionStartedMessage(
                            action.mode, snapshot().value.selectedProfileName)
                        ControlCode.CANCELLED -> BenchmarkStatusMessages.locationSearchCancelled()
                        else -> action.failure()
                    }
                    ControlOperationId.OFF -> when (result.code) {
                        ControlCode.OK -> MainCommandLogic.stoppedConnectionStatus(action.mode)
                        ControlCode.CANCELLED -> ConnectionStatusMessages.connectionStopCancelled(action.mode)
                        else -> action.failure()
                    }
                    else -> when (result.code) {
                        ControlCode.OK -> MainCommandLogic.startedConnectionStatus(action.mode)
                        ControlCode.CANCELLED -> ConnectionStatusMessages.connectionStartCancelled(action.mode)
                        else -> action.failure()
                    }
                })
            } catch (error: CancellationException) {
                // A cancelled waiter does not cancel the owner. Keep the same request ID.
                throw error
            } catch (_: Exception) {
                updateStatus(action.failure())
            } finally {
                inFlight = false
            }
        }
    }
}
