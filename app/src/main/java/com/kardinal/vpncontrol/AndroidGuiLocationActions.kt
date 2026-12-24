package com.kardinal.vpncontrol

import com.kardinal.vpncontrol.control.ControlCommitted
import com.kardinal.vpncontrol.data.AndroidLocationControl
import com.kardinal.vpncontrol.data.LocationConfigs
import com.kardinal.vpncontrol.model.*
import kotlinx.coroutines.CancellationException

/** Frontend editor state only. Owner remains the sole admission and commit authority. */
internal class AndroidGuiLocationActions(
    private val controller: MainController,
    private val state: () -> MainUiState,
    private val launch: (suspend () -> Unit) -> Unit,
    private val snapshot: suspend () -> ControlCommitted<PersistedState>,
    private val execute: suspend (ControlRequest) -> ControlResult,
) {
    private class Opening(val mutation: AndroidGuiMutation, val target: String?)
    private var opening: Opening? = null
    private var generation = 0L
    private var retrySelection: Pair<String, Opening>? = null
    private var importOpening: AndroidGuiMutation? = null
    private var importGeneration = 0L

    private fun scope(state: MainUiState) = state.profileSourceMode.name + ":" + state.activeSubscriptionId
    private fun scope(state: PersistedState) = state.profileSourceMode.name + ":" + state.activeSubscriptionId
    private fun fail(code: ControlCode) = controller.showLocationMutationBlockedDialog(code.wireName)

    private fun fail(result: ControlResult, operation: ControlOperationId) {
        val message = when {
            result.code == ControlCode.READ_ONLY_SOURCE -> when (operation) {
                ControlOperationId.LOCATIONS_DELETE -> LocationStatusMessages.subscriptionLocationDeleteReadOnly()
                ControlOperationId.LOCATIONS_IMPORT -> LocationStatusMessages.importLocationsBlocked()
                else -> LocationStatusMessages.subscriptionLocationSaveReadOnly()
            }
            result.messageKey == StatusMessageKey.LOCATION_ALREADY_SAVED.name ->
                LocationStatusMessages.locationAlreadySaved(result.messageArgs.single())
            result.code == ControlCode.INVALID_ARGUMENT -> LocationStatusMessages.invalidLocationConfig()
            else -> result.code.wireName
        }
        controller.showLocationMutationBlockedDialog(message)
    }

    private fun work(block: suspend () -> Unit) = launch {
        try {
            block()
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            fail(ControlCode.UNAVAILABLE)
        } catch (_: OutOfMemoryError) {
            fail(ControlCode.UNAVAILABLE)
        }
    }

    fun open(raw: String? = null) = openTarget(raw?.let { androidRenderedLocationTarget(state(), it) })

    fun openTarget(target: AndroidRenderedLocationTarget?) {
        val raw = target?.raw
        opening = null
        val token = ++generation
        val renderedScope = target?.scope ?: scope(state())
        work {
            val committed = snapshot()
            if (generation != token) return@work
            if (scope(committed.value) != renderedScope || raw != null && (raw !in committed.value.currentLocations ||
                androidLocationVisualKey(raw, AndroidLocationControl.source(committed.value, raw)) != target?.sourceKey)) {
                fail(ControlCode.CONFLICT)
                return@work
            }
            if (raw == null && committed.value.profileSourceMode != ProfileSourceMode.CURRENT_LOCATIONS) {
                controller.showLocationMutationBlockedDialog(LocationStatusMessages.subscriptionLocationSaveReadOnly())
                return@work
            }
            val id = raw?.let { AndroidLocationControl.identity(committed.controllerId, committed.value, it) }
            opening = Opening(AndroidGuiMutation(AndroidGuiRevision(committed), execute), id)
            if (raw == null) controller.showAddLocationDialog()
            else controller.editLocation(committed.value.currentLocations.indexOf(raw),
                runCatching { LocationConfigs.prettyStoredLocation(raw) }.getOrDefault(raw))
        }
    }

    /** An incoming shared draft uses the revision returned by its source selection. */
    fun bindIncoming(guard: AndroidGuiRevision) {
        generation++
        opening = Opening(AndroidGuiMutation(guard, execute), null)
    }

    fun close() {
        generation++
        opening = null
    }

    fun changed() {
        generation++
    }

    fun save() {
        val opened = opening ?: run { fail(ControlCode.CONFLICT); return }
        val input = state().locationDraft
        val token = generation
        fun current() = generation == token && opening === opened && state().showLocationDialog && state().locationDraft == input
        val operation = if (opened.target == null) ControlOperationId.LOCATIONS_ADD else ControlOperationId.LOCATIONS_UPDATE
        val command = ControlCommand(operation, mapOf("input" to ControlValue.Text(input)) +
            (opened.target?.let { mapOf("id" to ControlValue.Text(it)) } ?: emptyMap()))
        work {
            if (!current()) return@work
            val result = opened.mutation.submit(command)
            if (!current()) return@work
            if (result.code == ControlCode.OK && result.final) {
                close()
                controller.closeLocationDialog()
            } else fail(result, operation)
        }
    }

    fun select(raw: String) = select(androidRenderedLocationTarget(state(), raw))
    fun select(target: AndroidRenderedLocationTarget) = rowAction(target, ControlOperationId.LOCATIONS_SELECT)
    fun delete(raw: String) = delete(androidRenderedLocationTarget(state(), raw))
    fun delete(target: AndroidRenderedLocationTarget) = rowAction(target, ControlOperationId.LOCATIONS_DELETE)

    private fun rowAction(target: AndroidRenderedLocationTarget, operation: ControlOperationId) {
        val raw = target.raw
        val renderedScope = target.scope
        val key = operation.name + "\u0000" + renderedScope + "\u0000" + target.sourceKey
        work {
            val previous = retrySelection
            if (previous != null && previous.first != key && previous.second.mutation.unresolved) {
                fail(ControlCode.OUTCOME_UNKNOWN)
                return@work
            }
            val opened = previous?.takeIf { it.first == key }?.second ?: run {
                val committed = snapshot()
                if (scope(committed.value) != renderedScope || raw !in committed.value.currentLocations ||
                    androidLocationVisualKey(raw, AndroidLocationControl.source(committed.value, raw)) != target.sourceKey) {
                    fail(ControlCode.CONFLICT)
                    return@work
                }
                if (retrySelection !== previous) {
                    fail(ControlCode.BUSY)
                    return@work
                }
                val id = AndroidLocationControl.identity(committed.controllerId, committed.value, raw)
                Opening(AndroidGuiMutation(AndroidGuiRevision(committed), execute), id).also { retrySelection = key to it }
            }
            val command = ControlCommand(operation, mapOf("id" to ControlValue.Text(requireNotNull(opened.target))))
            val result = opened.mutation.submit(command)
            if (!opened.mutation.unresolved && retrySelection?.second === opened) retrySelection = null
            if (result.code != ControlCode.OK || !result.final) fail(result, operation)
        }
    }

    fun beginImport(openPicker: () -> Unit) {
        val token = ++importGeneration
        val renderedScope = scope(state())
        val retry = importOpening?.takeIf { it.unresolved }
        importOpening = null
        work {
            if (token != importGeneration) return@work
            val committed = snapshot()
            if (token != importGeneration) return@work
            if (scope(committed.value) != renderedScope) {
                fail(ControlCode.CONFLICT)
                return@work
            }
            if (committed.value.profileSourceMode != ProfileSourceMode.CURRENT_LOCATIONS) {
                controller.showLocationMutationBlockedDialog(LocationStatusMessages.importLocationsBlocked())
                return@work
            }
            importOpening = retry ?: AndroidGuiMutation(AndroidGuiRevision(committed), execute)
            openPicker()
        }
    }

    fun cancelImport() {
        importGeneration++
        importOpening = null
    }

    fun import(raw: String) {
        val opened = importOpening ?: run { fail(ControlCode.CONFLICT); return }
        val token = importGeneration
        work {
            if (token != importGeneration || importOpening !== opened) return@work
            val command = ControlCommand(ControlOperationId.LOCATIONS_IMPORT, mapOf("input" to ControlValue.Text(raw)))
            val result = opened.submit(command)
            if (token != importGeneration || importOpening !== opened) return@work
            if (result.code == ControlCode.OK && result.final) cancelImport() else fail(result, command.operation)
        }
    }
}
