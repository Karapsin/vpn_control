package com.kardinal.vpncontrol

import com.kardinal.vpncontrol.control.ControlCommitted
import com.kardinal.vpncontrol.data.ImportPreference
import com.kardinal.vpncontrol.data.IncomingImportPayload
import com.kardinal.vpncontrol.data.IncomingImportResolver
import com.kardinal.vpncontrol.data.RemoteSourceResolver
import com.kardinal.vpncontrol.model.*
import kotlinx.coroutines.CancellationException

internal class AndroidProfileActionsService(
    private val renameDraft: AndroidSubscriptionRenameDraftControl,
    private val controller: MainController,
    private val stateProvider: () -> MainUiState,
    private val effectSink: AndroidControllerEffectSink,
    private val launch: (suspend () -> Unit) -> Unit,
    private val updateStatus: suspend (String) -> Unit,
    private val snapshot: suspend () -> ControlCommitted<PersistedState>,
    private val execute: suspend (ControlRequest) -> ControlResult,
    private val locations: AndroidGuiLocationActions,
    private val validateProfileSource: (String) -> Result<Unit> = RemoteSourceResolver::validateProfileSource,
    private val resolveIncomingImport: suspend (
        raw: String,
        preference: ImportPreference,
        validateSubscription: (String) -> Result<Unit>,
    ) -> Result<IncomingImportPayload> = { raw, preference, validateSubscription ->
        IncomingImportResolver.resolve(raw, preference, validateSubscription)
    },
) {
    private var observed: AndroidGuiRevision? = null
    private var add: AndroidGuiMutation? = null
    private var immediate: AndroidGuiMutation? = null
    private var generation = 0L

    fun observe(committed: ControlCommitted<PersistedState>) {
        observed = AndroidGuiRevision(committed)
    }

    fun onProfileDraftChanged(value: String) {
        generation++
        controller.onProfileDraftChanged(value)
    }

    fun onProfileTitleDraftChanged(value: String) {
        generation++
        controller.onProfileTitleDraftChanged(value)
    }

    fun pasteSubscriptionDraft(raw: String) {
        val trimmed = raw.trim()
        if (trimmed.isBlank()) {
            launch { updateStatus(LocationStatusMessages.clipboardEmpty()) }
            return
        }
        incoming(trimmed, ImportPreference.SUBSCRIPTION, paste = true)
    }

    fun toggleAddSubscriptionEditor() {
        generation++
        controller.toggleAddSubscriptionEditor()
        add = if (stateProvider().showAddSubscriptionEditor) observed?.let { AndroidGuiMutation(it, execute) } else null
    }

    fun showProfileHistoryRenameDialog(source: String, renderedId: String? = renderedId(source)) {
        renameDraft.open(source, renderedId)
    }

    fun closeProfileHistoryRenameDialog() {
        renameDraft.close()
        controller.closeProfileHistoryRenameDialog()
    }

    fun onProfileHistoryRenameDraftChanged(value: String) {
        renameDraft.edited()
        controller.onProfileHistoryRenameDraftChanged(value)
    }

    fun onProfileHistoryRenameUrlDraftChanged(value: String) {
        renameDraft.edited()
        controller.onProfileHistoryRenameUrlDraftChanged(value)
    }

    fun setProfileSourceMode(value: ProfileSourceMode) {
        selectSource(value, null, SubscriptionStatusMessages.profileSourceSet(value))
    }

    fun useProfileHistoryEntry(subscriptionId: String, rendered: List<SubscriptionSource> = stateProvider().subscriptions) {
        val id = subscriptionId.trim()
        selectSource(ProfileSourceMode.SUBSCRIPTION, id, if (id == ALL_SUBSCRIPTIONS_ID)
            SubscriptionStatusMessages.allSubscriptionsSelected() else SubscriptionStatusMessages.subscriptionSelected(),
            renderedRevision(rendered))
    }

    private fun sourceCommand(mode: ProfileSourceMode, subscriptionId: String? = null): ControlCommand {
        val source = when {
            mode == ProfileSourceMode.CURRENT_LOCATIONS -> "current-locations"
            subscriptionId == ALL_SUBSCRIPTIONS_ID -> "all"
            else -> "subscription"
        }
        val args = buildMap {
            put("source", ControlValue.Text(source))
            if (source == "subscription" && subscriptionId != null) put("subscription-id", ControlValue.Text(subscriptionId))
        }
        return ControlCommand(ControlOperationId.SOURCE_SET, args)
    }

    private suspend fun submitImmediate(guard: AndroidGuiRevision?, command: ControlCommand): ControlResult? {
        // The original receipt may outlive its row. Only an identical request can
        // recover it, using the original revision even after a successful removal.
        val pending = immediate?.takeIf { it.unresolved }
        if (pending == null && guard == null) {
            updateStatus(ControlCode.CONFLICT.wireName)
            return null
        }
        val mutation = pending ?: AndroidGuiMutation(requireNotNull(guard), execute).also { immediate = it }
        val result = mutation.submit(command)
        if (!mutation.unresolved && immediate === mutation) immediate = null
        return result
    }

    private suspend fun submit(guard: AndroidGuiRevision?, command: ControlCommand): ControlResult? {
        val result = submitImmediate(guard, command) ?: return null
        if (!result.final || result.code != ControlCode.OK) {
            updateStatus(result.code.wireName)
            return null
        }
        return result
    }

    private fun renderedRevision(rendered: List<SubscriptionSource>): AndroidGuiRevision? {
        // Editing a URL retains its ID. Compare the rendered identities before
        // capturing the guard, then let the owner check it again before fetching.
        val current = stateProvider().subscriptions
        return observed?.takeIf {
            current === rendered || current.size == rendered.size && current.indices.all { i ->
                current[i].id == rendered[i].id && current[i].url == rendered[i].url
            }
        }
    }

    fun refreshSubscriptions(target: String, rendered: List<SubscriptionSource> = stateProvider().subscriptions) {
        val guard = renderedRevision(rendered)
        val labels = rendered.map { SubscriptionSource(it.id, it.url, it.customName) }
        launch {
            val result = submitImmediate(guard, ControlCommand(ControlOperationId.SUBSCRIPTIONS_REFRESH,
                mapOf("id" to ControlValue.Text(target)))) ?: return@launch
            updateStatus(refreshStatus(result, labels))
        }
    }

    private fun refreshStatus(result: ControlResult, subscriptions: List<SubscriptionSource>): String {
        if (!result.final) return result.code.wireName
        val refreshed = (result.data["refreshedCount"] as? ControlValue.IntegerValue)?.value?.toInt() ?: 0
        val rows = (result.data["subscriptions"] as? ControlValue.ArrayValue)?.values.orEmpty()
            .mapNotNull { (it as? ControlValue.ObjectValue)?.values }
        val failedRows = rows.filter { it["code"] != ControlValue.Text(ControlCode.OK.wireName) }
        val failedSources = failedRows.mapNotNull { row -> subscriptions.firstOrNull { row["id"] == ControlValue.Text(it.id) } }
        val failedNames = failedSources.map { SubscriptionSourceLogic.safeSourceLabelFor(subscriptions, it.url) }
        fun reason(value: ControlValue?) =
            (value as? ControlValue.Text)?.value?.let { wire ->
                SubscriptionRefreshFailureReason.entries.firstOrNull { it.wireName == wire }
            }
        val singleFailureReason = reason(failedRows.singleOrNull()?.get("failureReason"))
        val operationFailureReason = reason(result.data["failureReason"])
        return if (result.data["committed"] == ControlValue.BooleanValue(true)) {
            if (refreshed == 0 && failedNames.size == 1 && singleFailureReason != null) {
                androidRefreshFailureStatus(subscriptions, failedSources.single(), singleFailureReason)
            } else SubscriptionRefreshResultLogic.genericSummary(refreshed, failedNames, rows.size)
        } else if (operationFailureReason != null) {
            SubscriptionStatusMessages.refreshFailure(operationFailureReason, result.code.wireName)
        } else result.code.wireName
    }

    private fun selectSource(mode: ProfileSourceMode, id: String?, status: String, guard: AndroidGuiRevision? = observed) {
        val token = ++generation
        launch {
            if (token != generation) return@launch
            submit(guard, sourceCommand(mode, id)) ?: return@launch
            if (token != generation) return@launch
            add = null
            controller.update { state ->
                val url = if (id == null) state.profileUrl else state.subscriptions.singleOrNull { it.id == id }?.url.orEmpty()
                state.copy(profileDraft = url, profileTitleDraft = "", showAddSubscriptionEditor = false)
            }
            updateStatus(status)
        }
    }

    fun saveProfile() {
        val opened = add
        val token = generation
        val draft = stateProvider()
        val source = draft.profileDraft.trim()
        val name = draft.profileTitleDraft.take(80).trim()
        fun current() = generation == token && opened === add && stateProvider().showAddSubscriptionEditor
        launch {
            if (!current()) return@launch
            if (opened == null) {
                updateStatus(ControlCode.CONFLICT.wireName)
                return@launch
            }
            val validation = MainCommandLogic.validateProfileSourceSave(source, ProfileSourceMode.SUBSCRIPTION, validateProfileSource)
            if (validation.isFailure) {
                updateStatus(if (source.isBlank()) SubscriptionStatusMessages.pasteSubscriptionRequired()
                    else SubscriptionStatusMessages.invalidRemoteSource())
                return@launch
            }
            val result = opened.submit(ControlCommand(ControlOperationId.SUBSCRIPTIONS_ADD, mapOf(
                "source" to ControlValue.Text(source), "name" to ControlValue.Text(name))))
            if (!current()) return@launch
            if (!result.final || result.code != ControlCode.OK) {
                updateStatus(result.code.wireName)
                return@launch
            }
            add = null
            generation++
            controller.update { it.copy(profileDraft = source, profileTitleDraft = "", showAddSubscriptionEditor = false) }
            updateStatus(validation.getOrThrow())
        }
    }

    fun clearProfileSource() {
        generation++
        controller.clearProfileSource()
    }

    fun handleIncomingSharedText(raw: String) {
        handleIncomingImportText(raw, ImportPreference.AUTO)
    }

    fun handleIncomingImportText(raw: String, preference: ImportPreference = ImportPreference.AUTO) {
        val trimmed = raw.trim()
        if (trimmed.isNotBlank()) incoming(trimmed, preference, paste = false)
    }

    private fun incoming(raw: String, preference: ImportPreference, paste: Boolean) {
        val token = ++generation
        val guard = observed
        val mode = stateProvider().profileSourceMode
        launch {
            if (token != generation) return@launch
            val payload = if (paste) IncomingImportPayload.Subscription(raw)
                else resolveIncomingImport(raw, preference, validateProfileSource).getOrNull()
            if (token != generation) return@launch
            if (payload == null) {
                updateStatus(SubscriptionStatusMessages.sharedTextUnsupportedImport())
                return@launch
            }
            if (payload is IncomingImportPayload.RoutingRules) {
                effectSink.handle(controller.handleIncomingImport(payload, preference))
                return@launch
            }
            if (payload is IncomingImportPayload.Location && stateProvider().showLocationDialog) {
                locations.changed()
                controller.onLocationDraftChanged(payload.raw)
                return@launch
            }
            if (payload is IncomingImportPayload.Subscription && stateProvider().showAddSubscriptionEditor && add != null) {
                controller.onProfileDraftChanged(payload.raw)
                return@launch
            }

            // A cold share can arrive before the first configuration emission.
            val cold = if (guard != null) null else try {
                snapshot()
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                if (token == generation) updateStatus(ControlCode.UNAVAILABLE.wireName)
                return@launch
            }
            if (token != generation) return@launch
            val opening = guard ?: AndroidGuiRevision(requireNotNull(cold))
            val required = if (payload is IncomingImportPayload.Location) ProfileSourceMode.CURRENT_LOCATIONS
                else ProfileSourceMode.SUBSCRIPTION
            val pinned = if ((cold?.value?.profileSourceMode ?: mode) == required) opening else {
                val result = submit(opening, sourceCommand(required)) ?: return@launch
                AndroidGuiRevision(requireNotNull(result.controllerId), result.configurationRevision)
            }
            if (token != generation) return@launch
            if (payload is IncomingImportPayload.Location) locations.bindIncoming(pinned)
            else add = AndroidGuiMutation(pinned, execute)
            val effect = MainCommandLogic.incomingImportEffect(stateProvider(), payload, preference)
            controller.update { effect.nextState }
            if (paste) updateStatus(SubscriptionStatusMessages.subscriptionTextLoadedIntoProfile())
            else effect.statusMessage?.let { updateStatus(it) }
        }
    }

    private fun renderedId(source: String) = stateProvider().subscriptions.singleOrNull { it.url == source.trim() }?.id

    fun deleteProfileHistoryEntry(source: String, renderedId: String? = renderedId(source)) {
        val guard = observed?.takeIf { this.renderedId(source) == renderedId }
        launch {
            if (renderedId == null) {
                updateStatus(ControlCode.CONFLICT.wireName)
                return@launch
            }
            val command = ControlCommand(ControlOperationId.SUBSCRIPTIONS_DELETE, mapOf("id" to ControlValue.Text(renderedId)))
            submit(guard, command) ?: return@launch
            updateStatus(SubscriptionStatusMessages.subscriptionDeleted())
        }
    }

    fun saveProfileHistoryRename() {
        renameDraft.save()
    }
}
