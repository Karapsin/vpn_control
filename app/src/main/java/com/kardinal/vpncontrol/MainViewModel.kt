package com.kardinal.vpncontrol

import android.content.Context
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.kardinal.vpncontrol.data.DiagnosticsLogger
import com.kardinal.vpncontrol.data.ImportPreference
import com.kardinal.vpncontrol.data.RoutingRulesExportDocument
import com.kardinal.vpncontrol.model.AppMode
import com.kardinal.vpncontrol.model.ControlCode
import com.kardinal.vpncontrol.model.ControlOperationId
import com.kardinal.vpncontrol.model.LocationStatusMessages
import com.kardinal.vpncontrol.model.SettingsStatusMessages
import com.kardinal.vpncontrol.model.SubscriptionStatusMessages
import com.kardinal.vpncontrol.model.AppLanguage
import com.kardinal.vpncontrol.model.ProfileSourceMode
import com.kardinal.vpncontrol.model.RoutingRuleSetAction
import com.kardinal.vpncontrol.model.RoutingRuleSetFormat
import com.kardinal.vpncontrol.model.RoutingRuleSetSourceType
import com.kardinal.vpncontrol.model.SubscriptionRefreshPolicy
import com.kardinal.vpncontrol.model.SubscriptionSource
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.launchIn
import kotlinx.coroutines.flow.onEach

class MainViewModel internal constructor(
    private val appContext: Context,
    private val owner: AndroidApplicationOwner,
) : ViewModel() {
    private val repository = owner.repository
    private val vpnManager = owner.vpnManager
    private val diagnosticsExporter = owner.diagnosticsExporter
    private val installedAppsCatalog = owner.installedAppsCatalog
    private val commands = owner.commands
    private val controller = MainController()
    private val _uiState = controller.mutableState
    val uiState: StateFlow<MainUiState> = controller.state
    internal val findBestOperationId = owner.settingsControl.findBestOperationId
    internal val runtimeObservation = owner.runtimeObserver.state
    private val settingsObservation = AndroidSettingsObservation()
    internal val settingsAvailability = settingsObservation.availability
    private var rescheduleOnRecovery = false
    internal fun retrySettings() {
        if (settingsAvailability.value != AndroidSettingsAvailability.UNREADABLE) return
        rescheduleOnRecovery = true
        settingsObservation.retry()
    }
    private val mutableLocationVisualState = kotlinx.coroutines.flow.MutableStateFlow(AndroidLocationVisualState())
    val locationVisualState: kotlinx.coroutines.flow.StateFlow<AndroidLocationVisualState> = mutableLocationVisualState
    private val installedAppsActions = AndroidInstalledAppsActionsService(
        stateProvider = { _uiState.value },
        updateState = { transform -> _uiState.value = transform(_uiState.value) },
        launch = commands::launch,
        loadInstalledApps = installedAppsCatalog::load,
        updateStatus = repository::updateStatus,
    )
    private val controllerEffectHandler: AndroidControllerEffectHandler = AndroidControllerEffectHandler(
        repository = repository,
        launch = commands::launch,
        ensureInstalledAppsLoaded = installedAppsActions::ensureLoaded,
        importRoutingRules = { routingActions.importRoutingRulesWithinMutation(it) },
        launchMutation = ::launchMutationOrReportBusy,
    )
    private val guiLocations = AndroidGuiLocationActions(controller, { _uiState.value }, commands::launch,
        owner.storage::configurationSnapshot, owner.settingsControl::execute)
    private val profileActions = AndroidProfileActionsService(
        renameDraft = AndroidSubscriptionRenameDraftControl(
            controller, { _uiState.value }, commands::launch,
            owner.storage::configurationSnapshot, owner.settingsControl::execute,
            repository::updateStatus,
            { source -> com.kardinal.vpncontrol.data.RemoteSourceResolver.preview(source)?.title },
        ),
        controller = controller,
        stateProvider = { _uiState.value },
        effectSink = controllerEffectHandler,
        launch = commands::launch,
        updateStatus = repository::updateStatus,
        snapshot = owner.storage::configurationSnapshot,
        execute = owner.settingsControl::execute,
        locations = guiLocations,
    )
    private val connectionLifecycle = AndroidConnectionLifecycleService(
        stateProvider = { _uiState.value },
        updateState = { transform -> _uiState.value = transform(_uiState.value) },
        setBusy = ::setBusy,
        updateStatus = repository::updateStatus,
        snapshot = repository::snapshot,
        restoreSnapshot = { state, restoreRuntimeArtifacts ->
            repository.restoreSnapshot(state, restoreRuntimeArtifacts = restoreRuntimeArtifacts)
        },
        ensureSelection = repository::ensureSelection,
        persistSelection = { selection -> repository.persistSelection(selection) },
        rehydrateSelection = repository::rehydrateSelection,
        startConnection = { selection -> vpnManager.start(selection) },
        stopConnection = vpnManager::stop,
    )
    private val connectionActions = AndroidConnectionActionsService(
        controller = controller,
        observation = { owner.runtimeObserver.state.value },
        launch = commands::launch,
        snapshot = owner.storage::configurationSnapshot,
        execute = owner.settingsControl::executeGuiConnection,
        updateStatus = repository::updateStatus,
    )
    private val locationActions = AndroidLocationActionsService(
        guarded = guiLocations,
        controller = controller,
        stateProvider = { _uiState.value },
        launch = commands::launch,
        launchTrackedBusyOperation = ::launchTrackedBusyOperation,
        launchMutation = { commands.launchMutation(it) },
        setBusy = ::setBusy,
        setRefreshing = { value -> _uiState.value = _uiState.value.copy(isRefreshing = value) },
        updateStatus = repository::updateStatus,
        snapshot = repository::snapshot,
        restoreSnapshot = { state -> repository.restoreSnapshot(state) },
        updateCurrentLocations = repository::updateCurrentLocations,
        selectionFromRawLink = repository::selectionFromRawLink,
        applyAndPersistSelection = connectionLifecycle::applyAndPersistSelection,
        rollbackSelectionChange = connectionLifecycle::rollbackSelectionChange,
        stopConnection = vpnManager::stop,
        benchmarkLocation = repository::benchmarkLocation,
        ownerBenchmark = owner::benchmarkLocation,
        appendLatencyHistory = repository::appendLatencyHistory,
    )
    private val routingActions: AndroidRoutingActionsService = AndroidRoutingActionsService(
        controller = controller,
        stateProvider = { _uiState.value },
        effectSink = controllerEffectHandler,
        launch = commands::launch,
        setBusy = ::setBusy,
        updateRoutingRules = repository::updateRoutingRules,
        updateStatus = repository::updateStatus,
        guarded = AndroidRoutingDraftControl(
            { AndroidControlInputSpool(AndroidControlTransferSpool.create(appContext.cacheDir.toPath())) },
            owner.settingsControl::admitRoutingDocument, owner.settingsControl::operationIdForRequest),
        committedSnapshot = owner.storage::configurationSnapshot,
        execute = owner.settingsControl::execute,
    )
    private val sshDraft = AndroidSshDraftControl(owner.storage::configurationSnapshot,
        owner.settingsControl::prepareConfirmedRestart, owner.settingsControl::execute)
    private val settingsActions = AndroidSettingsActionsService(
        controller = controller,
        effectSink = controllerEffectHandler,
        launch = commands::launch,
        stopConnection = vpnManager::stop,
        dnsDraft = AndroidDnsDraftControl(owner.storage::configurationSnapshot, owner.settingsControl::execute),
        refreshDraft = AndroidSettingsDraftControl(owner.storage::configurationSnapshot, owner.settingsControl::execute),
        validationDraft = AndroidSettingsDraftControl(owner.storage::configurationSnapshot, owner.settingsControl::execute),
        languageDraft = AndroidSettingsDraftControl(owner.storage::configurationSnapshot, owner.settingsControl::execute),
        commitAppMode = owner.settingsControl::execute,
        updateStatus = repository::updateStatus,
        updateSessionStatsEnabled = repository::updateSessionStatsEnabled,
        updateLiveTrafficStatsEnabled = repository::updateLiveTrafficStatsEnabled,
        updateProfileTotalsEnabled = repository::updateProfileTotalsEnabled,
        updateLatencyHistoryEnabled = repository::updateLatencyHistoryEnabled,
        updateConnectionLogEnabled = repository::updateConnectionLogEnabled,
        updateConnectionTestToolsEnabled = repository::updateConnectionTestToolsEnabled,
        credentialStore = com.kardinal.vpncontrol.data.AndroidHomeSshCredentialStore(appContext),
        launchMutation = ::launchMutationOrReportBusy,
        sshDraft = sshDraft,
        homeSshPendingRestart = owner::pendingRestartAfterSettingsSave,
    )
    private val diagnosticsActions = AndroidDiagnosticsActionsService(
        launch = commands::launch,
        setBusy = ::setBusy,
        updateStatus = repository::updateStatus,
        snapshot = owner.storage::configurationSnapshot,
        execute = owner.settingsControl::execute,
        shareReport = diagnosticsExporter::shareCompletedReport,
    )
    private val updateActions = owner.updateActions
    private fun exportControl(operation: ControlOperationId) = AndroidDocumentExportControl(
        com.kardinal.vpncontrol.data.AndroidConfigurationEpoch.id,
        { request ->
            val bytes = com.kardinal.vpncontrol.control.ControlDocumentCodec.encodeRequest(request).toByteArray(Charsets.UTF_8)
            owner.controlReader.documentResponse(java.io.ByteArrayInputStream(bytes), request.requestId)
        }, { AndroidControlInputSpool(AndroidControlTransferSpool.create(appContext.cacheDir.toPath())) },
        operation = operation,
    )
    private val routingExport = exportControl(ControlOperationId.ROUTING_EXPORT)
    private val locationsExport = exportControl(ControlOperationId.LOCATIONS_EXPORT)

    // Launchers are Activity-owned. The ViewModel keeps their original purpose
    // while the system picker is on top, without persisting private input.
    private fun textPicker() = AndroidTextPicker({ task -> viewModelScope.launch { task() } }, ::postStatus)
    internal val qrInput = textPicker()
    internal val draftInput = textPicker()
    internal val locationsInput = textPicker()
    internal val keyInput = textPicker()

    init {
        settingsObservation.observe(owner.committedConfiguration.combine(runtimeObservation) { committed, observation ->
            committed to observation
        }).onEach { (committed, observation) ->
            val persisted = committed.value
            profileActions.observe(committed)
            routingActions.observe(committed)
            settingsActions.observe(committed)
            connectionActions.observe(committed, observation)
            controller.mergePersistedState(persisted)
            _uiState.value = observation.applyKnownState(_uiState.value)
            mutableLocationVisualState.value = owner.runtimeObserver.locationVisualState(persisted)
            settingsObservation.projected()
            if (rescheduleOnRecovery) {
                rescheduleOnRecovery = false
                commands.launch { repository.syncSubscriptionRefreshScheduling() }
            }
        }.launchIn(viewModelScope)

        commands.busy.onEach { busy ->
            _uiState.value = _uiState.value.copy(isBusy = busy)
        }.launchIn(viewModelScope)
        owner.updateState.onEach { update ->
            _uiState.value = _uiState.value.copy(appUpdate = update)
        }.launchIn(viewModelScope)
    }

    fun toggleDnsDialog() {
        settingsActions.toggleDnsDialog()
    }

    fun toggleHomeSshRouteDialog() = settingsActions.toggleHomeSshRouteDialog()

    fun setHomeSshEnabledDraft(value: Boolean) = settingsActions.updateHomeSshDraft {
        it.copy(homeSshEnabledDraft = value)
    }

    fun setHomeSshHostDraft(value: String) = settingsActions.updateHomeSshDraft {
        it.copy(homeSshHostDraft = value.take(255))
    }

    fun setHomeSshPortDraft(value: String) = settingsActions.updateHomeSshDraft {
        it.copy(homeSshPortDraft = value.filter(Char::isDigit).take(5))
    }

    fun setHomeSshUserDraft(value: String) = settingsActions.updateHomeSshDraft {
        it.copy(homeSshUserDraft = value.take(128))
    }

    fun setHomeSshHostKeysDraft(value: String) = settingsActions.updateHomeSshDraft {
        it.copy(homeSshHostKeysDraft = value.take(8192))
    }

    fun setHomeSshRelayPortDraft(value: String) = settingsActions.updateHomeSshDraft {
        it.copy(homeSshRelayPortDraft = value.filter(Char::isDigit).take(5))
    }

    fun importHomeSshPrivateKey(content: String) = settingsActions.importHomeSshPrivateKey(content)
    fun beginHomeSshKeyPicker(launchPicker: () -> Unit) {
        val token = sshDraft.reservePicker()
        commands.launch {
            if (!sshDraft.beginKeyPicker(token)) return@launch
            keyInput.begin(::importHomeSshPrivateKey, ::cancelHomeSshKeyPicker,
                SettingsStatusMessages.homeSshPrivateKeyImportFailed(ControlCode.UNAVAILABLE.wireName))
            launchPicker()
        }
    }
    fun cancelHomeSshKeyPicker() = sshDraft.cancelKeyPicker()

    fun saveHomeSshRoute() = settingsActions.saveHomeSshRoute()

    fun dismissHomeSshRestartDialog() = settingsActions.dismissHomeSshRestartDialog()

    fun restartForHomeSshSettings() = settingsActions.restartForHomeSshSettings()

    fun toggleUiSettingsDialog() {
        settingsActions.toggleUiSettingsDialog()
    }

    fun setSessionStatsEnabled(enabled: Boolean) {
        settingsActions.setSessionStatsEnabled(enabled)
    }

    fun setLiveTrafficStatsEnabled(enabled: Boolean) {
        settingsActions.setLiveTrafficStatsEnabled(enabled)
    }

    fun setProfileTotalsEnabled(enabled: Boolean) {
        settingsActions.setProfileTotalsEnabled(enabled)
    }

    fun setLatencyHistoryEnabled(enabled: Boolean) {
        settingsActions.setLatencyHistoryEnabled(enabled)
    }

    fun setConnectionLogEnabled(enabled: Boolean) {
        settingsActions.setConnectionLogEnabled(enabled)
    }

    fun setConnectionTestToolsEnabled(enabled: Boolean) {
        settingsActions.setConnectionTestToolsEnabled(enabled)
    }

    fun toggleAppModeDialog() {
        settingsActions.toggleAppModeDialog()
    }

    fun toggleRefreshPolicyDialog() {
        settingsActions.toggleRefreshPolicyDialog()
    }

    fun toggleValidationSettingsDialog() {
        settingsActions.toggleValidationSettingsDialog()
    }

    fun toggleLanguageDialog() {
        settingsActions.toggleLanguageDialog()
    }

    fun setAppLanguage(language: AppLanguage) {
        settingsActions.setAppLanguage(language)
    }

    fun checkAndDownloadUpdate(rendered: AppUpdateState) = owner.checkAndDownloadUpdate(rendered)

    fun dismissOrCancelUpdate(rendered: AppUpdateState) = owner.dismissOrCancelUpdate(rendered)

    fun installUpdate(rendered: AppUpdateState, launch: (android.content.Intent) -> Unit) =
        owner.installUpdate(rendered, launch)

    fun openRoutingRules() {
        if (!routingActions.openEditor()) return
        handleControllerEffects(controller.openRoutingRules())
    }

    fun openMainTab() {
        if (controller.currentState().currentScreen == AppScreen.ROUTING_RULES) routingActions.closeEditor()
        controller.openMainTab()
    }

    fun openProfileTab() {
        if (controller.currentState().currentScreen == AppScreen.ROUTING_RULES) routingActions.closeEditor()
        controller.openProfileTab()
    }

    fun openLocationsTab() {
        if (controller.currentState().currentScreen == AppScreen.ROUTING_RULES) routingActions.closeEditor()
        controller.openLocationsTab()
    }

    fun openStatsTab() {
        if (controller.currentState().currentScreen == AppScreen.ROUTING_RULES) routingActions.closeEditor()
        controller.openStatsTab()
    }

    fun navigateBack() {
        if (controller.currentState().currentScreen == AppScreen.ROUTING_RULES) routingActions.closeEditor()
        handleControllerEffects(controller.navigateBack())
    }

    fun onProfileDraftChanged(value: String) {
        profileActions.onProfileDraftChanged(value)
    }

    fun onProfileTitleDraftChanged(value: String) {
        profileActions.onProfileTitleDraftChanged(value)
    }

    fun pasteSubscriptionDraft(raw: String) {
        profileActions.pasteSubscriptionDraft(raw)
    }

    internal fun beginQrInput(preference: ImportPreference) {
        qrInput.begin({ consumeIncoming(it, preference) }, {
            if (preference == ImportPreference.ROUTING_RULES) cancelImportRoutingRules()
            postStatus("QR scan canceled")
        }, SubscriptionStatusMessages.sharedTextUnsupportedImport())
    }

    internal fun beginDraftInput(preference: ImportPreference) {
        draftInput.begin({ consumeIncoming(it, preference) }, { postStatus("Import canceled") },
            SubscriptionStatusMessages.sharedTextUnsupportedImport())
    }

    private fun consumeIncoming(raw: String, preference: ImportPreference) {
        if (preference == ImportPreference.SUBSCRIPTION) pasteSubscriptionDraft(raw)
        else handleIncomingImportText(raw, preference)
    }

    fun toggleAddSubscriptionEditor() {
        profileActions.toggleAddSubscriptionEditor()
    }

    fun showProfileHistoryRenameDialog(source: String, renderedId: String?) {
        profileActions.showProfileHistoryRenameDialog(source, renderedId)
    }

    fun closeProfileHistoryRenameDialog() {
        profileActions.closeProfileHistoryRenameDialog()
    }

    fun onProfileHistoryRenameDraftChanged(value: String) {
        profileActions.onProfileHistoryRenameDraftChanged(value)
    }

    fun onProfileHistoryRenameUrlDraftChanged(value: String) {
        profileActions.onProfileHistoryRenameUrlDraftChanged(value)
    }

    fun setProfileSourceMode(value: ProfileSourceMode) {
        profileActions.setProfileSourceMode(value)
    }

    fun setAppMode(value: AppMode) {
        settingsActions.setAppMode(value)
    }

    fun onDnsDraftChanged(value: String) {
        settingsActions.onDnsDraftChanged(value)
    }

    fun onDnsModeChanged(mode: com.kardinal.vpncontrol.model.DnsMode) {
        settingsActions.onDnsModeChanged(mode)
    }

    fun onSubscriptionRefreshPolicyDraftChanged(policy: SubscriptionRefreshPolicy) {
        settingsActions.onSubscriptionRefreshPolicyDraftChanged(policy)
    }

    fun onFindBestAfterSubscriptionRefreshDraftChanged(enabled: Boolean) {
        settingsActions.onFindBestAfterSubscriptionRefreshDraftChanged(enabled)
    }

    fun onSubscriptionRefreshCustomHoursDraftChanged(value: String) {
        settingsActions.onSubscriptionRefreshCustomHoursDraftChanged(value)
    }

    fun onValidationTestUrlDraftChanged(value: String) {
        settingsActions.onValidationTestUrlDraftChanged(value)
    }

    fun onValidationBatchSizeDraftChanged(value: String) {
        settingsActions.onValidationBatchSizeDraftChanged(value)
    }

    fun onValidationSubscriptionRefreshConcurrencyDraftChanged(value: String) {
        settingsActions.onValidationSubscriptionRefreshConcurrencyDraftChanged(value)
    }

    fun onValidationRetryCountDraftChanged(value: String) {
        settingsActions.onValidationRetryCountDraftChanged(value)
    }

    fun onValidationActiveVerificationWindowSizeDraftChanged(value: String) {
        settingsActions.onValidationActiveVerificationWindowSizeDraftChanged(value)
    }

    fun onRoutingIgnoreRulesDraftChanged(enabled: Boolean) {
        routingActions.onRoutingIgnoreRulesDraftChanged(enabled)
    }

    fun onRoutingBlockQuicUdp443DraftChanged(enabled: Boolean) {
        routingActions.onRoutingBlockQuicUdp443DraftChanged(enabled)
    }

    fun onRoutingAppSearchChanged(value: String) {
        routingActions.onRoutingAppSearchChanged(value)
    }

    fun onRoutingDirectDomainsDraftChanged(value: String) {
        routingActions.onRoutingDirectDomainsDraftChanged(value)
    }

    fun onRoutingDirectDomainSuffixesDraftChanged(value: List<String>) {
        routingActions.onRoutingDirectDomainSuffixesDraftChanged(value)
    }

    fun showAddRuleSetDialog() {
        routingActions.showAddRuleSetDialog()
    }

    fun editRuleSet(id: String) {
        routingActions.editRuleSet(id)
    }

    fun closeRuleSetDialog() {
        routingActions.closeRuleSetDialog()
    }

    fun onRuleSetNameDraftChanged(value: String) {
        routingActions.onRuleSetNameDraftChanged(value)
    }

    fun onRuleSetSourceDraftChanged(value: String) {
        routingActions.onRuleSetSourceDraftChanged(value)
    }

    fun onRuleSetSourceTypeDraftChanged(value: RoutingRuleSetSourceType) {
        routingActions.onRuleSetSourceTypeDraftChanged(value)
    }

    fun onRuleSetFormatDraftChanged(value: RoutingRuleSetFormat) {
        routingActions.onRuleSetFormatDraftChanged(value)
    }

    fun onRuleSetActionDraftChanged(value: RoutingRuleSetAction) {
        routingActions.onRuleSetActionDraftChanged(value)
    }

    fun onRuleSetUpdateHoursDraftChanged(value: String) {
        routingActions.onRuleSetUpdateHoursDraftChanged(value)
    }

    fun saveRuleSet() {
        routingActions.saveRuleSet()
    }

    fun deleteRuleSet(id: String) {
        routingActions.deleteRuleSet(id)
    }

    fun showAddLocationDialog() {
        locationActions.showAddLocationDialog()
    }

    fun editLocation(index: Int) {
        locationActions.editLocation(index)
    }

    fun closeLocationDialog() {
        locationActions.closeLocationDialog()
    }

    fun closeLocationMutationBlockedDialog() {
        locationActions.closeLocationMutationBlockedDialog()
    }

    fun onLocationDraftChanged(value: String) {
        locationActions.onLocationDraftChanged(value)
    }

    fun toggleProxyRoutingApp(packageName: String) {
        routingActions.toggleProxyRoutingApp(packageName)
    }

    fun toggleDirectRoutingApp(packageName: String) {
        routingActions.toggleDirectRoutingApp(packageName)
    }

    fun selectAllVisibleProxyApps() {
        routingActions.selectAllVisibleProxyApps()
    }

    fun clearAllVisibleProxyApps() {
        routingActions.clearAllVisibleProxyApps()
    }

    fun selectAllVisibleDirectApps() {
        routingActions.selectAllVisibleDirectApps()
    }

    fun clearAllVisibleDirectApps() {
        routingActions.clearAllVisibleDirectApps()
    }

    fun saveProfile() {
        profileActions.saveProfile()
    }

    fun clearProfileSource() {
        profileActions.clearProfileSource()
    }

    fun refreshSubscriptionCache(subscriptionId: String, rendered: List<SubscriptionSource>) =
        profileActions.refreshSubscriptions(subscriptionId, rendered)

    fun handleIncomingSharedText(raw: String) {
        profileActions.handleIncomingSharedText(raw)
    }

    fun handleIncomingImportText(raw: String, preference: ImportPreference = ImportPreference.AUTO) {
        if (preference == ImportPreference.ROUTING_RULES) { routingActions.importRoutingRules(raw); return }
        profileActions.handleIncomingImportText(raw, preference)
    }

    fun useProfileHistoryEntry(subscriptionId: String, rendered: List<SubscriptionSource>) {
        profileActions.useProfileHistoryEntry(subscriptionId, rendered)
    }

    fun deleteProfileHistoryEntry(source: String, renderedId: String?) {
        profileActions.deleteProfileHistoryEntry(source, renderedId)
    }

    fun saveProfileHistoryRename() {
        profileActions.saveProfileHistoryRename()
    }

    fun saveSubscriptionRefreshPolicy() {
        settingsActions.saveSubscriptionRefreshPolicy()
    }

    fun saveValidationSettings() {
        settingsActions.saveValidationSettings()
    }

    fun saveLocation() {
        locationActions.saveLocation()
    }

    fun deleteLocation(index: Int) {
        locationActions.deleteLocation(index)
    }
    fun deleteLocation(raw: String) { locationActions.deleteLocation(raw) }
    fun deleteLocation(target: AndroidRenderedLocationTarget) { locationActions.deleteLocation(target) }
    fun editLocation(target: AndroidRenderedLocationTarget) { locationActions.editLocation(target) }
    fun selectLocation(target: AndroidRenderedLocationTarget) { locationActions.selectLocation(target) }

    fun benchmarkLocation(target: AndroidRenderedLocationTarget) { locationActions.benchmarkLocation(target) }

    fun benchmarkSelectedLocationFromStats() {
        locationActions.benchmarkSelectedLocationFromStats()
    }

    fun selectLocation(index: Int) {
        locationActions.selectLocation(index)
    }

    fun saveDns() {
        settingsActions.saveDns()
    }

    fun saveRoutingRules() {
        routingActions.saveRoutingRules()
    }

    fun buildRoutingRulesExport(): RoutingRulesExportDocument {
        return routingActions.buildRoutingRulesExport()
    }
    fun prepareRoutingRulesExport(openPicker: (String) -> Unit) = prepareExport(routingExport, openPicker)
    fun prepareLocationsExport(openPicker: (String) -> Unit) = prepareExport(locationsExport, openPicker)

    private fun prepareExport(export: AndroidDocumentExportControl, openPicker: (String) -> Unit) {
        viewModelScope.launch {
            val prepared = export.prepare()
            if (prepared.result.code == ControlCode.OK && prepared.fileName != null) {
                try {
                    openPicker(prepared.fileName)
                } catch (_: Exception) {
                    export.close()
                    repository.updateStatus(ControlCode.UNAVAILABLE.wireName)
                }
            } else if (export === locationsExport && prepared.result.code == ControlCode.NOT_FOUND) {
                repository.updateStatus(LocationStatusMessages.noLocationsToExport())
            } else repository.updateStatus(prepared.result.code.wireName)
        }
    }

    fun cancelRoutingRulesExport() = routingExport.close()
    fun cancelLocationsExport() = locationsExport.close()

    fun writeRoutingRulesExport(openWriter: () -> java.io.Writer, discardFailedDestination: () -> Boolean) =
        writeExport(routingExport, openWriter, discardFailedDestination, "Routing rules exported")

    fun writeLocationsExport(openWriter: () -> java.io.Writer, discardFailedDestination: () -> Boolean) =
        writeExport(locationsExport, openWriter, discardFailedDestination, "Locations exported")

    private fun writeExport(
        export: AndroidDocumentExportControl,
        openWriter: () -> java.io.Writer,
        discardFailedDestination: () -> Boolean,
        success: String,
    ) {
        commands.launch {
            val result = export.write(openWriter, discardFailedDestination)
            repository.updateStatus(if (result.code == ControlCode.OK) success else result.code.wireName)
        }
    }

    override fun onCleared() {
        routingExport.close()
        locationsExport.close()
        super.onCleared()
    }

    fun importLocations(raw: String) {
        locationActions.importLocations(raw)
    }
    fun beginImportLocations(openPicker: () -> Unit) = locationActions.beginImportLocations {
        locationsInput.begin(::importLocations, {
            cancelImportLocations()
            postStatus("Locations import canceled")
        }, LocationStatusMessages.importLocationsFailed())
        openPicker()
    }
    fun cancelImportLocations() = locationActions.cancelImportLocations()

    fun importRoutingRules(raw: String) {
        routingActions.importRoutingRules(raw)
    }
    fun beginImportRoutingRules(openPicker: () -> Unit) = routingActions.beginImport(openPicker)
    fun cancelImportRoutingRules() = routingActions.cancelImport()
    fun importRoutingRulesReader(openReader: () -> java.io.Reader) = routingActions.importRoutingReader(openReader)

    fun postStatus(message: String) {
        settingsActions.postStatus(message)
    }

    internal fun prepareGuiCancellation(renderedFindBestId: String?) =
        owner.settingsControl.prepareGuiCancellation(renderedFindBestId, repository::updateStatus)

    fun cancelActiveOperation() = prepareGuiCancellation(findBestOperationId.value).invoke()

    fun refresh(requestConsent: () -> Boolean) = connectionActions.findBest(requestConsent)

    fun toggleVpn(requestConsent: () -> Boolean) = connectionActions.toggleVpn(requestConsent)

    fun onVpnConsentResult(granted: Boolean, prepared: Boolean, resumed: Boolean) =
        connectionActions.onConsentResult(granted, prepared, resumed)

    fun onVpnHostResumed(prepared: Boolean) = connectionActions.onHostResumed(prepared)

    fun exportDiagnostics() {
        diagnosticsActions.exportDiagnostics()
    }

    private fun handleControllerEffects(effects: List<MainControllerEffect>) {
        controllerEffectHandler.handle(effects)
    }

    private fun setBusy(value: Boolean) {
        commands.setBusy(value)
        _uiState.value = _uiState.value.copy(isBusy = commands.busy.value)
    }

    private fun launchTrackedBusyOperation(block: suspend () -> Unit) {
        commands.launchTracked(block)
    }

    private fun launchMutationOrReportBusy(block: suspend () -> Unit) {
        if (commands.launchMutation(block) == null) {
            commands.launch { repository.updateStatus("BUSY") }
        }
    }

    companion object {
        fun factory(context: Context): ViewModelProvider.Factory = object : ViewModelProvider.Factory {
            @Suppress("UNCHECKED_CAST")
            override fun <T : ViewModel> create(modelClass: Class<T>): T {
                require(modelClass.isAssignableFrom(MainViewModel::class.java))
                val owner = AndroidApplicationOwner.get(context)
                return MainViewModel(
                    appContext = context.applicationContext,
                    owner = owner,
                ) as T
            }
        }
    }
}
