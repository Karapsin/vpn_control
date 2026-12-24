package com.kardinal.vpncontrol

import com.kardinal.vpncontrol.model.RoutingStatusMessages
import com.kardinal.vpncontrol.model.LocationStatusMessages
import android.content.Intent
import android.content.ClipboardManager
import android.net.VpnService
import android.os.Bundle
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import com.kardinal.vpncontrol.data.ImportPreference
import com.kardinal.vpncontrol.shared.ui.VpnControlTheme
import com.kardinal.vpncontrol.shared.ui.LocalStatsClock
import com.kardinal.vpncontrol.shared.ui.StatsClock
import com.kardinal.vpncontrol.ui.LocalVisualExportTimestamp
import com.kardinal.vpncontrol.ui.SettingsUnavailable
import com.kardinal.vpncontrol.ui.VpnControlApp
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

private const val VISUAL_EXPORT_TIMESTAMP = "2023-11-14T22:13:20Z"

class MainActivity : ComponentActivity() {
    private val viewModel: MainViewModel by viewModels {
        MainViewModel.factory(applicationContext)
    }
    private var visualStateOverride by mutableStateOf<AndroidVisualCaptureFrame?>(null)
    private var visualSettingsUnavailable by mutableStateOf(false)
    private var visualStateRevision by mutableIntStateOf(0)
    private var checkedLaunchRecovery = false
    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        viewModel.onVpnConsentResult(result.resultCode == RESULT_OK, vpnPrepared(),
            lifecycle.currentState.isAtLeast(androidx.lifecycle.Lifecycle.State.RESUMED))
    }

    private fun launchVpnConsent(): Boolean {
        val intent = VpnService.prepare(this) ?: return false
        vpnPermissionLauncher.launch(intent)
        return true
    }

    private fun vpnPrepared() = runCatching { VpnService.prepare(this) == null }.getOrDefault(false)

    private val exportRoutingRulesLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/json"),
    ) { uri ->
        if (uri == null) {
            viewModel.cancelRoutingRulesExport()
            viewModel.postStatus(RoutingStatusMessages.routingRulesExportCanceled())
            return@registerForActivityResult
        }

        val resolver = applicationContext.contentResolver
        viewModel.writeRoutingRulesExport(
            { resolver.openOutputStream(uri, "w")?.bufferedWriter(Charsets.UTF_8)
                ?: throw java.io.IOException("Export destination unavailable") },
            { android.provider.DocumentsContract.deleteDocument(resolver, uri) },
        )
    }
    private val importRoutingRulesLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri == null) {
            viewModel.cancelImportRoutingRules()
            viewModel.postStatus("Routing rules import canceled")
            return@registerForActivityResult
        }

        val resolver = applicationContext.contentResolver
        viewModel.importRoutingRulesReader {
            val source = resolver.openInputStream(uri) ?: throw java.io.IOException("Routing input unavailable")
            java.io.InputStreamReader(source, Charsets.UTF_8.newDecoder()
                .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT))
        }
    }
    private val exportLocationsLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/json"),
    ) { uri ->
        if (uri == null) {
            viewModel.cancelLocationsExport()
            viewModel.postStatus(LocationStatusMessages.locationsExportCanceled())
            return@registerForActivityResult
        }

        val resolver = applicationContext.contentResolver
        viewModel.writeLocationsExport(
            { resolver.openOutputStream(uri, "w")?.bufferedWriter(Charsets.UTF_8)
                ?: throw java.io.IOException("Export destination unavailable") },
            { android.provider.DocumentsContract.deleteDocument(resolver, uri) },
        )
    }
    private val importLocationsLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri -> receiveDocument(viewModel.locationsInput, uri) }
    private val genericImportFileLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri -> receiveDocument(viewModel.draftInput, uri) }
    private val importHomeSshPrivateKeyLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri -> receiveDocument(viewModel.keyInput, uri) }

    private fun receiveDocument(input: AndroidTextPicker, uri: android.net.Uri?) {
        if (uri == null) {
            input.cancel()
            return
        }
        val resolver = applicationContext.contentResolver
        input.read { resolver.openInputStream(uri) }
    }

    private val qrScanLauncher = registerForActivityResult(
        ScanContract(),
    ) { result ->
        viewModel.qrInput.scanned(result.contents.orEmpty())
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT),
        )

        setContent {
            val state = viewModel.uiState.collectAsStateWithLifecycle()
            val locationVisualState = viewModel.locationVisualState.collectAsStateWithLifecycle()
            val searchId = viewModel.findBestOperationId.collectAsStateWithLifecycle().value
            val renderedState = visualStateOverride?.state ?: state.value.let {
                if (searchId == null) it else it.copy(isRefreshing = true)
            }
            val availability by viewModel.settingsAvailability.collectAsStateWithLifecycle()
            VpnControlTheme {
                if (visualSettingsUnavailable || visualStateOverride == null && availability != AndroidSettingsAvailability.READY) {
                    SettingsUnavailable(loading = !visualSettingsUnavailable && availability == AndroidSettingsAvailability.LOADING,
                        retry = viewModel::retrySettings)
                    return@VpnControlTheme
                }
                key(visualStateRevision) {
                CompositionLocalProvider(
                    LocalStatsClock provides if (visualStateOverride == null) {
                        LocalStatsClock.current
                    } else {
                        StatsClock(nowMillis = { 1_700_003_600_000L }, liveUpdates = false)
                    },
                    LocalVisualExportTimestamp provides if (visualStateOverride == null) null else VISUAL_EXPORT_TIMESTAMP,
                ) {
                VpnControlApp(
                    locationVisualState = visualStateOverride?.locations ?: locationVisualState.value,
                state = renderedState,
                onNavigateBack = viewModel::navigateBack,
                onProfileChange = viewModel::onProfileDraftChanged,
                onProfileTitleChange = viewModel::onProfileTitleDraftChanged,
                onProfileSourceModeChange = viewModel::setProfileSourceMode,
                onSaveProfile = viewModel::saveProfile,
                onClearProfileSource = viewModel::clearProfileSource,
                onToggleAddSubscriptionEditor = viewModel::toggleAddSubscriptionEditor,
                onRefreshSubscription = { id -> viewModel.refreshSubscriptionCache(id, renderedState.subscriptions) },
                onRefreshAllSubscriptions = { viewModel.refreshSubscriptionCache("all", renderedState.subscriptions) },
                onUseProfileHistoryEntry = { id -> viewModel.useProfileHistoryEntry(id, renderedState.subscriptions) },
                onShowProfileHistoryRenameDialog = { source ->
                    viewModel.showProfileHistoryRenameDialog(source, renderedState.subscriptions.singleOrNull { it.url == source.trim() }?.id)
                },
                onDeleteProfileHistoryEntry = { source ->
                    viewModel.deleteProfileHistoryEntry(source, renderedState.subscriptions.singleOrNull { it.url == source.trim() }?.id)
                },
                onCloseProfileHistoryRenameDialog = viewModel::closeProfileHistoryRenameDialog,
                onProfileHistoryRenameUrlChange = viewModel::onProfileHistoryRenameUrlDraftChanged,
                onProfileHistoryRenameDraftChange = viewModel::onProfileHistoryRenameDraftChanged,
                onSaveProfileHistoryRename = viewModel::saveProfileHistoryRename,
                onCloseLocationMutationBlockedDialog = viewModel::closeLocationMutationBlockedDialog,
                onScanSubscriptionQr = { launchQrScanner(ImportPreference.SUBSCRIPTION) },
                onImportSubscriptionFromClipboard = { pasteSubscriptionFromClipboard() },
                onImportSubscriptionFromFile = {
                    launchImportFilePicker(ImportPreference.SUBSCRIPTION)
                },
                onToggleDnsDialog = viewModel::toggleDnsDialog,
                onDnsModeChange = viewModel::onDnsModeChanged,
                onDnsChange = viewModel::onDnsDraftChanged,
                onSaveDns = viewModel::saveDns,
                onToggleHomeSshRouteDialog = viewModel::toggleHomeSshRouteDialog,
                onHomeSshEnabledChange = viewModel::setHomeSshEnabledDraft,
                onHomeSshHostChange = viewModel::setHomeSshHostDraft,
                onHomeSshPortChange = viewModel::setHomeSshPortDraft,
                onHomeSshUserChange = viewModel::setHomeSshUserDraft,
                onHomeSshHostKeysChange = viewModel::setHomeSshHostKeysDraft,
                onHomeSshRelayPortChange = viewModel::setHomeSshRelayPortDraft,
                onImportHomeSshPrivateKey = {
                    viewModel.beginHomeSshKeyPicker {
                        importHomeSshPrivateKeyLauncher.launch(arrayOf("text/plain", "application/octet-stream", "*/*"))
                    }
                },
                onSaveHomeSshRoute = viewModel::saveHomeSshRoute,
                onDismissHomeSshRestart = viewModel::dismissHomeSshRestartDialog,
                onRestartForHomeSsh = viewModel::restartForHomeSshSettings,
                onToggleRefreshPolicyDialog = viewModel::toggleRefreshPolicyDialog,
                onSubscriptionRefreshPolicyChange = viewModel::onSubscriptionRefreshPolicyDraftChanged,
                onFindBestAfterSubscriptionRefreshChange = viewModel::onFindBestAfterSubscriptionRefreshDraftChanged,
                onSubscriptionRefreshCustomHoursChange = viewModel::onSubscriptionRefreshCustomHoursDraftChanged,
                onSaveSubscriptionRefreshPolicy = viewModel::saveSubscriptionRefreshPolicy,
                onToggleValidationSettingsDialog = viewModel::toggleValidationSettingsDialog,
                onValidationTestUrlChange = viewModel::onValidationTestUrlDraftChanged,
                onValidationBatchSizeChange = viewModel::onValidationBatchSizeDraftChanged,
                onValidationSubscriptionRefreshConcurrencyChange =
                    viewModel::onValidationSubscriptionRefreshConcurrencyDraftChanged,
                onValidationRetryCountChange = viewModel::onValidationRetryCountDraftChanged,
                onValidationActiveVerificationWindowSizeChange =
                    viewModel::onValidationActiveVerificationWindowSizeDraftChanged,
                onSaveValidationSettings = viewModel::saveValidationSettings,
                onToggleLanguageDialog = viewModel::toggleLanguageDialog,
                onAppLanguageChange = viewModel::setAppLanguage,
                onCheckAndDownloadUpdate = { viewModel.checkAndDownloadUpdate(renderedState.appUpdate) },
                onDismissOrCancelUpdate = { viewModel.dismissOrCancelUpdate(renderedState.appUpdate) },
                onInstallUpdate = {
                    viewModel.installUpdate(renderedState.appUpdate, ::startActivity)
                },
                onOpenUpdateReleaseNotes = { url ->
                    startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse(url)))
                },
                onToggleAppModeDialog = viewModel::toggleAppModeDialog,
                onAppModeChange = viewModel::setAppMode,
                onOpenMainTab = viewModel::openMainTab,
                onOpenProfileTab = viewModel::openProfileTab,
                onOpenLocationsTab = viewModel::openLocationsTab,
                onOpenRoutingRules = viewModel::openRoutingRules,
                onOpenStatsTab = viewModel::openStatsTab,
                onShowAddLocation = viewModel::showAddLocationDialog,
                onExportLocations = {
                    viewModel.prepareLocationsExport(exportLocationsLauncher::launch)
                },
                onImportLocations = {
                    viewModel.beginImportLocations {
                        importLocationsLauncher.launch(arrayOf("application/json", "text/plain", "*/*"))
                    }
                },
                onScanLocationQr = { launchQrScanner(ImportPreference.LOCATION) },
                onImportLocationFromClipboard = { importClipboardAs(ImportPreference.LOCATION) },
                onImportLocationFromFile = {
                    launchImportFilePicker(ImportPreference.LOCATION)
                },
                onEditLocation = viewModel::editLocation,
                onDeleteLocation = viewModel::deleteLocation,
                onBenchmarkLocation = viewModel::benchmarkLocation,
                onSelectLocation = viewModel::selectLocation,
                onToggleSelectedLocationVpn = { viewModel.toggleVpn(::launchVpnConsent) },
                onCloseLocationDialog = viewModel::closeLocationDialog,
                onLocationDraftChange = viewModel::onLocationDraftChanged,
                onSaveLocation = viewModel::saveLocation,
                onRoutingIgnoreRulesChange = viewModel::onRoutingIgnoreRulesDraftChanged,
                onRoutingBlockQuicUdp443Change = viewModel::onRoutingBlockQuicUdp443DraftChanged,
                onRoutingAppSearchChange = viewModel::onRoutingAppSearchChanged,
                onToggleProxyRoutingApp = viewModel::toggleProxyRoutingApp,
                onToggleDirectRoutingApp = viewModel::toggleDirectRoutingApp,
                onSelectAllProxyApps = viewModel::selectAllVisibleProxyApps,
                onClearAllProxyApps = viewModel::clearAllVisibleProxyApps,
                onSelectAllDirectApps = viewModel::selectAllVisibleDirectApps,
                onClearAllDirectApps = viewModel::clearAllVisibleDirectApps,
                onRoutingDirectDomainsChange = viewModel::onRoutingDirectDomainsDraftChanged,
                onRoutingDirectDomainListChange = viewModel::onRoutingDirectDomainSuffixesDraftChanged,
                onSaveRoutingRules = viewModel::saveRoutingRules,
                onShowAddRuleSetDialog = viewModel::showAddRuleSetDialog,
                onEditRuleSet = viewModel::editRuleSet,
                onDeleteRuleSet = viewModel::deleteRuleSet,
                onCloseRuleSetDialog = viewModel::closeRuleSetDialog,
                onRuleSetNameChange = viewModel::onRuleSetNameDraftChanged,
                onRuleSetSourceChange = viewModel::onRuleSetSourceDraftChanged,
                onRuleSetSourceTypeChange = viewModel::onRuleSetSourceTypeDraftChanged,
                onRuleSetFormatChange = viewModel::onRuleSetFormatDraftChanged,
                onRuleSetActionChange = viewModel::onRuleSetActionDraftChanged,
                onRuleSetUpdateHoursChange = viewModel::onRuleSetUpdateHoursDraftChanged,
                onSaveRuleSet = viewModel::saveRuleSet,
                onExportRoutingRules = {
                    viewModel.prepareRoutingRulesExport(exportRoutingRulesLauncher::launch)
                },
                onScanRoutingRulesQr = { viewModel.beginImportRoutingRules { launchQrScanner(ImportPreference.ROUTING_RULES) } },
                onImportRoutingRulesFromClipboard = { importClipboardAs(ImportPreference.ROUTING_RULES) },
                onImportRoutingRules = {
                    viewModel.beginImportRoutingRules {
                        importRoutingRulesLauncher.launch(arrayOf("application/json", "text/plain", "*/*"))
                    }
                },
                onToggleVpn = { viewModel.toggleVpn(::launchVpnConsent) },
                onRefresh = { viewModel.refresh(::launchVpnConsent) },
                onCancelBusyAction = viewModel.prepareGuiCancellation(searchId),
                onExportDiagnostics = viewModel::exportDiagnostics,
                )
                }
                }
            }
        }

        handleIncomingIntent(intent)
    }

    /** Installs deterministic in-memory presentation state for debug visual capture only. */
    internal fun replaceStateForVisualCapture(state: MainUiState, settingsUnavailable: Boolean = false) {
        check(BuildConfig.DEBUG) { "Visual state injection is available only in debug builds" }
        visualSettingsUnavailable = settingsUnavailable
        visualStateOverride = androidVisualCaptureFrame(state)
        visualStateRevision += 1
    }

    /** Exercises the production VPN-permission launcher in an isolated debug visual test. */
    internal fun launchVpnConsentForVisualCapture() {
        check(BuildConfig.DEBUG) { "Visual VPN consent is available only in debug builds" }
        vpnPermissionLauncher.launch(
            requireNotNull(VpnService.prepare(this)) {
                "The isolated emulator unexpectedly retained VPN consent"
            },
        )
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIncomingIntent(intent)
    }

    override fun onPostResume() {
        super.onPostResume()
        viewModel.onVpnHostResumed(vpnPrepared())
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (!hasFocus || checkedLaunchRecovery || visualStateOverride != null || visualSettingsUnavailable) return
        if (intent.action != null && intent.action != Intent.ACTION_MAIN) return
        checkedLaunchRecovery = true
        lifecycleScope.launch {
            // Android may keep a dead service record without scheduling
            // START_STICKY after a crash. Only a visible launcher visit can
            // request that confirmed activation if the OS did not restore it.
            if (viewModel.settingsAvailability.first { it != AndroidSettingsAvailability.LOADING } !=
                AndroidSettingsAvailability.READY) return@launch
            requestAndroidRecovery(applicationContext) { owner ->
                !isFinishing && !isDestroyed && hasWindowFocus() && owner.foreground.ready() &&
                    visualStateOverride == null && !visualSettingsUnavailable &&
                    viewModel.settingsAvailability.value == AndroidSettingsAvailability.READY
            }
        }
    }

    private fun handleIncomingIntent(intent: Intent?) {
        if (intent == null) return
        val sharedText = when (intent.action) {
            Intent.ACTION_SEND -> intent.getStringExtra(Intent.EXTRA_TEXT)
            else -> null
        }?.trim().orEmpty()
        if (sharedText.isNotBlank()) {
            viewModel.handleIncomingSharedText(sharedText)
            intent.removeExtra(Intent.EXTRA_TEXT)
        }
    }

    private fun launchQrScanner(mode: ImportPreference) {
        viewModel.beginQrInput(mode)
        ImportTestHooks.qrContentsOverride?.let { override ->
            viewModel.qrInput.scanned(override)
            return
        }
        qrScanLauncher.launch(
            ScanOptions().apply {
                setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                setCaptureActivity(QrCaptureActivity::class.java)
                setPrompt("Scan a QR code")
                setBeepEnabled(false)
                setOrientationLocked(false)
            },
        )
    }

    private fun importClipboardAs(preference: ImportPreference) {
        val text = readClipboardText()
        if (text.isBlank()) {
            viewModel.postStatus("Clipboard is empty")
            return
        }
        viewModel.handleIncomingImportText(text, preference)
    }

    private fun pasteSubscriptionFromClipboard() {
        val text = readClipboardText()
        if (text.isBlank()) {
            viewModel.postStatus("Clipboard is empty")
            return
        }
        viewModel.pasteSubscriptionDraft(text)
    }

    private fun readClipboardText(): String {
        ImportTestHooks.clipboardTextOverride?.let { override ->
            return override.trim()
        }
        val clipboardManager = getSystemService(ClipboardManager::class.java)
        return clipboardManager?.primaryClip
            ?.getItemAt(0)
            ?.coerceToText(this)
            ?.toString()
            ?.trim()
            .orEmpty()
    }

    private fun launchImportFilePicker(preference: ImportPreference) {
        viewModel.beginDraftInput(preference)
        genericImportFileLauncher.launch(arrayOf("application/json", "text/plain", "*/*"))
    }
}
