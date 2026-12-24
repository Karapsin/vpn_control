@file:OptIn(androidx.compose.ui.test.ExperimentalTestApi::class)

package com.kardinal.vpncontrol.desktop

import androidx.compose.ui.test.ComposeUiTest
import androidx.compose.ui.test.assertTextEquals
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.test.runDesktopComposeUiTest
import com.kardinal.vpncontrol.AppScreen
import com.kardinal.vpncontrol.MainUiState
import com.kardinal.vpncontrol.control.ControlProtocolCodec
import com.kardinal.vpncontrol.control.ControlSession
import com.kardinal.vpncontrol.data.LocationConfigs
import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.shared.ui.AppStrings
import com.kardinal.vpncontrol.shared.ui.UiText
import com.kardinal.vpncontrol.shared.ui.VpnControlTheme
import java.nio.file.Files
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import kotlin.test.*

class DesktopControlFeedbackTest {
    @Test fun desktopOwnerPermissionReachesConnectButton() {
        val state = restoredHome()
        assertTrue(state.hasVpnPermission, "Desktop should not prompt for Android VPN permission")
    }

    @Test fun selectedServerReachesStatusCardWithoutTheRawLink() {
        val state = restoredHome()
        assertEquals("Fixture", state.selectedProfileName)
        assertEquals("127.0.0.1", state.selectedProfileServer)
        assertTrue(state.selectedProfileRawLink.isEmpty())
    }

    private fun restoredHome(): MainUiState {
        val directory = Files.createTempDirectory("desktop-home")
        val link = "socks://user:PRIVATE@127.0.0.1:1080#Fixture"
        val persisted = PersistedState(appMode = AppMode.VPN, profileSourceMode = ProfileSourceMode.CURRENT_LOCATIONS,
            currentLocations = listOf(link), selectedProfileName = "Fixture", selectedProfileRawLink = link,
            selectedProfileServer = "127.0.0.1")
        try {
            val service = DesktopAppServiceFactory.createForTesting(DesktopStateStore(directory),
                DesktopWorkspace(persisted, listOf(DesktopLocationRecord(0, "", link, "Fixture", "127.0.0.1",
                    "", "", true, true))))
            assertTrue(service.state.hasVpnPermission)
            assertEquals("127.0.0.1", service.state.selectedProfileServer)
            val frame = service.controlPresentationSnapshot("home")
            assertFalse("PRIVATE" in ControlProtocolCodec.encodeValues(frame.values))
            return frame.toFrontendUiState()
        } finally { directory.toFile().deleteRecursively() }
    }

    @Test fun validationHostDoesNotForwardCredentialsOrUrlComponents() {
        assertEquals("localhost", validationPresentationHost("https://user:pass@localhost:8443/path?token=secret#part"))
        assertEquals("[::1]", validationPresentationHost("https://[::1]:8443/private"))
        assertEquals("-", validationPresentationHost("https://private key@"))
    }

    @Test fun invalidSubscriptionUrlUsesTheLocalizedValidationMessage() {
        val source = SubscriptionSource("owned", "https://source.example.test/valid")
        val state = MainUiState(currentScreen = AppScreen.PROFILE, appLanguage = AppLanguage.ENGLISH,
            subscriptions = listOf(source), activeSubscriptionId = source.id,
            showProfileHistoryRenameDialog = true, profileHistoryRenameSource = source.url,
            profileHistoryRenameUrlDraft = "malformed")
        checkDialog(state, ControlCode.INVALID_ARGUMENT, "Invalid subscription URL", submitRename = true)
    }

    @Test fun cancellationIsReadableInTheStatusDialog() {
        checkDialog(MainUiState(appLanguage = AppLanguage.ENGLISH), ControlCode.CANCELLED, "Operation cancelled")
    }

    private val savedLink = "socks://127.0.0.1:1080#Fixture"
    private val otherLink = "socks://127.0.0.2:2080#Other"
    private val russian = AppStrings(AppLanguage.RUSSIAN)

    @Test fun deletingSubscriptionLocationShowsLocalizedReadOnlyGuidance() =
        checkLocationFeedback(LocationStatusMessages.subscriptionLocationDeleteReadOnly(), remote = true) {
            onNodeWithTag("location-delete-0").performClick()
        }

    @Test fun editingSubscriptionLocationShowsLocalizedSaveGuidance() =
        checkLocationFeedback(LocationStatusMessages.subscriptionLocationSaveReadOnly(), remote = true, inline = true) {
            saveDraft("location-edit-0", otherLink)
        }

    @Test fun importingWithSubscriptionSelectedShowsLocalizedSourceGuidance() =
        checkLocationFeedback(LocationStatusMessages.importLocationsBlocked(), remote = true) {
            onNodeWithTag("locations-import-menu").performClick()
            onNodeWithTag("import-clipboard").performClick()
        }

    @Test fun exportingEmptyLocationsExplainsWhatIsMissing() =
        checkLocationFeedback(LocationStatusMessages.noLocationsToExport(), saved = emptyList()) {
            onNodeWithTag("locations-export-menu").performClick()
            onNodeWithTag("export-file").performClick()
        }

    @Test fun duplicateLocationIdentifiesTheExistingRow() =
        checkLocationFeedback(LocationStatusMessages.locationAlreadySaved("#2"), saved = listOf(otherLink, savedLink), inline = true) {
            saveDraft("location-add", savedLink)
        }

    @Test fun malformedLocationStillShowsInvalidInput() =
        checkLocationFeedback(LocationStatusMessages.invalidLocationConfig(), inline = true) {
            saveDraft("location-add", "not a location")
        }

    private fun ComposeUiTest.saveDraft(button: String, value: String) {
        onNodeWithTag(button).performClick()
        waitUntil(timeoutMillis = 10_000) { onAllNodesWithTag("location-draft").fetchSemanticsNodes().isNotEmpty() }
        onNodeWithTag("location-draft").performTextReplacement(value)
        onNodeWithTag("dialog-save").performClick()
    }

    private fun checkLocationFeedback(
        status: String,
        remote: Boolean = false,
        saved: List<String> = listOf(savedLink),
        inline: Boolean = false,
        action: ComposeUiTest.() -> Unit,
    ) {
        val directory = Files.createTempDirectory("desktop-location-feedback")
        try {
            val source = SubscriptionSource("active", "https://example.test/active", cachedLocations = saved)
            val rows = saved.toDesktopLocationRecords(0).map { if (remote) it.copy(sourceUrl = source.url) else it }
            val persisted = if (remote) PersistedState(appLanguage = AppLanguage.RUSSIAN, subscriptions = listOf(source),
                activeSubscriptionId = source.id, profileUrl = source.url, profileSourceMode = ProfileSourceMode.SUBSCRIPTION)
            else PersistedState(appLanguage = AppLanguage.RUSSIAN, profileSourceMode = ProfileSourceMode.CURRENT_LOCATIONS,
                currentLocations = saved)
            val service = DesktopAppServiceFactory.createForTesting(DesktopStateStore(directory), DesktopWorkspace(persisted, rows))
            DesktopControllerOwner(service).use { owner ->
                val snapshot = service.controlPresentationSnapshot(owner.controllerId)
                val frontend = DesktopFrontendClient(owner, MutableStateFlow(snapshot), MutableStateFlow(null))
                val expected = russian.statusMessage(status)
                assertNotEquals(status, expected)
                runDesktopComposeUiTest(width = 1280, height = 800) {
                    setContent {
                        VpnControlTheme {
                            DesktopVpnControlApp(windowProvider = { error("Unexpected native dialog") },
                                frontend = frontend, onCheckAndDownloadUpdate = {}, onDismissOrCancelUpdate = {},
                                onInstallUpdate = {}, readLocationsClipboard = { Result.success(LocationConfigs.export(listOf(otherLink)).content) })
                        }
                    }
                    onNodeWithTag("tab-locations").performClick()
                    action()
                    fun visible(text: String, substring: Boolean = false) =
                        onAllNodesWithText(text, substring = substring, useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty()
                    if (inline) {
                        waitUntil(timeoutMillis = 10_000) { onAllNodesWithTag("location-editor-error").fetchSemanticsNodes().isNotEmpty() }
                        onNodeWithTag("location-editor-error").assertTextEquals(expected)
                    } else {
                        waitUntil(timeoutMillis = 10_000) { visible(russian.get(UiText.CLOSE)) }
                        assertTrue(visible(expected), "Expected $expected")
                    }
                    for (code in listOf(ControlCode.READ_ONLY_SOURCE, ControlCode.NOT_FOUND, ControlCode.INVALID_ARGUMENT)) {
                        assertFalse(visible(code.wireName, substring = true), "Rendered raw ${code.wireName}")
                    }
                }
                assertEquals(snapshot.configurationRevision, service.configurationRevision)
                assertEquals(snapshot.locations, service.controlPresentationSnapshot(owner.controllerId).locations)
            }
        } finally { directory.toFile().deleteRecursively() }
    }

    @Test fun duplicateReasonSurvivesOwnerAndAttachedSessions() = runBlocking {
        val directory = Files.createTempDirectory("desktop-duplicate-reason")
        val link = "socks://user:PRIVATE@127.0.0.1:1080#PRIVATE_LABEL"
        val saved = listOf(otherLink, link)
        val persisted = PersistedState(profileSourceMode = ProfileSourceMode.CURRENT_LOCATIONS, currentLocations = saved)
        try {
            val service = DesktopAppServiceFactory.createForTesting(DesktopStateStore(directory),
                DesktopWorkspace(persisted, saved.toDesktopLocationRecords(0)))
            DesktopControllerOwner(service).use { owner ->
                val revision = service.configurationRevision
                val snapshot = service.controlPresentationSnapshot(owner.controllerId)
                val config = LocationConfigs.encodeStoredLocation(LocationConfigs.parseLocationInput(link))
                DesktopRemoteControlSession.connect(this, { owner.session.execute(it) }, 60_000).getOrThrow().use { attached ->
                    for (session in listOf<ControlSession>(owner, attached)) {
                        for (input in listOf("malformed", link, config)) {
                            val request = DesktopLocationDraft(owner.controllerId, revision, null, input).request()
                            val result = session.submit(request)
                            assertEquals(ControlCode.INVALID_ARGUMENT, result.code)
                            assertEquals(1, result.exitCode)
                            assertEquals(ControlCode.INVALID_ARGUMENT.wireName, result.message)
                            assertTrue(result.final && result.data.isEmpty() && result.warnings.isEmpty())
                            assertEquals(revision, result.configurationRevision)
                            assertEquals(result, session.operation(assertNotNull(result.operationId))?.result)
                            val encoded = ControlProtocolCodec.encodeResult(result)
                            for (secret in listOf("PRIVATE", "127.0.0.1", "socks://", "malformed")) {
                                assertFalse(encoded.contains(secret))
                            }
                            if (input == "malformed") {
                                assertNull(result.messageKey)
                                assertTrue(result.messageArgs.isEmpty())
                            } else {
                                assertEquals(StatusMessageKey.LOCATION_ALREADY_SAVED.name, result.messageKey)
                                assertEquals(listOf("#2"), result.messageArgs)
                            }
                        }
                    }
                }
                assertEquals(revision, service.configurationRevision)
                assertEquals(snapshot.locations, service.controlPresentationSnapshot(owner.controllerId).locations)
            }
        } finally { directory.toFile().deleteRecursively() }
    }

    private fun checkDialog(state: MainUiState, code: ControlCode, expected: String, submitRename: Boolean = false) {
        val directory = Files.createTempDirectory("desktop-feedback")
        try {
            val service = DesktopAppServiceFactory.createForTesting(DesktopStateStore(directory))
            service.replaceStateForVisualCapture(state, emptyList())
            DesktopControllerOwner(service).use { owner ->
                val snapshot = service.controlPresentationSnapshot(owner.controllerId)
                val frontend = DesktopFrontendClient(owner, MutableStateFlow(snapshot),
                    MutableStateFlow(if (submitRename) null else code))
                runDesktopComposeUiTest(width = 1280, height = 800) {
                    setContent {
                        VpnControlTheme {
                            DesktopVpnControlApp(windowProvider = { error("Unexpected native dialog") },
                                frontend = frontend, onCheckAndDownloadUpdate = {}, onDismissOrCancelUpdate = {},
                                onInstallUpdate = {}, previewState = state)
                        }
                    }
                    if (submitRename) onNodeWithTag("dialog-save").performClick()
                    fun visible(text: String) = onAllNodesWithText(text, useUnmergedTree = true)
                        .fetchSemanticsNodes().isNotEmpty()
                    waitUntil(timeoutMillis = 10_000) { visible(expected) || visible(code.wireName) }
                    assertFalse(visible(code.wireName), "Rendered raw control code ${code.wireName}")
                    assertTrue(visible(expected), "Expected $expected")
                }
            }
        } finally { directory.toFile().deleteRecursively() }
    }

    @Test fun validationSummaryShowsOnlyTheConfiguredHost() {
        val directory = Files.createTempDirectory("desktop-validation-summary")
        try {
            val service = DesktopAppServiceFactory.createForTesting(DesktopStateStore(directory))
            service.applyControlSettings(mapOf("validation.test-url" to
                ControlValue.Text("https://probe.example.test:8443/private-path?key=PRIVATE_QUERY"))).getOrThrow()
            val frame = service.controlPresentationSnapshot("validation-summary")
            val summary = AppStrings(AppLanguage.ENGLISH).validationSummary(frame.toFrontendUiState().validationSettings)
            assertTrue(summary.startsWith("probe.example.test "), summary)
            val encoded = ControlProtocolCodec.encodeValues(frame.values)
            for (secret in listOf("8443", "private-path", "PRIVATE_QUERY")) assertFalse(encoded.contains(secret))
        } finally { directory.toFile().deleteRecursively() }
    }
}
