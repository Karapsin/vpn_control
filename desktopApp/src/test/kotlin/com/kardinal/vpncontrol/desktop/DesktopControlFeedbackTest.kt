@file:OptIn(androidx.compose.ui.test.ExperimentalTestApi::class)

package com.kardinal.vpncontrol.desktop

import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.runDesktopComposeUiTest
import com.kardinal.vpncontrol.AppScreen
import com.kardinal.vpncontrol.MainUiState
import com.kardinal.vpncontrol.control.ControlProtocolCodec
import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.shared.ui.AppStrings
import com.kardinal.vpncontrol.shared.ui.VpnControlTheme
import java.nio.file.Files
import kotlinx.coroutines.flow.MutableStateFlow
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
