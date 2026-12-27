@file:OptIn(androidx.compose.ui.test.ExperimentalTestApi::class)

package com.kardinal.vpncontrol.desktop

import androidx.compose.runtime.key
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.mutableStateOf
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.requiredSize
import androidx.compose.ui.test.ComposeUiTest
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.isRoot
import androidx.compose.ui.test.assertHasClickAction
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.assertContentDescriptionEquals
import androidx.compose.ui.test.assertHeightIsAtLeast
import androidx.compose.ui.test.assertWidthIsAtLeast
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performImeAction
import androidx.compose.ui.test.performKeyInput
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performMouseInput
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.test.runDesktopComposeUiTest
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import com.kardinal.vpncontrol.AppScreen
import com.kardinal.vpncontrol.AppUpdatePhase
import com.kardinal.vpncontrol.AppUpdateState
import com.kardinal.vpncontrol.MainUiState
import com.kardinal.vpncontrol.model.ALL_SUBSCRIPTIONS_ID
import com.kardinal.vpncontrol.model.AppLanguage
import com.kardinal.vpncontrol.model.AppMode
import com.kardinal.vpncontrol.model.ConnectionLogEntry
import com.kardinal.vpncontrol.model.ControlCode
import com.kardinal.vpncontrol.model.ControlOperation
import com.kardinal.vpncontrol.model.ControlOperationId
import com.kardinal.vpncontrol.model.ControlOperationPhase
import com.kardinal.vpncontrol.model.ControlResult
import com.kardinal.vpncontrol.model.DnsMode
import com.kardinal.vpncontrol.model.GeneralStatusMessages
import com.kardinal.vpncontrol.model.InstalledApp
import com.kardinal.vpncontrol.model.ProfileSourceMode
import com.kardinal.vpncontrol.model.RoutingRuleSet
import com.kardinal.vpncontrol.model.RoutingRuleSetAction
import com.kardinal.vpncontrol.model.RuntimeStatusMessages
import com.kardinal.vpncontrol.model.SubscriptionRefreshPolicy
import com.kardinal.vpncontrol.model.SubscriptionSource
import com.kardinal.vpncontrol.shared.ui.VpnControlColors
import com.kardinal.vpncontrol.shared.ui.VpnControlTheme
import com.kardinal.vpncontrol.shared.ui.AppStrings
import com.kardinal.vpncontrol.shared.ui.LanguageSettingsDialog
import com.kardinal.vpncontrol.shared.ui.LocalAppStrings
import com.kardinal.vpncontrol.shared.ui.RoutingRulesScreen
import com.kardinal.vpncontrol.shared.ui.UiText
import com.kardinal.vpncontrol.shared.ui.LocalStatsClock
import com.kardinal.vpncontrol.shared.ui.StatsClock
import java.awt.image.BufferedImage
import java.nio.file.Files
import java.nio.file.Path
import javax.imageio.ImageIO
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.junit.Test

class VisualCaptureTest {
    private lateinit var compose: ComposeUiTest

    private fun ComposeUiTest.showRouting(
        strings: AppStrings,
        onDomains: (String) -> Unit = {},
        onQuic: (Boolean) -> Unit = {},
    ) {
        setContent {
            CompositionLocalProvider(LocalAppStrings provides strings) {
                VpnControlTheme {
                    RoutingRulesScreen(
                        state = MainUiState(appMode = AppMode.VPN, routingBlockQuicUdp443Draft = false),
                        onAppSearchChange = {},
                        onToggleProxyApp = {},
                        onSelectAllProxyApps = {},
                        onClearAllProxyApps = {},
                        onDirectDomainsChange = onDomains,
                        onBlockQuicUdp443Change = onQuic,
                    )
                }
            }
        }
    }

    @Test
    fun directDomainInputDoesNotShareItsTargetWithCancel() {
        runDesktopComposeUiTest(width = 480, height = 800) {
            showRouting(AppStrings(AppLanguage.ENGLISH))
            onNodeWithText("+").performScrollTo().performClick()
            val input = onNode(hasSetTextAction() and hasAnyAncestor(hasTestTag("direct-domains")))
            val cancel = onNodeWithText("x")
            input.performScrollTo()
            for (draft in listOf("", "a", "long.example.test")) {
                input.performTextReplacement(draft)
                val field = input.fetchSemanticsNode().boundsInRoot
                val button = cancel.fetchSemanticsNode().boundsInRoot
                assertTrue(!field.overlaps(button), "Domain input $field overlaps cancel $button")
                input.assertWidthIsAtLeast(48.dp).assertHeightIsAtLeast(48.dp)
                cancel.assertWidthIsAtLeast(48.dp).assertHeightIsAtLeast(48.dp)
            }
            cancel.performClick()
            input.assertDoesNotExist()
        }
    }

    @Test
    fun directDomainEnterCommitsOnceOnReleaseAndImeDoneStillWorks() {
        val commits = mutableListOf<String>()
        runDesktopComposeUiTest(width = 480, height = 800) {
            showRouting(AppStrings(AppLanguage.ENGLISH), onDomains = { commits += it })
            val input = onNode(hasSetTextAction() and hasAnyAncestor(hasTestTag("direct-domains")))
            onNodeWithText("+").performScrollTo().performClick()
            input.performScrollTo().performTextReplacement("direct.example.test")
            input.performKeyInput { keyDown(Key.Enter) }
            waitForIdle()
            assertTrue(commits.isEmpty(), "Enter down must not remove the focused editor before key up")
            input.performKeyInput { keyUp(Key.Enter) }
            waitForIdle()
            assertEquals(listOf("direct.example.test"), commits)
            onNodeWithText("+").performScrollTo().performClick()
            input.performScrollTo().performTextReplacement("next.example.test")
            input.performImeAction()
            waitForIdle()
            assertEquals(listOf("direct.example.test", "next.example.test"), commits)
        }
    }

    @Test
    fun quicSwitchHasItsLocalizedNameAndAction() {
        val strings = AppStrings(AppLanguage.GERMAN)
        val changes = mutableListOf<Boolean>()
        runDesktopComposeUiTest(width = 1280, height = 1024) {
            showRouting(strings) { changes += it }
            onNodeWithTag("rules-block-quic")
                .assertContentDescriptionEquals(strings.get(UiText.BLOCK_QUIC_UDP_443))
                .assertWidthIsAtLeast(48.dp).assertHeightIsAtLeast(48.dp)
                .assertIsOff().assertHasClickAction().performClick()
            waitForIdle()
            assertEquals(listOf(true), changes)
        }
    }

    @Test
    fun languageChoiceExposesSelectionOnTheNamedRow() {
        val changes = mutableListOf<AppLanguage>()
        runDesktopComposeUiTest(width = 1280, height = 800) {
            setContent {
                VpnControlTheme {
                    LanguageSettingsDialog(AppLanguage.SYSTEM, "en", { changes += it }, {})
                }
            }
            onNodeWithTag("language-system").assertIsSelected().assertHasClickAction()
            onNodeWithTag("language-en").performScrollTo().performClick()
            waitForIdle()
            assertEquals(listOf(AppLanguage.ENGLISH), changes)
        }
    }

    @Test
    fun pendingSshRestartUsesTheConnectedScreen() {
        val pending = visualState("settings-ssh-pending-restart")
        val connected = visualState("main-connected")
        check(pending.homeSshRestartPending && pending.showHomeSshRestartDialog)
        check(pending.isVpnRunning && pending.statusMessage == connected.statusMessage)
    }

    @Test
    fun emptyStatisticsHaveNoSessionHistory() {
        val empty = visualState("stats-empty")
        check(!empty.isVpnRunning && empty.sessionStartedAtEpochMillis == 0L && empty.sessionStoppedAtEpochMillis == 0L)
        check(empty.successfulStarts == 0 && empty.successfulStops == 0 && empty.connectionLog.isEmpty())
    }

    @Test
    fun stoppedStatisticsPairEveryStartWithALaterStop() {
        val stopped = visualState("stats-stopped")
        check(!stopped.isVpnRunning && stopped.sessionStartedAtEpochMillis > 0L)
        check(stopped.sessionStoppedAtEpochMillis > stopped.sessionStartedAtEpochMillis)
        check(stopped.successfulStops > 0 && stopped.successfulStarts == stopped.successfulStops)
    }

    @Test
    fun currentConnectionLogMatchesTheActiveSession() {
        val logged = visualState("stats-connection-log")
        check(logged.isVpnRunning && logged.successfulStarts == logged.successfulStops + 1)
        check(logged.sessionStartedAtEpochMillis > logged.sessionStoppedAtEpochMillis)
        check(logged.connectionLog.single().createdAtEpochMillis == logged.sessionStartedAtEpochMillis)
    }

    @Test
    fun localizedVisualScenesExerciseTheLanguageStatus() {
        val failures = listOf("stress-narrow-long-german", "stress-arabic-rtl").mapNotNull { scene ->
            val state = visualState(scene)
            val strings = AppStrings(state.appLanguage)
            val status = strings.statusMessage(state.statusMessage)
            val localized = strings.get(UiText.SETTINGS_LANGUAGE) in status && state.appLanguage.nativeName in status
            if (localized) null else "$scene: $status"
        }
        assertTrue(failures.isEmpty(), "Missing localized language status: $failures")
    }

    @Test
    fun routineRuntimeFixtureMatchesOwnerRenderedMessages() {
        val directory = Files.createTempDirectory("vpn-control-visual-runtime-status")
        val service = DesktopAppServiceFactory.createForTesting(DesktopStateStore(directory))
        try {
            for (sceneId in listOf("main-disconnected", "main-proxy-only", "stress-narrow-long-german")) {
                val sceneState = visualState(sceneId)
                val declared = visualRuntimeStatusDetails(sceneState)
                service.replaceStateForVisualCapture(sceneState, visualLocations(), runtimeStatusDetails = declared)
                val rendered = service.controlPresentationSnapshot("visual-fixture").frontend.activity.runtimeDetails.messages()
                check(declared == rendered) {
                    "$sceneId fixture status $declared differs from owner-rendered status $rendered"
                }
            }
        } finally {
            directory.toFile().deleteRecursively()
        }
    }

    @Test
    fun invalidLocationFixtureSurvivesOwnerPresentationFiltering() {
        val directory = Files.createTempDirectory("vpn-control-visual-invalid-location")
        val service = DesktopAppServiceFactory.createForTesting(DesktopStateStore(directory))
        try {
            service.replaceStateForVisualCapture(visualState("locations-invalid"), visualLocations())
            val rows = service.controlPresentationSnapshot("visual-fixture").locations
            check(rows.size == 2)
            check(rows[0].details.isNotBlank()) { "Valid location detail was filtered from the visual fixture" }
            check(rows[1].details.isNotBlank() && !rows[1].valid) {
                "Invalid location must retain visible error detail after owner presentation filtering"
            }
            check(rows[1].benchmark == "primary failed") {
                "Invalid location benchmark label must survive owner presentation filtering"
            }
            check(!rows[1].legacyDetailsUnavailable) {
                "Visual fixture must use canonical safe display labels"
            }
        } finally {
            directory.toFile().deleteRecursively()
        }
    }

    @Test
    fun selectedAndActiveLocationsPaintTheStateAndToggleInAccent() {
        val missing = listOf("locations-benchmark", "locations-selected").flatMap { scene ->
            renderVisualScene(scene) { image ->
                listOf("location-connected-state", "location-toggle").mapNotNull { tag ->
                    val bounds = onNodeWithTag(tag, useUnmergedTree = true).fetchSemanticsNode().boundsInWindow
                    val pixels = image.getRGB(
                        bounds.left.toInt(), bounds.top.toInt(), bounds.width.toInt(), bounds.height.toInt(),
                        null, 0, bounds.width.toInt(),
                    )
                    if (VpnControlColors.Accent.toArgb() in pixels) null else "$scene $tag"
                }
            }
        }
        assertTrue(missing.isEmpty(), "Missing selection accent in $missing")
    }

    @Test
    fun locationEditorActionsMeetNormalTextContrast() {
        val directory = Files.createTempDirectory("vpn-control-visual-location-contrast")
        val service = DesktopAppServiceFactory.createForTesting(DesktopStateStore(directory))
        try {
            for (sceneId in listOf("locations-add-dialog", "locations-edit-dialog")) {
                service.replaceStateForVisualCapture(visualState(sceneId), visualLocations())
                runDesktopComposeUiTest(width = 1280, height = 800) {
                    compose = this
                    setContent {
                        VpnControlTheme {
                            DesktopVpnControlApp(
                                windowProvider = { error("Native file dialogs are not used by visual tests") },
                                service = service,
                                onCheckAndDownloadUpdate = {},
                                onDismissOrCancelUpdate = {},
                                onInstallUpdate = {},
                            )
                        }
                    }
                    waitForIdle()
                    val image = captureScene(directory.resolve("$sceneId.png"), 1280, 800)
                    for (tag in listOf("dialog-save", "dialog-cancel")) {
                        val node = onNodeWithTag(tag, useUnmergedTree = true).fetchSemanticsNode()
                        val bounds = node.firstTextDescendant()?.boundsInWindow ?: node.boundsInWindow
                        val contrast = measuredContrast(image, bounds)
                        check(contrast >= 4.5) { "$sceneId $tag contrast $contrast is below 4.5" }
                    }
                }
            }
        } finally {
            directory.toFile().deleteRecursively()
        }
    }

    /**
     * UI-002: dropdown menus paint the elevated surface and dialogs the base surface. The review of
     * f31ab987 saw Material's defaults instead: #211F26 menus and a #2B2930 update dialog.
     */
    @Test
    fun menusAndDialogsPaintTheContractSurfaces() {
        val elevated = 0x1D2B3B
        val base = 0x141F2D
        val containers = listOf(
            Triple("routing-import-menu-desktop", "import-file", elevated),
            Triple("routing-export-menu-desktop", "export-file", elevated),
            Triple("main-settings-menu-desktop", "settings-ssh", elevated),
            Triple("update-checking", "update-progress", base),
            Triple("profile-rename-dialog", "profile-rename-name", base),
        )
        val painted = containers.map { (sceneId, tag, _) ->
            renderVisualScene(sceneId) { image ->
                dominantColor(image, onNodeWithTag(tag, useUnmergedTree = true).fetchSemanticsNode().boundsInWindow)
            }
        }
        assertEquals(
            containers.map { (sceneId, tag, color) -> "$sceneId $tag #%06X".format(color) },
            containers.zip(painted) { (sceneId, tag, _), color -> "$sceneId $tag #%06X".format(color) },
            "Menu and dialog containers must paint the UI-002 surfaces",
        )
    }

    /** The second line of each settings-menu item is normal text on the menu's surface (VISUAL-005). */
    @Test
    fun settingsMenuSubtitlesMeetNormalTextContrast() {
        val items = listOf("settings-ssh", "settings-language", "settings-start-login", "settings-mode",
            "settings-rules", "settings-refresh", "settings-validation", "settings-dns", "settings-update")
        val contrasts = renderVisualScene("main-settings-menu-desktop") { image ->
            items.associateWith { tag ->
                val texts = onNodeWithTag(tag, useUnmergedTree = true).fetchSemanticsNode().textDescendants()
                check(texts.size == 2) { "$tag must show a title and a subtitle, found ${texts.size} texts" }
                measuredContrast(image, texts.last().boundsInWindow)
            }
        }
        val low = contrasts.filterValues { it < 4.5 }
        assertTrue(low.isEmpty(), "Settings menu subtitles below 4.5:1: $low")
    }

    @Test
    fun pendingRestartShowsTheActiveModeWithoutContradictoryOrDuplicateRuntimeLabels() {
        val strings = AppStrings(AppLanguage.ENGLISH)
        renderVisualScene("main-restart-desktop") {
            onNodeWithTag("active-mode").assertTextContains(
                strings.format(UiText.ACTIVE_MODE, strings.get(UiText.SETTINGS_VPN_MODE)), substring = true)
            onNodeWithTag("disconnect").assertExists()
            onNodeWithTag("stop-proxy").assertDoesNotExist()
            for (mode in AppMode.entries) {
                onNodeWithText(strings.statusMessage(RuntimeStatusMessages.runtimeMode(mode.name))).assertDoesNotExist()
            }
            onNodeWithTag("export-diagnostics").assertHeightIsAtLeast(48.dp)
        }
    }

    @Test
    fun historySceneShowsAllThreeStatusActionsWithoutClipping() {
        renderVisualScene("operations-desktop") {
            val buttons = onAllNodes(hasTestTag("operation-status")).fetchSemanticsNodes()
            assertEquals(3, buttons.size)
            for (button in buttons) {
                val bounds = button.boundsInWindow
                assertTrue(bounds.height >= 48f, "Clipped status action at ${bounds}")
            }
        }
    }

    private fun <T> renderVisualScene(sceneId: String, read: ComposeUiTest.(BufferedImage) -> T): T {
        val directory = Files.createTempDirectory("vpn-control-visual-$sceneId")
        val service = DesktopAppServiceFactory.createForTesting(DesktopStateStore(directory))
        try {
            val state = visualState(sceneId)
            service.replaceStateForVisualCapture(state, visualLocations(), visualRuntimeStatusDetails(state))
            var result: Result<T>? = null
            runDesktopComposeUiTest(width = 1280, height = 800) {
                compose = this
                setContent {
                    VpnControlTheme {
                        DesktopVpnControlApp(
                            windowProvider = { error("Native file dialogs are not used by visual tests") },
                            service = service,
                            previewOperations = visualOperations(sceneId),
                            activeMode = AppMode.VPN.takeIf { sceneId == "main-restart-desktop" },
                            onCheckAndDownloadUpdate = {},
                            onDismissOrCancelUpdate = {},
                            onInstallUpdate = {},
                        )
                    }
                }
                waitForIdle()
                openSceneMenu(sceneId)
                waitForIdle()
                result = Result.success(read(captureScene(directory.resolve("$sceneId.png"), 1280, 800)))
            }
            return checkNotNull(result) { "$sceneId was not rendered" }.getOrThrow()
        } finally {
            directory.toFile().deleteRecursively()
        }
    }

    @Test
    fun invalidDnsVisualDraftShowsFeedbackOnlyAfterSaveAndClearsOnEdit() {
        val directory = Files.createTempDirectory("vpn-control-visual-dns-error")
        val service = DesktopAppServiceFactory.createForTesting(DesktopStateStore(directory))
        try {
            service.replaceStateForVisualCapture(visualState("settings-dns-custom-error"), visualLocations())
            runDesktopComposeUiTest(width = 1280, height = 800) {
                setContent {
                    VpnControlTheme {
                        DesktopVpnControlApp(
                            windowProvider = { error("Native file dialogs are not used by visual tests") },
                            service = service,
                            onCheckAndDownloadUpdate = {},
                            onDismissOrCancelUpdate = {},
                            onInstallUpdate = {},
                        )
                    }
                }
                waitForIdle()
                onNodeWithTag("dns-endpoint-error", useUnmergedTree = true).assertDoesNotExist()
                onNodeWithTag("dialog-save", useUnmergedTree = true).performClick()
                waitForIdle()
                onNodeWithTag("dns-endpoint-error", useUnmergedTree = true).assertExists()
                onNodeWithTag("dns-endpoint", useUnmergedTree = true)
                    .performTextReplacement("https://dns.example.invalid/dns-query")
                waitForIdle()
                onNodeWithTag("dns-endpoint-error", useUnmergedTree = true).assertDoesNotExist()
            }
        } finally {
            directory.toFile().deleteRecursively()
        }
    }

    @Test
    fun subscriptionEditButtonNamesTheFullEditor() {
        val label = AppStrings(AppLanguage.ENGLISH).get(UiText.EDIT_SUBSCRIPTION)
        renderVisualScene("profile-populated") {
            onNodeWithTag("profile-rename").assertContentDescriptionEquals(label)
        }
    }

    @Test
    fun fullSubscriptionEditorNamesTheActionForBothFields() {
        val label = AppStrings(AppLanguage.ENGLISH).get(UiText.EDIT_SUBSCRIPTION)
        renderVisualScene("profile-rename-dialog") {
            onNodeWithTag("profile-rename-url", useUnmergedTree = true).assertExists()
            onNodeWithTag("profile-rename-name", useUnmergedTree = true).assertExists()
            onNodeWithText(label, useUnmergedTree = true).assertExists()
        }
    }

    @Test
    fun renameDialogFixtureReferencesSavedSubscription() {
        val state = visualState("profile-rename-dialog")
        check(state.showProfileHistoryRenameDialog)
        check(state.subscriptions.any { it.url == state.profileHistoryRenameSource }) {
            "Rename dialog visual fixture must identify its saved subscription"
        }
    }

    @Test
    fun connectionLogGeometryUsesTheOwnerAssignedCursorTag() {
        val directory = Files.createTempDirectory("vpn-control-visual-log-cursor")
        val service = DesktopAppServiceFactory.createForTesting(DesktopStateStore(directory))
        try {
            service.replaceStateForVisualCapture(visualState("stats-connection-log"), visualLocations())
            val entries = service.state.connectionLog
            check(entries.single().id != "0")
            check(visualGeometryTag("connection-log-row-0", entries) == "connection-log-row-${entries.single().id}") {
                "Visual geometry must resolve the owner-assigned connection-log cursor"
            }
        } finally {
            directory.toFile().deleteRecursively()
        }
    }

    @Test
    fun customRefreshVisualSceneOpensTheOwnerCustomPolicyDraft() {
        val directory = Files.createTempDirectory("vpn-control-visual-refresh-policy")
        val service = DesktopAppServiceFactory.createForTesting(DesktopStateStore(directory))
        try {
            service.replaceStateForVisualCapture(visualState("settings-refresh-custom-hours"), visualLocations())
            val policy = service.controlSettingsSnapshot().values["refresh.policy"]
            check(policy == com.kardinal.vpncontrol.model.ControlValue.Text("custom")) {
                "The custom-hours visual scene must open a CUSTOM owner settings draft"
            }
        } finally {
            directory.toFile().deleteRecursively()
        }
    }

    @Test
    fun refreshPolicyVisualSceneShowsPersistedCustomInterval() {
        val directory = Files.createTempDirectory("vpn-control-visual-refresh-policy-persisted")
        val service = DesktopAppServiceFactory.createForTesting(DesktopStateStore(directory))
        try {
            service.replaceStateForVisualCapture(visualState("settings-refresh-policy").copy(
                appLanguage = AppLanguage.ENGLISH, findBestAfterSubscriptionRefresh = true), visualLocations())
            val owner = service.controlPresentationSnapshot("visual-fixture").frontend
            check(owner.settings.refreshPolicy == "custom" && owner.settings.refreshCustomHours == 2.5) {
                "Refresh-policy visual scene must present persisted Custom / 2.5 hours through the owner"
            }
            runDesktopComposeUiTest(width = 1280, height = 800) {
                setContent {
                    VpnControlTheme {
                        DesktopVpnControlApp(
                            windowProvider = { error("Native file dialogs are not used by visual tests") },
                            service = service,
                            onCheckAndDownloadUpdate = {},
                            onDismissOrCancelUpdate = {},
                            onInstallUpdate = {},
                        )
                    }
                }
                waitForIdle()
                onNodeWithTag("refresh-hours", useUnmergedTree = true).assertTextContains("2.5")
                val strings = AppStrings(AppLanguage.ENGLISH)
                val findBest = strings.get(UiText.FIND_BEST_AFTER_REFRESH_DESCRIPTION)
                val keepCurrent = strings.get(UiText.KEEP_CURRENT_LOCATION_AFTER_REFRESH_DESCRIPTION)
                val toggle = onNode(hasClickAction() and hasAnyAncestor(hasTestTag("refresh-find-best")),
                    useUnmergedTree = true)
                onNodeWithText(findBest, useUnmergedTree = true).assertExists()
                toggle.performScrollTo().performClick()
                onNodeWithText(keepCurrent, useUnmergedTree = true).assertExists()
                onNodeWithText(findBest, useUnmergedTree = true).assertDoesNotExist()
                toggle.performScrollTo().performClick()
                onNodeWithText(findBest, useUnmergedTree = true).assertExists()
                onNodeWithText(keepCurrent, useUnmergedTree = true).assertDoesNotExist()
            }
        } finally {
            directory.toFile().deleteRecursively()
        }
    }

    @Test
    fun narrowStressCaptureClearsInheritedPointerHover() =
        assertStressCaptureClearsInheritedPointerHover("stress-narrow-long-german")

    @Test
    fun largeFontStressCaptureClearsInheritedPointerHover() =
        assertStressCaptureClearsInheritedPointerHover("stress-large-font")

    private fun assertStressCaptureClearsInheritedPointerHover(sceneId: String) {
            val directory = Files.createTempDirectory("vpn-control-visual-pointer-hover")
            val service = DesktopAppServiceFactory.createForTesting(DesktopStateStore(directory))
            val viewport = visualViewport(sceneId)
            val state = visualState(sceneId)
            service.replaceStateForVisualCapture(state, visualLocations(), visualRuntimeStatusDetails(state))
            try {
                runDesktopComposeUiTest(width = 1280, height = 800) {
                    compose = this
                    setContent {
                        CompositionLocalProvider(
                            LocalDensity provides Density(viewport.density, viewport.fontScale),
                            LocalStatsClock provides StatsClock({ 1_700_003_600_000L }, false),
                        ) {
                            Box(Modifier.requiredSize((viewport.width / viewport.density).dp,
                                (viewport.height / viewport.density).dp)) {
                                VpnControlTheme {
                                    DesktopVpnControlApp(windowProvider = { error("Native dialogs are not used") },
                                        service = service, onCheckAndDownloadUpdate = {},
                                        onDismissOrCancelUpdate = {}, onInstallUpdate = {})
                                }
                            }
                        }
                    }
                    waitForIdle()
                    openSceneMenu(sceneId)
                    waitForIdle()
                    val neutral = captureScene(directory.resolve("neutral.png"), viewport.width, viewport.height)
                    onNodeWithTag("find-best", useUnmergedTree = true).performMouseInput { moveTo(center) }
                    waitForIdle()
                    val hovered = onNodeWithTag("find-best", useUnmergedTree = true).captureToImage()
                    val hoveredPixels = IntArray(hovered.width * hovered.height)
                    hovered.readPixels(hoveredPixels)
                    check(hoveredPixels.count { it and 0xffffff == 0x26313d } > hoveredPixels.size / 2) {
                        "$sceneId must actually seed the original RGB(38,49,61) hover before capture"
                    }
                    val settled = captureScene(directory.resolve("settled.png"), viewport.width, viewport.height)
                    val expected = IntArray(viewport.width * viewport.height)
                    val actual = IntArray(viewport.width * viewport.height)
                    neutral.getRGB(0, 0, viewport.width, viewport.height, expected, 0, viewport.width)
                    settled.getRGB(0, 0, viewport.width, viewport.height, actual, 0, viewport.width)
                    check(expected.contentEquals(actual)) {
                        "$sceneId capture retained pointer-dependent pixels"
                    }
                }
            } finally {
                directory.toFile().deleteRecursively()
            }
    }

    @Test
    fun captureRequestedScenes() {
        if (System.getenv("VPN_CONTROL_VISUAL_OUTPUT") == null) return
        runDesktopComposeUiTest(width = 1280, height = 800) capture@{
        compose = this@capture
        val platform = requireNotNull(System.getenv("VPN_CONTROL_VISUAL_PLATFORM"))
        val manifestPath = Path.of(requireNotNull(System.getenv("VPN_CONTROL_VISUAL_MANIFEST")))
        val output = Path.of(requireNotNull(System.getenv("VPN_CONTROL_VISUAL_OUTPUT")))
        val requested = System.getenv("VPN_CONTROL_VISUAL_SCENES")
            .orEmpty()
            .split(',')
            .map(String::trim)
            .filter(String::isNotEmpty)
            .toSet()
        val scenes = visualScenes(manifestPath, platform, requested)
        Files.createDirectories(output)

        val testRoot = output.resolve("state")
        Files.createDirectories(testRoot)
        val locations = visualLocations()
        val store = DesktopStateStore(testRoot)
        val service = DesktopAppServiceFactory.createForTesting(store = store)
        val sceneKey = mutableStateOf("initial")
        val viewport = mutableStateOf(VisualViewport())

        compose.setContent {
            key(sceneKey.value) {
                CompositionLocalProvider(
                    LocalDensity provides Density(viewport.value.density, viewport.value.fontScale),
                    LocalStatsClock provides StatsClock(
                        nowMillis = { 1_700_003_600_000L },
                        liveUpdates = false,
                    ),
                ) {
                    Box(
                        modifier = Modifier.requiredSize(
                            (viewport.value.width / viewport.value.density).dp,
                            (viewport.value.height / viewport.value.density).dp,
                        ),
                    ) {
                        VpnControlTheme {
                            DesktopVpnControlApp(
                                windowProvider = {
                                    error("Native file dialogs are not invoked during app-owned visual capture")
                                },
                                service = service,
                                previewOperations = visualOperations(sceneKey.value),
                                activeMode = AppMode.VPN.takeIf { sceneKey.value == "main-restart-desktop" },
                                onCheckAndDownloadUpdate = {},
                                onDismissOrCancelUpdate = {},
                                onInstallUpdate = {},
                            )
                        }
                    }
                }
            }
        }

        scenes.forEach { scene ->
            val sceneId = scene.getValue("id").jsonPrimitive.content
            compose.runOnIdle {
                val sceneState = visualState(sceneId)
                val sceneLocations = when (sceneId) {
                    "locations-empty", "locations-empty-desktop" -> emptyList()
                    "locations-populated" -> locations.map { it.copy(isSelected = false) }
                    else -> locations
                }
                service.replaceStateForVisualCapture(
                    sceneState,
                    sceneLocations,
                    runtimeStatusDetails = visualRuntimeStatusDetails(sceneState),
                )
                viewport.value = visualViewport(sceneId)
                sceneKey.value = sceneId
            }
            compose.waitForIdle()
            openSceneMenu(sceneId)
            compose.waitForIdle()
            if (sceneId == "settings-dns-custom-error") {
                compose.onNodeWithTag("dialog-save", useUnmergedTree = true).performClick()
                compose.waitForIdle()
                compose.onNodeWithTag("dns-endpoint-error", useUnmergedTree = true).assertExists()
            }

            val image = captureScene(
                output.resolve("$sceneId.png"),
                viewport.value.width,
                viewport.value.height,
            )
            if (scene["geometry_required"]?.jsonPrimitive?.content != "false") {
                writeGeometry(
                    output.resolve("$sceneId.geometry.json"),
                    image,
                    scene,
                    viewport.value.density,
                    service.state.connectionLog,
                )
            }
        }
        }
    }

    private fun openSceneMenu(sceneId: String) {
        val tool = when (sceneId) {
            "operations-desktop", "controller-shutdown-desktop" -> DesktopGuiTool.OPERATIONS
            "capabilities-desktop" -> DesktopGuiTool.CAPABILITIES
            "update-status-desktop", "update-available-desktop", "update-transfer-desktop",
            "update-retry-desktop" -> DesktopGuiTool.UPDATE_STATUS
            else -> null
        }
        if (tool != null) {
            compose.onNodeWithTag("main-settings").performClick()
            compose.onNodeWithTag(tool.tag).performScrollTo().performClick()
            compose.waitForIdle()
            if (sceneId == "controller-shutdown-desktop") compose.onNodeWithTag("operation-shutdown").performClick()
        }
        val scrollTarget = when (sceneId) {
            "profile-add-editor-desktop" -> "profile-save"
            "settings-language-english" -> "language-en"
            "settings-ssh-key" -> "ssh-key"
            "settings-refresh-custom-hours" -> "refresh-hours"
            "stress-narrow-long-german", "stress-large-font" -> "export-diagnostics"
            else -> null
        }
        if (scrollTarget != null) {
            compose.onNodeWithTag(scrollTarget, useUnmergedTree = true).performScrollTo()
            compose.waitForIdle()
        }
        val tag = when (sceneId) {
            "main-settings-menu-desktop" -> "main-settings"
            "profile-delete-desktop" -> "profile-delete"
            "locations-import-menu-desktop" -> "locations-import-menu"
            "locations-export-menu-desktop" -> "locations-export-menu"
            "routing-import-menu-desktop" -> "routing-import-menu"
            "routing-export-menu-desktop" -> "routing-export-menu"
            else -> null
        }
        if (tag != null) compose.onNodeWithTag(tag, useUnmergedTree = true).performClick()
    }

    private fun captureScene(path: Path, width: Int, height: Int): BufferedImage {
        compose.onAllNodes(isRoot(), useUnmergedTree = true)[0].performMouseInput {
            moveTo(Offset(-1f, -1f))
        }
        compose.waitForIdle()
        val roots = compose.onAllNodes(isRoot(), useUnmergedTree = true)
        val nodes = roots.fetchSemanticsNodes(atLeastOneRootRequired = true)
        val canvas = BufferedImage(width, height, BufferedImage.TYPE_INT_ARGB)
        val graphics = canvas.createGraphics()
        try {
            nodes.forEachIndexed { index, node ->
                val image = roots[index].captureToImage().toBufferedImage()
                val bounds = node.boundsInWindow
                graphics.drawImage(image, bounds.left.toInt(), bounds.top.toInt(), null)
            }
        } finally {
            graphics.dispose()
        }
        ImageIO.write(canvas, "png", path.toFile())
        return canvas
    }

    private fun visualGeometryTag(id: String, entries: List<ConnectionLogEntry>): String =
        if (id == "connection-log-row-0") "connection-log-row-${entries.single().id}" else id

    private fun writeGeometry(path: Path, image: BufferedImage, scene: JsonObject, density: Float,
        connectionLog: List<ConnectionLogEntry>) {
        val required = scene["required_elements"]?.jsonArray.orEmpty().map { it.jsonPrimitive.content }
        val sceneId = scene.getValue("id").jsonPrimitive.content
        val elements = buildJsonArray {
            required.forEach { id ->
                val productionTag = visualGeometryTag(id, connectionLog)
                val mergedNode = runCatching {
                    compose.onAllNodes(hasTestTag(productionTag), useUnmergedTree = false)
                        .fetchSemanticsNodes(atLeastOneRootRequired = false)
                        .firstOrNull()
                }.getOrNull()
                val unmergedNode = runCatching {
                    compose.onAllNodes(hasTestTag(productionTag), useUnmergedTree = true)
                        .fetchSemanticsNodes(atLeastOneRootRequired = false)
                        .firstOrNull()
                }.getOrNull()
                val node = mergedNode ?: unmergedNode
                val measured = requireNotNull(node) {
                    "$sceneId is missing required production testTag '$id'"
                }
                val bounds = measured.boundsInWindow
                val interactive = measured.config.contains(SemanticsActions.OnClick) ||
                    measured.config.contains(SemanticsActions.OnLongClick) ||
                    measured.config.contains(SemanticsActions.SetText) ||
                    measured.config.contains(SemanticsActions.SetProgress)
                val semanticsText = measured.config.getOrNull(SemanticsProperties.Text)
                    ?.joinToString(" ") { it.text }
                    .orEmpty()
                val editableText = measured.config.getOrNull(SemanticsProperties.EditableText)?.text.orEmpty()
                val label = measured.config.getOrNull(SemanticsProperties.ContentDescription)
                    ?.joinToString(" ")
                    .orEmpty()
                    .ifBlank { semanticsText }
                    .ifBlank { editableText }
                    .ifBlank { measured.config.getOrNull(SemanticsProperties.StateDescription).orEmpty() }
                val isText = semanticsText.isNotBlank() || editableText.isNotBlank()
                add(
                    buildJsonObject {
                        put("id", JsonPrimitive(id))
                        put("visible", JsonPrimitive(true))
                        put("interactive", JsonPrimitive(interactive))
                        put("text", JsonPrimitive(isText))
                        put("label", JsonPrimitive(label))
                        if (id in setOf("connect", "disconnect", "start-proxy", "stop-proxy")) {
                            put("large_text", JsonPrimitive(true))
                        }
                        visualOverlapExceptions(id).takeIf { it.isNotEmpty() }?.let { allowed ->
                            put("allow_overlap_with", JsonArray(allowed.map(::JsonPrimitive)))
                        }
                        if (isText) {
                            val textBounds = unmergedNode?.firstTextDescendant()?.boundsInWindow ?: bounds
                            put("contrast_ratio", JsonPrimitive(measuredContrast(image, textBounds)))
                        }
                        put(
                            "bounds",
                            JsonArray(
                                listOf(bounds.left, bounds.top, bounds.right, bounds.bottom)
                                    .map { JsonPrimitive(it.toDouble()) },
                            ),
                        )
                        put("measurement", JsonPrimitive("semantics"))
                    },
                )
            }
        }
        val document = buildJsonObject {
            put("schema_version", JsonPrimitive(1))
            put("viewport", JsonArray(listOf(JsonPrimitive(image.width), JsonPrimitive(image.height))))
            put("density", JsonPrimitive(density))
            put("elements", elements)
        }
        Files.writeString(path, Json { prettyPrint = true }.encodeToString(JsonObject.serializer(), document) + "\n")
    }
}

private fun visualRuntimeStatusDetails(state: MainUiState): List<String> =
    listOf(RuntimeStatusMessages.runtimeMode(state.appMode.name))

private data class VisualViewport(
    val width: Int = 1280,
    val height: Int = 800,
    val density: Float = 1.0f,
    val fontScale: Float = 1.0f,
)

private fun visualViewport(sceneId: String): VisualViewport = when (sceneId) {
    "stress-narrow-long-german" -> VisualViewport(width = 960, height = 720, density = 1.25f)
    "stress-large-font" -> VisualViewport(fontScale = 1.3f)
    else -> VisualViewport()
}

private fun visualOverlapExceptions(id: String): List<String> = when (id) {
    "profile-current-source" -> listOf("profile-refresh", "profile-rename", "profile-delete")
    "profile-all-subscriptions" -> listOf("profile-refresh-all")
    else -> emptyList()
}

private fun SemanticsNode.firstTextDescendant(): SemanticsNode? {
    children.firstNotNullOfOrNull { it.firstTextDescendant() }?.let { return it }
    if (
        config.getOrNull(SemanticsProperties.Text)?.isNotEmpty() == true ||
        config.getOrNull(SemanticsProperties.EditableText) != null
    ) {
        return this
    }
    return null
}

private fun SemanticsNode.textDescendants(): List<SemanticsNode> =
    children.flatMap { it.textDescendants() }.ifEmpty {
        if (config.getOrNull(SemanticsProperties.Text)?.isNotEmpty() == true) listOf(this) else emptyList()
    }

/** The most frequent color inside [bounds]: the container behind a text or an outlined field. */
private fun dominantColor(image: BufferedImage, bounds: androidx.compose.ui.geometry.Rect): Int {
    val left = bounds.left.toInt().coerceIn(0, image.width - 1)
    val top = bounds.top.toInt().coerceIn(0, image.height - 1)
    val right = kotlin.math.ceil(bounds.right.toDouble()).toInt().coerceIn(left + 1, image.width)
    val bottom = kotlin.math.ceil(bounds.bottom.toDouble()).toInt().coerceIn(top + 1, image.height)
    val counts = HashMap<Int, Int>()
    for (y in top until bottom) {
        for (x in left until right) counts.merge(image.getRGB(x, y) and 0xffffff, 1, Int::plus)
    }
    return counts.maxBy { it.value }.key
}

private fun measuredContrast(image: BufferedImage, bounds: androidx.compose.ui.geometry.Rect): Double {
    val left = bounds.left.toInt().coerceIn(0, image.width - 1)
    val top = bounds.top.toInt().coerceIn(0, image.height - 1)
    val right = kotlin.math.ceil(bounds.right.toDouble()).toInt().coerceIn(left + 1, image.width)
    val bottom = kotlin.math.ceil(bounds.bottom.toDouble()).toInt().coerceIn(top + 1, image.height)
    val luminance = ArrayList<Double>((right - left) * (bottom - top))
    for (y in top until bottom) {
        for (x in left until right) {
            val color = image.getRGB(x, y)
            luminance += relativeLuminance(
                red = color ushr 16 and 0xff,
                green = color ushr 8 and 0xff,
                blue = color and 0xff,
            )
        }
    }
    if (luminance.isEmpty()) return 1.0
    luminance.sort()
    val low = luminance[(luminance.lastIndex * 0.02).toInt()]
    val high = luminance[(luminance.lastIndex * 0.98).toInt()]
    return (high + 0.05) / (low + 0.05)
}

private fun relativeLuminance(red: Int, green: Int, blue: Int): Double {
    fun channel(value: Int): Double {
        val normalized = value / 255.0
        return if (normalized <= 0.04045) normalized / 12.92 else Math.pow((normalized + 0.055) / 1.055, 2.4)
    }
    return 0.2126 * channel(red) + 0.7152 * channel(green) + 0.0722 * channel(blue)
}

private fun visualScenes(manifestPath: Path, platform: String, requested: Set<String>): List<JsonObject> {
    val root = Json.parseToJsonElement(Files.readString(manifestPath)).jsonObject
    return root.getValue("scenes").jsonArray
        .map { it.jsonObject }
        .filter { scene -> platform in scene.getValue("platforms").jsonArray.map { it.jsonPrimitive.content } }
        .filter { scene -> scene["geometry_required"]?.jsonPrimitive?.content != "false" }
        .filterNot { scene -> scene.getValue("id").jsonPrimitive.content.startsWith("terminal-") }
        .filter { scene -> requested.isEmpty() || scene.getValue("id").jsonPrimitive.content in requested }
}

internal fun visualLocations(): List<DesktopLocationRecord> = listOf(
    DesktopLocationRecord(
        index = 0,
        sourceUrl = "https://example.invalid/subscription-a",
        rawLink = "vless://00000000-0000-0000-0000-000000000001@example.invalid:443#Berlin",
        name = "Berlin",
        server = "example.invalid:443",
        details = "VLESS TLS",
        benchmarkDetail = "primary ok • tcp 42ms",
        isValid = true,
        isSelected = true,
    ),
    DesktopLocationRecord(
        index = 1,
        sourceUrl = "https://example.invalid/subscription-b",
        rawLink = "trojan://visual@example.net:443#Tokyo",
        name = "Tokyo",
        server = "example.net:443",
        details = "Trojan TLS",
        benchmarkDetail = "primary failed",
        isValid = false,
    ),
)

private fun visualOperations(sceneId: String): List<ControlOperation> {
    if (sceneId != "operations-desktop") return emptyList()
    return listOf(
        ControlOperation("fixture-1", "request-1", ControlOperationId.SUBSCRIPTIONS_REFRESH, ControlOperationPhase.FAILED,
            false, result = ControlResult(DESKTOP_PREVIEW_CONTROLLER_ID, "request-1", ControlCode.RUNTIME_FAILED, 1,
                operationId = "fixture-1")),
        ControlOperation("fixture-2", "request-2", ControlOperationId.DIAGNOSTICS_EXPORT, ControlOperationPhase.SUCCEEDED,
            false, result = ControlResult(DESKTOP_PREVIEW_CONTROLLER_ID, "request-2", ControlCode.OK, 1, operationId = "fixture-2")),
        ControlOperation("fixture-3", "request-3", ControlOperationId.FIND_BEST, ControlOperationPhase.RUNNING,
            true, completedUnits = 3, totalUnits = 8),
    )
}

internal fun visualState(sceneId: String): MainUiState {
    val locations = visualLocations()
    val first = locations.first()
    val subscriptions = listOf(
        SubscriptionSource(
            id = "visual-a",
            url = "https://example.invalid/subscription-a",
            customName = "Work",
            cachedLocations = listOf(first.rawLink),
            lastRefreshedAtEpochMillis = 1_700_000_000_000L,
            lastRefreshStatus = "Updated 1 location",
        ),
        SubscriptionSource(
            id = "visual-b",
            url = "https://example.invalid/subscription-b",
            customName = "Travel",
            cachedLocations = listOf(locations[1].rawLink),
            lastRefreshedAtEpochMillis = 1_700_000_000_000L,
            lastRefreshStatus = "Validation warning",
        ),
    )
    val screen = when {
        sceneId.startsWith("profile-") -> AppScreen.PROFILE
        sceneId.startsWith("locations-") -> AppScreen.LOCATIONS
        sceneId.startsWith("routing-") -> AppScreen.ROUTING_RULES
        sceneId.startsWith("stats-") -> AppScreen.STATS
        else -> AppScreen.MAIN
    }
    var state = MainUiState(
        currentScreen = screen,
        subscriptions = subscriptions,
        activeSubscriptionId = subscriptions.first().id,
        profileUrl = subscriptions.first().url,
        profileHistory = subscriptions.map(SubscriptionSource::url),
        profileHistoryNames = subscriptions.associate { it.url to it.customName },
        currentLocations = locations.map(DesktopLocationRecord::rawLink),
        locationBenchmarkDetails = locations.associate { it.rawLink to it.benchmarkDetail },
        selectedProfileName = first.name,
        selectedProfileServer = first.server,
        selectedProfileRawLink = first.rawLink,
        selectedProfileSourceUrl = first.sourceUrl,
        selectedProfileJson = "{\"outbounds\":[]}",
        installedApps = listOf(
            InstalledApp("com.example.browser", "Browser", false),
            InstalledApp("com.example.chat", "Chat", false),
        ),
        installedAppsLoaded = true,
        routingProxyPackagesDraft = setOf("com.example.browser"),
        routingDirectDomainsDraft = "example.org\ninternal.example",
        routingRuleSetsDraft = listOf(
            RoutingRuleSet(
                id = "visual-rule",
                name = "Private networks",
                source = "https://example.invalid/rules.json",
                action = RoutingRuleSetAction.DIRECT,
            ),
        ),
        hasVpnPermission = true,
        appUpdate = AppUpdateState(
            currentVersion = "2.0.0",
            availableVersion = "2.0.0",
        ),
        statusMessage = "Ready for visual inspection",
        sessionStartedAtEpochMillis = 1_700_000_000_000L,
        sessionStoppedAtEpochMillis = 1_699_999_000_000L,
        successfulStarts = 4,
        successfulStops = 3,
    )

    state = when (sceneId) {
        "main-connected", "settings-ssh-pending-restart", "main-restart-desktop" -> {
            val restartPending = sceneId == "settings-ssh-pending-restart"
            state.copy(
                isVpnRunning = true,
                appMode = if (sceneId == "main-restart-desktop") AppMode.PROXY_ONLY else state.appMode,
                statusMessage = "Connected through Berlin",
                showHomeSshRestartDialog = restartPending,
                homeSshRestartPending = restartPending,
            )
        }
        "main-proxy-only" -> state.copy(appMode = AppMode.PROXY_ONLY, statusMessage = "Proxy-only mode ready")
        "main-busy-progress" -> state.copy(isRefreshing = true, isBusy = true, statusMessage = "Checking locations…")
        "main-subscription-mismatch" -> state.copy(selectedProfileSourceUrl = subscriptions[1].url)
        "profile-empty" -> state.copy(subscriptions = emptyList(), activeSubscriptionId = "", profileHistory = emptyList())
        "profile-all-subscriptions" -> state.copy(activeSubscriptionId = ALL_SUBSCRIPTIONS_ID)
        "profile-current-locations" -> state.copy(profileSourceMode = ProfileSourceMode.CURRENT_LOCATIONS)
        "profile-add-editor", "profile-add-editor-desktop", "profile-import-menu" -> state.copy(
            showAddSubscriptionEditor = true,
            profileDraft = "https://example.invalid/new-subscription",
            profileTitleDraft = "Visual fixture",
        )
        "profile-preview-warning" -> state.copy(
            showAddSubscriptionEditor = true,
            profileDraft = "vpn://invalid",
            profileTitleDraft = "Unsupported visual fixture",
        )
        "profile-rename-dialog", "profile-rename-import-desktop" -> state.copy(
            showProfileHistoryRenameDialog = true,
            profileHistoryRenameSource = subscriptions.first().url,
            profileHistoryRenameUrlDraft = subscriptions.first().url,
            profileHistoryRenameDraft = "Work renamed",
        )
        "locations-empty", "locations-empty-desktop" -> state.copy(
            profileSourceMode = ProfileSourceMode.CURRENT_LOCATIONS,
            currentLocations = emptyList(),
            subscriptions = emptyList(),
            selectedProfileName = "",
            selectedProfileServer = "",
            selectedProfileRawLink = "",
            selectedProfileSourceUrl = "",
        )
        "locations-populated" -> state.copy(
            selectedProfileName = "",
            selectedProfileServer = "",
            selectedProfileRawLink = "",
            selectedProfileJson = "",
        )
        "locations-selected" -> state.copy(isVpnRunning = true)
        "locations-add-dialog", "locations-add-import-desktop" -> state.copy(
            profileSourceMode = ProfileSourceMode.CURRENT_LOCATIONS,
            showLocationDialog = true,
            locationDraft = "vless://visual@example.invalid:443#New",
        )
        "locations-edit-dialog", "locations-edit-import-desktop" -> state.copy(
            showLocationDialog = true, editingLocationIndex = 0, locationDraft = first.rawLink)
        "locations-mutation-blocked" -> state.copy(
            showLocationMutationBlockedDialog = true,
            locationMutationBlockedMessage = "Disconnect before changing this active location.",
        )
        "routing-add-rule" -> state.copy(showRuleSetDialog = true, routingRuleSetNameDraft = "New direct rule")
        "routing-edit-rule" -> state.copy(
            showRuleSetDialog = true,
            editingRuleSetId = "visual-rule",
            routingRuleSetNameDraft = "Private networks",
            routingRuleSetSourceDraft = "https://example.invalid/rules.json",
        )
        "routing-search-results" -> state.copy(routingAppSearch = "browser")
        "routing-error" -> state.copy(routingDirectDomainsDraft = List(180) { "domain-$it.example" }.joinToString("\n"))
        "stats-disabled" -> state.copy(sessionStatsEnabled = false)
        "stats-empty" -> state.copy(
            sessionStartedAtEpochMillis = 0L,
            sessionStoppedAtEpochMillis = 0L,
            successfulStarts = 0,
            successfulStops = 0,
        )
        "stats-active" -> state.copy(isVpnRunning = true, sessionStatsEnabled = true, liveTrafficStatsEnabled = true)
        "stats-stopped" -> state.copy(
            sessionStatsEnabled = true,
            sessionStoppedAtEpochMillis = state.sessionStartedAtEpochMillis + 600_000L,
            successfulStops = state.successfulStarts,
        )
        "stats-profile-totals" -> state.copy(profileTotalsEnabled = true)
        "stats-latency" -> state.copy(latencyHistoryEnabled = true)
        "stats-connection-log" -> state.copy(
            isVpnRunning = true,
            connectionLogEnabled = true,
            connectionLog = listOf(ConnectionLogEntry("0", "Connected through synthetic Berlin", state.sessionStartedAtEpochMillis)),
        )
        "settings-language", "settings-language-english" -> state.copy(showLanguageDialog = true)
        "settings-dns-automatic" -> state.copy(showDnsDialog = true, dnsModeDraft = DnsMode.AUTOMATIC)
        "settings-dns-custom-error" -> state.copy(
            showDnsDialog = true,
            dnsModeDraft = DnsMode.CUSTOM_DOH,
            customDnsEndpointDraft = "http://insecure.invalid",
        )
        "settings-ssh-disabled", "settings-ssh-key" -> state.copy(showHomeSshRouteDialog = true)
        "settings-app-mode" -> state.copy(showAppModeDialog = true)
        "settings-refresh-policy" -> state.copy(
            showRefreshPolicyDialog = true,
            subscriptionRefreshPolicy = SubscriptionRefreshPolicy.CUSTOM,
            subscriptionRefreshCustomHours = 2.5,
            subscriptionRefreshPolicyDraft = SubscriptionRefreshPolicy.CUSTOM,
            subscriptionRefreshCustomHoursDraft = "2.5",
        )
        "settings-refresh-custom-hours" -> state.copy(
            showRefreshPolicyDialog = true,
            subscriptionRefreshPolicy = SubscriptionRefreshPolicy.CUSTOM,
            subscriptionRefreshCustomHours = 2.5,
            subscriptionRefreshPolicyDraft = SubscriptionRefreshPolicy.CUSTOM,
            subscriptionRefreshCustomHoursDraft = "2.5",
        )
        "settings-validation" -> state.copy(showValidationSettingsDialog = true)
        "update-status-desktop" -> state.copy(appUpdate = AppUpdateState(currentVersion = "2.0.0"))
        "update-available-desktop" -> state.copy(appUpdate = AppUpdateState(currentVersion = "2.0.0", availableVersion = "2.0.1"))
        "update-transfer-desktop" -> state.copy(appUpdate = visualUpdate(AppUpdatePhase.DOWNLOADING)
            .copy(showDialog = false, availableVersion = "2.0.1", message = ""))
        "update-retry-desktop" -> state.copy(appUpdate = visualUpdate(AppUpdatePhase.FAILED)
            .copy(showDialog = false, availableVersion = "2.0.1", message = ""))
        "update-checking" -> state.copy(appUpdate = visualUpdate(AppUpdatePhase.CHECKING))
        "update-downloading" -> state.copy(appUpdate = visualUpdate(AppUpdatePhase.DOWNLOADING))
        "update-verifying" -> state.copy(appUpdate = visualUpdate(AppUpdatePhase.VERIFYING))
        "update-ready" -> state.copy(appUpdate = visualUpdate(AppUpdatePhase.READY))
        "update-up-to-date" -> state.copy(appUpdate = visualUpdate(AppUpdatePhase.UP_TO_DATE))
        "update-installing" -> state.copy(appUpdate = visualUpdate(AppUpdatePhase.INSTALLING))
        "update-unsupported" -> state.copy(appUpdate = visualUpdate(AppUpdatePhase.UNSUPPORTED))
        "update-failed" -> state.copy(appUpdate = visualUpdate(AppUpdatePhase.FAILED))
        "stress-narrow-long-german" -> state.copy(
            appLanguage = AppLanguage.GERMAN,
            statusMessage = GeneralStatusMessages.languageSet(AppLanguage.GERMAN.nativeName),
            subscriptions = emptyList(),
            activeSubscriptionId = "",
            profileUrl = "",
            profileHistory = emptyList(),
            profileHistoryNames = emptyMap(),
            selectedProfileName = "",
            selectedProfileServer = "",
            selectedProfileRawLink = "",
            selectedProfileSourceUrl = "",
            selectedProfileJson = "",
        )
        "stress-arabic-rtl" -> state.copy(
            appLanguage = AppLanguage.ARABIC,
            statusMessage = GeneralStatusMessages.languageSet(AppLanguage.ARABIC.nativeName),
        )
        else -> state
    }
    return state
}

private fun visualUpdate(phase: AppUpdatePhase): AppUpdateState = AppUpdateState(
    showDialog = true,
    phase = phase,
    currentVersion = "2.0.0",
    availableVersion = "2.0.0",
    releaseNotesUrl = if (phase == AppUpdatePhase.READY) "https://example.invalid/release-notes" else "",
    downloadedBytes = 4_000_000L,
    totalBytes = 10_000_000L,
    message = when (phase) {
        AppUpdatePhase.FAILED -> "Synthetic checksum verification failed."
        AppUpdatePhase.UNSUPPORTED -> "Use the package for this operating system."
        else -> "Deterministic visual update fixture"
    },
)

private fun ImageBitmap.toBufferedImage(): BufferedImage {
    val pixels = IntArray(width * height)
    readPixels(pixels)
    val image = BufferedImage(width, height, BufferedImage.TYPE_INT_ARGB)
    image.setRGB(0, 0, width, height, pixels, 0, width)
    return image
}
