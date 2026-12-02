@file:OptIn(androidx.compose.ui.test.ExperimentalTestApi::class)

package com.kardinal.vpncontrol.desktop

import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.runDesktopComposeUiTest
import com.kardinal.vpncontrol.AppScreen
import com.kardinal.vpncontrol.MainUiState
import com.kardinal.vpncontrol.model.AppLanguage
import com.kardinal.vpncontrol.model.AppMode
import com.kardinal.vpncontrol.shared.ui.AppStrings
import com.kardinal.vpncontrol.shared.ui.LocalAppStrings
import com.kardinal.vpncontrol.shared.ui.RoutingRulesScreen
import com.kardinal.vpncontrol.shared.ui.UiText
import com.kardinal.vpncontrol.shared.ui.VpnControlTheme
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Guards the actual semantics target used by routing visual geometry capture. */
class DesktopRoutingGeometrySemanticsTest {
    @Test
    fun directDomainsGeometryContainsTheRenderedEditorInsteadOfTheSummary() =
        runDesktopComposeUiTest(width = 1280, height = 800) {
            val strings = AppStrings(AppLanguage.ENGLISH)
            val domains = listOf("example.org", "internal.example")
            setContent {
                CompositionLocalProvider(LocalAppStrings provides strings) {
                    VpnControlTheme {
                        RoutingRulesScreen(
                            state = MainUiState(
                                currentScreen = AppScreen.ROUTING_RULES,
                                appMode = AppMode.VPN,
                                routingDirectDomainsDraft = domains.joinToString("\n"),
                                routingDirectDomainSuffixesDraft = domains,
                            ),
                            onAppSearchChange = {},
                            onToggleProxyApp = {},
                            onSelectAllProxyApps = {},
                            onClearAllProxyApps = {},
                            onDirectDomainsChange = {},
                            onBlockQuicUdp443Change = {},
                            showAppAssignments = false,
                        )
                    }
                }
            }
            waitUntil(timeoutMillis = 10_000) {
                domains.all { domain ->
                    onAllNodesWithText(domain, useUnmergedTree = true)
                        .fetchSemanticsNodes().isNotEmpty()
                }
            }
            onAllNodesWithTag("direct-domains", useUnmergedTree = true).assertCountEquals(1)
            val section = onNodeWithTag("direct-domains", useUnmergedTree = true)
                .assertIsDisplayed().fetchSemanticsNode()
            val title = onNodeWithText(strings.get(UiText.BYPASS_DOMAINS), useUnmergedTree = true)
                .assertIsDisplayed().fetchSemanticsNode()

            // The preserved failure attaches this tag to Current Rules. Check the
            // rendered editor first, so RED diagnoses the wrong captured region.
            assertContains(section.boundsInRoot, title.boundsInRoot, "Direct Domains heading")
            assertTrue(section.hasDescendant(title.id), "The capture target must own the editor heading")
            domains.forEach { domain ->
                val chip = onNodeWithText(domain, useUnmergedTree = true)
                    .assertIsDisplayed().fetchSemanticsNode()
                assertContains(section.boundsInRoot, chip.boundsInRoot, "domain chip $domain")
                assertTrue(section.hasDescendant(chip.id), "The capture target must own chip $domain")
            }

            val summaryText = onNodeWithText(strings.get(UiText.CURRENT_RULES), useUnmergedTree = true)
                .assertIsDisplayed().fetchSemanticsNode()
            assertTrue(
                section.boundsInRoot.top >= summaryText.boundsInRoot.bottom,
                "Direct Domains capture must be below the separate Current Rules summary",
            )
            assertFalse(section.hasDescendant(summaryText.id), "Current Rules must retain separate semantics")
            onAllNodesWithTag("routing-summary", useUnmergedTree = true).assertCountEquals(1)
            val summary = onNodeWithTag("routing-summary", useUnmergedTree = true).fetchSemanticsNode()
            assertTrue(summary.hasDescendant(summaryText.id), "The summary tag must still own Current Rules")
            assertTrue(
                summary.boundsInRoot.bottom <= section.boundsInRoot.top,
                "Summary and editor capture regions must remain separate",
            )
        }

    private fun assertContains(outer: Rect, inner: Rect, label: String) {
        assertTrue(
            outer.left <= inner.left && outer.top <= inner.top &&
                outer.right >= inner.right && outer.bottom >= inner.bottom,
            "direct-domains target $outer must contain rendered $label bounds $inner",
        )
    }

    private fun SemanticsNode.hasDescendant(nodeId: Int): Boolean =
        children.any { it.id == nodeId || it.hasDescendant(nodeId) }
}
