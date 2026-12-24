package com.kardinal.vpncontrol.ui

import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.onNodeWithTag
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.kardinal.vpncontrol.model.ProfileSourceMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ImportExportMenuVisibilityInstrumentedTest : ImportExportUiTestBase() {
    private fun assertMenuLabels(menu: String) {
        for (label in listOf("QR", "Clipboard", "File")) {
            val item = composeRule.onNodeWithTag("$menu-${label.lowercase()}").fetchSemanticsNode().config
            assertEquals(listOf(label), item[SemanticsProperties.Text].map { it.text })
            assertNull(
                "An icon must not replace or repeat the $label action",
                item.getOrNull(SemanticsProperties.ContentDescription),
            )
        }
    }

    @Test
    fun profileEditorImportMenuShowsQrClipboardAndFile() {
        runOnUiThread {
            viewModel.openProfileTab()
            if (!viewModel.uiState.value.showAddSubscriptionEditor) {
                viewModel.toggleAddSubscriptionEditor()
            }
        }

        waitForText("Add new subscription")
        assertTextExists("Import")
        clickText("Import")

        assertMenuLabels("import")
    }

    @Test
    fun locationsTabShowsOnlyExportInSubscriptionMode() {
        selectMode(ProfileSourceMode.SUBSCRIPTION)
        runOnUiThread {
            viewModel.openLocationsTab()
        }

        waitForText("Locations")
        assertTextExists("Export")
        assertTextDoesNotExist("Import")
    }

    @Test
    fun addLocationDialogImportMenuShowsQrClipboardAndFileInSavedMode() {
        selectMode(ProfileSourceMode.CURRENT_LOCATIONS)
        runOnUiThread {
            viewModel.openLocationsTab()
            viewModel.showAddLocationDialog()
        }

        waitForText("Add Location")
        assertTextExists("Import")
        clickText("Import")

        assertMenuLabels("import")
    }

    @Test
    fun rulesScreenImportMenuShowsQrClipboardAndFile() {
        runOnUiThread {
            viewModel.openRoutingRules()
        }

        waitForText("Direct Domains")
        assertTextExists("Import")
        clickText("Import")
        assertMenuLabels("import")
    }

    @Test
    fun rulesScreenExportMenuShowsQrClipboardAndFile() {
        runOnUiThread {
            viewModel.openRoutingRules()
        }

        waitForText("Direct Domains")
        assertTextExists("Export")
        clickText("Export")
        assertMenuLabels("export")
    }
}
