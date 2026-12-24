package com.kardinal.vpncontrol.ui

import androidx.test.ext.junit.runners.AndroidJUnit4
import com.kardinal.vpncontrol.MainActivityTestBridge
import com.kardinal.vpncontrol.data.ImportPreference
import com.kardinal.vpncontrol.model.LocationStatusMessages
import com.kardinal.vpncontrol.model.ProfileSourceMode
import com.kardinal.vpncontrol.model.RoutingStatusMessages
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ImportExportErrorInstrumentedTest : ImportExportUiTestBase() {
    @Test
    fun emptyClipboardImportShowsStatusMessage() {
        selectMode(ProfileSourceMode.CURRENT_LOCATIONS)
        runOnUiThread {
            viewModel.openLocationsTab()
            viewModel.showAddLocationDialog()
            MainActivityTestBridge.setClipboardOverride("   ")
            MainActivityTestBridge.invokeImportFromClipboard(composeRule.activity, ImportPreference.LOCATION)
        }

        waitUntil { hasLoggedMessage("Clipboard is empty") }
        assertTrue(hasLoggedMessage("Clipboard is empty"))
    }

    @Test
    fun blankQrImportShowsCanceledStatus() {
        selectMode(ProfileSourceMode.CURRENT_LOCATIONS)
        runOnUiThread {
            viewModel.openLocationsTab()
            viewModel.showAddLocationDialog()
        }
        waitUntil { viewModel.uiState.value.showLocationDialog }
        runOnUiThread {
            MainActivityTestBridge.invokeLocationQrImport(composeRule.activity, "   ")
        }

        waitUntil { hasLoggedMessage("QR scan canceled") }
        assertTrue(hasLoggedMessage("QR scan canceled"))
    }

    @Test
    fun emptyLocationsFileImportShowsError() {
        selectMode(ProfileSourceMode.CURRENT_LOCATIONS)
        runOnUiThread {
            viewModel.openLocationsTab()
            viewModel.beginImportLocations {
                viewModel.locationsInput.read { "   ".byteInputStream() }
            }
        }

        waitUntil {
            val state = viewModel.uiState.value
            state.showLocationMutationBlockedDialog &&
                state.locationMutationBlockedMessage == LocationStatusMessages.invalidLocationConfig()
        }
        waitForText("Invalid location config")
    }

    @Test
    fun invalidRulesFileImportShowsError() {
        runOnUiThread {
            viewModel.openRoutingRules()
            viewModel.importRoutingRules("""{"unexpected":true}""")
        }

        waitUntil { viewModel.uiState.value.routingDraftFailure == RoutingStatusMessages.routingRulesImportFailed() }
        waitForText("Failed to import routing rules")
    }

    private fun hasLoggedMessage(message: String): Boolean {
        return viewModel.uiState.value.connectionLog.any { it.message == message }
    }
}
