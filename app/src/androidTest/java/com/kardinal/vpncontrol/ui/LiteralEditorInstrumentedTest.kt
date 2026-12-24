package com.kardinal.vpncontrol.ui

import android.text.InputType
import android.view.inputmethod.EditorInfo
import android.view.inspector.WindowInspector
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class LiteralEditorInstrumentedTest : ImportExportUiTestBase() {
    @Test
    fun packageSearchPreservesLiteralApplicationIds() {
        runOnUiThread { viewModel.openRoutingRules() }
        waitForText("Direct Domains")
        composeRule.onNodeWithTag("app-search").performScrollTo().performClick()
        assertLiteralInput()
    }

    @Test
    fun directDomainPreservesLiteralHostNames() {
        runOnUiThread { viewModel.openRoutingRules() }
        waitForText("Direct Domains")
        clickText("+")
        assertLiteralInput()
    }

    @Test
    fun secureDnsPreservesLiteralEndpoints() {
        runOnUiThread { viewModel.toggleDnsDialog() }
        waitForText("Custom DNS over HTTPS (DoH)")
        clickTag("dns-doh")
        clickTag("dns-endpoint")
        assertLiteralInput()
    }

    private fun assertLiteralInput() {
        // Inspect the actual input connection, including editors hosted in a dialog window.
        var inputType: Int? = null
        waitUntil {
            composeRule.runOnUiThread {
                val editor = WindowInspector.getGlobalWindowViews()
                    .filter { it.hasWindowFocus() }
                    .mapNotNull { it.findFocus() }
                    .singleOrNull { it.onCheckIsTextEditor() }
                val info = EditorInfo()
                editor?.onCreateInputConnection(info)?.let { connection ->
                    inputType = info.inputType
                    connection.closeConnection()
                }
            }
            inputType != null
        }
        val flags = requireNotNull(inputType)
        assertEquals(InputType.TYPE_CLASS_TEXT, flags and InputType.TYPE_MASK_CLASS)
        assertEquals("Technical input must not be autocorrected", 0, flags and InputType.TYPE_TEXT_FLAG_AUTO_CORRECT)
    }
}
