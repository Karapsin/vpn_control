package com.kardinal.vpncontrol

import com.kardinal.vpncontrol.data.RoutingRulesTransfer
import com.kardinal.vpncontrol.model.RoutingRules
import com.kardinal.vpncontrol.ui.buildEditedRoutingRules
import org.junit.Assert.*
import org.junit.Test

class AndroidRoutingPresentationExportTest {
    @Test fun bothPickerAndClipboardSeeTheCompleteCommittedProjection() {
        val original = RoutingRules(ignoreRules = true, blockQuicUdp443 = true,
            directDomainSuffixes = listOf("first.example", "second.example"), proxyPackages = listOf("org.example.app"))
        val state = MainDraftLogic.applyImportedRoutingRules(MainUiState(), original)
        assertTrue(state.routingDirectDomainsDraft.isEmpty())
        val captured = buildEditedRoutingRules(state)
        assertEquals(original, RoutingRulesTransfer.import(RoutingRulesTransfer.export(captured).content))
    }

    @Test fun qrLimitIsMeasuredOnTheIndexedDomainsAfterCommit() {
        val rules = RoutingRules(directDomainSuffixes = (1..200).map { "very-long-domain-name-number-$it.example.com" })
        val state = MainDraftLogic.applyImportedRoutingRules(MainUiState(), rules)
        val qr = AndroidRoutingQrExport.prepare(buildEditedRoutingRules(state), "2026-12-24T00:00:00Z")
        assertNull(qr.payload)
        assertTrue(qr.byteCount > 5000)
    }

    @Test fun unsavedTextStillExportsTheLatestEdits() {
        val state = MainUiState(routingDirectDomainsDraft = "edited.example")
        assertEquals(listOf("edited.example"), buildEditedRoutingRules(state).directDomainSuffixes)
    }
}
