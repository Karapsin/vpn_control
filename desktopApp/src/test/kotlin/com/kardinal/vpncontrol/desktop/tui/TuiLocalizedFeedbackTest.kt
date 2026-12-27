package com.kardinal.vpncontrol.desktop.tui

import com.kardinal.vpncontrol.data.RoutingRulesTransfer
import com.kardinal.vpncontrol.desktop.toDesktopLocationRecords
import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.model.ControlOperationId.*
import com.kardinal.vpncontrol.shared.ui.UiText
import kotlin.test.*

class TuiLocalizedFeedbackTest {
    @Test fun dnsSummaryUsesTheSameTranslatedChoicesAsTheEditor() = withTerminal {
        app.settings()
        for ((mode, key) in listOf(DnsMode.AUTOMATIC to UiText.DNS_MODE_AUTOMATIC,
            DnsMode.CUSTOM_DOH to UiText.DNS_MODE_DOH, DnsMode.CUSTOM_DOT to UiText.DNS_MODE_DOT)) {
            service.replaceStateForVisualCapture(service.state.copy(appLanguage = AppLanguage.ARABIC,
                dnsSettings = DnsSettings(mode)), emptyList())
            observe()
            val entry = TuiBuilder(app, app.pane).compose().rows.flatten().single { it.id == "dns" }
            assertTrue(app.strings.get(key) in entry.label, entry.label)
        }
    }

    @Test fun subscriptionHelpDescribesDesktopInputOnly() = withTerminal {
        localize()
        app.subscriptionEditor(null)
        val labels = TuiBuilder(app, app.pane).compose().rows.flatten().map { it.label }
        assertContains(labels, app.strings.get(UiText.DESKTOP_SUBSCRIPTION_URL_HELP))
        assertFalse(app.strings.get(UiText.SUBSCRIPTION_URL_HELP) in labels)
    }

    @Test fun rejectedDuplicateShowsTheSavedRowAndKeepsTheDraftPrivate() = withTerminal {
        val link = "socks://user:PRIVATE@127.0.0.1:1080#PRIVATE_LABEL"
        val links = listOf(link)
        service.replaceStateForVisualCapture(service.state.copy(appLanguage = AppLanguage.RUSSIAN,
            profileSourceMode = ProfileSourceMode.CURRENT_LOCATIONS, currentLocations = links), links.toDesktopLocationRecords(0))
        observe()
        app.locationEditor(null)
        type(link)
        click("save")
        settle(LOCATIONS_ADD, ControlCode.INVALID_ARGUMENT)
        assertEquals("location.edit", app.pane.name)
        assertEquals(app.strings.statusMessage(LocationStatusMessages.locationAlreadySaved("#1")), app.pane.error?.label)
        assertFalse("PRIVATE" in frame().ansi)
    }

    @Test fun onlyAnExactPublicDuplicateArgumentOnAddMayReachTheUser() = withTerminal {
        localize()
        val key = StatusMessageKey.LOCATION_ALREADY_SAVED.name
        val expected = app.strings.statusMessage(LocationStatusMessages.invalidLocationConfig())
        for (args in listOf(listOf("#0"), listOf("#12345678901"), listOf("#2", "PRIVATE"), listOf("#2 PRIVATE"))) {
            assertEquals(expected, reject(LOCATIONS_ADD, key = key, args = args))
        }
        assertEquals(expected, reject(LOCATIONS_ADD, key = "PRIVATE", args = listOf("#2")))
        assertEquals(expected, reject(LOCATIONS_UPDATE, key = key, args = listOf("#2")))
    }

    @Test fun failuresDescribeTheSpecificActionWithoutEchoingTheOwner() = withTerminal {
        localize()
        fun expect(status: String, operation: ControlOperationId, code: ControlCode = ControlCode.INVALID_ARGUMENT) {
            assertEquals(app.strings.statusMessage(status), reject(operation, code))
        }
        expect(LocationStatusMessages.noLocationsToExport(), LOCATIONS_EXPORT, ControlCode.NOT_FOUND)
        expect(LocationStatusMessages.importLocationsBlocked(), LOCATIONS_IMPORT, ControlCode.READ_ONLY_SOURCE)
        expect(LocationStatusMessages.subscriptionLocationSaveReadOnly(), LOCATIONS_UPDATE, ControlCode.READ_ONLY_SOURCE)
        expect(LocationStatusMessages.subscriptionLocationDeleteReadOnly(), LOCATIONS_DELETE, ControlCode.READ_ONLY_SOURCE)
        expect(LocationStatusMessages.importLocationsFailed(), LOCATIONS_IMPORT)
        expect(RoutingStatusMessages.routingRulesImportFailed(), ROUTING_IMPORT)
        expect(SubscriptionStatusMessages.invalidSubscriptionUrl(), SUBSCRIPTIONS_ADD)
        expect(SubscriptionStatusMessages.invalidSubscriptionUrl(), SUBSCRIPTIONS_UPDATE)
    }

    @Test fun failedBackgroundImportUsesTheSameTypedMessage() = withTerminal {
        localize()
        app.send(LOCATIONS_IMPORT, "input" to "PRIVATE")
        val work = assertNotNull(app.pending)
        assertTrue(work.request.asynchronous)
        val id = "import-1"
        val accepted = ControlResult(app.guard.owner, work.request.requestId, ControlCode.ACCEPTED, app.guard.revision,
            final = false, operationId = id)
        app.complete(work, accepted)
        val failure = accepted.copy(code = ControlCode.READ_ONLY_SOURCE, final = true, message = "PRIVATE")
        app.observe(snapshot(), listOf(ControlOperation(id, accepted.requestId, LOCATIONS_IMPORT,
            ControlOperationPhase.FAILED, false, result = failure)), null)
        assertEquals(app.strings.statusMessage(LocationStatusMessages.importLocationsBlocked()), app.notice?.label)
        assertFalse("PRIVATE" in frame().ansi)
    }

    @Test fun qrMarkerCannotOverrideOtherFormatsOrAnUnknownOutcome() = withTerminal {
        localize()
        val generic = app.problem(ControlCode.INVALID_ARGUMENT).label
        assertEquals(generic, reject(ROUTING_EXPORT, message = "QR_TOO_LARGE", qr = false))
        assertEquals(app.strings.get(UiText.QR_EXPORT_TOO_LARGE), reject(ROUTING_EXPORT, message = "QR_TOO_LARGE", qr = true))
        assertEquals(app.strings.get(UiText.TUI_UNKNOWN), reject(ROUTING_EXPORT, message = "QR_TOO_LARGE",
            qr = true, requestId = "unrelated"))
        assertTrue(app.pane.blocked)
    }

    @Test fun helpDoesNotHideTheWarningWhenAnImportOmitsAppAssignments() = withTerminal {
        localize()
        val rules = RoutingRules(proxyPackages = listOf("private.sample"), directDomainSuffixes = listOf("direct.example"))
        app.send(ROUTING_IMPORT, "input" to RoutingRulesTransfer.export(rules).content)
        click("help")
        val help = app.pane
        val result = settle(ROUTING_IMPORT)
        assertSame(help, app.pane)
        assertEquals(listOf("ROUTING_APP_ASSIGNMENTS_UNSUPPORTED"), result.warnings)
        val warning = assertNotNull(app.notice)
        assertEquals(TuiTone.WARNING, warning.tone)
        assertEquals(app.strings.get(UiText.ROUTING_ASSIGNMENTS_SKIPPED), warning.label)
        assertFalse("private.sample" in frame().ansi)
    }

    @Test fun skippedAppAssignmentsWarnOnlyOnSuccessfulImportWithoutShowingPackageNames() = withTerminal {
        localize()
        for (packages in listOf(listOf("private.sample"), emptyList())) {
            val rules = RoutingRules(proxyPackages = packages, directDomainSuffixes = listOf("direct.example"))
            app.send(ROUTING_IMPORT, "input" to RoutingRulesTransfer.export(rules).content)
            val result = settle(ROUTING_IMPORT)
            val notice = assertNotNull(app.notice)
            assertFalse("private.sample" in frame().ansi)
            if (packages.isNotEmpty()) {
                assertEquals(listOf("ROUTING_APP_ASSIGNMENTS_UNSUPPORTED"), result.warnings)
                assertEquals(TuiTone.WARNING, notice.tone)
                assertTrue(notice.label.isNotBlank())
                assertNotEquals(app.strings.get(UiText.OPERATION_SUCCEEDED), notice.label)
                assertFalse(result.warnings.single() in notice.label)
            } else {
                assertTrue(result.warnings.isEmpty())
                assertEquals(app.strings.get(UiText.OPERATION_SUCCEEDED), notice.label)
            }
        }
    }

    private fun TuiTestDriver.localize() {
        service.replaceStateForVisualCapture(service.state.copy(appLanguage = AppLanguage.RUSSIAN), emptyList())
        observe()
    }

    private fun TuiTestDriver.reject(operation: ControlOperationId, code: ControlCode = ControlCode.INVALID_ARGUMENT,
        key: String? = null, args: List<String> = emptyList(), message: String = "https://example.invalid/PRIVATE",
        qr: Boolean? = null, requestId: String? = null): String {
        app.send(operation, output = qr?.let { TuiOutput(directory.resolve("unused"), it) })
        val work = assertNotNull(app.pending)
        app.complete(work, ControlResult(app.guard.owner, requestId ?: work.request.requestId, code, app.guard.revision,
            message, key, args))
        assertFalse("PRIVATE" in frame().ansi)
        return assertNotNull(app.pane.error).label
    }
}
