package com.kardinal.vpncontrol.desktop

import com.kardinal.vpncontrol.data.QrExportPolicy
import com.kardinal.vpncontrol.data.RoutingRulesTransfer
import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.model.ControlOperationId.*
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermission
import kotlin.test.*
import kotlinx.coroutines.runBlocking

class DesktopGuiDocumentsTest {
    @Test fun dialogCancellationAndOversizedQrNeverWriteAFile() = runBlocking {
        var picks = 0
        val documents = DesktopGuiDocuments({ Result.success(null) }, { _, _ -> picks++; Result.success(null) })
        assertNull(documents.open("", qr = true).getOrThrow())
        assertEquals(ControlCode.CANCELLED, documents.save("", "rules.json", "payload", qr = true).code)
        assertEquals(1, picks)
        val oversized = "ü".repeat(QrExportPolicy.MAX_UTF8_BYTES / 2 + 1)
        assertEquals(DesktopGuiWriteResult(ControlCode.INVALID_ARGUMENT, oversized.encodeToByteArray().size),
            documents.save("", "rules.json", oversized, qr = true))
        assertEquals(1, picks)
    }

    @Test fun privateQrRoundTripCommitsToTheOwnerAndPreservesTheExistingFile() = runBlocking {
        val directory = Files.createTempDirectory("vpn-qr-東京")
        try {
            val file = directory.resolve("rules résumé.png")
            val documents = DesktopGuiDocuments({ Result.success(file) }, { _, name ->
                assertEquals("routing-rules.png", name)
                Result.success(file)
            })
            val rules = RoutingRules(blockQuicUdp443 = true, directDomainSuffixes = listOf("direct.example"))
            val raw = RoutingRulesTransfer.export(rules).content
            assertEquals(ControlCode.OK, documents.save("", "routing-rules.json", raw, qr = true).code)
            assertEquals(ControlCode.PERSISTENCE_FAILED,
                documents.save("", "routing-rules.json", "replacement", qr = true).code)
            if (file.fileSystem.supportedFileAttributeViews().contains("posix")) {
                assertTrue(Files.getPosixFilePermissions(file).all {
                    it in setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE)
                })
            }
            val document = documents.open("", qr = true)
            assertEquals(raw, document.getOrThrow())
            val store = DesktopStateStore(directory)
            val service = DesktopAppServiceFactory.createForTesting(store)
            DesktopControllerOwner(service).use { owner ->
                val opening = DesktopFrontendRoutingDraft.from(owner.submit(ControlRequest("show", ControlCommand(ROUTING_SHOW),
                    controllerId = owner.controllerId)))
                var request: ControlRequest? = null
                desktopImportContent(ROUTING_IMPORT, document, { request = opening.changeRequest(it) }, { fail(it.name) })
                val captured = assertNotNull(request)
                val result = owner.submit(captured)
                assertEquals(ControlCode.OK, result.code)
                assertEquals(result, owner.submit(captured))
                assertEquals(rules, service.state.routingRules)
                val cold = store.loadWorkspace(DesktopWorkspace(PersistedState(), emptyList()))
                assertEquals(rules, cold.persistedState.routingRules)
                assertFalse(captured.toString().contains("direct.example"))
                assertFalse(captured.toString().contains(directory.toString()))
            }
        } finally { directory.toFile().deleteRecursively() }
    }

    @Test fun settingsImportAndQuicUseTheDisplayedRevisionEvenWhenAnotherClientCommits() = runBlocking {
        val directory = Files.createTempDirectory("vpn-gui-settings")
        try {
            val service = DesktopAppServiceFactory.createForTesting(DesktopStateStore(directory))
            DesktopControllerOwner(service).use { owner ->
                val frame = service.controlPresentationSnapshot(owner.controllerId)
                val command = ControlCommand(SETTINGS_APPLY, mapOf("input" to
                    ControlValue.Text("""{"mode":"proxy-only","validation.batch-size":12}""")))
                val request = desktopFrontendGuardedRequest(frame, command, "settings-file")
                suspend fun readRules(id: String) = DesktopFrontendRoutingDraft.from(owner.submit(
                    ControlRequest(id, ControlCommand(ROUTING_SHOW), controllerId = owner.controllerId)))
                val opened = readRules("first")
                val saved = owner.submit(request)
                assertEquals(ControlCode.OK, saved.code)
                assertEquals(saved, owner.submit(request))
                assertEquals(AppMode.PROXY_ONLY, service.state.appMode)
                assertEquals(12, service.state.validationSettings.batchSize)
                val quic = ControlCommand(ROUTING_SET, mapOf("key" to ControlValue.Text("block-quic-udp443"),
                    "value" to ControlValue.Text("true")))
                assertEquals(ControlCode.CONFLICT, owner.submit(opened.changeRequest(quic)).code)
                assertFalse(service.state.routingRules.blockQuicUdp443)
                assertEquals(ControlCode.OK, owner.submit(readRules("second").changeRequest(quic)).code)
                assertTrue(readRules("third").blockQuic)
                assertEquals(ControlCode.CONFLICT, owner.submit(desktopFrontendGuardedRequest(frame, command, "reopened")).code)
                assertTrue(service.state.routingRules.blockQuicUdp443)
            }
        } finally { directory.toFile().deleteRecursively() }
    }

    @Test fun capabilityInspectionDisplaysOnlyKnownIdsAndFlags() {
        val data = DesktopControlSupport.describe(ControlPlatform.LINUX)
        val lines = desktopCapabilityLines(data)
        assertTrue("✓ mode.vpn" in lines)
        assertTrue("— routing.apps" in lines)
        assertTrue(lines.any { it.startsWith("✓ serve") })
        assertTrue(lines.any { it.startsWith("✓ updates.download") && "--async" in it && "operations.cancel" in it })
        assertTrue(lines.any { it.startsWith("✓ routing.set") && "--if-revision" in it })
        val text = "private-input"
        val extra = data + ("details" to ControlValue.Text(text))
        assertFalse(desktopCapabilityLines(extra).any { text in it })
        assertFails { desktopCapabilityLines(data + ("platform" to ControlValue.Text(text))) }
    }
}
