package com.kardinal.vpncontrol.desktop

import java.nio.file.Path
import kotlin.test.*

class DesktopWindowsControlOnlyStartupTest {
    @Test fun pendingInspectionKeepsSharedLockAndPinsUntilProcessExit() {
        val fake = DesktopWindowsInstallAdmissionTest.Fake().apply { bytes[8] = 1 }
        var release: (() -> Unit)? = null
        DesktopWindowsProcessAdmission.install(true, { "C:\\Apps\\vpn-control-cli.exe" },
            retainUntilExit = { release = it }, allowPendingControl = true,
            enterControl = { DesktopWindowsInstallAdmission.enter(it, fake, allowPendingControl = true) })
        assertTrue("lock" in fake.events)
        assertTrue(fake.handles.none { it.closed })
        release!!.invoke()
        assertTrue(fake.handles.all { it.closed })
        val exclusive = DesktopWindowsInstallAdmissionTest.Fake().apply { bytes[8] = 1; lockAvailable = false }
        assertEquals("BUSY", assertFails { DesktopWindowsInstallAdmission.enter(Path.of("C:\\Apps\\vpn-control-cli.exe"),
            exclusive, allowPendingControl = true) }.message)
    }

    @Test fun onlyStrictBoundedControlCommandsBypassPendingAndNeverBootstrap() {
        for (args in listOf(listOf("status"), listOf("--json", "updates", "status"),
            listOf("operations", "list"), listOf("operations", "status", "opaque"), listOf("operations", "cancel", "opaque"))) {
            assertTrue(DesktopWindowsControlOnlyStartup.allowsPending(args), args.toString())
            var requested = 0
            val code = DesktopWindowsControlOnlyStartup.execute(args.toTypedArray(), {}, {
                requested++; DesktopCliResponse.failure("UNAVAILABLE", 2)
            })
            assertEquals(2, code)
            assertEquals(1, requested)
        }
        for (args in listOf(emptyList(), listOf("serve"), listOf("on"), listOf("updates", "install"),
            listOf("updates", "check"), listOf("settings", "set", "theme", "dark"), listOf("--android", "status"),
            listOf("status", "--watch"), listOf("operations", "wait", "opaque"), listOf("status", "--typo"),
            listOf("--async", "status"), listOf("--if-revision", "0", "status")))
            assertFalse(DesktopWindowsControlOnlyStartup.allowsPending(args), args.toString())
        assertTrue(DesktopWindowsControlOnlyStartup.isBlockingWait(listOf("--json", "operations", "wait", "opaque")))
    }

    @Test fun counterfeitProbeUsesNormalAdmissionThenRefusesBeforeAnyOwnerOrInputAccess() {
        val legacyArgs = listOf("--json", "--controller-id", "cccccccc-0000-4000-8000-000000000003",
            "--if-revision", "4", "status")
        assertIs<com.kardinal.vpncontrol.control.ControlCliParseResult.Invalid>(
            com.kardinal.vpncontrol.control.ControlCliParser.parse(legacyArgs))
        assertTrue(DesktopWorkspacePaths.parse(listOf("--state-dir", "build/owned-probe-workspace") + legacyArgs).isFailure)
        val args = arrayOf("--json", "--controller-id", "cccccccc-0000-4000-8000-000000000003",
            "--interactive", "status")
        val parsed = assertIs<com.kardinal.vpncontrol.control.ControlCliParseResult.Invocation>(
            com.kardinal.vpncontrol.control.ControlCliParser.parse(args.toList()))
        assertEquals(com.kardinal.vpncontrol.model.ControlOperationId.STATUS, parsed.operation)
        assertTrue(parsed.client.interactive)
        assertNull(parsed.client.ifRevision)
        assertTrue(DesktopWorkspacePaths.parse(listOf("--state-dir", "build/owned-probe-workspace") + args).isSuccess)
        assertFalse(DesktopWindowsControlOnlyStartup.allowsPending(args.toList()))
        val lines = mutableListOf<String>()
        val code = DesktopCli.handleArgs(args, printLine = lines::add,
            requestCommand = { error("probe must never contact an owner") },
            requestExport = { _, _ -> error("probe must never export") },
            startHeadlessController = { error("probe must never start an owner") },
            startHeadlessExport = { _, _ -> error("probe must never start an export owner") },
            readInput = { error("probe must never read input") },
            writeOutput = { _, _ -> error("probe must never write output") },
            readQrImage = { error("probe must never read QR input") },
            writeBinaryOutput = { _, _ -> error("probe must never write binary output") },
            androidRequest = { _, _, _ -> error("probe must never contact Android") },
            printProgress = { error("probe must emit only its local JSON failure") })
        assertEquals(1, code)
        val reply = com.kardinal.vpncontrol.control.ControlDocumentCodec.decodeResult(lines.single())
        assertEquals(com.kardinal.vpncontrol.model.ControlCode.UNSUPPORTED, reply.code)
        assertNull(reply.controllerId)
        assertNull(reply.operationId)
        assertTrue(reply.final)
        assertEquals(listOf("OWNER_METADATA_UNAVAILABLE"), reply.warnings)
        assertEquals(desktopCliJsonFailure(com.kardinal.vpncontrol.model.ControlCode.UNSUPPORTED,
            reply.requestId).message, lines.single())
    }
}
