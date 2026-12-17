package com.kardinal.vpncontrol.desktop

import com.kardinal.vpncontrol.AppUpdatePhase
import com.kardinal.vpncontrol.AppUpdateState
import com.kardinal.vpncontrol.MainUiState
import com.kardinal.vpncontrol.model.ControlCode
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class DesktopWindowsInstallSettlementTest {
    private val identity = DesktopInstallCorrelation("owner", "request", "operation")
    private val job = "00000000-0000-0000-0000-000000000081"
    private val cancelled = DesktopInstallJobReceipt(job, 2, DesktopInstallJobPhase.CANCELLED, ControlCode.CANCELLED)
    private val failed = DesktopInstallJobReceipt(job, 3, DesktopInstallJobPhase.FAILED, ControlCode.RUNTIME_FAILED)

    @Test fun cancelledReceiptEndsTheOperationWithoutClaimingInputDisposal() = settle(cancelled)

    @Test fun failedReceiptAfterOwnerExitDeadlinePreservesTheActualFailure() = settle(failed)

    @Test fun failedWorkerReleasesOnlyItsOwnRetainedHandles() = fixture(failed) { service, installer, _ ->
        // Reproduce the handle retained by prepare without launching an elevated Windows worker.
        val pending = DesktopWindowsInstaller::class.java.getDeclaredField("pending").apply { isAccessible = true }
        var closes = 0
        fun worker(id: String) = object : DesktopPreparedInstall {
            override val jobId = id
            override suspend fun commit(): Result<Unit> = error("Unexpected commit")
            override fun cancel(): Result<Unit> = error("Unexpected cancellation")
            override fun close() { closes++ }
        }
        pending.set(installer, worker(job.dropLast(1) + "2"))
        assertTrue(service.settleVerifiedInstall(identity, failed).isFailure)
        assertEquals(0, closes)
        pending.set(installer, worker(job))
        service.settleVerifiedInstall(identity, failed).getOrThrow()
        assertEquals(1, closes)
        assertEquals(null, pending.get(installer))
    }

    private fun settle(receipt: DesktopInstallJobReceipt) = fixture(receipt) { service, installer, state ->
        service.settleVerifiedInstall(identity, receipt).getOrThrow()
        assertEquals(AppUpdatePhase.READY, state().appUpdate.phase)
        assertEquals(receipt.code.wireName, state().appUpdate.message)
        val recovered = installer.recoverCorrelations().getOrThrow().single()
        assertEquals(receipt, recovered.receipt)
        assertEquals(receipt.code, recovered.code)
        // Replacement-owner maintenance has a separate proof obligation for deleting inputs.
        val maintenance = DesktopInstallInputCleanup(installer::recoverCorrelations, installer::releaseCompleted)
        assertTrue(maintenance.reconcile("replacement").isFailure)
        assertEquals(ControlCode.PERSISTENCE_FAILED, maintenance.decorate(listOf(recovered)).single().cleanupCode)
    }

    @Test fun settlementRequiresTheExactProtectedTerminalAndOriginalIdentity() {
        fixture(cancelled) { service, _, state ->
            for (other in listOf(cancelled.copy(sequence = 3), failed, cancelled.copy(jobId = job.dropLast(1) + "2"))) {
                assertTrue(service.settleVerifiedInstall(identity, other).isFailure)
            }
            assertTrue(service.settleVerifiedInstall(identity.copy(requestId = "foreign"), cancelled).isFailure)
            assertEquals(AppUpdatePhase.INSTALLING, state().appUpdate.phase)
        }
        val live = DesktopInstallJobReceipt(job, 1, DesktopInstallJobPhase.AUTHORIZED, ControlCode.OK)
        fixture(live) { service, _, state ->
            assertTrue(service.settleVerifiedInstall(identity, live).isFailure)
            assertTrue(service.settleVerifiedInstall(identity, cancelled).isFailure)
            assertEquals(AppUpdatePhase.INSTALLING, state().appUpdate.phase)
        }
    }

    private fun fixture(receipt: DesktopInstallJobReceipt,
        test: (DesktopUpdateService, DesktopWindowsInstaller, () -> MainUiState) -> Unit) {
        val workspace = Files.createTempDirectory("windows-install-settlement-").toRealPath()
        try {
            val journal = DesktopInstallCorrelationJournal(workspace, readProtectedReceipt = { receipt })
            journal.record(identity, job)
            val installer = DesktopWindowsInstaller(workspace, correlationsOverride = journal)
            var state = MainUiState(appUpdate = AppUpdateState(phase = AppUpdatePhase.INSTALLING))
            val service = DesktopUpdateService({ state }, { state = it(state) }, workspace.resolve("updates"),
                osName = "Windows 11", workspaceDirectory = workspace, windowsInstallerFactory = { installer })
            test(service, installer) { state }
        } finally {
            workspace.toFile().deleteRecursively()
        }
    }
}
