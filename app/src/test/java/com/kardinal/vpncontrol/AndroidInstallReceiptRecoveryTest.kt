package com.kardinal.vpncontrol

import org.junit.Assert.*
import org.junit.Test

class AndroidInstallReceiptRecoveryTest {
    private val id = "b2d876f3-194c-4e8c-893e-e482a66c6f50"
    private fun receipt() = AndroidInstallSessionReceipt(id, "6e4905fb-d713-4dd5-a7fb-136cc12c56b5", 8, "2.3.4", 50,
        "a".repeat(64), 100, AndroidInstallSessionPhase.COMMITTING, signers = setOf("b".repeat(64)), createdAt = 0)
    private val first = AndroidInstallTask(76, "22c911b8-36f9-41ce-8361-283b71610ff7")
    private val retry = AndroidInstallTask(77, "6556c958-99ef-45d9-b9e2-510f40faaf92")

    @Test fun coldRetryResumesTheSameVisibleConfirmationWithoutAnotherSystemLaunch() {
        var journal = receipt().copy(phase = AndroidInstallSessionPhase.AWAITING_CONFIRMATION, confirmation = "os")
        val live = AndroidInstallSessionLifecycle(journal) { journal = it }
        var launches = 0
        live.dispatchConfirmation(first, { error("No previous task") }) {
            assertEquals(first, journal.task)
            launches++
        }
        val loaded = AndroidInstallReceiptRecovery.load(listOf("$id.json")) { journal }.receipts.single()
        assertEquals(AndroidInstallSessionPhase.HANDED_OFF, loaded.phase)
        val cold = AndroidInstallSessionLifecycle(loaded) { journal = it }
        var resumed = 0
        cold.dispatchConfirmation(retry, { previous ->
            assertEquals(first, previous)
            resumed++
            previous.matches(first.id, first.operationId, true, true, 1, "installer", "installer")
        }) { launches++ }
        assertEquals(1, launches)
        assertEquals(1, resumed)
        assertEquals(loaded, journal)
    }

    @Test fun recycledTaskNeverMovesAndOnlyAnExplicitDispatchReplacesTheOwner() {
        assertFalse(first.matches(first.id, retry.operationId, true, true, 1, "installer", "installer"))
        assertFalse(first.matches(retry.id, first.operationId, true, true, 1, "installer", "installer"))
        assertFalse(first.matches(first.id, first.operationId, false, true, 1, "installer", "installer"))
        assertFalse(first.matches(first.id, first.operationId, true, false, 0, null, "installer"))
        var journal = receipt().copy(phase = AndroidInstallSessionPhase.HANDED_OFF, task = first, confirmation = "os")
        val cold = AndroidInstallSessionLifecycle(journal) { journal = it }
        var launches = 0
        for (top in listOf("foreign", null)) {
            assertTrue(runCatching {
                cold.dispatchConfirmation(retry, { it.matches(first.id, first.operationId, true, true, 1, top, "installer") }) {
                    launches++
                }
            }.isFailure)
        }
        assertEquals(first, journal.task)
        cold.dispatchConfirmation(retry, { false }) {
            assertEquals(retry, journal.task)
            launches++
        }
        assertTrue(cold.callback(journal.sessionId, journal.nonce, AndroidInstallSessionPhase.INSTALLED))
        assertTrue(runCatching { cold.dispatchConfirmation(retry, { false }) { launches++ } }.isFailure)
        assertEquals(1, launches)
    }

    @Test fun emptyAndLegacyJournalsDoNotInferTasksAndCorruptOwnersFailClosed() {
        assertTrue(AndroidInstallReceiptRecovery.load(emptyList()) { error("Missing") }.receipts.isEmpty())
        val legacy = receipt().copy(phase = AndroidInstallSessionPhase.HANDED_OFF, confirmation = "os")
        assertNull(AndroidInstallReceiptRecovery.load(listOf("$id.json")) { legacy }.receipts.single().task)
        assertTrue(AndroidInstallReceiptRecovery.load(listOf("$id.json")) { receipt().copy(task = first) }.unavailable)
        assertTrue(runCatching { first.copy(id = -1) }.isFailure)
        assertTrue(runCatching { first.copy(operationId = "invalid") }.isFailure)
    }

    @Test fun backupOnlyIsRecoveredOnceAndUnownedNamesAreNeverOpened() {
        val opened = mutableListOf<String>()
        val result = AndroidInstallReceiptRecovery.load(listOf("$id.json.bak", "$id.json", "foreign.json", "$id.json.new")) {
            opened += it; receipt()
        }
        assertEquals(listOf("$id.json"), opened)
        assertEquals(listOf(receipt()), result.receipts)
        assertFalse(result.unavailable)
    }

    @Test fun corruptOrMismatchedReceiptFailsClosedWithoutDiscardingOtherEvidence() {
        val broken = AndroidInstallReceiptRecovery.load(listOf("$id.json.bak")) { throw java.io.IOException("broken") }
        assertTrue(broken.unavailable)
        assertTrue(broken.receipts.isEmpty())
        val mismatched = AndroidInstallReceiptRecovery.load(listOf("$id.json")) { receipt().copy(id = "other") }
        assertTrue(mismatched.unavailable)
    }

    @Test fun malformedCorrelationOrArtifactMetadataFailsClosedBeforeAnySessionIsRecovered() {
        val valid = receipt()
        for (malformed in listOf(valid.copy(nonce = "other"), valid.copy(sessionId = -1),
            valid.copy(version = "garbled"), valid.copy(version = "2.20.1"), valid.copy(build = 0),
            valid.copy(sha256 = "corrupt"), valid.copy(byteCount = 0), valid.copy(signers = emptySet()),
            valid.copy(signers = setOf("wrong-signer")), valid.copy(createdAt = -1),
            valid.copy(phase = AndroidInstallSessionPhase.HANDED_OFF),
            valid.copy(phase = AndroidInstallSessionPhase.AWAITING_CONFIRMATION, confirmation = ""))) {
            val result = AndroidInstallReceiptRecovery.load(listOf("$id.json")) { malformed }
            assertTrue(result.unavailable)
            assertTrue(result.receipts.isEmpty())
        }
        val initial = AndroidInstallReceiptRecovery.load(listOf("$id.json")) {
            valid.copy(sessionId = -1, phase = AndroidInstallSessionPhase.PREPARING)
        }
        assertFalse(initial.unavailable)
        assertEquals(1, initial.receipts.size)
    }

    @Test fun onlyTerminalReceiptsReleaseBothCapabilitiesAndCleanupFailureRemainsRetryable() {
        var status = 0; var confirmation = 0
        assertFalse(AndroidInstallReceiptRecovery.cleanup(receipt(), { status++ }, { confirmation++ }))
        assertEquals(0, status)
        val terminal = receipt().copy(phase = AndroidInstallSessionPhase.INSTALLED)
        assertFalse(AndroidInstallReceiptRecovery.cleanup(terminal, { status++; error("temporary") }, { confirmation++ }))
        assertEquals(1, status); assertEquals(1, confirmation)
        assertTrue(AndroidInstallReceiptRecovery.cleanup(terminal, { status++ }, { confirmation++ }))
        assertEquals(2, status); assertEquals(2, confirmation)
    }

    @Test fun missingCommittedSessionIsInstalledOnlyWhenTheInstalledApkMatchesEveryReceiptIdentity() {
        val handedOff = receipt().copy(phase = AndroidInstallSessionPhase.HANDED_OFF,
            confirmation = "immutable-confirmation")
        val installed = AndroidInstallReceiptRecovery.InstalledArtifact(
            version = handedOff.version, build = handedOff.build.toLong(), sha256 = handedOff.sha256,
            signers = handedOff.signers,
        )

        assertEquals(AndroidInstallReceiptRecovery.Decision.INSTALLED,
            AndroidInstallReceiptRecovery.decision(handedOff, sessionPresent = false, installed = installed))
        for (mismatch in listOf(
            installed.copy(version = "2.3.5"),
            installed.copy(build = 51),
            installed.copy(sha256 = "c".repeat(64)),
            installed.copy(signers = setOf("c".repeat(64))),
            installed.copy(signers = emptySet()),
        )) assertEquals(AndroidInstallReceiptRecovery.Decision.OUTCOME_UNKNOWN,
            AndroidInstallReceiptRecovery.decision(handedOff, sessionPresent = false, installed = mismatch))
        assertEquals(AndroidInstallReceiptRecovery.Decision.OUTCOME_UNKNOWN,
            AndroidInstallReceiptRecovery.decision(handedOff.copy(phase = AndroidInstallSessionPhase.STAGED), false, installed))
        assertEquals(AndroidInstallReceiptRecovery.Decision.OUTCOME_UNKNOWN,
            AndroidInstallReceiptRecovery.decision(handedOff.copy(phase = AndroidInstallSessionPhase.UNKNOWN), false, installed))
    }
}
