package com.kardinal.vpncontrol

internal typealias AndroidInstallSessionPhase = AppInstallSessionPhase

internal data class AndroidInstallSessionReceipt(
    val id: String,
    val nonce: String,
    val sessionId: Int,
    val version: String,
    val build: Int,
    val sha256: String,
    val byteCount: Long,
    val phase: AndroidInstallSessionPhase,
    val confirmation: String? = null,
    val signers: Set<String> = emptySet(),
    val createdAt: Long = System.currentTimeMillis(),
    val task: AndroidInstallTask? = null,
) {
    val terminal get() = phase in setOf(AndroidInstallSessionPhase.INSTALLED,
        AndroidInstallSessionPhase.FAILED, AndroidInstallSessionPhase.CANCELLED)
}

/** GUI status for the same journaled session recovered by explicit installation. */
internal fun androidInstallSessionStatus(value: AndroidInstallSessionReceipt) = AppInstallSessionStatus(value.id, value.phase,
    value.version, value.phase in setOf(AndroidInstallSessionPhase.STAGED, AndroidInstallSessionPhase.COMMITTING,
        AndroidInstallSessionPhase.AWAITING_CONFIRMATION, AndroidInstallSessionPhase.HANDED_OFF))

/** Persist before publishing transitions. A verified installed APK can recover a lost OS callback. */
internal class AndroidInstallSessionLifecycle(
    initial: AndroidInstallSessionReceipt,
    private val persist: (AndroidInstallSessionReceipt) -> Unit,
    private val published: (AndroidInstallSessionReceipt) -> Unit,
) {
    constructor(initial: AndroidInstallSessionReceipt, persist: (AndroidInstallSessionReceipt) -> Unit) :
        this(initial, persist, {})
    private var receipt = initial
    @Synchronized fun snapshot() = receipt
    @Synchronized fun canAbandon() = receipt.phase in setOf(AndroidInstallSessionPhase.PREPARING, AndroidInstallSessionPhase.STAGED)
    @Synchronized fun sessionCreated(sessionId: Int) {
        check(receipt.phase == AndroidInstallSessionPhase.PREPARING && receipt.sessionId == -1)
        require(sessionId >= 0)
        update(receipt.copy(sessionId = sessionId))
    }
    @Synchronized fun staged() {
        check(receipt.phase == AndroidInstallSessionPhase.PREPARING && receipt.sessionId >= 0)
        update(receipt.copy(phase = AndroidInstallSessionPhase.STAGED))
    }
    @Synchronized fun beforeCommit() {
        check(receipt.phase == AndroidInstallSessionPhase.STAGED)
        update(receipt.copy(phase = AndroidInstallSessionPhase.COMMITTING))
    }
    /** An explicit retry can redisplay our existing OS dialog even after process loss. */
    @Synchronized fun dispatchConfirmation(task: AndroidInstallTask?, resume: (AndroidInstallTask) -> Boolean,
                                            launch: () -> Unit) {
        check(receipt.phase in setOf(AndroidInstallSessionPhase.AWAITING_CONFIRMATION, AndroidInstallSessionPhase.HANDED_OFF))
        check(!receipt.confirmation.isNullOrBlank())
        val previous = receipt.task
        if (previous == null || !resume(previous)) {
            // Persist before crossing the process boundary. A crash between these calls
            // leaves either a recoverable task or an explicit retry with no live task.
            if (previous != task) update(receipt.copy(task = task))
            launch()
        }
        handedOff()
    }
    @Synchronized fun handedOff() {
        if (receipt.terminal || receipt.phase == AndroidInstallSessionPhase.HANDED_OFF) return
        check(receipt.phase == AndroidInstallSessionPhase.AWAITING_CONFIRMATION)
        update(receipt.copy(phase = AndroidInstallSessionPhase.HANDED_OFF))
    }
    @Synchronized fun callback(sessionId: Int, nonce: String, phase: AndroidInstallSessionPhase,
        confirmation: String? = null): Boolean {
        if (receipt.sessionId != sessionId || receipt.nonce != nonce || receipt.terminal ||
            canAbandon()) return false
        require(phase in setOf(AndroidInstallSessionPhase.AWAITING_CONFIRMATION,
            AndroidInstallSessionPhase.INSTALLED, AndroidInstallSessionPhase.FAILED, AndroidInstallSessionPhase.CANCELLED))
        // Repeated pending callbacks cannot demote an already launched confirmation.
        if (phase == AndroidInstallSessionPhase.AWAITING_CONFIRMATION &&
            receipt.phase == AndroidInstallSessionPhase.HANDED_OFF) return true
        update(receipt.copy(phase = phase, confirmation = confirmation ?: receipt.confirmation))
        return true
    }
    @Synchronized fun reconcile(sessionPresent: Boolean) {
        if (!sessionPresent && !receipt.terminal) update(receipt.copy(phase = AndroidInstallSessionPhase.UNKNOWN))
    }
    @Synchronized fun recover(sessionPresent: Boolean,
        installed: AndroidInstallReceiptRecovery.InstalledArtifact?): AndroidInstallReceiptRecovery.Decision {
        val decision = AndroidInstallReceiptRecovery.decision(receipt, sessionPresent, installed)
        when (decision) {
            AndroidInstallReceiptRecovery.Decision.INSTALLED -> update(receipt.copy(phase = AndroidInstallSessionPhase.INSTALLED))
            AndroidInstallReceiptRecovery.Decision.OUTCOME_UNKNOWN -> if (receipt.phase != AndroidInstallSessionPhase.UNKNOWN)
                update(receipt.copy(phase = AndroidInstallSessionPhase.UNKNOWN))
            else -> Unit
        }
        return decision
    }
    private fun update(next: AndroidInstallSessionReceipt) {
        persist(next)
        receipt = next
        published(next)
    }
}
