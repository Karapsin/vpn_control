package com.kardinal.vpncontrol

import com.kardinal.vpncontrol.control.ControlRuntimeConfiguration
import com.kardinal.vpncontrol.model.*
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.StandardCopyOption.REPLACE_EXISTING
import java.nio.file.StandardOpenOption.READ
import java.security.DigestInputStream
import java.security.DigestOutputStream
import java.security.MessageDigest
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Keep the actual activated configuration across Android process replacement.
 * The shared staging file and the user's current settings can both point at B
 * while the service still owns A. Neither is evidence of which inputs ran.
 *
 * Two app-private, non-backed-up slots are selected by the existing DataStore
 * start sequence. Publish the next slot before replacing the service. Only the
 * durable updateVpnRunning(true) transaction can make that slot eligible.
 */
internal class AndroidRuntimeRecovery(private val directory: File) {
    class Record(val runtimeJson: String, val configuration: ControlRuntimeConfiguration) {
        override fun toString() = "Record(<redacted>)"
    }

    private fun slot(sequence: Long) = File(directory, "vpn-runtime-${sequence and 1L}.bin")

    private var requestedSequence = 0L

    /** The launcher and MY_PACKAGE_REPLACED may arrive before the first service callback. */
    @Synchronized
    internal fun requestOnce(sequence: Long, start: (Long) -> Unit) {
        if (sequence <= requestedSequence) return
        start(sequence)
        requestedSequence = sequence
    }

    /** A sticky or package-replacement start is an owner mutation too. */
    suspend fun recover(
        jobs: AndroidCommandJobs,
        idle: () -> Boolean,
        snapshot: suspend () -> PersistedState,
        start: suspend (Record) -> Unit,
    ): Boolean {
        val lease = jobs.tryAcquireMutation() ?: return false
        try {
            if (!idle()) return false
            val record = restore(snapshot()) ?: return false
            if (!idle()) return false
            start(record)
            return true
        } finally {
            jobs.releaseMutation(lease)
        }
    }

    private fun discardIncompleteWrites() {
        directory.listFiles()?.filter {
            it.name.startsWith("vpn-runtime-") && it.name.endsWith(".pending")
        }?.forEach { Files.deleteIfExists(it.toPath()) }
    }

    fun stage(currentSequence: Long, json: String, configuration: ControlRuntimeConfiguration?) {
        require(currentSequence in 0 until Long.MAX_VALUE)
        val next = currentSequence + 1L
        val file = slot(next)
        check(directory.isDirectory && !Files.isSymbolicLink(directory.toPath()))
        discardIncompleteWrites()
        if (configuration == null) {
            // Unidentified legacy starts must never inherit an old descriptor.
            Files.deleteIfExists(file.toPath())
            return
        }
        val temporary = File.createTempFile("vpn-runtime-", ".pending", directory)
        try {
            check(temporary.setReadable(false, false) && temporary.setWritable(false, false))
            check(temporary.setReadable(true, true) && temporary.setWritable(true, true))
            temporary.outputStream().use { raw ->
                val digest = MessageDigest.getInstance("SHA-256")
                raw.write(ByteArray(32))
                val out = DataOutputStream(DigestOutputStream(raw, digest).buffered())
                out.writeInt(1)
                out.writeLong(next)
                out.text(json)
                out.writeConfiguration(configuration)
                out.flush()
                raw.channel.position(0)
                raw.write(digest.digest())
                raw.fd.sync()
            }
            Files.move(temporary.toPath(), file.toPath(), ATOMIC_MOVE, REPLACE_EXISTING)
            FileChannel.open(directory.toPath(), READ).use { it.force(true) }
        } finally {
            temporary.delete()
        }
    }

    fun restore(state: PersistedState): Record? {
        if (!state.isVpnRunning || state.runtimeStartSequence <= 0L) return null
        val file = slot(state.runtimeStartSequence)
        if (!file.isFile || Files.isSymbolicLink(file.toPath())) return null
        return file.inputStream().use { raw ->
            val expected = ByteArray(32)
            DataInputStream(raw).readFully(expected)
            val digest = MessageDigest.getInstance("SHA-256")
            val input = DataInputStream(DigestInputStream(raw, digest).buffered())
            check(input.readInt() == 1 && input.readLong() == state.runtimeStartSequence)
            val json = input.text()
            val configuration = input.readConfiguration(state)
            check(input.read() == -1 && MessageDigest.isEqual(expected, digest.digest()))
            check(json.isNotBlank() && configuration.locationReference.isNotBlank())
            Record(json, configuration)
        }
    }

    /** Called only after OFF is durable, while no successor can stage a start. */
    fun clear() {
        discardIncompleteWrites()
        Files.deleteIfExists(slot(0).toPath())
        Files.deleteIfExists(slot(1).toPath())
    }

    // Length-prefixed UTF-16 units preserve arbitrary profile/config strings
    // without writeUTF's 64 KiB limit or a second document-sized output array.
    private fun DataOutputStream.text(value: String) {
        writeInt(value.length)
        writeChars(value)
    }

    private fun DataInputStream.count(minimumBytes: Int): Int =
        readInt().also { check(it in 0..(available() / minimumBytes)) }

    private fun DataInputStream.text(): String =
        CharArray(count(2)) { readChar() }.concatToString()

    private fun DataOutputStream.strings(values: List<String>) {
        writeInt(values.size)
        values.forEach { text(it) }
    }

    private fun DataInputStream.strings(current: List<String> = emptyList()): List<String> {
        val size = count(4)
        // The common cold-start path shares the compact DataStore domain
        // projection after comparing every entry, even on a 48 MiB heap.
        var changed: ArrayList<String>? = if (size == current.size) null else ArrayList()
        repeat(size) { index ->
            val value = text()
            if (changed == null && current[index] != value) changed = ArrayList(current.subList(0, index))
            changed?.add(value)
        }
        return changed ?: current
    }

    private fun DataOutputStream.writeConfiguration(value: ControlRuntimeConfiguration) {
        text(value.locationReference)
        text(value.sourceReference)
        text(value.mode.name)
        with(value.dns) {
            text(mode.name)
            text(endpoint)
            text(legacyRawAddress)
        }
        with(value.ssh) {
            writeBoolean(enabled)
            text(host)
            writeInt(port)
            text(user)
            strings(hostKeys)
            writeInt(relayPort)
            writeLong(credentialVersion)
        }
        with(value.routing) {
            writeBoolean(ignoreRules)
            writeBoolean(blockQuicUdp443)
            strings(proxyPackages)
            strings(bypassPackages)
            strings(directDomainSuffixes)
            writeInt(ruleSets.size)
            ruleSets.forEach {
                text(it.id)
                text(it.name)
                text(it.sourceType.name)
                text(it.format.name)
                text(it.action.name)
                text(it.source)
                writeInt(it.updateIntervalHours)
            }
        }
    }

    private fun DataInputStream.readConfiguration(state: PersistedState): ControlRuntimeConfiguration {
        val location = text()
        val source = text()
        val mode = AppMode.valueOf(text())
        val dns = DnsSettings(DnsMode.valueOf(text()), text(), text())
        val ssh = HomeSshRouteSettings(readBoolean(), text(), readInt(), text(), strings(), readInt(), readLong())
        val routing = RoutingRules(readBoolean(), readBoolean(), strings(), strings(),
            strings(state.routingRules.directDomainSuffixes), List(count(28)) {
                RoutingRuleSet(text(), text(), RoutingRuleSetSourceType.valueOf(text()),
                    RoutingRuleSetFormat.valueOf(text()), RoutingRuleSetAction.valueOf(text()), text(), readInt())
            })
        return ControlRuntimeConfiguration(location, source, mode, routing, dns, ssh)
    }
}

/** Recovery is an explicit launch or replacement action. A provider read never starts a service. */
internal suspend fun requestReplacementRecovery(
    observed: () -> AndroidRuntimeKnowledge,
    snapshot: suspend () -> PersistedState,
    recovery: AndroidRuntimeRecovery,
    start: (Long) -> Unit,
    eligible: (AppMode) -> Boolean = { true },
) {
    if (observed() != AndroidRuntimeKnowledge.STOPPED) return
    val (sequence, activeMode) = withContext(Dispatchers.IO) {
        val state = snapshot()
        val record = recovery.restore(state) ?: return@withContext null
        state.runtimeStartSequence to record.configuration.mode
    } ?: return
    if (observed() != AndroidRuntimeKnowledge.STOPPED || !eligible(activeMode)) return
    // A delayed request must not displace an OFF that completed while its
    // activation record was being read. Service admission checks once more
    // under the same owner mutation lease as a manual start.
    val current = snapshot()
    if (current.isVpnRunning && current.runtimeStartSequence == sequence &&
        observed() == AndroidRuntimeKnowledge.STOPPED && eligible(activeMode)) {
        recovery.requestOnce(sequence, start)
    }
}
