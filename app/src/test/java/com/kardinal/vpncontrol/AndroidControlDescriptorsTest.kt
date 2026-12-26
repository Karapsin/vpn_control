package com.kardinal.vpncontrol

import java.io.FileNotFoundException
import java.nio.file.Files
import java.security.MessageDigest
import java.util.UUID
import org.junit.Assert.*
import org.junit.Test

class AndroidControlDescriptorsTest {
    @Test fun simultaneousUploadsKeepTheBytesForEachCommand() {
        val workers = AndroidControlDescriptors(start = { Any() }, stop = {})
        val uploads = List(3) { workers.open { it } }
        try {
            verifyUploads(uploads.map { it.worker })
        } finally {
            uploads.forEach { it.release() }
        }
    }

    // Android 10 stages a write in a buffer keyed by the callback thread
    // before delivering the callback. The last two writes overlap here.
    private fun verifyUploads(workers: List<Any>) {
        val directory = Files.createTempDirectory("control-uploads")
        try {
            AndroidControlDocuments("owner", { AndroidControlTransferSpool.create(directory) }).use { documents ->
                val bodies = listOf("status", "stats", "logs").map { it.padEnd(8).toByteArray() }
                val ids = bodies.map { documents.begin(2000, UUID.randomUUID().toString()).id }
                val staged = mutableMapOf<Any, ByteArray>()
                fun stage(i: Int) {
                    bodies[i].copyInto(staged.getOrPut(workers[i]) { ByteArray(8) })
                }
                fun deliver(i: Int) {
                    documents.append(2000, ids[i], 0L, staged.getValue(workers[i]).copyOf())
                }
                stage(0)
                deliver(0)
                stage(2)
                stage(1)
                deliver(2)
                deliver(1)
                bodies.forEachIndexed { i, bytes ->
                    val hash = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
                    assertEquals(hash, documents.seal(2000, ids[i], bytes.size.toLong(), hash).sha256)
                }
            }
        } finally {
            directory.toFile().deleteRecursively()
        }
    }

    @Test fun duplicateAndLateReleaseCannotFreeAnotherSlot() {
        var sequence = 0
        val stopped = mutableListOf<Int>()
        val pool = AndroidControlDescriptors(start = { ++sequence }, stop = { stopped.add(it) })
        val full = List(8) { pool.open { it } }
        assertTrue(full[0].release())
        val replacement = pool.open { it }
        assertFalse(full[0].release())
        assertFalse(full[0].active)
        assertTrue(replacement.active)
        val busy = assertThrows(FileNotFoundException::class.java) { pool.open { it } }
        assertEquals("BUSY", busy.message)
        assertEquals(9, sequence)
        full.drop(1).forEach { assertTrue(it.release()) }
        assertTrue(replacement.release())
        assertEquals((1..9).toList(), stopped)
    }

    @Test fun startupAndRegistrationFailuresReturnTheirSlots() {
        var attempts = 0
        var stops = 0
        val pool = AndroidControlDescriptors(
            start = {
                check(++attempts > 1)
                Any()
            },
            stop = { stops++ },
        )
        assertThrows(IllegalStateException::class.java) { pool.open { it } }
        assertThrows(IllegalStateException::class.java) { pool.open<Unit> { error("registration") } }
        assertThrows(IllegalStateException::class.java) {
            pool.open<Unit> {
                it.release()
                error("release during failed registration")
            }
        }
        assertEquals(2, stops)
        List(8) { pool.open { it } }.forEach { it.release() }
        assertEquals(10, stops)
    }
}
