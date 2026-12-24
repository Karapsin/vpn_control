package com.kardinal.vpncontrol

import com.kardinal.vpncontrol.model.ControlCode
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.launch
import org.junit.Assert.*
import org.junit.Test

class AndroidTextPickerTest {
    @Test fun restoredResultsNeedAnOpeningAndNeverDefaultToALocation() = runTest {
        val statuses = mutableListOf<String>()
        val picker = AndroidTextPicker({ launch { it() } }, statuses::add, StandardTestDispatcher(testScheduler))
        picker.scanned("private incoming data")
        picker.read { error("Do not open an orphaned result") }
        assertEquals(listOf(ControlCode.CONFLICT.wireName, ControlCode.CONFLICT.wireName), statuses)
        val received = mutableListOf<String>()
        picker.begin({ received += "subscription:$it" }, { error("Unexpected cancel") }, "FAILED")
        picker.scanned(" https://sample.example.test/sub ")
        assertEquals(listOf("subscription:https://sample.example.test/sub"), received)
        assertEquals(2, statuses.size)
    }

    @Test fun changedOrCancelledPickerCannotConsumeAnOlderDocument() = runTest {
        val statuses = mutableListOf<String>()
        var cancelled = 0
        val picker = AndroidTextPicker({ launch { it() } }, statuses::add, StandardTestDispatcher(testScheduler))
        picker.begin({ error("Cancelled") }, { cancelled++ }, "FAILED")
        picker.read { error("Cancelled read") }
        picker.cancel()
        val values = mutableListOf<String>()
        picker.begin(values::add, { error("Unexpected cancel") }, "FAILED")
        picker.read { "one 🌐".byteInputStream() }
        picker.read { error("Duplicate picker delivery") }
        testScheduler.advanceUntilIdle()
        assertEquals(1, cancelled)
        assertEquals(listOf("one 🌐"), values)
        assertTrue(statuses.isEmpty())
    }

    @Test fun malformedInputAndPrivateProviderErrorsAreRedacted() = runTest {
        val statuses = mutableListOf<String>()
        val picker = AndroidTextPicker({ launch { it() } }, statuses::add, StandardTestDispatcher(testScheduler))
        for (open in listOf<() -> java.io.InputStream?>(
            { byteArrayOf(0xc3.toByte(), 0x28).inputStream() },
            { throw java.io.IOException("PRIVATE_URI_OR_KEY") },
            { throw OutOfMemoryError("PRIVATE_URI_OR_KEY") },
            { null },
        )) {
            picker.begin({ error("Invalid input cannot reach owner") }, { error("Unexpected cancel") }, "FAILED")
            picker.read(open)
            testScheduler.advanceUntilIdle()
        }
        assertEquals(List(4) { "FAILED" }, statuses)
    }
}
