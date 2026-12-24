package com.kardinal.vpncontrol

import com.kardinal.vpncontrol.control.ControlCommitted
import com.kardinal.vpncontrol.model.*
import kotlinx.coroutines.test.runTest
import org.junit.Assert.*
import org.junit.Test

class AndroidGuardedDraftRepliesTest {
    @Test fun timedOutDnsSaveAllowsOnlyTheSameRequest() = runTest { exerciseDns(timeout) }
    @Test fun timedOutSettingsSaveAllowsOnlyTheSameRequest() = runTest { exerciseSettings(timeout) }
    @Test fun foreignDnsReplyCannotConfirmSuccessOrAuthorizeChangedInput() = runTest { exerciseDns(foreign) }
    @Test fun foreignSettingsReplyCannotConfirmSuccessOrAuthorizeChangedInput() = runTest { exerciseSettings(foreign) }
    @Test fun mismatchedDnsRequestCannotConfirmSuccessOrAuthorizeChangedInput() = runTest { exerciseDns(mismatch) }
    @Test fun mismatchedSettingsRequestCannotConfirmSuccessOrAuthorizeChangedInput() = runTest { exerciseSettings(mismatch) }

    @Test fun replacementOwnerCannotSettleATimedOutRequestWithItsStaleOpeningRejection() = runTest {
        var requests = 0
        val control = AndroidSettingsDraftControl({ ControlCommitted("owner", 3L, PersistedState()) }) { request ->
            if (++requests == 1) timeout(request) else ControlResult("replacement", request.requestId, ControlCode.CONFLICT, 0)
        }
        control.open(control.beginOpen())
        val original = mapOf("language" to ControlValue.Text("en"))
        assertEquals(ControlCode.TIMEOUT, control.save(control.prepareSave(original)).code)
        assertEquals(ControlCode.OUTCOME_UNKNOWN, control.save(control.prepareSave(original)).code)
        assertTrue(runCatching { control.prepareSave(mapOf("language" to ControlValue.Text("system"))) }.isFailure)
        assertEquals(2, requests)
    }

    private val timeout: (ControlRequest) -> ControlResult = {
        ControlResult("owner", it.requestId, ControlCode.TIMEOUT, 3, final = false)
    }
    private val foreign: (ControlRequest) -> ControlResult = {
        ControlResult("replacement", it.requestId, ControlCode.OK, 4)
    }
    private val mismatch: (ControlRequest) -> ControlResult = {
        ControlResult("owner", "foreign", ControlCode.OK, 4)
    }

    private class Replies(val first: (ControlRequest) -> ControlResult) {
        val requests = mutableListOf<ControlRequest>()
        suspend fun read() = ControlCommitted("owner", 3L, PersistedState())
        suspend fun execute(request: ControlRequest): ControlResult {
            requests += request
            return if (requests.size == 1) first(request) else ControlResult("owner", request.requestId, ControlCode.OK, 4L)
        }
        fun verify() {
            assertEquals(2, requests.size)
            assertEquals(requests.first(), requests.last())
            assertEquals(3L, requests.last().ifRevision)
        }
    }

    private suspend fun exerciseDns(first: (ControlRequest) -> ControlResult) {
        val replies = Replies(first)
        val control = AndroidDnsDraftControl(replies::read, replies::execute)
        control.open(control.beginOpen())
        val original = DnsSettings(DnsMode.CUSTOM_DOH, "https://example.test/dns-query")
        val result = control.save(control.prepareSave(original))
        assertFalse(result.ok)
        control.changed()
        assertTrue(runCatching { control.prepareSave(DnsSettings()) }.isFailure)
        control.changed()
        val retry = control.prepareSave(original)
        assertTrue(control.save(retry).ok)
        assertTrue(control.complete(retry))
        replies.verify()
    }

    private suspend fun exerciseSettings(first: (ControlRequest) -> ControlResult) {
        val replies = Replies(first)
        val control = AndroidSettingsDraftControl(replies::read, replies::execute)
        control.open(control.beginOpen())
        val original = mapOf("language" to ControlValue.Text("en"))
        val result = control.save(control.prepareSave(original))
        assertFalse(result.ok)
        control.changed()
        assertTrue(runCatching { control.prepareSave(mapOf("language" to ControlValue.Text("system"))) }.isFailure)
        control.changed()
        val retry = control.prepareSave(original)
        assertTrue(control.save(retry).ok)
        assertTrue(control.complete(retry))
        replies.verify()
    }
}
