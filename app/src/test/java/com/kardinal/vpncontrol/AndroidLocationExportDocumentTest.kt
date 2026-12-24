package com.kardinal.vpncontrol

import com.kardinal.vpncontrol.control.ControlCommitted
import com.kardinal.vpncontrol.control.ControlDocumentCodec
import com.kardinal.vpncontrol.data.LocationConfigs
import com.kardinal.vpncontrol.model.*
import kotlinx.coroutines.test.runTest
import org.junit.Assert.*
import org.junit.Test

class AndroidLocationExportDocumentTest {
    @Test fun pickerCanCaptureTheSamePrivateLocationDocumentAsThePublicControlReader() = runTest {
        val raw = LocationConfigs.normalizeStoredReference("socks://127.0.0.1:1080#PrivateTestLocation")
        val state = PersistedState(profileSourceMode = ProfileSourceMode.CURRENT_LOCATIONS,
            currentLocations = listOf(raw), savedLocations = listOf(raw))
        val reader = AndroidControlReader("owner", { state }, clockMillis = { 1700000000000L },
            committedSnapshot = { ControlCommitted("owner", 4L, state) })
        val request = ControlRequest("export", ControlCommand(ControlOperationId.LOCATIONS_EXPORT), controllerId = "owner")
        val expected = reader.read(request)
        assertEquals(ControlCode.OK, expected.code)
        val response = reader.documentResponse(ControlDocumentCodec.encodeRequest(request).byteInputStream(), "export")
        assertEquals(ControlCode.OK, response.result.code)
        assertEquals(4L, response.result.configurationRevision)
        val writer = StringBuilder()
        assertTrue("The picker needs the captured raw location export", response.writeExportContentTo(writer))
        assertEquals((expected.data.getValue("content") as ControlValue.Text).value, writer.toString())
        assertTrue(writer.contains("PrivateTestLocation"))
        assertFalse(response.toString().contains("PrivateTestLocation"))
    }
}
