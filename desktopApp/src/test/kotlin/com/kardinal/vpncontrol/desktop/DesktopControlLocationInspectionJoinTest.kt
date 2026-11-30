package com.kardinal.vpncontrol.desktop

import com.kardinal.vpncontrol.control.ControlProtocolCodec
import com.kardinal.vpncontrol.model.*
import java.nio.file.Files
import java.util.UUID
import kotlinx.coroutines.runBlocking
import kotlin.test.*

/** Exercises the actual Kotlin inspection producer through the actual owner session.
 * No runtime is started. The identity is observation-only and remains owner-local. */
class DesktopControlLocationInspectionJoinTest {
    @Test
    fun disconnectedSelectedLocationJoinsListWithinOneOwnerAndRevisionWithoutMutation() = runBlocking {
        val directory = Files.createTempDirectory("location-inspection-join")
        val raw = listOf("socks://user:PRIVATE@127.0.0.1:41081#Same", "socks://127.0.0.2:41081#Same")
        val records = raw.toDesktopLocationRecords(1)
        val service = DesktopAppServiceFactory.createForTesting(DesktopStateStore(directory), DesktopWorkspace(
            PersistedState(profileSourceMode = ProfileSourceMode.CURRENT_LOCATIONS, appMode = AppMode.PROXY_ONLY,
                currentLocations = raw, savedLocations = raw, selectedProfileName = records[1].name,
                selectedProfileRawLink = raw[1]), records))
        val owner = DesktopControllerOwner(service)
        suspend fun read(operation: ControlOperationId): ControlResult = ControlProtocolCodec.decodeResult(
            owner.session.execute(DesktopCliCommand.ControlSubmit(ControlRequest(UUID.randomUUID().toString(),
                ControlCommand(operation), controllerId = owner.controllerId))).message)
        try {
            val beforeState = service.state
            val beforeRevision = service.configurationRevision
            val beforeFiles = Files.walk(directory).use { paths -> paths.map { directory.relativize(it).toString() }.toList().sorted() }
            val status = read(ControlOperationId.STATUS)
            val listed = read(ControlOperationId.LOCATIONS_LIST)
            assertEquals(ControlCode.OK, status.code)
            assertEquals(ControlCode.OK, listed.code)
            assertEquals(status.controllerId, listed.controllerId)
            assertEquals(status.configurationRevision, listed.configurationRevision)
            assertEquals(ControlValue.BooleanValue(false), status.data["runtimeRunning"])
            assertEquals(ControlValue.Null, status.data["activeLocationId"])
            assertEquals(ControlValue.Null, status.data["activeMode"])
            assertEquals(ControlValue.Text("proxy-only"), status.data["configuredMode"])
            val rows = (listed.data.getValue("locations") as ControlValue.ArrayValue).values.map {
                (it as ControlValue.ObjectValue).values
            }
            assertEquals(listOf(ControlValue.IntegerValue(1), ControlValue.IntegerValue(2)), rows.map { it["index"] })
            assertEquals(listOf(ControlValue.Text("Same"), ControlValue.Text("Same")), rows.map { it["name"] })
            val ids = rows.map { assertIs<ControlValue.Text>(it["id"]).value }
            assertTrue(ids.all { it.matches(Regex("[0-9a-f]{64}")) })
            assertEquals(2, ids.distinct().size)
            val selected = rows.single { it["id"] == status.data["selectedLocationId"] }
            assertEquals(ControlValue.IntegerValue(2), selected["index"])
            assertEquals(ControlValue.Text("Same"), selected["name"])
            assertEquals(beforeState, service.state)
            assertEquals(beforeRevision, service.configurationRevision)
            assertEquals(beforeFiles, Files.walk(directory).use { paths -> paths.map { directory.relativize(it).toString() }.toList().sorted() })
            assertTrue(owner.session.operationSnapshot().isEmpty())
            val encoded = ControlProtocolCodec.encodeResult(listed)
            assertFalse(encoded.contains("PRIVATE"))
            assertFalse(encoded.contains("127.0.0"))
            assertFalse(encoded.contains("socks://"))
            val repeated = read(ControlOperationId.LOCATIONS_LIST)
            assertEquals(listed.data, repeated.data)
            assertEquals(listed.configurationRevision, repeated.configurationRevision)
        } finally { owner.close(); directory.toFile().deleteRecursively() }
    }

    @Test
    fun publicListIdentityChangesWithOwnerButVisibleIndexAndNameDoNot() = runBlocking {
        val directories = List(2) { Files.createTempDirectory("owner-local-list-identity") }
        val raw = listOf("socks://127.0.0.1:41081#Owned%20Reboot")
        val records = raw.toDesktopLocationRecords(1)
        val owners = directories.map { directory -> DesktopControllerOwner(DesktopAppServiceFactory.createForTesting(
            DesktopStateStore(directory), DesktopWorkspace(PersistedState(profileSourceMode = ProfileSourceMode.CURRENT_LOCATIONS,
                currentLocations = raw, savedLocations = raw), records))) }
        try {
            val rows = owners.map { owner ->
                val response = ControlProtocolCodec.decodeResult(owner.session.execute(DesktopCliCommand.ControlSubmit(
                    ControlRequest(UUID.randomUUID().toString(), ControlCommand(ControlOperationId.LOCATIONS_LIST),
                        controllerId = owner.controllerId))).message)
                assertEquals(ControlCode.OK, response.code)
                assertEquals(owner.controllerId, response.controllerId)
                ((response.data.getValue("locations") as ControlValue.ArrayValue).values.single() as ControlValue.ObjectValue).values
            }
            assertEquals(rows[0] - "id", rows[1] - "id")
            assertNotNull(rows[0]["id"])
            assertNotEquals(rows[0]["id"], rows[1]["id"])
            assertTrue(owners.all { it.session.operationSnapshot().isEmpty() })
        } finally { owners.forEach { it.close() }; directories.forEach { it.toFile().deleteRecursively() } }
    }
}
