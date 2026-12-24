package com.kardinal.vpncontrol

import androidx.datastore.core.DataStoreFactory
import com.kardinal.vpncontrol.control.*
import com.kardinal.vpncontrol.data.AndroidConfigurationStore
import com.kardinal.vpncontrol.data.AndroidPreferencesSerializer
import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.data.AppRepository
import com.kardinal.vpncontrol.data.BenchmarkOrchestrator
import com.kardinal.vpncontrol.data.ProfileStorage
import com.kardinal.vpncontrol.shared.storageapi.RefreshScheduler
import com.kardinal.vpncontrol.shared.storageapi.RepositoryStateStore
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.launchIn
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.test.runCurrent
import java.io.IOException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.test.runTest
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class AndroidUnavailableSettingsTest {
    @get:Rule val temp = TemporaryFolder()

    private fun request(operation: ControlOperationId) = ControlRequest("probe", ControlCommand(operation))
    private val mutation = ControlRequest("save", ControlCommand(ControlOperationId.SETTINGS_SET,
        mapOf("key" to ControlValue.Text("mode"), "value" to ControlValue.Text("proxy-only"))),
        controllerId = "owner", ifRevision = 0)

    private fun assertUnavailable(result: ControlResult) {
        assertEquals(ControlCode.PERSISTENCE_FAILED, result.code)
        assertTrue(result.final)
        assertTrue(result.data.isEmpty())
        assertNull(result.operationId)
        assertTrue(result.warnings.containsAll(listOf("SAVED_SETTINGS_UNREADABLE",
            "CONFIGURATION_REVISION_UNAVAILABLE", "PENDING_RESTART_STATE_UNAVAILABLE")))
        assertFalse(ControlProtocolCodec.encodeResult(result).contains("private"))
    }

    @Test fun corruptPreferencesArePreservedAcrossProviderFailureAndCanBeReadAfterRepair() = runTest {
        val file = temp.newFile("configuration.preferences_pb")
        val truncated = byteArrayOf(0x0a, 6, 0x0a, 3, 65)
        file.writeBytes(truncated)
        val store = DataStoreFactory.create(serializer = AndroidPreferencesSerializer(temp.root.toPath()),
            scope = backgroundScope) { file }
        val configuration = AndroidConfigurationStore(store, { PersistedState() }, "owner")
        val reader = AndroidControlReader("owner", { error("uncommitted projection") },
            committedSnapshot = configuration::snapshot, pendingRestart = { false })
        val show = request(ControlOperationId.SETTINGS_SHOW)
        val wire = ControlDocumentCodec.encodeRequest(show).toByteArray()
        val response = reader.executeDocument(wire, "transfer")
        assertArrayEquals(truncated, file.readBytes())
        assertUnavailable(ControlDocumentCodec.decodeResult(response.decodeToString()))
        file.writeBytes(byteArrayOf())
        assertEquals(ControlCode.OK, reader.read(show).code)
    }

    @Test fun safeInspectionRemainsUsableAndReportsUnavailabilityWithoutInventingData() = runTest {
        val reader = AndroidControlReader("owner", { error("uncommitted projection") },
            committedSnapshot = { throw IOException("private file") })
        for (operation in listOf(ControlOperationId.CAPABILITIES, ControlOperationId.SETTINGS_LANGUAGES)) {
            val result = reader.read(request(operation))
            assertEquals(ControlCode.OK, result.code)
            assertTrue(result.warnings.contains("SAVED_SETTINGS_UNREADABLE"))
            assertTrue(result.data.isNotEmpty())
        }
        assertUnavailable(reader.read(request(ControlOperationId.STATUS)))
        assertUnavailable(reader.read(request(ControlOperationId.LOGS)))
    }

    @Test fun mutationRefusesAnUnreadableSnapshotBeforeAdmissionWithoutAnImplicitSecondRead() = runTest {
        var attempts = 0
        val control = AndroidSettingsControl("owner", backgroundScope, {
            attempts++
            throw IOException("private details")
        }, { _, _, _ -> error("write") }, { error("scheduled") }, { false })
        assertUnavailable(control.execute(mutation))
        assertEquals(1, attempts)
        assertNull(control.operationIdForRequest(mutation.requestId))
    }

    @Test fun cancellationIsNotAStorageFailure() = runTest {
        val control = AndroidSettingsControl("owner", backgroundScope, { throw CancellationException() },
            { _, _, _ -> error("write") }, {}, { false })
        try { control.execute(mutation); fail("Cancellation swallowed") }
        catch (_: CancellationException) { }
    }

    @Test fun coldSchedulingDoesNotCrashOrCancelExistingWorkOnUnreadablePreferences() = runTest {
        val context = object : android.content.ContextWrapper(null) {
            override fun getApplicationContext(): android.content.Context = this
            override fun getFilesDir() = temp.root
            override fun getCacheDir() = temp.root
        }
        val delegate = ProfileStorage(context)
        val saved = PersistedState(appLanguage = AppLanguage.GERMAN)
        var broken = true
        val store = object : RepositoryStateStore by delegate {
            override val state = flow { emit(snapshot()) }
            override suspend fun snapshot(): PersistedState {
                if (broken) throw IOException("unreadable preferences")
                return saved
            }
        }
        val schedules = mutableListOf<PersistedState>()
        val scheduler = object : RefreshScheduler {
            override suspend fun sync(state: PersistedState) { schedules.add(state) }
            override suspend fun scheduleNext(state: PersistedState) = error("Unexpected schedule")
            override fun cancel() = error("Unexpected cancellation")
        }
        val repository = AppRepository(store, BenchmarkOrchestrator(context, delegate), scheduler)
        repository.syncSubscriptionRefreshScheduling()
        assertTrue(schedules.isEmpty())
        broken = false
        repository.syncSubscriptionRefreshScheduling()
        assertEquals(listOf(saved), schedules)
    }

    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
    @Test fun unavailableProjectionWaitsForExplicitRetryAndNeverPublishesDefaults() = runTest {
        val observer = AndroidSettingsObservation()
        val results = mutableListOf<String>()
        var attempts = 0
        observer.retry()
        observer.observe(flow {
            if (++attempts < 3) throw IOException()
            emit("restored")
        }).onEach { results.add(it); observer.projected() }.launchIn(backgroundScope)
        runCurrent()
        assertEquals(AndroidSettingsAvailability.UNREADABLE, observer.availability.value)
        observer.retry()
        observer.retry()
        runCurrent()
        assertEquals(2, attempts)
        assertEquals(AndroidSettingsAvailability.UNREADABLE, observer.availability.value)
        assertTrue(results.isEmpty())
        observer.retry()
        runCurrent()
        assertEquals(listOf("restored"), results)
        assertEquals(AndroidSettingsAvailability.READY, observer.availability.value)
    }
}
