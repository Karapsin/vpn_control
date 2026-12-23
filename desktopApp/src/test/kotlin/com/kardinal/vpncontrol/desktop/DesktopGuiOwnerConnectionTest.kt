package com.kardinal.vpncontrol.desktop

import com.kardinal.vpncontrol.control.ControlDocumentCodec
import com.kardinal.vpncontrol.control.ControlProtocolCodec
import com.kardinal.vpncontrol.control.ControlProtocolException
import com.kardinal.vpncontrol.model.*
import java.nio.file.Files
import java.util.UUID
import kotlinx.coroutines.*
import kotlinx.coroutines.test.*
import kotlin.test.*

@OptIn(ExperimentalCoroutinesApi::class)
class DesktopGuiOwnerConnectionTest {
    @Test fun longGuiDownloadKeepsItsTerminalReplyAndLeaseWithoutRedispatch() = runTest {
        val directory = Files.createTempDirectory("gui-owner-slow-download")
        val owner = DesktopControllerOwner(DesktopAppServiceFactory.createForTesting(DesktopStateStore(directory),
            DesktopWorkspace(PersistedState(), emptyList())), scope = backgroundScope)
        val operationId = UUID.randomUUID().toString()
        val submissions = mutableListOf<ControlRequest>()
        var heartbeats = 0
        try {
            val client = DesktopGuiOwnerConnection.connect(backgroundScope, UUID.randomUUID().toString(),
                request = { command ->
                    when (command) {
                        is DesktopCliCommand.ControlSubmit -> {
                            submissions += command.request
                            delay(24_000)
                            val result = ControlResult(owner.controllerId, command.request.requestId, ControlCode.OK, 0,
                                operationId = operationId)
                            DesktopCliResponse.success(ControlDocumentCodec.encodeResult(result))
                        }
                        else -> {
                            if (command is DesktopCliCommand.ControlFrontendLease &&
                                command.action == DesktopFrontendLeaseAction.HEARTBEAT) heartbeats++
                            owner.execute(command)
                        }
                    }
                }, startOwner = { error("existing owner must be reused") }).getOrThrow()
            try {
                val frontend = DesktopFrontendClient(client.session, client.session.presentations, client.failure)
                val result = frontend.read(ControlOperationId.UPDATES_DOWNLOAD)
                assertEquals(ControlCode.OK, result.code)
                assertTrue(result.final)
                assertEquals(operationId, result.operationId)
                val sent = submissions.single()
                assertEquals(ControlOperationId.UPDATES_DOWNLOAD, sent.command.operation)
                assertFalse(sent.asynchronous)
                assertEquals(owner.controllerId, sent.controllerId)
                assertEquals(sent.requestId, result.requestId)
                assertTrue(heartbeats >= 4)
                assertNull(client.failure.value)
            } finally { client.closeAndDetach() }
        } finally { owner.close(); directory.toFile().deleteRecursively() }
    }

    @Test fun lostDownloadReplyStaysUnknownAndOwnerDiscoveryStaysBounded() = runTest {
        val missing = DesktopGuiOwnerConnection.connect(backgroundScope, UUID.randomUUID().toString(),
            request = { awaitCancellation() }, startOwner = { error("a timeout cannot start a second owner") })
        assertEquals(ControlCode.TIMEOUT, assertIs<ControlProtocolException>(missing.exceptionOrNull()).code)
        assertEquals(10_500L, testScheduler.currentTime)

        val directory = Files.createTempDirectory("gui-owner-lost-reply")
        val owner = DesktopControllerOwner(DesktopAppServiceFactory.createForTesting(DesktopStateStore(directory),
            DesktopWorkspace(PersistedState(), emptyList())), scope = backgroundScope)
        var submissions = 0
        try {
            val client = DesktopGuiOwnerConnection.connect(backgroundScope, UUID.randomUUID().toString(),
                request = { command ->
                    if (command is DesktopCliCommand.ControlSubmit) {
                        submissions++
                        throw java.io.IOException("reply lost")
                    }
                    owner.execute(command)
                }, startOwner = { error("existing owner must be reused") }).getOrThrow()
            try {
                val frontend = DesktopFrontendClient(client.session, client.session.presentations, client.failure)
                val result = frontend.read(ControlOperationId.UPDATES_DOWNLOAD)
                assertEquals(ControlCode.OUTCOME_UNKNOWN, result.code)
                assertFalse(result.final)
                assertEquals(1, submissions)
            } finally { client.closeAndDetach() }
        } finally { owner.close(); directory.toFile().deleteRecursively() }
    }


    @Test fun attachReadsLargeRetainedRoutingResultAsADocument() = runTest {
        val directory = Files.createTempDirectory("gui-owner-large-snapshot")
        val owner = DesktopControllerOwner(DesktopAppServiceFactory.createForTesting(DesktopStateStore(directory),
            DesktopWorkspace(PersistedState(), emptyList())), scope = backgroundScope)
        try {
            val rules = RoutingRules(directDomainSuffixes = List(50_000) { "attached-$it.example.test" })
            val document = com.kardinal.vpncontrol.data.RoutingRulesTransfer.export(rules).content
            val imported = owner.submit(ControlRequest(UUID.randomUUID().toString(),
                ControlCommand(ControlOperationId.ROUTING_IMPORT, mapOf("input" to ControlValue.Text(document))),
                controllerId = owner.controllerId))
            assertEquals(ControlCode.OK, imported.code)
            assertNotNull(imported.operationId)
            val client = DesktopGuiOwnerConnection.connect(backgroundScope, UUID.randomUUID().toString(),
                request = { command ->
                    val response = owner.execute(command)
                    if (command is DesktopCliCommand.ControlSnapshotRead) {
                        assertTrue(response.success)
                        assertTrue(response.message.length > ControlProtocolCodec.MAX_FRAME_BYTES)
                    }
                    response
                }, startOwner = { error("existing owner must be reused") }).getOrThrow()
            try {
                val snapshot = client.session.snapshots.value
                assertEquals(owner.controllerId, snapshot.controllerId)
                assertEquals(imported, snapshot.operations.single { it.id == imported.operationId }.result)
                assertEquals(imported.configurationRevision, client.session.presentations.value?.configurationRevision)
            } finally { client.closeAndDetach() }
            assertNull(owner.frontends.registration())
            runCurrent() // Drain the separate owner initialization job on the test dispatcher.
            assertFalse(owner.frontends.hasOwnedWork())
        } finally { owner.close(); directory.toFile().deleteRecursively() }
    }

    @Test fun pinnedGuiStartupNeverStartsAReplacementOwner() = runTest {
        val epoch = UUID.randomUUID().toString()
        val result = DesktopGuiOwnerConnection.connect(backgroundScope, UUID.randomUUID().toString(),
            expectedOwnerId = epoch, request = {
                assertEquals(epoch, (it as DesktopCliCommand.ControlSnapshotRead).controllerId)
                DesktopCliResponse.notRunning()
            }, startOwner = { error("pinned GUI must not restart vanished owner") })
        assertEquals(ControlCode.UNAVAILABLE, (result.exceptionOrNull() as ControlProtocolException).code)
    }

    @Test fun stalledDiscoveryTimesOutWithoutStartingOwner() = runTest {
        var starts = 0
        val result = DesktopGuiOwnerConnection.connect(backgroundScope, UUID.randomUUID().toString(),
            request = { awaitCancellation() }, startOwner = { starts++; error("must not start") })
        assertEquals(ControlCode.TIMEOUT, (result.exceptionOrNull() as ControlProtocolException).code)
        assertEquals(0, starts)
    }

    @Test fun authenticatedOwnerEndpointAdmitsLeaseAndCloseDoesNotStopOwner() = runBlocking {
        val directory = Files.createTempDirectory("gui-owner-authenticated")
        val owner = DesktopControllerOwner(DesktopAppServiceFactory.createForTesting(DesktopStateStore(directory),
            DesktopWorkspace(PersistedState(), emptyList())))
        val endpoint = directory.resolve("activation.port")
        val server = assertNotNull(DesktopActivationServer.start(onShowWindow = { DesktopActivationShowResult.HEADLESS },
            onCliCommand = { runBlocking { owner.execute(it) } }, controllerId = owner.controllerId, portFile = endpoint))
        val clients = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val client = DesktopGuiOwnerConnection.connect(clients, UUID.randomUUID().toString(), request = {
                withContext(Dispatchers.IO) { DesktopActivationServer.requestCliCommand(it, endpoint) }
            }, startOwner = { error("existing authenticated owner must be reused") }).getOrThrow()
            assertEquals(owner.controllerId, client.session.snapshots.value.controllerId)
            assertFalse(client.session.presentations.value!!.frontend.runtime.runtimeRunning)
            client.close()
            withTimeout(5_000) { while (owner.frontends.hasOwnedWork()) delay(10) }
            assertTrue(DesktopActivationServer.requestCliCommand(DesktopCliCommand.ControlSnapshotRead(owner.controllerId), endpoint).success)
        } finally { clients.cancel(); server.close(); owner.close(); directory.toFile().deleteRecursively() }
    }

    @Test fun transportFailuresNeverBootstrapAnotherOwner() = runTest {
        for (failure in listOf(DesktopCliResponse.failure("PERMISSION_DENIED"),
            DesktopCliResponse.failure("TIMEOUT", 2), DesktopCliResponse.failure("INCOMPATIBLE_PROTOCOL", 2))) {
            var starts = 0
            val result = DesktopGuiOwnerConnection.connect(backgroundScope, UUID.randomUUID().toString(),
                request = { failure }, startOwner = { starts++; error("must not start") })
            assertTrue(result.isFailure)
            assertEquals(0, starts)
        }
    }

    @Test fun exactNotRunningBootstrapsAndDetachLeavesDisconnectedOwnerIntact() = runTest {
        val directory = Files.createTempDirectory("gui-owner-connect")
        val owner = DesktopControllerOwner(DesktopAppServiceFactory.createForTesting(DesktopStateStore(directory),
            DesktopWorkspace(PersistedState(), emptyList())), scope = backgroundScope)
        var running = false
        var starts = 0
        val commands = mutableListOf<DesktopCliCommand>()
        val client = DesktopGuiOwnerConnection.connect(backgroundScope, UUID.randomUUID().toString(), request = {
            commands += it
            if (running) owner.execute(it) else DesktopCliResponse.notRunning()
        }, startOwner = { starts++; running = true; owner.execute(it) }).getOrThrow()
        try {
            assertEquals(1, starts)
            assertNotNull(client.session.presentations.value?.frontend)
            assertTrue(owner.frontends.hasOwnedWork())
            advanceTimeBy(5_000); runCurrent()
            assertTrue(commands.filterIsInstance<DesktopCliCommand.ControlFrontendLease>().any { it.action == DesktopFrontendLeaseAction.HEARTBEAT })
            client.close(); runCurrent()
            assertFalse(owner.frontends.hasOwnedWork())
            assertFalse(owner.service.state.isVpnRunning)
            assertTrue(owner.execute(DesktopCliCommand.ControlSnapshotRead(owner.controllerId)).success)
        } finally { client.close(); owner.close(); directory.toFile().deleteRecursively() }
    }

    @Test fun normalTeardownDetachesBeforeCancellingItsScopeAndAllowsImmediateReattach() = runTest {
        val directory = Files.createTempDirectory("gui-owner-normal-teardown")
        val owner = DesktopControllerOwner(DesktopAppServiceFactory.createForTesting(DesktopStateStore(directory),
            DesktopWorkspace(PersistedState(), emptyList())), scope = backgroundScope)
        val clientScope = CoroutineScope(SupervisorJob() + StandardTestDispatcher(testScheduler))
        suspend fun connect(scope: CoroutineScope, frontendId: String) = DesktopGuiOwnerConnection.connect(scope, frontendId,
            request = owner::execute, startOwner = { error("existing owner must not be replayed") }).getOrThrow()
        val first = connect(clientScope, UUID.randomUUID().toString())
        try {
            first.closeAndDetach()
            clientScope.cancel()
            val replacement = connect(backgroundScope, UUID.randomUUID().toString())
            replacement.closeAndDetach()
            assertNull(owner.frontends.registration())
            assertTrue(owner.execute(DesktopCliCommand.ControlSnapshotRead(owner.controllerId)).success)
        } finally {
            first.close(); clientScope.cancel(); owner.close(); directory.toFile().deleteRecursively()
        }
    }

    @Test fun normalTeardownBoundsUnavailableDetachWithoutOwnerReplay() = runTest {
        val directory = Files.createTempDirectory("gui-owner-detach-timeout")
        val owner = DesktopControllerOwner(DesktopAppServiceFactory.createForTesting(DesktopStateStore(directory),
            DesktopWorkspace(PersistedState(), emptyList())), scope = backgroundScope)
        var detachRequests = 0
        var starts = 0
        val client = DesktopGuiOwnerConnection.connect(backgroundScope, UUID.randomUUID().toString(), request = { command ->
            if (command is DesktopCliCommand.ControlFrontendLease && command.action == DesktopFrontendLeaseAction.DETACH) {
                detachRequests++
                awaitCancellation()
            } else owner.execute(command)
        }, startOwner = { starts++; error("existing owner must not be replayed") }).getOrThrow()
        try {
            var completed = false
            val teardown = launch { client.closeAndDetach(); completed = true }
            runCurrent()
            assertEquals(1, detachRequests)
            assertFalse(completed)
            advanceTimeBy(3_499); runCurrent()
            assertFalse(completed)
            advanceTimeBy(1); runCurrent()
            assertTrue(completed)
            assertEquals(0, starts)
            teardown.join()
        } finally { client.close(); owner.close(); directory.toFile().deleteRecursively() }
    }

    @Test fun rejectedHeartbeatClosesClientWithoutReattachOrOwnerRestart() = runTest {
        val directory = Files.createTempDirectory("gui-owner-lease-loss")
        val ownerScope = CoroutineScope(SupervisorJob() + StandardTestDispatcher(testScheduler))
        val owner = DesktopControllerOwner(DesktopAppServiceFactory.createForTesting(DesktopStateStore(directory),
            DesktopWorkspace(PersistedState(), emptyList())), scope = ownerScope)
        var attaches = 0
        var starts = 0
        val client = DesktopGuiOwnerConnection.connect(backgroundScope, UUID.randomUUID().toString(), request = {
            if (it is DesktopCliCommand.ControlFrontendLease && it.action == DesktopFrontendLeaseAction.ATTACH) attaches++
            if (it is DesktopCliCommand.ControlFrontendLease && it.action == DesktopFrontendLeaseAction.HEARTBEAT)
                DesktopCliResponse.failure("CONFLICT") else owner.execute(it)
        }, startOwner = { starts++; error("must not start") }).getOrThrow()
        try {
            advanceTimeBy(5_000); runCurrent()
            assertEquals(ControlCode.CONFLICT, client.failure.value)
            assertEquals(ControlCode.UNAVAILABLE, client.session.connectionFailure.value)
            assertEquals(1, attaches)
            assertEquals(0, starts)
        } finally { client.close(); owner.close(); directory.toFile().deleteRecursively() }
    }
}
