package com.kardinal.vpncontrol

import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.control.ControlCommitted
import com.kardinal.vpncontrol.data.*
import android.content.Context
import android.content.ContextWrapper
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import java.io.File
import kotlinx.coroutines.*
import org.junit.Assert.*
import com.kardinal.vpncontrol.shared.storageapi.RefreshScheduler
import com.kardinal.vpncontrol.model.SubscriptionStatusMessages
import com.kardinal.vpncontrol.data.ImportPreference
import com.kardinal.vpncontrol.model.ProfileSourceMode
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class AndroidProfileActionsServiceTest {
    @Test fun guardedProfileRowDeleteDoesNotRemoveAChangedUrlAtTheRenderedId() = fixture { f ->
        f.cli(ControlOperationId.SUBSCRIPTIONS_UPDATE, "id" to f.id, "source" to f.newUrl)
        f.project()
        val before = f.preferencesFile.readBytes()
        f.service.deleteProfileHistoryEntry(f.url, f.id)
        assertEquals(f.newUrl, f.saved().subscriptions.singleOrNull()?.url)
        assertEquals(ControlCode.CONFLICT.wireName, f.statuses.last())
        assertArrayEquals(before, f.preferencesFile.readBytes())
        assertTrue(f.requests.isEmpty())
        f.service.deleteProfileHistoryEntry(f.newUrl, f.id)
        assertTrue(f.saved().subscriptions.isEmpty())
        assertEquals(2L, f.requests.single().ifRevision)
    }

    @Test fun guardedProfileRowDeleteCannotAdoptACommitWhileQueued() = fixture { f ->
        f.queueFrontend = true
        f.service.deleteProfileHistoryEntry(f.url, f.id)
        f.cli(ControlOperationId.SUBSCRIPTIONS_UPDATE, "id" to f.id, "source" to f.newUrl)
        f.project()
        f.runNext()
        assertEquals(1L, f.requests.single().ifRevision)
        assertEquals(ControlCode.CONFLICT, f.results.single().code)
        assertEquals(f.newUrl, f.saved().subscriptions.single().url)
    }

    @Test fun guardedProfileRowDeleteRetainsUnknownRequestAfterProjectedRemoval() = fixture { f ->
        f.loseNextResponse = true
        f.service.deleteProfileHistoryEntry(f.url, f.id)
        assertEquals(ControlCode.OUTCOME_UNKNOWN.wireName, f.statuses.last())
        f.project()
        assertTrue(f.saved().subscriptions.isEmpty())
        f.service.deleteProfileHistoryEntry(f.url, f.id)
        assertEquals(2, f.requests.size)
        assertEquals(f.requests.first(), f.requests.last())
        assertEquals(f.results.first(), f.results.last())
        assertEquals(2L, f.storage.configurationSnapshot().revision)
    }

    @Test fun guardedProfileRowSelectionCannotAdoptAReplacedUrl() = fixture { f ->
        f.cli(ControlOperationId.SUBSCRIPTIONS_ADD, "source" to "https://other.example.test/sub")
        f.project()
        val rendered = f.controller.currentState().subscriptions
        val active = f.saved().activeSubscriptionId
        assertNotEquals(f.id, active)
        f.cli(ControlOperationId.SUBSCRIPTIONS_UPDATE, "id" to f.id, "source" to f.newUrl)
        f.project()
        val before = f.preferencesFile.readBytes()
        f.service.useProfileHistoryEntry(f.id, rendered)
        assertEquals(active, f.saved().activeSubscriptionId)
        assertTrue(f.requests.isEmpty())
        assertEquals(ControlCode.CONFLICT.wireName, f.statuses.last())
        assertArrayEquals(before, f.preferencesFile.readBytes())
        f.service.useProfileHistoryEntry(f.id, f.controller.currentState().subscriptions)
        assertEquals(f.id, f.saved().activeSubscriptionId)
        assertEquals(3L, f.requests.single().ifRevision)
    }

    @Test fun guardedProfileRowSelectionAllRequiresTheRenderedMembers() = fixture { f ->
        f.cli(ControlOperationId.SUBSCRIPTIONS_ADD, "source" to f.newUrl)
        f.project()
        val rendered = f.controller.currentState().subscriptions
        f.cli(ControlOperationId.SUBSCRIPTIONS_ADD, "source" to "https://other.example.test/sub")
        f.project()
        val active = f.saved().activeSubscriptionId
        f.service.useProfileHistoryEntry(ALL_SUBSCRIPTIONS_ID, rendered)
        assertEquals(active, f.saved().activeSubscriptionId)
        assertTrue(f.requests.isEmpty())
        assertEquals(ControlCode.CONFLICT.wireName, f.statuses.last())
    }

    @Test fun guardedProfileRowRenameRejectsAReplacedUrlAtTheRenderedId() = fixture { f ->
        f.cli(ControlOperationId.SUBSCRIPTIONS_UPDATE, "id" to f.id, "source" to f.newUrl)
        f.project()
        f.service.showProfileHistoryRenameDialog(f.url, f.id)
        assertFalse(f.controller.currentState().showProfileHistoryRenameDialog)
        assertEquals(ControlCode.CONFLICT.wireName, f.statuses.last())
        assertTrue(f.requests.isEmpty())
    }

    @Test fun guardedProfileRowSameUrlUnderNewIdCannotRetargetRenderedActions() = fixture { f ->
        val rendered = f.controller.currentState().subscriptions
        f.cli(ControlOperationId.SUBSCRIPTIONS_DELETE, "id" to f.id)
        f.cli(ControlOperationId.SUBSCRIPTIONS_ADD, "source" to f.url, "name" to "New")
        f.project()
        val replacement = f.saved().subscriptions.single()
        assertNotEquals(f.id, replacement.id)
        val before = f.preferencesFile.readBytes()
        f.service.deleteProfileHistoryEntry(f.url, f.id)
        f.service.useProfileHistoryEntry(f.id, rendered)
        f.service.showProfileHistoryRenameDialog(f.url, f.id)
        assertFalse(f.controller.currentState().showProfileHistoryRenameDialog)
        assertEquals(List(3) { ControlCode.CONFLICT.wireName }, f.statuses)
        assertTrue(f.requests.isEmpty())
        assertArrayEquals(before, f.preferencesFile.readBytes())
    }

    @Test fun guardedProfileRowAmbiguousRenderedUrlCannotSelectADeletionTarget() = fixture { f ->
        val original = f.saved().subscriptions.single()
        f.controller.update { it.copy(subscriptions = listOf(original, original.copy(id = "another-id"))) }
        f.service.deleteProfileHistoryEntry(f.url, f.id)
        f.service.deleteProfileHistoryEntry(f.url)
        assertEquals(List(2) { ControlCode.CONFLICT.wireName }, f.statuses)
        assertTrue(f.requests.isEmpty())
        assertEquals(listOf(original), f.saved().subscriptions)
    }

    @Test fun guardedManualRefreshCannotFollowEditedUrlAtSameId() = fixture { f ->
        f.queueFrontend = true
        f.service.refreshSubscriptions(f.id)
        f.cli(ControlOperationId.SUBSCRIPTIONS_UPDATE, "id" to f.id, "source" to f.newUrl)
        f.project()
        val before = f.preferencesFile.readBytes()
        f.runNext()
        assertTrue(f.fetched.isEmpty())
        assertArrayEquals(before, f.preferencesFile.readBytes())
        assertEquals(ControlCode.CONFLICT.wireName, f.statuses.single())
        assertEquals(f.newUrl, f.saved().subscriptions.single().url)
    }

    @Test fun guardedManualRefreshCannotAdoptNewMembersDuringAllRefresh() = fixture { f ->
        f.cli(ControlOperationId.SUBSCRIPTIONS_ADD, "source" to f.newUrl)
        f.project()
        f.queueFrontend = true
        f.service.refreshSubscriptions("all")
        f.cli(ControlOperationId.SUBSCRIPTIONS_ADD, "source" to "https://another.example.test/sub")
        f.runNext()
        assertTrue(f.fetched.isEmpty())
        assertTrue(f.saved().subscriptions.all { it.cachedLocations.isEmpty() })
        assertEquals(ControlCode.CONFLICT.wireName, f.statuses.single())
    }

    @Test fun guardedManualRefreshRequiresTheSourceActuallyRendered() = fixture { f ->
        val rendered = f.controller.currentState().subscriptions
        f.cli(ControlOperationId.SUBSCRIPTIONS_UPDATE, "id" to f.id, "source" to f.newUrl)
        f.project()
        f.service.refreshSubscriptions(f.id, rendered)
        assertTrue(f.fetched.isEmpty())
        assertEquals(ControlCode.CONFLICT.wireName, f.statuses.single())
    }

    @Test fun guardedManualRefreshRejectsReplacementEpoch() = fixture { f ->
        f.service.observe(f.storage.configurationSnapshot().copy(controllerId = "previous-owner"))
        f.service.refreshSubscriptions(f.id)
        assertTrue(f.fetched.isEmpty())
        assertEquals(ControlCode.CONFLICT.wireName, f.statuses.single())
    }

    @Test fun guardedManualRefreshRetainsExactOwnerReceiptOnLostResponse() = fixture { f ->
        f.loseNextResponse = true
        runCatching { f.service.refreshSubscriptions(f.id) }
        f.project()
        f.service.refreshSubscriptions(f.id)
        assertEquals(listOf(f.url), f.fetched)
        assertEquals(2, f.requests.size)
        assertEquals(f.requests.first(), f.requests.last())
        assertEquals(f.results.first(), f.results.last())
        assertNotNull(f.operationFor(f.requests.first().requestId))
        assertEquals(1, f.saved().subscriptions.single().cachedLocations.size)
    }

    @Test fun guardedManualRefreshCanRefreshCurrentSourceAndExposeItsOperation() = fixture { f ->
        f.service.refreshSubscriptions(f.id)
        assertEquals(listOf(f.url), f.fetched)
        val result = f.results.single()
        assertEquals(ControlCode.OK, result.code)
        assertEquals(f.operationFor(result.requestId), result.operationId)
        assertNotNull(result.operationId)
        assertEquals(1, f.saved().subscriptions.single().cachedLocations.size)
        assertEquals(SubscriptionRefreshResultLogic.genericSummary(1, emptyList(), 1), f.statuses.single())
    }

    @Test fun saveProfileCommitsNormalizedInputThroughTheApplicationOwner() = fixture { f ->
        f.startAdd(" https://example.com/sub.txt ")
        f.service.onProfileTitleDraftChanged(" Example ")
        f.service.saveProfile()
        assertEquals("https://example.com/sub.txt", f.controller.currentState().profileDraft)
        assertFalse(f.controller.currentState().showAddSubscriptionEditor)
        assertEquals("Example", f.saved().subscriptions.single { it.url == "https://example.com/sub.txt" }.customName)
        assertEquals(SubscriptionStatusMessages.subscriptionSaved(), f.statuses.single())
        assertEquals(ControlOperationId.SUBSCRIPTIONS_ADD, f.requests.single().command.operation)
        assertEquals(1L, f.requests.single().ifRevision)
    }

    @Test
    fun showRenameDialogPrefersSavedNameOverPreview() {
        val controller = MainController(
            MainUiState(
                profileHistoryNames = mapOf("https://example.com/sub.txt" to "Saved Name"),
                subscriptions = listOf(SubscriptionSource("saved", "https://example.com/sub.txt", "Saved Name")),
            ),
        )
        val service = service(
            controller = controller,
            sourcePreviewTitle = { "Preview Name" },
        )

        service.showProfileHistoryRenameDialog(" https://example.com/sub.txt ")

        assertEquals(true, controller.currentState().showProfileHistoryRenameDialog)
        assertEquals("https://example.com/sub.txt", controller.currentState().profileHistoryRenameSource)
        assertEquals("https://example.com/sub.txt", controller.currentState().profileHistoryRenameUrlDraft)
        assertEquals("Saved Name", controller.currentState().profileHistoryRenameDraft)
    }

    @Test
    @OptIn(ExperimentalCoroutinesApi::class)
    fun incomingImportFailureUpdatesStatus() = runTest {
        val controller = MainController()
        val statuses = mutableListOf<String>()
        val service = service(
            controller = controller,
            launch = { block -> launch { block() } },
            updateStatus = { statuses += it },
            resolveIncomingImport = { _, _, _ ->
                Result.failure(IllegalArgumentException("bad import"))
            },
        )

        service.handleIncomingImportText("not a subscription", ImportPreference.AUTO)
        advanceUntilIdle()

        assertEquals(listOf(SubscriptionStatusMessages.sharedTextUnsupportedImport()), statuses)
    }

    @Test fun sourceToggleAndAllUseOwnerGuardsAndKeepTheRememberedSelection() = fixture { f ->
        f.service.setProfileSourceMode(ProfileSourceMode.CURRENT_LOCATIONS)
        assertEquals(ProfileSourceMode.CURRENT_LOCATIONS, f.saved().profileSourceMode)
        assertEquals(f.id, f.saved().activeSubscriptionId)
        f.project()
        f.service.setProfileSourceMode(ProfileSourceMode.SUBSCRIPTION)
        assertEquals(ProfileSourceMode.SUBSCRIPTION, f.saved().profileSourceMode)
        assertEquals(f.id, f.saved().activeSubscriptionId)
        assertEquals(f.url, f.saved().profileUrl)
        f.cli(ControlOperationId.SUBSCRIPTIONS_ADD, "source" to "https://second.example.test/sub")
        f.project()
        f.service.useProfileHistoryEntry(ALL_SUBSCRIPTIONS_ID)
        assertEquals(ALL_SUBSCRIPTIONS_ID, f.saved().activeSubscriptionId)
        f.project()
        f.service.useProfileHistoryEntry(f.id)
        assertEquals(f.id, f.saved().activeSubscriptionId)
        assertEquals(listOf("current-locations", "subscription", "all", "subscription"),
            f.requests.map { (it.command.arguments.getValue("source") as ControlValue.Text).value })
        assertEquals(mapOf("source" to ControlValue.Text("subscription")), f.requests[1].command.arguments)
        assertEquals(ControlValue.Text(f.id), f.requests.last().command.arguments["subscription-id"])
        assertEquals(listOf(1L, 2L, 4L, 5L), f.requests.map { it.ifRevision })
        assertTrue(f.requests.all { it.controllerId == f.ownerId && it.command.operation == ControlOperationId.SOURCE_SET })
        assertTrue(f.results.all { it.ok && f.operationFor(it.requestId) == it.operationId && it.operationId != null })
    }

    @Test fun failedSourcePersistenceKeepsVisibleModeAndAddDraft() = fixture { f ->
        f.startAdd()
        val bytes = f.preferencesFile.readBytes()
        f.failPersistence = true
        runCatching { f.service.setProfileSourceMode(ProfileSourceMode.CURRENT_LOCATIONS) }
        assertEquals(ProfileSourceMode.SUBSCRIPTION, f.controller.currentState().profileSourceMode)
        assertTrue(f.controller.currentState().showAddSubscriptionEditor)
        assertEquals(f.newUrl, f.controller.currentState().profileDraft)
        assertEquals("Draft", f.controller.currentState().profileTitleDraft)
        assertArrayEquals(bytes, f.preferencesFile.readBytes())
        assertEquals(ControlCode.PERSISTENCE_FAILED.wireName, f.statuses.last())
    }

    @Test fun failedAddPreservesDraftAndBytesAndAnExplicitRetryCanCommitOnce() = fixture { f ->
        f.startAdd()
        val bytes = f.preferencesFile.readBytes()
        f.failPersistence = true
        runCatching { f.service.saveProfile() }
        assertTrue(f.controller.currentState().showAddSubscriptionEditor)
        assertEquals("Draft", f.controller.currentState().profileTitleDraft)
        assertEquals(f.newUrl, f.controller.currentState().profileDraft)
        assertArrayEquals(bytes, f.preferencesFile.readBytes())
        assertEquals(ControlCode.PERSISTENCE_FAILED, f.results.single().code)
        f.failPersistence = false
        f.service.saveProfile()
        assertEquals(2, f.requests.size)
        assertNotEquals(f.requests.first().requestId, f.requests.last().requestId)
        assertEquals(listOf(1L, 1L), f.requests.map { it.ifRevision })
        assertEquals(ControlOperationId.SUBSCRIPTIONS_ADD, f.requests.last().command.operation)
        assertEquals("Draft", f.saved().subscriptions.single { it.url == f.newUrl }.customName)
        assertFalse(f.controller.currentState().showAddSubscriptionEditor)
        assertEquals(2L, f.storage.configurationSnapshot().revision)
    }

    @Test fun addDraftCannotOverwriteCliRenameOrAdoptANewerRevision() = fixture { f ->
        f.startAdd(f.url)
        f.cli(ControlOperationId.SUBSCRIPTIONS_UPDATE, "id" to f.id, "name" to "CLI winner")
        f.project()
        f.service.saveProfile()
        assertEquals("CLI winner", f.saved().subscriptions.single().customName)
        assertEquals(1L, f.requests.single().ifRevision)
        assertEquals(ControlCode.CONFLICT, f.results.single().code)
        assertTrue(f.controller.currentState().showAddSubscriptionEditor)
        assertEquals("Draft", f.controller.currentState().profileTitleDraft)
    }

    @Test fun queuedSubscriptionAddNeverSubmitsAnEditedOrClosedDraft() = fixture { f ->
        f.startAdd()
        f.queueFrontend = true
        f.service.saveProfile()
        f.service.onProfileTitleDraftChanged("Edited")
        f.runNext()
        assertEquals(listOf(f.url), f.saved().subscriptions.map { it.url })
        assertEquals("Edited", f.controller.currentState().profileTitleDraft)
        f.service.saveProfile()
        f.service.toggleAddSubscriptionEditor()
        f.runNext()
        assertTrue(f.requests.isEmpty())
        assertEquals(listOf(f.url), f.saved().subscriptions.map { it.url })
    }

    @Test fun addResponseLossAllowsOnlyAnExactRetryAgainstTheSameOwner() = fixture { f ->
        f.startAdd()
        f.loseNextResponse = true
        f.service.saveProfile()
        assertTrue(f.controller.currentState().showAddSubscriptionEditor)
        assertEquals(ControlCode.OUTCOME_UNKNOWN.wireName, f.statuses.last())
        assertEquals(2L, f.storage.configurationSnapshot().revision)
        f.project()
        f.service.onProfileTitleDraftChanged("Different")
        f.service.saveProfile()
        assertEquals(1, f.requests.size)
        f.service.onProfileTitleDraftChanged("Draft")
        f.service.saveProfile()
        assertEquals(2, f.requests.size)
        assertEquals(f.requests.first(), f.requests.last())
        assertEquals(f.results.first(), f.results.last())
        assertEquals(2, f.schedules)
        assertFalse(f.controller.currentState().showAddSubscriptionEditor)
    }

    @Test fun staleDeleteCannotRemoveARecreatedSubscriptionAtTheSameUrl() = fixture { f ->
        f.cli(ControlOperationId.SUBSCRIPTIONS_DELETE, "id" to f.id)
        f.cli(ControlOperationId.SUBSCRIPTIONS_ADD, "source" to f.url, "name" to "New")
        val replacement = f.saved().subscriptions.single()
        f.service.deleteProfileHistoryEntry(f.url)
        assertEquals(listOf(replacement), f.saved().subscriptions)
        assertEquals(ControlCode.CONFLICT.wireName, f.statuses.last())
        f.project()
        f.service.deleteProfileHistoryEntry(f.url)
        assertTrue(f.saved().subscriptions.isEmpty())
        assertEquals(ControlOperationId.SUBSCRIPTIONS_DELETE, f.requests.last().command.operation)
        assertEquals(mapOf("id" to ControlValue.Text(replacement.id)), f.requests.last().command.arguments)
    }

    @Test fun incomingLocationCreatesAGuardedAddInsteadOfAnUnboundDialog() = fixture { f ->
        val raw = "socks://127.0.0.1:1080#Imported"
        f.service.handleIncomingSharedText(raw)
        assertTrue(f.controller.currentState().showLocationDialog)
        assertEquals(raw, f.controller.currentState().locationDraft)
        f.locations.save()
        assertFalse(f.controller.currentState().showLocationDialog)
        assertEquals("Imported", LocationConfigs.decodeStoredLocation(f.saved().savedLocations.single()).remarks)
        assertEquals(listOf(ControlOperationId.SOURCE_SET, ControlOperationId.LOCATIONS_ADD),
            f.requests.map { it.command.operation })
        assertEquals(listOf(1L, 2L), f.requests.map { it.ifRevision })
    }

    @Test fun incomingLocationInEditorKeepsTheOriginalTargetAndGuard() = fixture { f ->
        val raw = "socks://127.0.0.1:1080#Original"
        val replacement = "socks://127.0.0.1:1081#Edited"
        f.cli(ControlOperationId.SOURCE_SET, "source" to "current-locations")
        f.cli(ControlOperationId.LOCATIONS_ADD, "input" to raw)
        f.project()
        f.locations.open(f.saved().savedLocations.single())
        f.service.handleIncomingImportText(replacement, ImportPreference.LOCATION)
        assertEquals(0, f.controller.currentState().editingLocationIndex)
        assertEquals(replacement, f.controller.currentState().locationDraft)
        f.locations.save()
        assertEquals("Edited", LocationConfigs.decodeStoredLocation(f.saved().savedLocations.single()).remarks)
        assertEquals(ControlOperationId.LOCATIONS_UPDATE, f.requests.single().command.operation)
        assertEquals(3L, f.requests.single().ifRevision)
    }

    @Test fun staleRenameCannotOverwriteCliNameCommittedAtSameUrl() = fixture { f ->
        f.open()
        f.service.onProfileHistoryRenameDraftChanged("GUI draft")
        f.cli(ControlOperationId.SUBSCRIPTIONS_UPDATE, "id" to f.id, "name" to "CLI winner")
        f.service.saveProfileHistoryRename()
        assertEquals("CLI winner", f.saved().subscriptions.single().customName)
        assertEquals(2L, f.storage.configurationSnapshot().revision)
        assertTrue(f.controller.currentState().showProfileHistoryRenameDialog)
        assertEquals("GUI draft", f.controller.currentState().profileHistoryRenameDraft)
        assertEquals(ControlCode.CONFLICT, f.results.last().code)
    }

    @Test fun deletedThenRecreatedUrlNeverRetargetsCapturedSubscriptionId() = fixture { f ->
        f.open()
        f.service.onProfileHistoryRenameDraftChanged("old draft")
        f.cli(ControlOperationId.SUBSCRIPTIONS_DELETE, "id" to f.id)
        f.cli(ControlOperationId.SUBSCRIPTIONS_ADD, "source" to f.url, "name" to "replacement")
        val replacement = f.saved().subscriptions.single().id
        assertNotEquals(f.id, replacement)
        f.service.saveProfileHistoryRename()
        assertEquals(replacement, f.saved().subscriptions.single().id)
        assertEquals("replacement", f.saved().subscriptions.single().customName)
        assertTrue(f.controller.currentState().showProfileHistoryRenameDialog)
    }

    @Test fun removedTargetRetainsDraftAndCommittedDeletion() = fixture { f ->
        f.open()
        f.service.onProfileHistoryRenameDraftChanged("preserved")
        f.cli(ControlOperationId.SUBSCRIPTIONS_DELETE, "id" to f.id)
        f.service.saveProfileHistoryRename()
        assertTrue(f.saved().subscriptions.isEmpty())
        assertEquals("preserved", f.controller.currentState().profileHistoryRenameDraft)
        assertTrue(f.controller.currentState().showProfileHistoryRenameDialog)
    }

    @Test fun ownerReplacementRejectsOpeningEpochWithoutRebase() = fixture { f ->
        f.open()
        f.service.onProfileHistoryRenameDraftChanged("preserved")
        f.replaceOwner()
        f.service.saveProfileHistoryRename()
        assertEquals(ControlCode.CONFLICT, f.results.last().code)
        assertEquals("Original", f.saved().subscriptions.single().customName)
        assertEquals(f.ownerId, f.requests.last().controllerId)
        assertTrue(f.controller.currentState().showProfileHistoryRenameDialog)
    }

    @Test fun busySaveNeverChangesConfigurationOrClosesDraft() = fixture { f ->
        f.open()
        f.service.onProfileHistoryRenameDraftChanged("preserved")
        val lease = requireNotNull(f.jobs.tryAcquireMutation())
        try {
            f.service.saveProfileHistoryRename()
            assertEquals(ControlCode.BUSY, f.results.last().code)
            assertEquals("Original", f.saved().subscriptions.single().customName)
            assertTrue(f.controller.currentState().showProfileHistoryRenameDialog)
        } finally { f.jobs.releaseMutation(lease) }
    }

    @Test fun unknownRuntimeAndPersistenceFailureKeepDraftAndOriginalBytes() = fixture { f ->
        f.open()
        f.service.onProfileHistoryRenameDraftChanged("preserved")
        val bytes = f.preferencesFile.readBytes()
        f.runtimeKnown = false
        f.service.saveProfileHistoryRename()
        assertEquals(ControlCode.RUNTIME_FAILED, f.results.last().code)
        assertArrayEquals(bytes, f.preferencesFile.readBytes())
        f.runtimeKnown = true
        f.failPersistence = true
        runCatching { f.service.saveProfileHistoryRename() }
        assertEquals(ControlCode.PERSISTENCE_FAILED, f.results.last().code)
        assertArrayEquals(bytes, f.preferencesFile.readBytes())
        assertTrue(f.controller.currentState().showProfileHistoryRenameDialog)
        assertEquals("preserved", f.controller.currentState().profileHistoryRenameDraft)
    }

    @Test fun responseLossExplicitRetryUsesExactAcceptedRequestAndLedgerResult() = fixture { f ->
        f.open()
        f.service.onProfileHistoryRenameDraftChanged("Committed once")
        f.loseNextResponse = true
        f.service.saveProfileHistoryRename()
        assertTrue(f.controller.currentState().showProfileHistoryRenameDialog)
        assertEquals("Committed once", f.saved().subscriptions.single().customName)
        assertEquals(2L, f.storage.configurationSnapshot().revision)
        val request = f.requests.single()
        f.service.saveProfileHistoryRename()
        assertEquals(listOf(request, request), f.requests)
        assertEquals(2L, f.storage.configurationSnapshot().revision)
        assertFalse(f.controller.currentState().showProfileHistoryRenameDialog)
        assertEquals(2, f.schedules) // initial add plus one rename; retry has no effect.
    }

    @Test fun editedUnknownRequestCannotReplayOrRebase() = fixture { f ->
        f.open()
        f.service.onProfileHistoryRenameDraftChanged("accepted")
        f.loseNextResponse = true
        f.service.saveProfileHistoryRename()
        f.service.onProfileHistoryRenameDraftChanged("different")
        f.service.saveProfileHistoryRename()
        assertEquals(1, f.requests.size)
        assertEquals("accepted", f.saved().subscriptions.single().customName)
        assertEquals("different", f.controller.currentState().profileHistoryRenameDraft)
        assertEquals(ControlCode.OUTCOME_UNKNOWN.wireName, f.statuses.last())
    }

    @Test fun responseLossRetryAgainstReplacementOwnerNeverStartsNewMutation() = fixture { f ->
        f.open()
        f.service.onProfileHistoryRenameDraftChanged("accepted")
        f.loseNextResponse = true
        f.service.saveProfileHistoryRename()
        val request = f.requests.single()
        f.replaceOwner()
        f.service.saveProfileHistoryRename()
        assertEquals(listOf(request, request), f.requests)
        assertEquals(ControlCode.CONFLICT, f.results.last().code)
        assertTrue(f.controller.currentState().showProfileHistoryRenameDialog)
        assertEquals("accepted", f.saved().subscriptions.single().customName)
    }

    @Test fun successfulTypedSaveNormalizesInputsAndPreservesStableId() = fixture { f ->
        f.open()
        f.service.onProfileHistoryRenameUrlDraftChanged(" https://new.example.test/sub ")
        f.service.onProfileHistoryRenameDraftChanged(" Renamed ")
        f.service.saveProfileHistoryRename()
        val row = f.saved().subscriptions.single()
        assertEquals(f.id, row.id)
        assertEquals("https://new.example.test/sub", row.url)
        assertEquals("Renamed", row.customName)
        assertEquals(ControlOperationId.SUBSCRIPTIONS_UPDATE, f.requests.single().command.operation)
        assertEquals(1L, f.requests.single().ifRevision)
        assertEquals(f.ownerId, f.requests.single().controllerId)
        assertFalse(f.controller.currentState().showProfileHistoryRenameDialog)
    }

    @Test fun saveWithoutOpeningCannotWriteOrDismissExistingInput() = fixture { f ->
        f.controller.showProfileHistoryRenameDialog(f.url, "unbound draft")
        f.service.saveProfileHistoryRename()
        assertEquals("Original", f.saved().subscriptions.single().customName)
        assertTrue(f.requests.isEmpty())
        assertEquals(ControlCode.CONFLICT.wireName, f.statuses.last())
        assertEquals("unbound draft", f.controller.currentState().profileHistoryRenameDraft)
    }

    @Test fun lateOpeningAfterCloseCannotReopenDialog() = fixture { f ->
        f.queueFrontend = true
        f.service.showProfileHistoryRenameDialog(f.url)
        f.service.closeProfileHistoryRenameDialog()
        f.runNext()
        assertFalse(f.controller.currentState().showProfileHistoryRenameDialog)
    }

    @Test fun lateOpeningAfterReopenCannotReplaceNewOpening() = fixture { f ->
        val otherUrl = "https://second.example.test/sub"
        f.cli(ControlOperationId.SUBSCRIPTIONS_ADD, "source" to otherUrl, "name" to "Second")
        f.controller.mergePersistedState(f.saved())
        f.queueFrontend = true
        f.service.showProfileHistoryRenameDialog(f.url)
        f.service.showProfileHistoryRenameDialog(otherUrl)
        f.runNext()
        assertFalse(f.controller.currentState().showProfileHistoryRenameDialog)
        f.runNext()
        assertEquals(otherUrl, f.controller.currentState().profileHistoryRenameSource)
        assertEquals("Second", f.controller.currentState().profileHistoryRenameDraft)
    }

    @Test fun closedOrEditedQueuedSaveCannotSubmitCapturedOldInput() = fixture { f ->
        f.open()
        f.service.onProfileHistoryRenameDraftChanged("old input")
        f.queueFrontend = true
        f.service.saveProfileHistoryRename()
        f.service.onProfileHistoryRenameDraftChanged("new input")
        f.runNext()
        assertTrue(f.requests.isEmpty())
        assertEquals("Original", f.saved().subscriptions.single().customName)
        f.service.saveProfileHistoryRename()
        f.service.closeProfileHistoryRenameDialog()
        f.runNext()
        assertTrue(f.requests.isEmpty())
        assertEquals("Original", f.saved().subscriptions.single().customName)
    }

    @Test fun inFlightSuccessCannotEraseEditedDraftOrCloseReopenedDialog() = fixture { f ->
        for (reopen in listOf(false, true)) {
            f.open()
            f.service.onProfileHistoryRenameDraftChanged("submitted-$reopen")
            f.queueFrontend = true
            val reached = CompletableDeferred<Unit>()
            val release = CompletableDeferred<Unit>()
            f.afterExecute = { reached.complete(Unit); release.await() }
            f.service.saveProfileHistoryRename()
            coroutineScope {
                val waiting = async { f.runNext() }
                reached.await()
                if (reopen) {
                    f.service.closeProfileHistoryRenameDialog()
                    f.queueFrontend = false
                    f.service.showProfileHistoryRenameDialog(f.url)
                }
                f.service.onProfileHistoryRenameDraftChanged("new input-$reopen")
                release.complete(Unit)
                waiting.await()
            }
            assertTrue(f.controller.currentState().showProfileHistoryRenameDialog)
            assertEquals("new input-$reopen", f.controller.currentState().profileHistoryRenameDraft)
            f.afterExecute = {}
            f.queueFrontend = false
            f.service.closeProfileHistoryRenameDialog()
        }
    }

    @Test fun invalidUrlAndDuplicateSourceRetainUserInputWithoutMutation() = fixture { f ->
        val otherUrl = "https://other.example.test/sub"
        f.cli(ControlOperationId.SUBSCRIPTIONS_ADD, "source" to otherUrl)
        for (url in listOf("invalid source", otherUrl)) {
            f.controller.mergePersistedState(f.saved())
            f.open()
            f.service.onProfileHistoryRenameUrlDraftChanged(url)
            val before = f.storage.configurationSnapshot()
            f.service.saveProfileHistoryRename()
            assertEquals(ControlCode.INVALID_ARGUMENT, f.results.last().code)
            assertEquals(before, f.storage.configurationSnapshot())
            assertEquals(url, f.controller.currentState().profileHistoryRenameUrlDraft)
            assertTrue(f.controller.currentState().showProfileHistoryRenameDialog)
            f.service.closeProfileHistoryRenameDialog()
        }
    }

    @Test fun pendingOpeningCannotOverwriteDraftEditedBeforeSnapshotReturns() = fixture { f ->
        f.open()
        f.service.onProfileHistoryRenameDraftChanged("prior visible draft")
        val entered = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        f.beforeOpeningSnapshot = { entered.complete(Unit); release.await() }
        f.queueFrontend = true
        f.service.showProfileHistoryRenameDialog(f.url)
        coroutineScope {
            val waiting = async { f.runNext() }
            entered.await()
            f.service.onProfileHistoryRenameDraftChanged("edit during opening")
            release.complete(Unit)
            waiting.await()
        }
        assertEquals("edit during opening", f.controller.currentState().profileHistoryRenameDraft)
        assertTrue(f.controller.currentState().showProfileHistoryRenameDialog)
        assertTrue(f.requests.isEmpty())
    }

    @Test fun pendingOpeningFailureCannotPublishAfterDraftEdit() = fixture { f ->
        f.open()
        val entered = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        f.beforeOpeningSnapshot = { entered.complete(Unit); release.await(); throw java.io.IOException("PRIVATE_OPEN_FAILURE") }
        f.queueFrontend = true
        f.service.showProfileHistoryRenameDialog(f.url)
        coroutineScope {
            val waiting = async { f.runNext() }
            entered.await()
            f.service.onProfileHistoryRenameDraftChanged("newer visible input")
            release.complete(Unit)
            waiting.await()
        }
        assertTrue("Superseded opening failure must not publish status", f.statuses.isEmpty())
        assertEquals("newer visible input", f.controller.currentState().profileHistoryRenameDraft)
    }

    @Test fun queuedMissingOpeningErrorCannotPublishAfterReopen() = fixture { f ->
        f.controller.showProfileHistoryRenameDialog(f.url, "unbound")
        f.queueFrontend = true
        f.service.saveProfileHistoryRename()
        f.service.closeProfileHistoryRenameDialog()
        f.queueFrontend = false
        f.open()
        f.runNext()
        assertTrue("Old validation must not publish into reopened dialog", f.statuses.isEmpty())
        assertEquals("Original", f.controller.currentState().profileHistoryRenameDraft)
        assertTrue(f.requests.isEmpty())
    }

    @Test fun queuedUnknownInputErrorCannotPublishAfterReopen() = fixture { f ->
        f.open()
        f.service.onProfileHistoryRenameDraftChanged("accepted")
        f.loseNextResponse = true
        f.service.saveProfileHistoryRename()
        f.statuses.clear()
        f.service.onProfileHistoryRenameDraftChanged("different input")
        f.queueFrontend = true
        f.service.saveProfileHistoryRename()
        f.service.closeProfileHistoryRenameDialog()
        f.queueFrontend = false
        f.open()
        f.runNext()
        assertTrue("Old uncertain-input validation must not publish after reopening", f.statuses.isEmpty())
        assertEquals("accepted", f.controller.currentState().profileHistoryRenameDraft)
        assertEquals(1, f.requests.size)
    }

    @Test fun acceptedSaveCannotPublishSuccessIntoNewerEditedDraft() = fixture { f ->
        f.open()
        f.service.onProfileHistoryRenameDraftChanged("accepted")
        val entered = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        f.afterExecute = { entered.complete(Unit); release.await() }
        f.queueFrontend = true
        f.service.saveProfileHistoryRename()
        coroutineScope {
            val waiting = async { f.runNext() }
            entered.await()
            assertEquals("accepted", f.saved().subscriptions.single().customName)
            f.service.onProfileHistoryRenameDraftChanged("newer unsaved input")
            release.complete(Unit)
            waiting.await()
        }
        assertTrue("Accepted older save must not publish stale success", f.statuses.isEmpty())
        assertEquals("newer unsaved input", f.controller.currentState().profileHistoryRenameDraft)
        assertTrue(f.controller.currentState().showProfileHistoryRenameDialog)
        assertEquals(ControlCode.OK, f.results.single().code)
    }

    @Test fun acceptedFailureCannotPublishIntoNewerEditedDraft() = fixture { f ->
        f.open()
        f.service.onProfileHistoryRenameDraftChanged("attempted")
        val entered = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        f.afterExecute = { entered.complete(Unit); release.await() }
        val lease = requireNotNull(f.jobs.tryAcquireMutation())
        try {
            f.queueFrontend = true
            f.service.saveProfileHistoryRename()
            coroutineScope {
                val waiting = async { f.runNext() }
                entered.await()
                f.service.onProfileHistoryRenameDraftChanged("newer unsaved input")
                release.complete(Unit)
                waiting.await()
            }
            assertTrue("Older rejected save must not publish stale failure", f.statuses.isEmpty())
            assertEquals("newer unsaved input", f.controller.currentState().profileHistoryRenameDraft)
            assertEquals(ControlCode.BUSY, f.results.single().code)
            assertEquals("Original", f.saved().subscriptions.single().customName)
        } finally { f.jobs.releaseMutation(lease) }
    }

    @Test fun queuedMissingOpeningErrorCannotPublishAfterPendingOpenCompletes() = fixture { f ->
        f.queueFrontend = true
        f.service.showProfileHistoryRenameDialog(f.url)
        f.service.saveProfileHistoryRename()
        f.runNext() // The actual committed snapshot establishes an opening in this same generation.
        assertTrue(f.controller.currentState().showProfileHistoryRenameDialog)
        f.runNext()
        assertTrue("Missing-opening validation must not publish after an opening becomes available", f.statuses.isEmpty())
        assertEquals("Original", f.controller.currentState().profileHistoryRenameDraft)
        assertTrue(f.requests.isEmpty())
    }

    private fun fixture(block: suspend (RenameFixture) -> Unit) = runBlocking {
        RenameFixture().use { fixture -> block(fixture) }
    }

    /** Only Context directories, known native stopped state and unused scheduling are external seams. */
    private class RenameFixture : AutoCloseable {
        val root = java.nio.file.Files.createTempDirectory("android-subscription-rename-").toFile()
        private val context = object : ContextWrapper(null) {
            private val files = File(root, "files").also { check(it.mkdirs()) }
            private val cache = File(root, "cache").also { check(it.mkdirs()) }
            override fun getApplicationContext(): Context = this
            override fun getFilesDir(): File = files
            override fun getCacheDir(): File = cache
            override fun getPackageName(): String = "com.kardinal.vpncontrol.rename.fixture"
        }
        val preferencesFile = File(root, "rename.preferences_pb")
        private val storeScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        private val ownerScope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        var runtimeKnown = true
        var failPersistence = false
        private val realStore = androidx.datastore.core.DataStoreFactory.create(
            serializer = AndroidPreferencesSerializer(context.cacheDir.toPath()), scope = storeScope) { preferencesFile }
        private val store = object : DataStore<Preferences> {
            override val data = realStore.data
            override suspend fun updateData(transform: suspend (Preferences) -> Preferences): Preferences {
                if (failPersistence) throw java.io.IOException("PRIVATE_PERSISTENCE_FAILURE")
                return realStore.updateData(transform)
            }
        }
        // ProfileStorage owns the normal application singleton. Swap only its DataStore transport
        // for an owned real instance; preserve its decoder, atomic edit and exact production writes.
        private val singleton = Class.forName("com.kardinal.vpncontrol.data.AndroidPreferencesStore")
        private val singletonObject = singleton.getDeclaredField("INSTANCE").also { it.isAccessible = true }.get(null)
        private val singletonStore = singleton.getDeclaredField("instance").also { it.isAccessible = true }
        private val previousStore = singletonStore.get(singletonObject)
        init { singletonStore.set(singletonObject, store) }
        val storage = ProfileStorage(context, runtimeRunning = { if (runtimeKnown) false else null })
        val ownerId = AndroidConfigurationEpoch.id
        val jobs = AndroidCommandJobs(ownerScope)
        var schedules = 0
        val fetched = java.util.Collections.synchronizedList(mutableListOf<String>())
        private val refresh = AndroidSubscriptionRefreshControl(ownerId, storage::configurationSnapshot,
            { source, _ -> fetched.add(source.url); listOf("socks://127.0.0.1:1080#fresh") },
            { loads, owner, revision -> storage.commitControlRefresh(loads, owner, revision) { AndroidRuntimeKnowledge.STOPPED } },
            { false }, { _, _ -> schedules++ })
        private fun owner(id: String) = AndroidSettingsControl(id, ownerScope, storage::configurationSnapshot,
            { _, _, _ -> error("unused settings path") }, { schedules++ }, { false }, mutationJobs = jobs,
            subscription = storage::commitControlSubscription,
            refresh = { refresh },
            setSource = { arguments, owner, revision ->
                storage.commitControlSource(arguments, owner, revision) { if (runtimeKnown) false else null }
            },
            location = { operation, arguments, owner, revision ->
                storage.commitControlLocation(operation, arguments, owner, revision) { _, _ -> error("No selection required") }
            })
        private var control = owner(ownerId)
        val controller = MainController()
        val statuses = mutableListOf<String>()
        val requests = mutableListOf<ControlRequest>()
        val results = mutableListOf<ControlResult>()
        val url = "https://original.example.test/sub"
        val id: String
        var loseNextResponse = false
        var afterExecute: suspend () -> Unit = {}
        var beforeOpeningSnapshot: suspend () -> Unit = {}
        var queueFrontend = false
        private val queued = ArrayDeque<suspend () -> Unit>()
        private val launchFrontend: (suspend () -> Unit) -> Unit = { work ->
            if (queueFrontend) queued.addLast(work) else runBlocking { work() }
        }
        private val scheduler = object : RefreshScheduler {
            override suspend fun sync(state: PersistedState) { schedules++ }
            override suspend fun scheduleNext(state: PersistedState) { error("unused schedule") }
            override fun cancel() { error("unused cancellation") }
        }
        private val repository = AppRepository(storage, BenchmarkOrchestrator(context, storage), scheduler, { false })
        private val effects = AndroidControllerEffectHandler(repository, launchFrontend, {}, {}, launchFrontend)
        private suspend fun execute(request: ControlRequest): ControlResult {
            requests += request
            val result = control.execute(request).also { results += it }
            afterExecute()
            if (loseNextResponse) { loseNextResponse = false; throw java.io.IOException("PRIVATE_RESPONSE_LOSS") }
            return result
        }
        val locations = AndroidGuiLocationActions(controller, controller::currentState, launchFrontend,
            storage::configurationSnapshot, ::execute)
        val service = AndroidProfileActionsService(
            renameDraft = AndroidSubscriptionRenameDraftControl(controller, controller::currentState, launchFrontend,
                { beforeOpeningSnapshot(); storage.configurationSnapshot() }, ::execute, { statuses += it }),
            controller = controller, stateProvider = controller::currentState, effectSink = effects,
            launch = launchFrontend, updateStatus = { statuses += it },
            snapshot = storage::configurationSnapshot, execute = ::execute, locations = locations,
        )
        init {
            val result = runBlocking { cli(ControlOperationId.SUBSCRIPTIONS_ADD, "source" to url, "name" to "Original") }
            id = (result.data.getValue("id") as ControlValue.Text).value
            runBlocking { project() }
        }
        val newUrl = "https://added.example.test/sub"
        fun startAdd(source: String = newUrl) {
            controller.openProfileTab()
            service.toggleAddSubscriptionEditor()
            service.onProfileDraftChanged(source)
            service.onProfileTitleDraftChanged("Draft")
        }
        fun operationFor(requestId: String) = control.operationIdForRequest(requestId)
        suspend fun project() {
            val committed = storage.configurationSnapshot()
            service.observe(committed)
            controller.mergePersistedState(committed.value)
        }
        fun open() { service.showProfileHistoryRenameDialog(url) }
        suspend fun saved() = storage.configurationSnapshot().value
        suspend fun cli(operation: ControlOperationId, vararg values: Pair<String, String>): ControlResult {
            val snapshot = storage.configurationSnapshot()
            return control.execute(ControlRequest(java.util.UUID.randomUUID().toString(), ControlCommand(operation,
                values.associate { it.first to ControlValue.Text(it.second) }), controllerId = snapshot.controllerId,
                ifRevision = snapshot.revision)).also { check(it.code == ControlCode.OK) }
        }
        fun replaceOwner() { control = owner("replacement-owner") }
        suspend fun runNext() { queued.removeFirst()() }
        override fun close() {
            queued.clear()
            runBlocking {
                ownerScope.coroutineContext[Job]!!.cancelAndJoin()
                storeScope.coroutineContext[Job]!!.cancelAndJoin()
            }
            singletonStore.set(singletonObject, previousStore)
            check(root.deleteRecursively())
        }
    }

    private fun service(
        controller: MainController,
        effectSink: AndroidControllerEffectSink = AndroidControllerEffectSink {},
        launch: (suspend () -> Unit) -> Unit = { block ->
            kotlinx.coroutines.runBlocking { block() }
        },
        updateStatus: suspend (String) -> Unit = {},
        sourcePreviewTitle: (String) -> String? = { null },
        validateProfileSource: (String) -> Result<Unit> = { Result.success(Unit) },
        resolveIncomingImport: suspend (
            raw: String,
            preference: ImportPreference,
            validateSubscription: (String) -> Result<Unit>,
        ) -> Result<com.kardinal.vpncontrol.data.IncomingImportPayload> = { _, _, _ ->
            Result.failure(IllegalStateException("not configured"))
        },
    ): AndroidProfileActionsService {
        return AndroidProfileActionsService(
            renameDraft = AndroidSubscriptionRenameDraftControl(controller, controller::currentState, launch,
                { ControlCommitted("test-owner", 0, PersistedState(subscriptions = controller.currentState().subscriptions)) },
                { error("not configured") }, updateStatus, sourcePreviewTitle),
            controller = controller,
            stateProvider = controller::currentState,
            effectSink = effectSink,
            launch = launch,
            updateStatus = updateStatus,
            snapshot = { ControlCommitted("test-owner", 0, PersistedState()) },
            execute = { error("not configured") },
            locations = AndroidGuiLocationActions(controller, controller::currentState, launch,
                { error("not configured") }, { error("not configured") }),
            validateProfileSource = validateProfileSource,
            resolveIncomingImport = resolveIncomingImport,
        )
    }
}
