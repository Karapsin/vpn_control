package com.kardinal.vpncontrol.desktop

import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class DesktopVisualPreviewFrameTest {
    @Test fun previewSessionCanSubmitToAWindowsWorkspaceOwnerWithoutCreatingRuntimeResources() {
        val directory = Files.createTempDirectory("vpn-preview-controller")
        val service = DesktopAppServiceFactory.createForTesting(DesktopStateStore(directory),
            controlPlatform = com.kardinal.vpncontrol.model.ControlPlatform.WINDOWS)
        try {
            val client = visualPreviewClient(service, emptyList())
            val id = requireNotNull(client.presentations.value).controllerId
            DesktopControllerOwner(service, id).use { owner ->
                assertEquals(id, owner.controllerId)
                assertFalse(Files.exists(directory.resolve("runtime-resource-scope.json")))
            }
        } finally {
            directory.toFile().deleteRecursively()
        }
    }

    @Test
    fun benchmarkVisualSceneUsesAnAdmittedPublicBenchmarkLabel() {
        val directory = Files.createTempDirectory("vpn-control-visual-benchmark-preview")
        val service = DesktopAppServiceFactory.createForTesting(DesktopStateStore(directory))
        try {
            service.replaceStateForVisualCapture(visualState("locations-benchmark"), visualLocations())
            val (_, presentation) = visualPreviewFrame(service, DESKTOP_PREVIEW_CONTROLLER_ID)
            assertTrue(presentation.frontend.locations.first().benchmark.isNotBlank())
        } finally {
            directory.toFile().deleteRecursively()
        }
    }

    @Test
    fun selectedLocationVisualSceneMarksItsPreviewRowActiveWithoutRunningTheService() {
        val directory = Files.createTempDirectory("vpn-control-visual-location-preview")
        val service = DesktopAppServiceFactory.createForTesting(DesktopStateStore(directory))
        try {
            service.replaceStateForVisualCapture(visualState("locations-selected"), visualLocations())
            assertFalse(service.controlSnapshot(DESKTOP_PREVIEW_CONTROLLER_ID).runtimeRunning)

            val (runtime, presentation) = visualPreviewFrame(service, DESKTOP_PREVIEW_CONTROLLER_ID)
            assertTrue(runtime.runtimeRunning)
            assertTrue(runtime.activeLocationId != null)
            assertEquals(1, presentation.frontend.locations.count { it.selected && it.active })
            assertFalse(service.controlPresentationSnapshot(DESKTOP_PREVIEW_CONTROLLER_ID).locations.any { it.active })
        } finally {
            directory.toFile().deleteRecursively()
        }
    }

    @Test
    fun connectedVisualSceneHasAConsistentPreviewRuntimeWithoutStartingTheRealRuntime() {
        val directory = Files.createTempDirectory("vpn-control-visual-preview")
        val service = DesktopAppServiceFactory.createForTesting(DesktopStateStore(directory))
        try {
            service.replaceStateForVisualCapture(visualState("main-connected"), visualLocations())
            assertFalse(service.controlSnapshot(DESKTOP_PREVIEW_CONTROLLER_ID).runtimeRunning)

            val (runtime, presentation) = visualPreviewFrame(service, DESKTOP_PREVIEW_CONTROLLER_ID)
            assertTrue(runtime.runtimeRunning)
            assertTrue(presentation.frontend.runtime.runtimeRunning)
            assertTrue(presentation.frontend.statistics.running)
            assertEquals(runtime, presentation.frontend.runtime)
        } finally {
            directory.toFile().deleteRecursively()
        }
    }
}
