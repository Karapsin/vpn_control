package com.kardinal.vpncontrol.desktop

import com.kardinal.vpncontrol.AppUpdatePhase
import com.kardinal.vpncontrol.AppUpdateState
import com.kardinal.vpncontrol.UpdateAsset
import com.kardinal.vpncontrol.UpdatePackageType
import com.kardinal.vpncontrol.UpdatePlatform
import com.kardinal.vpncontrol.control.ControlDocumentCodec
import com.kardinal.vpncontrol.control.ControlSession
import com.kardinal.vpncontrol.desktop.tui.*
import com.kardinal.vpncontrol.model.*
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import kotlinx.coroutines.flow.MutableStateFlow
import kotlin.test.*

internal fun preparedUpdateFixture(version: String, payload: String = "AA") = UpdateAsset(
    UpdatePlatform.LINUX, "x86_64", UpdatePackageType.DEB, version,
    "private-package.deb", "https://example.invalid/private-source",
    MessageDigest.getInstance("SHA-256").digest(payload.encodeToByteArray()).joinToString("") { "%02x".format(it) },
    payload.length.toLong(),
)

class DesktopInstallConfirmationTest {
    private val first = preparedUpdateFixture("2.0.1")
    private val replacement = preparedUpdateFixture("2.0.1", "BB")

    private fun TuiTestDriver.present(asset: UpdateAsset, phase: AppUpdatePhase = AppUpdatePhase.READY) {
        val update = AppUpdateState(phase = phase, currentVersion = "2.0.0", availableVersion = asset.displayVersion,
            preparedAsset = asset, downloadedBytes = asset.sizeBytes, totalBytes = asset.sizeBytes)
        service.replaceStateForVisualCapture(service.state.copy(appLanguage = AppLanguage.ENGLISH,
            appUpdate = update), emptyList())
        observe()
    }

    @Test fun terminalConfirmationNamesTheVersionBeforeTheInstallerIsRequested() = withTerminal {
        present(first)
        click("updates")
        click("install")
        assertNull(app.pending)
        val rendered = TuiLayoutScreen(size).draw(frame()).toString()
        assertTrue(first.displayVersion in rendered)
        assertFalse(first.fileName in rendered || first.downloadUrl in rendered || first.sha256 in rendered)
    }

    @Test fun replacementOrLostReadinessInvalidatesTheOpenPromptAtTheSameRevision() {
        for ((asset, phase) in listOf(
                first to AppUpdatePhase.DOWNLOADING,
                first.copy(displayVersion = "2.0.2") to AppUpdatePhase.READY,
                replacement to AppUpdatePhase.READY,
            )) withTerminal {
            present(first)
            val opening = app.guard
            click("updates")
            click("install")
            val confirm = frame().targets.single { it.id == "confirm" }
            present(asset, phase)
            assertEquals(opening, app.guard)
            event(TuiEvent.Click(confirm.x, confirm.y))
            assertNull(app.pending, "Old confirmation must not submit a replacement package")
            assertFalse(frame().targets.any { it.id == "confirm" })
            present(first)
            assertFalse(frame().targets.any { it.id == "confirm" }, "A stale prompt cannot become current again")
        }
    }

    @Test fun helpCannotHideAnInterveningPackageReplacementFromTheOpenPrompt() = withTerminal {
        present(first)
        click("updates")
        click("install")
        click("help")
        present(replacement)
        assertEquals("help", app.pane.name)
        frame()
        present(first)
        click("back")
        assertEquals("confirm", app.pane.name)
        assertFalse(frame().targets.any { it.id == "confirm" })
        assertNull(app.pending)
        click("back")
        click("install")
        assertTrue(frame().targets.any { it.id == "confirm" })
    }

    @Test fun guiAndTerminalBindTheSamePreparedPackageAndRejectAnObsoleteGuiFrame() = withTerminal {
        present(first)
        val rendered = snapshot()
        val latest = MutableStateFlow<DesktopPresentationSnapshot?>(rendered)
        val submitted = mutableListOf<ControlRequest>()
        val gui = DesktopFrontendClient(object : ControlSession by owner {
            override suspend fun submit(request: ControlRequest): ControlResult {
                submitted += request
                return ControlResult(owner.controllerId, request.requestId, ControlCode.INTERACTION_REQUIRED,
                    rendered.configurationRevision)
            }
        }, latest, MutableStateFlow(null))
        present(replacement)
        latest.value = snapshot()
        assertEquals(rendered.configurationRevision, latest.value?.configurationRevision)
        assertEquals(ControlCode.CONFLICT, gui.installUpdate(rendered).code)
        assertTrue(submitted.isEmpty())
        val current = requireNotNull(latest.value)
        gui.installUpdate(current)
        click("updates")
        click("install")
        click("confirm")
        val request = assertNotNull(app.pending).request
        assertEquals(request.command, submitted.single().command)
        assertEquals(current.configurationRevision, request.ifRevision)
        assertEquals(current.controllerId, request.controllerId)
        val binding = request.command.arguments.getValue("if-prepared") as ControlValue.Text
        assertTrue(binding.value.matches(Regex("[0-9a-f]{64}")))
        val encoded = ControlDocumentCodec.encodeValues(current.values) + ControlDocumentCodec.encodeRequest(request)
        assertFalse(replacement.fileName in encoded || replacement.downloadUrl in encoded || replacement.sha256 in encoded)
    }

    @Test fun replacementAtTheLockedPreparationBoundaryNeverReachesAuthorization() = withTerminal {
        org.junit.Assume.assumeTrue(System.getProperty("os.name").startsWith("Linux", true))
        present(first)
        click("updates")
        click("install")
        click("confirm")
        val original = assertNotNull(app.pending).request
        val command = DesktopCliCommand.ControlSubmit(original)
        val wire = DesktopCliProtocol.encodeCommand(command)
        val request = (DesktopCliProtocol.decodeCommand(wire).getOrThrow() as DesktopCliCommand.ControlSubmit).request
        assertEquals(original, request)

        // Keep A in the owner frame. At the final update lock B has the same
        // version, type and length, and its own valid checksum. No native effects.
        var prepares = 0
        val adapter = object : DesktopLinuxInstallAdapter {
            override suspend fun prepare(packageFile: Path, asset: UpdateAsset, correlation: DesktopInstallCorrelation,
                frontend: DesktopFrontendProcessIdentity?, onCancellationConfirmed: () -> Unit): Result<DesktopPreparedInstall> {
                prepares++
                return Result.failure(IllegalStateException("INTERACTION_REQUIRED"))
            }
            override fun recoverCorrelations() = Result.success(emptyList<DesktopInstallCorrelationRecovery>())
            override fun releaseCompleted(correlation: DesktopInstallCorrelation, receipt: DesktopInstallJobReceipt) =
                error("No worker was started")
        }
        var actual = service.state.copy(appUpdate = service.state.appUpdate.copy(preparedAsset = replacement))
        val updates = DesktopUpdateService({ actual }, { actual = it(actual) }, directory, osName = "Linux",
            workspaceDirectory = directory, linuxInstallerFactory = { adapter })
        val file = Files.writeString(directory.resolve(replacement.fileName), "BB")
        DesktopUpdateService::class.java.getDeclaredField("preparedPackage").apply { isAccessible = true }.set(updates, file)
        DesktopAppService::class.java.getDeclaredField("updateService").apply { isAccessible = true }.set(service, updates)

        val rejected = owner.submit(request)
        assertEquals(0, prepares, "A stale request reached native authorization for B")
        assertEquals(ControlCode.CONFLICT, rejected.code)
        assertTrue(rejected.final)
        assertEquals(AppUpdatePhase.READY, actual.appUpdate.phase)
        assertFalse(owner.exitRequested)
        assertEquals(rejected, owner.submit(request))
        val malformed = request.command.copy(arguments = mapOf("if-prepared" to ControlValue.Text("broken")))
        assertEquals(ControlCode.INVALID_ARGUMENT, owner.submit(request.copy(requestId = "bad", command = malformed)).code)

        present(replacement)
        val rendered = snapshot()
        val gui = DesktopFrontendClient(owner, MutableStateFlow(rendered), MutableStateFlow(null))
        assertEquals(ControlCode.INTERACTION_REQUIRED, gui.installUpdate(rendered).code)
        assertEquals(1, prepares)
        // The binding participates in duplicate detection. An unguarded CLI
        // request with its own id still installs the currently prepared package.
        val plain = request.copy(command = ControlCommand(ControlOperationId.UPDATES_INSTALL))
        assertEquals(ControlCode.CONFLICT, owner.submit(plain).code)
        assertEquals(1, prepares)
        assertEquals(ControlCode.INTERACTION_REQUIRED, owner.submit(plain.copy(requestId = "cli")).code)
        assertEquals(2, prepares)
        assertFalse(owner.exitRequested)
    }
}
