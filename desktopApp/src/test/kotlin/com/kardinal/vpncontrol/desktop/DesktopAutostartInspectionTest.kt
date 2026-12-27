package com.kardinal.vpncontrol.desktop

import com.kardinal.vpncontrol.control.ControlProtocolCodec
import com.kardinal.vpncontrol.model.ControlCode
import com.kardinal.vpncontrol.model.ControlPlatform
import com.kardinal.vpncontrol.model.ControlValue
import java.nio.file.Files
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class DesktopAutostartInspectionTest {
    @Test fun loginStateIsReadableUnderTheCommitRevisionAndSeparateFromPortableSettings() {
        val root = Files.createTempDirectory("login-inspection")
        val store = DesktopStateStore(root.resolve("workspace"))
        val file = root.resolve("autostart/vpn-control.desktop")
        val launcher = root.resolve("vpn-control")
        val manager = DesktopAutostartManager(configHome = root, platform = DesktopAutostartPlatform.LINUX,
            commandResolver = { launcher.toString() }, systemctlResolver = { null }, environment = { emptyMap() },
            executableChecker = { it == launcher }, workspaceDirectory = null)
        val owner = DesktopControllerOwner(DesktopAppServiceFactory.createForTesting(store,
            autostartManager = manager, controlPlatform = ControlPlatform.LINUX))
        val endpoint = root.resolve("activation.port")
        val server = assertNotNull(DesktopActivationServer.start(
            onShowWindow = { DesktopActivationShowResult.HEADLESS },
            onCliCommand = { runBlocking { owner.execute(it) } }, portFile = endpoint, controllerId = owner.controllerId,
        ))
        try {
            fun invoke(vararg args: String): com.kardinal.vpncontrol.model.ControlResult {
                val lines = mutableListOf<String>()
                val rc = DesktopCli.handleArgs(arrayOf("--json", "settings", *args), lines::add,
                    requestCommand = { DesktopActivationServer.requestCliCommand(it, endpoint) },
                    startHeadlessController = { error("Expected existing owner") })
                val result = ControlProtocolCodec.decodeResult(lines.single())
                assertEquals(result.code, if (rc == 0) ControlCode.OK else ControlCode.NOT_FOUND)
                return result
            }
            val portable = invoke("show").data
            assertFalse("autostart" in portable)
            val original = owner.service.controlMetadata().configurationRevision
            for ((step, enabled) in listOf(false, true, false).withIndex()) {
                if (step > 0) assertEquals(ControlCode.OK, invoke("set", "autostart", enabled.toString()).code)
                val read = invoke("show", "autostart")
                assertEquals(ControlCode.OK, read.code)
                assertEquals(mapOf<String, ControlValue>("autostart" to ControlValue.BooleanValue(enabled)), read.data)
                assertEquals(original + step, read.configurationRevision)
                assertEquals(enabled, owner.service.state.startOnBootEnabled)
                assertEquals(enabled, Files.exists(file))
                assertEquals(portable, invoke("show").data)
            }
            assertTrue(invoke("show", "unknown").data.isEmpty())
        } finally {
            server.close()
            owner.close()
            root.toFile().deleteRecursively()
        }
    }
}
