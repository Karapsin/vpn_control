package com.kardinal.vpncontrol.data

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Test

class SingBoxInstallerTest {
    @Test fun standaloneProcessesUseTheUpdatedConscryptTrustStoreWhenPresent() {
        val binary = File("/lib/libsing-box.so")
        val config = File("/cache/candidate.json")
        val builder = SingBoxInstaller.process(binary, config) { true }
        assertEquals("/apex/com.android.conscrypt/cacerts", builder.environment()["SSL_CERT_DIR"])
        assertEquals(listOf(binary.path, "run", "-c", config.path), builder.command())
        assertEquals(File("/dev/null"), builder.redirectError().file())
        assertEquals(File("/dev/null"), builder.redirectOutput().file())
    }

    @Test fun olderDevicesKeepThePlatformDefaultRoots() {
        val process = SingBoxInstaller.process(File("binary"), File("config")) { false }
        assertEquals(System.getenv("SSL_CERT_DIR"), process.environment()["SSL_CERT_DIR"])
    }
}
