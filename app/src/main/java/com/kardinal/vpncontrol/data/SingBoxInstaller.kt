package com.kardinal.vpncontrol.data

import android.content.Context
import java.io.File

object SingBoxInstaller {
    private const val BUNDLED_LIB_NAME = "libsing-box.so"
    private const val CONSCRYPT_ROOTS = "/apex/com.android.conscrypt/cacerts"

    internal fun process(
        binary: File,
        config: File,
        hasConscryptRoots: () -> Boolean = { !File(CONSCRYPT_ROOTS).list().isNullOrEmpty() },
    ): ProcessBuilder = ProcessBuilder(binary.absolutePath, "run", "-c", config.absolutePath)
        .redirectOutput(File("/dev/null"))
        .redirectError(File("/dev/null"))
        .apply {
            // The standalone Go client otherwise reads the older system partition,
            // missing platform roots installed through Android's Conscrypt module.
            if (hasConscryptRoots()) environment()["SSL_CERT_DIR"] = CONSCRYPT_ROOTS
        }

    fun resolveBinary(context: Context): File {
        val nativeLib = File(context.applicationInfo.nativeLibraryDir, BUNDLED_LIB_NAME)
        if (!nativeLib.exists()) {
            error("Bundled sing-box native library not found at ${nativeLib.absolutePath}")
        }

        // Remove any stale copied binary so the app never falls back to an SELinux-blocked path.
        val staleCopy = RuntimeFiles.singBoxBinary(context)
        if (staleCopy.exists()) {
            staleCopy.delete()
        }

        return nativeLib
    }
}
