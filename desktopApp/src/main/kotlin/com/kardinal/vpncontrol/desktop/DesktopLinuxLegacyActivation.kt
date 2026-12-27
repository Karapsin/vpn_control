package com.kardinal.vpncontrol.desktop

import com.sun.jna.NativeLibrary
import com.sun.jna.Platform
import java.nio.channels.Channels
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.StandardOpenOption.READ
import java.nio.file.StandardOpenOption.WRITE
import java.nio.file.attribute.BasicFileAttributes
import java.util.UUID

/** A pre-controller Linux update could leave its old decimal port behind on exit.
 * Only a fresh GUI launch may retire it. Never connect to that port, change how
 * authenticated endpoints are read, or bootstrap from an ambiguous response.
 */
internal object DesktopLinuxLegacyActivation {
    fun retireIfStale(directory: Path) {
        if (!Platform.isLinux()) return
        val endpoint = directory.resolve("activation.port")
        val owner = directory.resolve("vpn-control.lock")
        // If any observation fails, leave the normal protocol refusal in place.
        try {
            val file = Files.readAttributes(endpoint, BasicFileAttributes::class.java, NOFOLLOW_LINKS)
            if (!file.isRegularFile || file.size() !in 1L..5L) return
            val uid = NativeLibrary.getInstance(Platform.C_LIBRARY_NAME).getFunction("geteuid").invokeInt(emptyArray())
            if (directory.toRealPath() != directory.toAbsolutePath().normalize()) return
            val parent = identity(directory, uid, directory = true)
            val portFile = identity(endpoint, uid)
            val lockFile = identity(owner, uid)
            val port = Files.newInputStream(endpoint, NOFOLLOW_LINKS).use { it.readNBytes(6).decodeToString() }
            if (port.toIntOrNull()?.takeIf { it in 1..65535 }?.toString() != port) return

            // The previous application and current controller both hold this lock
            // for their full lifetime. Do not create it or replace its PID.
            FileChannel.open(owner, READ, WRITE, NOFOLLOW_LINKS).use { channel ->
                val lock = channel.tryLock() ?: return
                lock.use {
                    val recorded = Channels.newInputStream(channel).readNBytes(21).decodeToString()
                    val pid = recorded.toIntOrNull() ?: return
                    if (pid <= 0 || pid.toString() != recorded || ProcessHandle.of(pid.toLong()).isPresent) return
                    if (!Files.notExists(Path.of("/proc", recorded), NOFOLLOW_LINKS)) return
                    if (lockFile != identity(owner, uid) || portFile != identity(endpoint, uid) ||
                        parent != identity(directory, uid, directory = true)) return
                    Files.move(endpoint, directory.resolve("activation.port.legacy-${UUID.randomUUID()}"), ATOMIC_MOVE)
                }
            }
        } catch (_: Exception) {
            // Missing, busy or untrusted metadata stays under normal endpoint handling.
        }
    }

    private fun identity(path: Path, uid: Int, directory: Boolean = false): Map<String, Any> {
        val attrs = Files.readAttributes(path, "unix:uid,mode,nlink,dev,ino,ctime,isDirectory,isRegularFile", NOFOLLOW_LINKS)
        require(attrs["uid"] == uid && (attrs["mode"] as Int) and 0x12 == 0) // no group or other writes
        if (directory) require(attrs["isDirectory"] == true)
        else require(attrs["isRegularFile"] == true && attrs["nlink"] == 1)
        return attrs
    }
}
