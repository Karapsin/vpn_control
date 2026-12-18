package com.kardinal.vpncontrol.desktop

import java.io.IOException
import java.nio.file.Path

/** Native handles, not Java symbolic-link classification, define this trust boundary. */
internal class DesktopWindowsInstallJobBackend(
    private val native: WindowsInstallNative = JnaWindowsInstallNative(),
    private val ancestry: WindowsAdmissionNative = JnaWindowsInstallAdmission(),
) : DesktopInstallJobBackend {
    fun defaultRoot(): Path = Path.of(canonical(native.programData()) + "\\vpn-control-install-jobs")

    override fun openRoot(root: Path, create: Boolean): DesktopInstallJobBackend.Directory {
        val expected = canonical(defaultRoot().toString())
        val requested = canonical(root.toString())
        require(requested.equals(expected, ignoreCase = true)) { "Untrusted installer root" }
        val pins = mutableListOf<Pin>()
        try {
            val components = requested.substring(3).split('\\')
            var path = requested.substring(0, 3)
            pins += openDirectory(path, strict = false)
            components.forEachIndexed { index, component ->
                path = path.trimEnd('\\') + "\\" + component
                val final = index == components.lastIndex
                val pin = try { openDirectory(path, strict = final) } catch (error: WindowsInstallNativeFailure) {
                    if (!create || !final || error.code != 2) throw error
                    native.createDirectory(path, WindowsInstallTrust.directorySddl, allowExisting = true)
                    openDirectory(path, strict = true)
                }
                pins += pin
            }
            return Directory(requested, pins)
        } catch (error: Throwable) {
            pins.asReversed().forEach(Pin::close)
            throw error
        }
    }

    private fun openDirectory(path: String, strict: Boolean): Pin {
        val handle = native.open(path, WindowsInstallNative.PINNED_DIRECTORY, shareDelete = false)
        try {
            val kind = if (strict) WindowsInstallTrust.Kind.DIRECTORY else WindowsInstallTrust.Kind.ANCESTOR
            val info = native.inspect(handle)
            try {
                WindowsInstallTrust.verify(info, kind)
                return Pin(handle)
            } catch (rejection: IllegalArgumentException) {
                if (strict) throw rejection
                // Only another principal's file, attribute or EA writes can request a witness.
                WindowsInstallTrust.verify(info, kind, ancestorPinnedNonEmpty = true)
                return Pin(handle, pinAncestorWitness(path, handle))
            }
        } catch (error: Throwable) { native.close(handle); throw error }
    }

    private fun pinAncestorWitness(path: String, parent: WindowsInstallNative.Handle): WindowsInstallNative.Handle {
        val canonicalParent = ancestry.canonicalPath(parent).trimEnd('\\')
        for (name in ancestry.children(path).take(4096)) {
            if (name.isBlank() || name in setOf(".", "..") || name.any { it in "\\/:\u0000" }) continue
            val child = runCatching {
                native.open(path.trimEnd('\\') + "\\" + name, WindowsInstallNative.PINNED_DIRECTORY, shareDelete = false)
            }.getOrNull() ?: continue
            var retained = false
            try {
                val info = native.inspect(child)
                require(info.disk && info.attributes and 0x400 == 0 && info.reparseTag == 0)
                require(ancestry.canonicalPath(child).substringBeforeLast('\\') == canonicalParent) { "Unlinked ancestor witness" }
                // Recheck metadata and ACL after the linked non-delete-sharing child
                // prevents the directory becoming empty (and thus becoming a reparse point).
                WindowsInstallTrust.verify(native.inspect(parent), WindowsInstallTrust.Kind.ANCESTOR, ancestorPinnedNonEmpty = true)
                require(ancestry.canonicalPath(parent).trimEnd('\\') == canonicalParent)
                retained = true
                return child
            } catch (_: IllegalArgumentException) {
                // Raced or unsuitable children prove nothing; fail closed if none qualify.
            } finally { if (!retained) native.close(child) }
        }
        error("Unpinned mutable installer ancestor")
    }

    private inner class Pin(val handle: WindowsInstallNative.Handle, val witness: WindowsInstallNative.Handle? = null) {
        private var references = 1
        @Synchronized fun retain(): Pin { check(references > 0); references++; return this }
        @Synchronized fun close() {
            check(references > 0)
            if (--references == 0) {
                try { witness?.let(native::close) } finally { native.close(handle) }
            }
        }
    }

    private inner class Directory(val path: String, val pins: List<Pin>) : WindowsInputCustodyDirectory {
        private var closed = false
        private fun ready() { check(!closed) }
        private fun child(name: String) = "$path\\$name"
        private fun retain() = pins.map(Pin::retain)
        @Synchronized override fun inputCustodyNativeId(): String {
            ready()
            WindowsInstallTrust.verify(native.inspect(pins.last().handle), WindowsInstallTrust.Kind.DIRECTORY)
            return (native as WindowsDeniedInputNative).deniedInputIdentity(pins.last().handle)
        }
        @Synchronized override fun openInputCustody(): DesktopInstallJobBackend.File {
            ready()
            return file(DesktopWindowsInputCustody.NAME, WindowsInstallNative.PINNED_READ,
                cancel = false, immutable = true)
        }
        @Synchronized override fun createJob(jobId: String): DesktopInstallJobBackend.Directory {
            ready(); require(DesktopInstallJobNames.validJob(jobId))
            native.createDirectory(child(jobId), WindowsInstallTrust.directorySddl, allowExisting = false)
            return openJob(jobId)
        }
        @Synchronized override fun openJob(jobId: String): DesktopInstallJobBackend.Directory {
            ready(); require(DesktopInstallJobNames.validJob(jobId))
            val pin = openDirectory(child(jobId), strict = true)
            return Directory(child(jobId), retain() + pin)
        }
        @Synchronized override fun createFile(name: String, purpose: DesktopInstallJobBackend.Purpose, clientPrincipal: String?): DesktopInstallJobBackend.File {
            ready(); DesktopInstallJobNames.requireCreate(name, purpose)
            require(clientPrincipal == null || purpose == DesktopInstallJobBackend.Purpose.CANCEL)
            val cancel = purpose == DesktopInstallJobBackend.Purpose.CANCEL
            val sddl = if (cancel) WindowsInstallTrust.cancelSddl(clientPrincipal) else WindowsInstallTrust.statusSddl
            return file(name, WindowsInstallNative.READ_WRITE, create = true, sddl = sddl,
                cancel = cancel, clientPrincipal = clientPrincipal, cancelWrite = if (cancel) 0 else null)
        }
        @Synchronized override fun openFile(name: String, write: Boolean): DesktopInstallJobBackend.File {
            ready(); DesktopInstallJobNames.requireReadable(name)
            require(!write || name == DesktopInstallJobNames.CANCEL)
            return file(name, if (write) WindowsInstallNative.READ_WRITE else WindowsInstallNative.READ,
                cancel = name == DesktopInstallJobNames.CANCEL, cancelWrite = if (write) 1 else null,
                retryStatus = !write && name == DesktopInstallJobNames.STATUS)
        }
        private fun file(name: String, access: Int, create: Boolean = false, sddl: String? = null,
            cancel: Boolean, clientPrincipal: String? = null, cancelWrite: Int? = null, immutable: Boolean = false,
            retryStatus: Boolean = false): File {
            val handle = native.open(child(name), access, shareDelete = !cancel && !immutable, createSddl = if (create) requireNotNull(sddl) else null)
            try {
                val info = native.inspect(handle)
                if (!retryStatus || info.links != 0) {
                    WindowsInstallTrust.verify(info, if (cancel) WindowsInstallTrust.Kind.CANCEL else WindowsInstallTrust.Kind.STATUS, clientPrincipal)
                    if (cancel && !create) require(info.size == 1L) { "Invalid cancellation file" }
                    return File(handle, retain(), cancel, access == WindowsInstallNative.READ_WRITE, cancelWrite, immutable)
                }
            } catch (error: Throwable) { native.close(handle); throw error }
            // The coordinator may have replaced status.json after open but before initial inspection.
            // Discard this handle unread. Reopen once through the same pinned job and require full admission.
            native.close(handle)
            return file(name, access, cancel = false)
        }
        @Synchronized override fun replaceFile(tempName: String, targetName: String) {
            ready(); require(DesktopInstallJobNames.validTemp(tempName) && targetName == DesktopInstallJobNames.STATUS)
            // Validate an existing destination too; the pinned strict directory excludes user substitution.
            try { openFile(targetName).close() } catch (error: WindowsInstallNativeFailure) { if (error.code != 2) throw error }
            val source = native.open(child(tempName), WindowsInstallNative.DELETE, shareDelete = true)
            try {
                WindowsInstallTrust.verify(native.inspect(source), WindowsInstallTrust.Kind.STATUS)
                native.rename(source, pins.last().handle, targetName)
            } finally { native.close(source) }
        }
        @Synchronized override fun deleteFile(name: String) {
            ready(); require(name == DesktopInstallJobNames.STATUS || name == DesktopInstallJobNames.CANCEL || DesktopInstallJobNames.validTemp(name))
            val handle = native.open(child(name), WindowsInstallNative.DELETE, shareDelete = true)
            try {
                WindowsInstallTrust.verify(native.inspect(handle), if (name == DesktopInstallJobNames.CANCEL) WindowsInstallTrust.Kind.CANCEL else WindowsInstallTrust.Kind.STATUS)
                native.delete(handle)
            } finally { native.close(handle) }
        }
        @Synchronized override fun close() { if (!closed) { closed = true; pins.asReversed().forEach(Pin::close) } }
    }

    private inner class File(val handle: WindowsInstallNative.Handle, val pins: List<Pin>,
        val cancel: Boolean, val writable: Boolean, val cancelWrite: Int?, val immutable: Boolean = false) : DesktopInstallJobBackend.File {
        private var closed = false
        @Synchronized override fun readBounded(maxBytes: Int): ByteArray {
            check(!closed); require(maxBytes in 0..1_048_576)
            val info = native.inspect(handle)
            // Admission verified one link before constructing this retained handle.
            // POSIX receipt replacement unlinks the old object while readers retain
            // it. Only that read-only status capability may observe zero links;
            // new opens, writers, cancellation and multiple links stay forbidden.
            val policyInfo = if (!cancel && !writable && !immutable && info.links == 0) info.copy(links = 1) else info
            WindowsInstallTrust.verify(policyInfo, if (cancel) WindowsInstallTrust.Kind.CANCEL else WindowsInstallTrust.Kind.STATUS)
            require(info.size <= maxBytes && (!cancel || info.size == 1L)) { "Installer file exceeds bound" }
            val bytes = native.read(handle, maxBytes + 1)
            require(bytes.size <= maxBytes && native.inspect(handle).size <= maxBytes) { "Installer file grew beyond bound" }
            return bytes
        }
        @Synchronized override fun writeExact(bytes: ByteArray) {
            check(!closed && writable); require(bytes.size <= 1_048_576)
            if (cancel) require(bytes.size == 1 && bytes[0].toInt() == cancelWrite) { "Invalid cancellation write" }
            WindowsInstallTrust.verify(native.inspect(handle), if (cancel) WindowsInstallTrust.Kind.CANCEL else WindowsInstallTrust.Kind.STATUS)
            native.writeAndSync(handle, bytes)
        }
        @Synchronized override fun close() {
            if (!closed) { closed = true; try { native.close(handle) } finally { pins.asReversed().forEach(Pin::close) } }
        }
    }

    companion object {
        internal fun canonical(path: String): String {
            val value = path.replace('/', '\\')
            require(Regex("^[A-Za-z]:\\\\[^:]*$").matches(value)) { "Only local absolute DOS paths are supported" }
            require(value.length <= 240 && !value.any { it.code < 32 })
            val components = value.substring(3).split('\\')
            require(components.all { it.isNotBlank() && it != "." && it != ".." && !it.endsWith('.') && !it.endsWith(' ') })
            require(components.none { Regex("(?i)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\\..*)?").matches(it) })
            return value
        }
    }
}

internal data class WindowsInstallAce(val type: Int, val flags: Int, val mask: Int, val sid: String)
internal data class WindowsInstallInfo(val directory: Boolean, val attributes: Int = 0, val reparseTag: Int = 0,
    val owner: String, val dacl: List<WindowsInstallAce>?, val size: Long = 0, val links: Int = 1, val disk: Boolean = true)

internal object WindowsInstallTrust {
    enum class Kind { ANCESTOR, DIRECTORY, STATUS, CANCEL }
    private val trusted = setOf("S-1-5-18", "S-1-5-32-544")
    // Windows may own the volume root through this exact service identity. This
    // exception grants neither product-object ownership nor additional ACE rights.
    private const val TRUSTED_INSTALLER = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
    private const val WRITE_DATA = 0x2
    // FILE_ADD_SUBDIRECTORY (FILE_APPEND_DATA): another principal may only add folders, and cannot set a reparse point.
    private const val ADD_SUBDIRECTORY = 0x4
    // FILE_ADD_FILE (= FILE_WRITE_DATA), FILE_WRITE_EA and FILE_WRITE_ATTRIBUTES. FSCTL_SET_REPARSE_POINT accepts a
    // handle with FILE_WRITE_DATA or FILE_WRITE_ATTRIBUTES on an empty folder ([MS-FSA] 2.1.5.10.37), and folder pins
    // share writes, so these are harmless on an ancestor only beside a retained child that keeps it non-empty.
    private const val NON_EMPTY_ONLY = 0x112
    private const val MUTATION = 0x500D0156 // GENERIC_WRITE/ALL, DELETE, WRITE_DAC/OWNER, write/append/EA/attributes/delete-child
    private const val INHERIT_ONLY = 0x8
    private const val CLIENT_MASK = 0x00120083 // Read/write data, read attributes/control, synchronize; nothing else.
    private val READ_MASK = 0xA01200A9.toInt() // Generic read/execute plus their concrete file rights.
    val directorySddl = "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)"
    val statusSddl = "O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GR;;;BU)"
    fun cancelSddl(principal: String?): String {
        require(principal == null || validClientSid(principal))
        return "O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)" +
            if (principal == null) "" else "(A;;0x00120083;;;$principal)"
    }
    private fun validClientSid(sid: String) = Regex("S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+").matches(sid)

    fun verify(info: WindowsInstallInfo, kind: Kind, expectedClient: String? = null,
        ancestorPinnedNonEmpty: Boolean = false,
    ) {
        require(!ancestorPinnedNonEmpty || kind == Kind.ANCESTOR)
        require(info.disk && info.attributes and 0x400 == 0 && info.reparseTag == 0) { "Reparse/device path rejected" }
        require(info.owner in trusted || kind == Kind.ANCESTOR && info.owner == TRUSTED_INSTALLER) { "Untrusted installer owner" }
        require(info.directory == (kind == Kind.ANCESTOR || kind == Kind.DIRECTORY)) { "Unexpected installer object type" }
        require(info.directory || info.links == 1) { "Hard-linked installer file rejected" }
        val acl = requireNotNull(info.dacl) { "Unrestricted installer DACL" }
        val writers = mutableSetOf<String>()
        for (ace in acl) {
            require(ace.type == 0 || ace.type == 1) { "Unsupported installer ACE" }
            if (ace.flags and INHERIT_ONLY != 0 || ace.type == 1 || ace.sid in trusted) continue
            // FILE_WRITE_DATA (FILE_ADD_FILE) and FILE_WRITE_ATTRIBUTES can set a reparse point. Allow another
            // principal those and EA writes on an ancestor only after a retained non-delete-sharing child proves
            // this directory cannot empty. Caller must also verify child/parent canonical linkage and re-inspect
            // the parent.
            val harmlessAncestor = ADD_SUBDIRECTORY or if (ancestorPinnedNonEmpty) NON_EMPTY_ONLY else 0
            val allowed = READ_MASK or when (kind) { Kind.ANCESTOR -> harmlessAncestor; Kind.CANCEL -> WRITE_DATA; else -> 0 }
            require(ace.mask and allowed.inv() == 0) { "Unsupported installer access mask" }
            val dangerous = ace.mask and MUTATION
            if (kind == Kind.ANCESTOR && dangerous and harmlessAncestor.inv() == 0) continue
            if (kind == Kind.CANCEL && dangerous == WRITE_DATA && ace.mask and CLIENT_MASK.inv() == 0 && validClientSid(ace.sid)) {
                writers += ace.sid
                continue
            }
            require(dangerous == 0) { "Untrusted installer mutation rights" }
        }
        require(writers.size <= 1 && (expectedClient == null || writers == setOf(expectedClient))) { "Unexpected cancellation principal" }
    }
}

internal class WindowsInstallNativeFailure(val code: Int) : IOException("Windows installer IPC failed ($code)")

/** Injectable boundary lets deterministic tests verify flags, native metadata rejection and handle lifetime. */
internal interface WindowsInstallNative {
    interface Handle
    fun programData(): String
    fun open(path: String, access: Int, shareDelete: Boolean, createSddl: String? = null): Handle
    fun createDirectory(path: String, sddl: String, allowExisting: Boolean)
    fun inspect(handle: Handle): WindowsInstallInfo
    fun read(handle: Handle, limit: Int): ByteArray
    fun writeAndSync(handle: Handle, bytes: ByteArray)
    fun rename(handle: Handle, directory: Handle, name: String)
    fun delete(handle: Handle)
    fun close(handle: Handle)
    companion object {
        // INSPECT: an object pin that denies writers and (unless asked) deleters: images, helpers,
        // manifests, the endpoint descriptor and exact private lookups.
        const val INSPECT = 0; const val READ = 1; const val READ_WRITE = 2; const val DELETE = 3
        /** Existing immutable input only: deny write/delete sharing for the retained handle lifetime. */
        const val PINNED_READ = 4
        /** Retained folder pin (ancestry, or a non-emptiness witness): lists and shares read and write,
         *  never delete. Nobody can rename or delete the pinned object while it is held, and other
         *  programs may still create, rename or hard-link entries into the folder. */
        const val PINNED_DIRECTORY = 5
    }
}
