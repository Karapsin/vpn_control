package com.kardinal.vpncontrol.desktop

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.util.Locale
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory
import kotlin.io.path.name

internal class DesktopAutostartManager(
    private val configHome: Path = defaultConfigHome(),
    private val commandResolver: () -> String? = ::resolveLaunchCommand,
    private val platform: DesktopAutostartPlatform = currentAutostartPlatform(),
    private val processStarter: (List<String>) -> Process = ::startAutostartProcess,
    private val commandTimeoutMillis: Long = AUTOSTART_COMMAND_TIMEOUT_MILLIS,
    private val commandRunner: (List<String>) -> DesktopAutostartCommandResult = { command ->
        runAutostartCommand(command, processStarter, commandTimeoutMillis)
    },
    private val systemctlResolver: () -> Path? = ::platformSystemctl,
    private val executableChecker: (Path) -> Boolean = Files::isExecutable,
    private val environment: () -> Map<String, String> = System::getenv,
    private val workspaceDirectory: Path? = DesktopWorkspacePaths.overrideDirectory(),
    private val windowsTaskLockFile: Path = configHome.resolve("vpn-control-windows-autostart.lock"),
    private val windowsTaskLockAcquirer: (Path) -> AutoCloseable? = { DesktopSingleInstanceLock.acquire(it) },
) {
    private val autostartFile = configHome
        .resolve("autostart")
        .resolve("vpn-control.desktop")
    private val systemdServiceFile = configHome
        .resolve("systemd")
        .resolve("user")
        .resolve("vpn-control.service")
    private val systemdWantsFile = systemdServiceFile.parent
        .resolve("default.target.wants")
        .resolve("vpn-control.service")
    private val i3ConfigFile = configHome
        .resolve("i3")
        .resolve("config")

    fun isEnabled(): Boolean {
        return when (platform) {
            DesktopAutostartPlatform.LINUX -> isLinuxAutostartEnabled()
            // Inspection is deliberately read-only. A user explicitly enabling startup may
            // migrate the legacy Run entry, but ordinary application startup never does.
            DesktopAutostartPlatform.WINDOWS -> isWindowsTaskEnabled() || isWindowsRunEnabled()
            DesktopAutostartPlatform.UNSUPPORTED -> false
        }
    }

    /** Queries configuration without migrating entries, deleting files, or repairing i3 setup. */
    fun inspectEnabled(): Boolean = when (platform) {
        DesktopAutostartPlatform.LINUX -> isXdgAutostartEnabled() || isI3AutostartEnabled() || legacyLinuxSystemdAutostartExists()
        DesktopAutostartPlatform.WINDOWS -> isWindowsTaskEnabled() || isWindowsRunEnabled()
        DesktopAutostartPlatform.UNSUPPORTED -> false
    }

    fun setEnabled(enabled: Boolean): Result<Boolean> {
        return runCatching {
            when (platform) {
                DesktopAutostartPlatform.LINUX -> setLinuxAutostartEnabled(enabled)
                DesktopAutostartPlatform.WINDOWS -> setWindowsTaskEnabled(enabled)
                DesktopAutostartPlatform.UNSUPPORTED -> error("Start on login is not supported on this desktop platform.")
            }
        }
    }

    /** Explicit enable/repair only. Startup inspection deliberately never changes an existing task. */
    internal fun migrateOwnedWindowsHighestTaskToOrdinaryUser(): Result<Boolean> = runCatching {
        check(platform == DesktopAutostartPlatform.WINDOWS) { "Windows autostart is unavailable on this platform." }
        withWindowsTaskLock {
            val command = commandResolver()?.takeIf(String::isNotBlank)
                ?: error("Could not resolve the desktop app launcher path.")
            migrateOwnedWindowsHighestTaskToOrdinaryUserLocked(command)
        }
    }

    private fun isLinuxAutostartEnabled(): Boolean {
        val xdgEntryExists = pathExistsOrSymlink(autostartFile)
        val xdgEntryEnabled = isXdgAutostartEnabled()
        val legacySystemdExists = legacyLinuxSystemdAutostartExists()
        if (legacySystemdExists) {
            if (!xdgEntryExists || !xdgEntryEnabled) {
                runCatching { setXdgAutostartEnabled(true) }
            }
            deleteLegacyLinuxSystemdAutostart()
        }
        val currentXdgEntryEnabled = isXdgAutostartEnabled()
        if (currentXdgEntryEnabled && isI3Session() && !isI3AutostartEnabled()) {
            runCatching { setI3AutostartEnabled(true) }
        }
        return currentXdgEntryEnabled || isI3AutostartEnabled()
    }

    private fun setLinuxAutostartEnabled(enabled: Boolean): Boolean {
        return if (enabled) {
            setXdgAutostartEnabled(true)
            if (isI3Session()) {
                setI3AutostartEnabled(true)
            }
            deleteLegacyLinuxSystemdAutostart()
            true
        } else {
            Files.deleteIfExists(autostartFile)
            setI3AutostartEnabled(false)
            deleteLegacyLinuxSystemdAutostart()
            false
        }
    }

    private fun isXdgAutostartEnabled(): Boolean {
        if (!Files.exists(autostartFile)) return false
        val content = runCatching { Files.readString(autostartFile) }.getOrDefault("")
        if (content.lineSequence().any { line ->
            line.trim().equals("Hidden=true", ignoreCase = true)
        }) {
            return false
        }
        val command = desktopEntryExecCommand(content) ?: return false
        return runCatching { executableChecker(Paths.get(command)) }.getOrDefault(false)
    }

    private fun setXdgAutostartEnabled(enabled: Boolean): Boolean {
        return if (enabled) {
            val command = commandResolver()?.takeIf(String::isNotBlank)
                ?: error("Could not resolve the desktop app launcher path.")
            Files.createDirectories(autostartFile.parent)
            Files.writeString(autostartFile, desktopEntry(command))
            true
        } else {
            Files.deleteIfExists(autostartFile)
            false
        }
    }

    private fun isI3AutostartEnabled(): Boolean {
        if (!Files.exists(i3ConfigFile)) return false
        val content = runCatching { Files.readString(i3ConfigFile) }.getOrDefault("")
        val block = managedI3AutostartBlock(content) ?: return false
        return block.lineSequence().any { line ->
            val command = i3ExecCommand(line) ?: return@any false
            line.contains("--autostart") &&
                runCatching { executableChecker(Paths.get(command)) }.getOrDefault(false)
        }
    }

    private fun setI3AutostartEnabled(enabled: Boolean): Boolean {
        if (enabled) {
            val command = commandResolver()?.takeIf(String::isNotBlank)
                ?: error("Could not resolve the desktop app launcher path.")
            Files.createDirectories(i3ConfigFile.parent)
            val content = runCatching { Files.readString(i3ConfigFile) }.getOrDefault("")
            Files.writeString(i3ConfigFile, withManagedI3AutostartBlock(content, command))
            return true
        }

        if (!Files.exists(i3ConfigFile)) return false
        val content = runCatching { Files.readString(i3ConfigFile) }.getOrDefault("")
        if (managedI3AutostartBlock(content) == null) return false
        Files.writeString(i3ConfigFile, withoutManagedI3AutostartBlock(content))
        return false
    }

    private fun isI3Session(): Boolean {
        val env = environment()
        if (!env["I3SOCK"].isNullOrBlank()) return true
        return listOf(env["XDG_CURRENT_DESKTOP"], env["DESKTOP_SESSION"])
            .filterNotNull()
            .any { value ->
                value.lowercase(Locale.ROOT)
                    .split(':', ';', ',', ' ')
                    .any { it == "i3" }
            }
    }

    private fun managedI3AutostartBlock(content: String): String? {
        val lines = content.lines()
        val start = lines.indexOfFirst { it.trim() == I3_AUTOSTART_BEGIN }
        if (start < 0) return null
        val end = lines.drop(start + 1).indexOfFirst { it.trim() == I3_AUTOSTART_END }
        if (end < 0) return null
        return lines.subList(start + 1, start + 1 + end).joinToString("\n")
    }

    private fun withManagedI3AutostartBlock(content: String, command: String): String {
        val stripped = withoutManagedI3AutostartBlock(content).trimEnd()
        val block = """
            |$I3_AUTOSTART_BEGIN
            |${i3AutostartExecLine(command, workspaceDirectory)}
            |$I3_AUTOSTART_END
        """.trimMargin()
        return listOf(stripped, block)
            .filter(String::isNotBlank)
            .joinToString("\n\n")
            .let { if (it.isBlank()) "" else "$it\n" }
    }

    private fun withoutManagedI3AutostartBlock(content: String): String {
        val kept = mutableListOf<String>()
        var inBlock = false
        content.lines().forEach { line ->
            when {
                line.trim() == I3_AUTOSTART_BEGIN -> inBlock = true
                inBlock && line.trim() == I3_AUTOSTART_END -> inBlock = false
                !inBlock -> kept += line
            }
        }
        return kept.joinToString("\n").trimEnd() + "\n"
    }

    private fun i3ExecCommand(line: String): String? {
        val trimmed = line.trim()
        if (!trimmed.startsWith("exec ")) return null
        val command = trimmed
            .removePrefix("exec")
            .trim()
            .removePrefix("--no-startup-id")
            .trim()
        return i3ShellWrapperCommand(command)
    }

    private fun i3ShellWrapperCommand(command: String): String? {
        val words = splitShellWords(command) ?: return null
        if (words.size != 5 && words.size != 6) return null
        if (words[0] != "sh" || words[1] != "-c") return null
        val script = if (words.size == 5) I3_SHELL_SCRIPT else I3_WORKSPACE_SHELL_SCRIPT
        if (words[2] != script || words[3] != I3_SHELL_ARG0) return null
        return words[4].takeIf(String::isNotBlank)
    }

    private fun splitShellWords(value: String): List<String>? {
        val words = mutableListOf<String>()
        val current = StringBuilder()
        var index = 0
        var quote: Char? = null
        var tokenStarted = false

        while (index < value.length) {
            val char = value[index]
            when {
                quote == '\'' -> {
                    if (char == '\'') {
                        quote = null
                    } else {
                        current.append(char)
                    }
                }
                quote == '"' -> {
                    when {
                        char == '"' -> quote = null
                        char == '\\' && index + 1 < value.length -> {
                            current.append(value[index + 1])
                            index += 1
                        }
                        else -> current.append(char)
                    }
                }
                char.isWhitespace() -> {
                    if (tokenStarted) {
                        words += current.toString()
                        current.clear()
                        tokenStarted = false
                    }
                }
                char == '\'' || char == '"' -> {
                    quote = char
                    tokenStarted = true
                }
                char == '\\' && index + 1 < value.length -> {
                    current.append(value[index + 1])
                    index += 1
                    tokenStarted = true
                }
                else -> {
                    current.append(char)
                    tokenStarted = true
                }
            }
            index += 1
        }

        if (quote != null) return null
        if (tokenStarted) words += current.toString()
        return words
    }

    private fun legacyLinuxSystemdAutostartExists(): Boolean {
        return pathExistsOrSymlink(systemdServiceFile) || pathExistsOrSymlink(systemdWantsFile)
    }

    private fun deleteLegacyLinuxSystemdAutostart() {
        if (!legacyLinuxSystemdAutostartExists()) return
        disableSystemdUserService()
        Files.deleteIfExists(systemdWantsFile)
        Files.deleteIfExists(systemdServiceFile)
        reloadSystemdUser()
    }

    private fun disableSystemdUserService() {
        val systemctl = systemctlResolver() ?: return
        commandRunner(listOf(systemctl.toString(), "--user", "disable", "vpn-control.service"))
    }

    private fun pathExistsOrSymlink(path: Path): Boolean {
        return Files.exists(path) || Files.isSymbolicLink(path)
    }

    private fun reloadSystemdUser() {
        val systemctl = systemctlResolver() ?: return
        commandRunner(listOf(systemctl.toString(), "--user", "daemon-reload"))
    }

    private fun desktopEntry(command: String): String {
        return """
            |[Desktop Entry]
            |Type=Application
            |Version=1.0
            |Name=VPN Control
            |Comment=Start VPN Control at login
            |Exec=${quoteDesktopExec(command)} --autostart${workspaceDirectory?.let { " --state-dir ${quoteDesktopExec(it.toString())}" } ?: ""}
            |Terminal=false
            |Categories=Network;
            |X-GNOME-Autostart-enabled=true
            |
        """.trimMargin()
    }

    private fun isWindowsRunEnabled(): Boolean = commandResolver()?.takeIf(String::isNotBlank)?.let { command ->
        inspectWindowsRunOwnership(command) is WindowsRunOwnership.Owned
    } ?: false

    private fun isWindowsTaskEnabled(): Boolean = commandResolver()?.takeIf(String::isNotBlank)?.let { command ->
        when (inspectWindowsTaskOwnership(command)) {
            is WindowsTaskOwnership.OwnedHighest, is WindowsTaskOwnership.OwnedOrdinary -> true
            else -> false
        }
    } ?: false

    private fun setWindowsTaskEnabled(enabled: Boolean): Boolean = withWindowsTaskLock {
        if (enabled) {
            val command = commandResolver()?.takeIf(String::isNotBlank)
                ?: error("Could not resolve the desktop app launcher path.")
            // Validate a same-named legacy value before creating a task; otherwise a later
            // ownership failure would leave a partial migration behind.
            when (val runOwnership = inspectWindowsRunOwnership(command)) {
                WindowsRunOwnership.Absent, WindowsRunOwnership.Owned -> Unit
                is WindowsRunOwnership.Unknown -> error(runOwnership.reason)
            }
            when (val ownership = inspectWindowsTaskOwnership(command)) {
                is WindowsTaskOwnership.Absent -> createWindowsTask(command)
                is WindowsTaskOwnership.OwnedOrdinary -> Unit
                is WindowsTaskOwnership.OwnedHighest -> migrateOwnedWindowsHighestTaskToOrdinaryUserLocked(command)
                is WindowsTaskOwnership.Unknown -> error(ownership.reason)
            }
            deleteWindowsRunEntryIfPresent()
            true
        } else {
            val command = commandResolver()?.takeIf(String::isNotBlank)
                ?: error("Could not resolve the desktop app launcher path.")
            when (val ownership = inspectWindowsTaskOwnership(command)) {
                is WindowsTaskOwnership.Absent -> Unit
                is WindowsTaskOwnership.OwnedOrdinary, is WindowsTaskOwnership.OwnedHighest -> {
                    val result = commandRunner(
                        listOf("schtasks", "/Delete", "/TN", WINDOWS_TASK_NAME, "/F"),
                    )
                    if (result.exitCode != 0) {
                        error(result.output.ifBlank { "Failed to delete Windows startup scheduled task." })
                    }
                }
                is WindowsTaskOwnership.Unknown -> error(ownership.reason)
            }
            deleteWindowsRunEntryIfPresent()
            false
        }
    }

    /**
     * DESKTOP-003: the task is per-user. A legacy task (HighestAvailable, a logon trigger for any user, registered by the
     * elevated pre-migration app) is re-registered from its own exported XML with only two changes: RunLevel
     * LeastPrivilege and the logon trigger narrowed to this user. Action, settings, Enabled state and security
     * descriptor stay. An unelevated token may register exactly that shape with an interactive token and no password;
     * `schtasks /Change` would prompt for a run-as password (native 06ef5879 hung there), and an any-user trigger needs
     * an administrator. The registration replaces the task in one step and nothing is ever deleted first.
     */
    private fun migrateOwnedWindowsHighestTaskToOrdinaryUserLocked(command: String): Boolean {
        val first = inspectWindowsTaskOwnership(command)
        check(first is WindowsTaskOwnership.OwnedHighest) { first.reason }
        val second = inspectWindowsTaskOwnership(command)
        check(second is WindowsTaskOwnership.OwnedHighest && second.xml == first.xml) { "CONFLICT" }
        val user = currentWindowsUser() ?: error("UNAVAILABLE")
        val migrated = WindowsTaskXml.ordinaryUserMigration(first.xml, user) ?: error("CONFLICT")
        registerWindowsTaskXml(migrated, replace = true)
        val (after, afterXml) = inspectWindowsTask(command)
        check(after is WindowsTaskOwnership.OwnedOrdinary && afterXml != null &&
            WindowsTaskXml.logonTriggerNamesUser(afterXml, user)) { "CONFLICT" }
        // Native Windows evidence must verify the task DACL is preserved; XML inspection cannot do that.
        return true
    }

    private fun <T> withWindowsTaskLock(action: () -> T): T {
        val lock = windowsTaskLockAcquirer(windowsTaskLockFile) ?: error("BUSY")
        lock.use { return action() }
    }

    /** A fresh task has the same per-user shape a migration leaves (DESKTOP-003); `schtasks /SC ONLOGON` is any-user. */
    private fun createWindowsTask(command: String) {
        val user = currentWindowsUser() ?: error("UNAVAILABLE")
        // No /F: the task was just inspected absent, and a task that appeared since is never replaced unverified.
        registerWindowsTaskXml(WindowsTaskXml.ordinaryTask(command, windowsTaskArguments(workspaceDirectory), user.sid), replace = false)
    }

    private fun registerWindowsTaskXml(xml: String, replace: Boolean) {
        val file = Files.createTempFile("vpn-control-autostart-", ".xml")
        try {
            // schtasks /XML reads the UTF-16 documents Task Scheduler itself exports: a little-endian BOM.
            Files.write(file, byteArrayOf(0xFF.toByte(), 0xFE.toByte()) + xml.toByteArray(Charsets.UTF_16LE))
            val result = commandRunner(listOf("schtasks", "/Create", "/TN", WINDOWS_TASK_NAME, "/XML", file.toString()) +
                if (replace) listOf("/F") else emptyList())
            if (result.exitCode != 0) error(result.output.ifBlank { "Failed to register Windows startup scheduled task." })
        } finally {
            Files.deleteIfExists(file)
        }
    }

    private fun inspectWindowsTaskOwnership(command: String): WindowsTaskOwnership = inspectWindowsTask(command).first

    private fun inspectWindowsTask(command: String): Pair<WindowsTaskOwnership, String?> {
        val result = commandRunner(listOf("schtasks", "/Query", "/TN", WINDOWS_TASK_NAME, "/XML"))
        if (result.exitCode != 0) return (if (WindowsAutostartReadOnlyProbe.taskAbsent(commandRunner)) WindowsTaskOwnership.Absent
        else WindowsTaskOwnership.Unknown("UNAVAILABLE")) to null
        val user = currentWindowsUser()
            ?: return WindowsTaskOwnership.Unknown("UNAVAILABLE") to null
        return WindowsTaskXml.inspect(result.output, command, windowsTaskArguments(workspaceDirectory), user.sid, user.name) to result.output
    }

    private fun inspectWindowsRunOwnership(command: String): WindowsRunOwnership {
        val result = commandRunner(listOf("reg", "query", WINDOWS_RUN_KEY, "/v", WINDOWS_RUN_VALUE))
        if (result.exitCode != 0) return if (WindowsAutostartReadOnlyProbe.runValueAbsent(commandRunner)) WindowsRunOwnership.Absent
        else WindowsRunOwnership.Unknown("UNAVAILABLE")
        val values = result.output.lineSequence().map(String::trim).filter { it.isNotEmpty() }
            .mapNotNull { WINDOWS_RUN_ENTRY.matchEntire(it)?.groupValues?.get(1) }.toList()
        return when {
            values.size != 1 -> WindowsRunOwnership.Unknown("CONFLICT")
            windowsIdentity(values.single()) != windowsIdentity(windowsScheduledTaskCommand(command, workspaceDirectory)) ->
                WindowsRunOwnership.Unknown("CONFLICT")
            else -> WindowsRunOwnership.Owned
        }
    }

    private fun currentWindowsUser(): WindowsUser? {
        val result = commandRunner(listOf("whoami.exe", "/user", "/fo", "csv", "/nh"))
        if (result.exitCode != 0) return null
        val match = WHOAMI_USER.matchEntire(result.output.trim()) ?: return null
        return WindowsUser(match.groupValues[1], match.groupValues[2])
    }

    private fun deleteWindowsRunEntryIfPresent() {
        val command = commandResolver()?.takeIf(String::isNotBlank)
            ?: error("UNAVAILABLE")
        when (val ownership = inspectWindowsRunOwnership(command)) {
            WindowsRunOwnership.Absent -> return
            WindowsRunOwnership.Owned -> Unit
            is WindowsRunOwnership.Unknown -> error(ownership.reason)
        }
        val result = commandRunner(
            listOf("reg", "delete", WINDOWS_RUN_KEY, "/v", WINDOWS_RUN_VALUE, "/f"),
        )
        if (result.exitCode != 0) {
            error(result.output.ifBlank { "Failed to delete Windows startup registry entry." })
        }
    }

    companion object {
        fun default(): DesktopAutostartManager = DesktopAutostartManager()

        private const val WINDOWS_RUN_KEY = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
        private const val WINDOWS_RUN_VALUE = "VPN Control"
        private const val WINDOWS_TASK_NAME = "VPN Control"
        private val WINDOWS_RUN_ENTRY = Regex("^VPN Control\\s+REG_SZ\\s+(.+)$", RegexOption.IGNORE_CASE)
        private val WHOAMI_USER = Regex("^\"([^\"]*)\",\"(S-[0-9]+-(?:[0-9]+-)*[0-9]+)\"$")
        private const val I3_AUTOSTART_BEGIN = "# VPN Control autostart: begin"
        private const val I3_AUTOSTART_END = "# VPN Control autostart: end"
        private const val I3_SHELL_SCRIPT = "exec \"\$1\" --autostart"
        private const val I3_WORKSPACE_SHELL_SCRIPT = "exec \"\$1\" --autostart --state-dir \"\$2\""
        private const val I3_SHELL_ARG0 = "vpn-control-i3"

        private fun defaultConfigHome(): Path {
            val xdgConfigHome = System.getenv("XDG_CONFIG_HOME")
                ?.split(':')
                ?.firstOrNull(String::isNotBlank)
            return if (xdgConfigHome != null) {
                Paths.get(xdgConfigHome)
            } else {
                Paths.get(System.getProperty("user.home"), ".config")
            }
        }

        private fun resolveLaunchCommand(): String? {
            platformLaunchCandidates().firstOrNull(Files::isExecutable)?.let { return it.toString() }
            val command = ProcessHandle.current().info().command().orElse(null)?.takeIf(String::isNotBlank)
                ?: return null
            val commandName = runCatching { Paths.get(command).name.lowercase(Locale.ROOT) }.getOrDefault("")
            if (commandName == "java" || commandName == "java.exe" || commandName == "javaw.exe") {
                return null
            }
            return command
        }

        private fun platformLaunchCandidates(): List<Path> {
            return when (currentAutostartPlatform()) {
                DesktopAutostartPlatform.LINUX -> listOf(
                    Paths.get("/usr/local/bin/vpn-control"),
                    Paths.get("/opt/vpn-control/bin/vpn-control"),
                )
                DesktopAutostartPlatform.WINDOWS -> listOfNotNull(
                    System.getenv("LOCALAPPDATA")?.let { Paths.get(it, "vpn-control", "vpn-control.exe") },
                    System.getenv("LOCALAPPDATA")?.let { Paths.get(it, "Programs", "vpn-control", "vpn-control.exe") },
                    System.getenv("ProgramFiles")?.let { Paths.get(it, "vpn-control", "vpn-control.exe") },
                    System.getenv("ProgramFiles(x86)")?.let { Paths.get(it, "vpn-control", "vpn-control.exe") },
                )
                DesktopAutostartPlatform.UNSUPPORTED -> emptyList()
            }
        }

        private fun windowsScheduledTaskCommand(command: String, workspaceDirectory: Path?): String {
            return "${quoteWindowsCommandPath(command)} --autostart" +
                (workspaceDirectory?.let { " --state-dir ${quoteWindowsCommandPath(it.toString())}" } ?: "")
        }

        private fun windowsTaskArguments(workspaceDirectory: Path?): String = "--autostart" +
            (workspaceDirectory?.let { " --state-dir ${quoteWindowsCommandPath(it.toString())}" } ?: "")

        private fun quoteWindowsCommandPath(value: String): String {
            // Windows argv parsing doubles backslashes before quotes and the closing quote.
            return buildString {
                append('"')
                var backslashes = 0
                value.forEach { char ->
                    if (char == '\\') {
                        backslashes++
                    } else {
                        repeat(if (char == '"') backslashes * 2 + 1 else backslashes) { append('\\') }
                        append(char)
                        backslashes = 0
                    }
                }
                repeat(backslashes * 2) { append('\\') }
                append('"')
            }
        }

        private fun quoteDesktopExec(value: String): String {
            val escaped = buildString {
                value.forEach { char ->
                    when (char) {
                        '\\' -> append("\\\\")
                        '"' -> append("\\\"")
                        '$' -> append("\\$")
                        '`' -> append("\\`")
                        else -> append(char)
                    }
                }
            }
            // Desktop-entry string escaping is a separate layer, decoded before Exec quoting.
            return "\"$escaped\"".replace("\\", "\\\\")
                .replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
                .replace("%", "%%")
        }

        private fun i3AutostartExecLine(command: String, workspaceDirectory: Path?): String {
            val script = if (workspaceDirectory == null) I3_SHELL_SCRIPT else I3_WORKSPACE_SHELL_SCRIPT
            return "exec --no-startup-id sh -c ${quoteI3ShellArg(script)} " +
                "$I3_SHELL_ARG0 ${quoteI3ShellArg(command)}" +
                (workspaceDirectory?.let { " ${quoteI3ShellArg(it.toString())}" } ?: "")
        }

        private fun quoteI3ShellArg(value: String): String {
            return "'${value.replace("'", "'\"'\"'")}'"
        }

        private fun desktopEntryExecCommand(content: String): String? {
            val execValue = content.lineSequence()
                .map(String::trim)
                .firstOrNull { it.startsWith("Exec=", ignoreCase = true) }
                ?.substringAfter('=')
                ?.trim()
                ?: return null
            val decoded = buildString {
                var index = 0
                while (index < execValue.length) {
                    val char = execValue[index++]
                    if (char == '\\' && index < execValue.length) {
                        val escaped = execValue[index++]
                        append(when (escaped) {
                            's' -> ' '
                            'n' -> '\n'
                            'r' -> '\r'
                            't' -> '\t'
                            '\\' -> '\\'
                            else -> { append('\\'); escaped }
                        })
                    } else append(char)
                }
            }
            return parseDesktopExecCommand(decoded)?.replace("%%", "%")
        }

        private fun parseDesktopExecCommand(value: String): String? {
            if (value.isBlank()) return null
            if (value.first() != '"') {
                return value.takeWhile { !it.isWhitespace() }.takeIf(String::isNotBlank)
            }
            val parsed = buildString {
                var index = 1
                while (index < value.length) {
                    val char = value[index]
                    when {
                        char == '"' -> return@buildString
                        char == '\\' && index + 1 < value.length -> {
                            append(value[index + 1])
                            index += 1
                        }
                        else -> append(char)
                    }
                    index += 1
                }
            }
            return parsed.takeIf(String::isNotBlank)
        }

        private fun platformSystemctl(): Path? {
            return listOf(
                Paths.get("/usr/bin/systemctl"),
                Paths.get("/bin/systemctl"),
            ).firstOrNull(Files::isExecutable)
        }
    }
}

internal const val AUTOSTART_COMMAND_TIMEOUT_MILLIS = 30_000L
private const val AUTOSTART_COMMAND_OUTPUT_MAX_BYTES = 1024 * 1024
private const val AUTOSTART_COMMAND_TIMEOUT = "TIMEOUT"

internal fun startAutostartProcess(command: List<String>): Process =
    ProcessBuilder(command).redirectErrorStream(true).start()

/**
 * Every autostart OS command (schtasks, reg, whoami, the PowerShell absence probes) ends in bounded time. Its stdin is
 * closed at once: none of them takes input, and a prompt (schtasks /Change asking for a run-as password) must read end
 * of input rather than wait on a pipe nobody writes. A child that still has not ended at the bound is killed with its
 * descendants and reads as a failure, so the caller answers a typed result and releases the task lock and the
 * service monitor (native 06ef5879: the serve and every later CLI call hung on an unbounded schtasks /Change).
 */
internal fun runAutostartCommand(
    command: List<String>,
    launch: (List<String>) -> Process,
    timeoutMillis: Long,
): DesktopAutostartCommandResult {
    val process = runCatching { launch(command) }.getOrElse { error ->
        return DesktopAutostartCommandResult(exitCode = -1, output = error.message.orEmpty())
    }
    runCatching { process.outputStream.close() }
    val output = java.io.ByteArrayOutputStream()
    val reader = Thread({
        runCatching {
            process.inputStream.use { input ->
                val buffer = ByteArray(8192)
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    synchronized(output) {
                        if (output.size() < AUTOSTART_COMMAND_OUTPUT_MAX_BYTES) output.write(buffer, 0, count)
                    }
                }
            }
        }
    }, "vpn-control-autostart-command").apply { isDaemon = true; start() }
    val deadline = System.nanoTime() + java.util.concurrent.TimeUnit.MILLISECONDS.toNanos(timeoutMillis)
    val exited = runCatching { process.waitFor(timeoutMillis, java.util.concurrent.TimeUnit.MILLISECONDS) }.getOrDefault(false)
    if (exited) reader.join(java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime()).coerceAtLeast(1))
    if (!exited || reader.isAlive) {
        runCatching { process.descendants().forEach { it.destroyForcibly() } }
        runCatching { process.destroyForcibly() }
        runCatching { process.inputStream.close() }
        return DesktopAutostartCommandResult(exitCode = -1, output = AUTOSTART_COMMAND_TIMEOUT)
    }
    val text = synchronized(output) { output.toByteArray().toString(Charsets.UTF_8) }
    return DesktopAutostartCommandResult(process.exitValue(), text)
}

/** The signed-in user as whoami names it: its account name and its SID. */
internal data class WindowsUser(val name: String, val sid: String)

internal sealed interface WindowsTaskOwnership {
    object Absent : WindowsTaskOwnership
    data class OwnedHighest(val xml: String) : WindowsTaskOwnership
    object OwnedOrdinary : WindowsTaskOwnership
    data class Unknown(override val reason: String) : WindowsTaskOwnership
    val reason: String get() = when (this) {
        Absent -> "NOT_FOUND"
        is OwnedHighest -> "CONFLICT"
        OwnedOrdinary -> "OK"
        is Unknown -> this.reason
    }
}

private sealed interface WindowsRunOwnership {
    object Absent : WindowsRunOwnership
    object Owned : WindowsRunOwnership
    data class Unknown(val reason: String) : WindowsRunOwnership
}

/** Bounded, entity-free recognition of one task definition; it never mutates Task Scheduler. */
internal object WindowsTaskXml {
    private const val MAX_XML_BYTES = 128 * 1024

    private const val TASK_NAMESPACE = "http://schemas.microsoft.com/windows/2004/02/mit/task"

    private fun parse(xml: String): org.w3c.dom.Document? {
        if (xml.toByteArray(Charsets.UTF_8).size !in 1..MAX_XML_BYTES) return null
        return runCatching {
            DocumentBuilderFactory.newInstance().apply {
                isNamespaceAware = true
                setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
                setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
                setFeature("http://xml.org/sax/features/external-general-entities", false)
                setFeature("http://xml.org/sax/features/external-parameter-entities", false)
                setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false)
                setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "")
                setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "")
                isXIncludeAware = false
                isExpandEntityReferences = false
            }.newDocumentBuilder().parse(org.xml.sax.InputSource(xml.reader()))
        }.getOrNull()
    }

    /**
     * The product's own task (DESKTOP-003): a logon trigger for this user and this user's interactive token at
     * LeastPrivilege, the registration an unelevated token may make without a password. The settings are the native
     * legacy task's, so a migrated and a fresh task differ only in what the legacy one carried of its own.
     */
    fun ordinaryTask(command: String, arguments: String, userSid: String): String = """
        |<?xml version="1.0" encoding="UTF-16"?>
        |<Task version="1.2" xmlns="$TASK_NAMESPACE">
        |  <RegistrationInfo>
        |    <Description>Start VPN Control at sign-in</Description>
        |  </RegistrationInfo>
        |  <Principals>
        |    <Principal id="Author">
        |      <UserId>${escape(userSid)}</UserId>
        |      <LogonType>InteractiveToken</LogonType>
        |      <RunLevel>LeastPrivilege</RunLevel>
        |    </Principal>
        |  </Principals>
        |  <Settings>
        |    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
        |    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
        |    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
        |    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
        |  </Settings>
        |  <Triggers>
        |    <LogonTrigger>
        |      <Enabled>true</Enabled>
        |      <UserId>${escape(userSid)}</UserId>
        |    </LogonTrigger>
        |  </Triggers>
        |  <Actions Context="Author">
        |    <Exec>
        |      <Command>${escape(command)}</Command>
        |      <Arguments>${escape(arguments)}</Arguments>
        |    </Exec>
        |  </Actions>
        |</Task>
        |""".trimMargin()

    /**
     * The legacy task's own definition with exactly two changes: RunLevel LeastPrivilege, and the one logon trigger
     * narrowed to [user] (a trigger already naming [user] keeps naming it, as its SID). Null for anything else,
     * including a trigger for another user, which is never taken over.
     */
    fun ordinaryUserMigration(xml: String, user: WindowsUser): String? {
        val document = parse(xml) ?: return null
        val principal = elements(document, "Principal").singleOrNull() ?: return null
        val runLevel = directChildren(principal).filter { it.name() == "RunLevel" }.singleOrNull() ?: return null
        runLevel.textContent = "LeastPrivilege"
        val triggers = elements(document, "Triggers").singleOrNull() ?: return null
        val trigger = directChildren(triggers).singleOrNull()?.takeIf { it.name() == "LogonTrigger" } ?: return null
        val users = directChildren(trigger).filter { it.name() == "UserId" }
        when {
            users.isEmpty() -> {
                val userId = document.createElementNS(trigger.namespaceURI, "UserId")
                userId.textContent = user.sid
                // The schema puts UserId after the trigger's base elements and before Delay.
                trigger.insertBefore(userId, directChildren(trigger).firstOrNull { it.name() == "Delay" })
            }
            users.size == 1 && namesUser(users.single().textContent, user) -> users.single().textContent = user.sid
            else -> return null
        }
        val written = runCatching {
            val writer = java.io.StringWriter()
            javax.xml.transform.TransformerFactory.newInstance().apply {
                setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
            }.newTransformer().apply {
                setOutputProperty(javax.xml.transform.OutputKeys.OMIT_XML_DECLARATION, "yes")
            }.transform(javax.xml.transform.dom.DOMSource(document), javax.xml.transform.stream.StreamResult(writer))
            writer.toString()
        }.getOrNull() ?: return null
        return "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n$written"
    }

    /** Whether the task's one logon trigger is for [user]; Task Scheduler may write a SID back as the account name. */
    fun logonTriggerNamesUser(xml: String, user: WindowsUser): Boolean {
        val document = parse(xml) ?: return false
        val triggers = elements(document, "Triggers").singleOrNull() ?: return false
        val trigger = directChildren(triggers).singleOrNull()?.takeIf { it.name() == "LogonTrigger" } ?: return false
        return triggerNamesUser(trigger, user)
    }

    private fun triggerNamesUser(trigger: org.w3c.dom.Element, user: WindowsUser): Boolean {
        val users = directChildren(trigger).filter { it.name() == "UserId" }
        return users.size == 1 && namesUser(users.single().textContent, user)
    }

    private fun namesUser(value: String, user: WindowsUser): Boolean =
        value.trim().let { it == user.sid || (user.name.isNotBlank() && it.equals(user.name, ignoreCase = true)) }

    private fun escape(value: String): String = buildString {
        value.forEach { char ->
            when (char) {
                '&' -> append("&amp;")
                '<' -> append("&lt;")
                '>' -> append("&gt;")
                '"' -> append("&quot;")
                '\'' -> append("&apos;")
                else -> append(char)
            }
        }
    }

    fun inspect(
        xml: String,
        expectedCommand: String,
        expectedArguments: String,
        expectedUserSid: String,
        expectedUserName: String = "",
    ): WindowsTaskOwnership {
        val document = parse(xml) ?: return WindowsTaskOwnership.Unknown("CONFLICT")
        val root = document.documentElement ?: return WindowsTaskOwnership.Unknown("CONFLICT")
        if (root.name() != "Task") return WindowsTaskOwnership.Unknown("CONFLICT")
        val actions = elements(document, "Actions").singleOrNull()
            ?: return WindowsTaskOwnership.Unknown("CONFLICT")
        if (directChildren(actions).any { it.name() != "Exec" })
            return WindowsTaskOwnership.Unknown("CONFLICT")
        val exec = directChildren(actions).singleOrNull()
            ?: return WindowsTaskOwnership.Unknown("CONFLICT")
        if (directChildren(exec).any { it.name() !in setOf("Command", "Arguments", "WorkingDirectory") })
            return WindowsTaskOwnership.Unknown("CONFLICT")
        val command = directText(exec, "Command") ?: return WindowsTaskOwnership.Unknown("CONFLICT")
        val arguments = directText(exec, "Arguments") ?: return WindowsTaskOwnership.Unknown("CONFLICT")
        val workingDirectory = directText(exec, "WorkingDirectory")
        if (workingDirectory != null && workingDirectory.isNotBlank())
            return WindowsTaskOwnership.Unknown("CONFLICT")
        if (windowsIdentity(command) != windowsIdentity(expectedCommand) || arguments != expectedArguments)
            return WindowsTaskOwnership.Unknown("CONFLICT")
        val triggers = elements(document, "Triggers").singleOrNull()
            ?: return WindowsTaskOwnership.Unknown("CONFLICT")
        if (directChildren(triggers).any { it.name() != "LogonTrigger" })
            return WindowsTaskOwnership.Unknown("CONFLICT")
        val trigger = directChildren(triggers).singleOrNull()
            ?: return WindowsTaskOwnership.Unknown("CONFLICT")
        // Task Scheduler omits a trigger's Enabled when it is true, the schema default: an enabled task's
        // schtasks /Query /XML reads back as a bare <LogonTrigger />. Only an explicit other value is a disabled trigger.
        val enabled = directChildren(trigger).filter { it.name() == "Enabled" }
        if (enabled.size > 1 || enabled.any { !it.textContent.trim().equals("true", ignoreCase = true) })
            return WindowsTaskOwnership.Unknown("CONFLICT")
        val principal = elements(document, "Principal").singleOrNull()
            ?: return WindowsTaskOwnership.Unknown("CONFLICT")
        if (directText(principal, "UserId") != expectedUserSid || directText(principal, "LogonType") != "InteractiveToken")
            return WindowsTaskOwnership.Unknown("CONFLICT")
        // Task Scheduler can omit the default LeastPrivilege on export. Only accept that
        // shorthand for our per-user trigger. Duplicate or empty levels are not defaults.
        val levels = directChildren(principal).filter { it.name() == "RunLevel" }
        if (levels.isEmpty() && triggerNamesUser(trigger, WindowsUser(expectedUserName, expectedUserSid)))
            return WindowsTaskOwnership.OwnedOrdinary
        return when (levels.singleOrNull()?.textContent) {
            "HighestAvailable" -> WindowsTaskOwnership.OwnedHighest(xml)
            "LeastPrivilege" -> WindowsTaskOwnership.OwnedOrdinary
            else -> WindowsTaskOwnership.Unknown("CONFLICT")
        }
    }

    private fun elements(document: org.w3c.dom.Document, name: String): List<org.w3c.dom.Element> =
        (0 until document.getElementsByTagNameNS("*", name).length).map { index ->
            document.getElementsByTagNameNS("*", name).item(index) as org.w3c.dom.Element
        }

    private fun directChildren(parent: org.w3c.dom.Element): List<org.w3c.dom.Element> =
        (0 until parent.childNodes.length).mapNotNull { parent.childNodes.item(it) as? org.w3c.dom.Element }

    private fun directText(parent: org.w3c.dom.Element, name: String): String? =
        directChildren(parent).filter { it.name() == name }.singleOrNull()?.textContent

    private fun org.w3c.dom.Element.name(): String = localName ?: nodeName.substringAfterLast(':')

}

/** Windows comparisons are case-insensitive, but NTFS preserves Unicode code-point distinctions. */
private fun windowsIdentity(value: String): String = value.lowercase(Locale.ROOT)

internal enum class DesktopAutostartPlatform {
    LINUX,
    WINDOWS,
    UNSUPPORTED,
}

internal data class DesktopAutostartCommandResult(
    val exitCode: Int,
    val output: String,
)

/**
 * Fixed Windows-native absence checks used only after a localized CLI query fails.
 * Any result other than the exact marker remains unavailable; the probes never establish
 * ownership, alter a registration, or receive caller-controlled input.
 */
internal object WindowsAutostartReadOnlyProbe {
    private const val ABSENT = "ABSENT"
    private val powershellPrefix = listOf(
        "powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
    )

    fun taskAbsent(commandRunner: (List<String>) -> DesktopAutostartCommandResult): Boolean =
        run(commandRunner, taskAbsenceScript)

    fun runValueAbsent(commandRunner: (List<String>) -> DesktopAutostartCommandResult): Boolean =
        run(commandRunner, runValueAbsenceScript)

    private fun run(commandRunner: (List<String>) -> DesktopAutostartCommandResult, script: String): Boolean {
        val result = commandRunner(powershellPrefix + script)
        return result.exitCode == 0 && result.output == ABSENT
    }

    // Actual Windows Task Scheduler evidence maps a missing GetTask result to
    // FileNotFoundException/HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND). The inner try scopes
    // that classification to GetTask only, so Connect/GetFolder failures remain unavailable.
    internal val taskMissingClassifierScript = """
        function Test-MissingTask([System.Exception]${'$'}exception) {
            ${'$'}current=${'$'}exception
            for (${ '$' }depth=0; ${ '$' }depth -lt 8 -and ${ '$' }null -ne ${ '$' }current; ${ '$' }depth+=1) {
                if ((${ '$' }current -is [System.IO.FileNotFoundException] -or ${ '$' }current -is [System.Runtime.InteropServices.COMException]) -and ${ '$' }current.HResult -eq -2147024894) { return ${ '$' }true }
                ${'$'}current=${'$'}current.InnerException
            }
            return ${'$'}false
        }
    """.trimIndent()

    internal val taskAbsenceScript = """
        ${'$'}ErrorActionPreference='Stop'
        ${'$'}ProgressPreference='SilentlyContinue'
        $taskMissingClassifierScript
        try {
            ${'$'}service=New-Object -ComObject 'Schedule.Service'
            ${'$'}service.Connect()
            ${'$'}folder=${'$'}service.GetFolder('\')
            try { ${'$'}task=${'$'}folder.GetTask('VPN Control'); [Console]::Out.Write('PRESENT') }
            catch { if (Test-MissingTask ${'$'}_.Exception) { [Console]::Out.Write('ABSENT') } else { [Console]::Out.Write('ERROR') } }
        } catch { [Console]::Out.Write('ERROR') }
    """.trimIndent()

    // Value names distinguish a missing Run registration from an empty REG_SZ and from value
    // kinds whose GetValue result is null. A present value is intentionally not inspected here.
    internal val runValueAbsenceScript = """
        ${'$'}ErrorActionPreference='Stop'
        ${'$'}ProgressPreference='SilentlyContinue'
        ${'$'}key=${'$'}null
        try {
            ${'$'}key=[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software\Microsoft\Windows\CurrentVersion\Run',${'$'}false)
            if (${ '$' }null -eq ${ '$' }key) { [Console]::Out.Write('ABSENT') }
            else {
                ${'$'}present=${'$'}key.GetValueNames() | Where-Object { [string]::Equals(${ '$' }_, 'VPN Control', [System.StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1
                if (${ '$' }null -eq ${ '$' }present) { [Console]::Out.Write('ABSENT') } else { [Console]::Out.Write('PRESENT') }
            }
        } catch { [Console]::Out.Write('ERROR') }
        finally { if (${ '$' }null -ne ${ '$' }key) { try { ${'$'}key.Dispose() } catch {} } }
    """.trimIndent()
}

internal fun currentAutostartPlatform(): DesktopAutostartPlatform {
    val osName = System.getProperty("os.name").lowercase(Locale.ROOT)
    return when {
        osName.contains("win") -> DesktopAutostartPlatform.WINDOWS
        osName.contains("linux") -> DesktopAutostartPlatform.LINUX
        else -> DesktopAutostartPlatform.UNSUPPORTED
    }
}
