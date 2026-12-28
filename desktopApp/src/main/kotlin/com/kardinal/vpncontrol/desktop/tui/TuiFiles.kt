package com.kardinal.vpncontrol.desktop.tui

import com.kardinal.vpncontrol.control.ControlDocumentCodec
import com.kardinal.vpncontrol.control.ControlSession
import com.kardinal.vpncontrol.desktop.*
import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.model.ControlOperationId.*
import com.kardinal.vpncontrol.shared.ui.UiText
import com.kardinal.vpncontrol.shared.ui.UiText.*
import java.nio.file.Files
import java.nio.file.Path
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking

/** As in the CLI, a path is meaningful only to the client. Never overwrite an existing name. */
internal class TuiOutput(
    private val destination: Path,
    val qr: Boolean,
    private val openingRevision: Long? = null,
) {
    suspend fun export(request: ControlRequest, session: ControlSession): ControlResult {
        val path = destination.toString()
        val response = if (qr) {
            val value = session.submit(request)
            DesktopControlExports.conflict(value, openingRevision)?.let { return it }
            val encoded = DesktopCliResponse(value.ok, ControlDocumentCodec.encodeResult(value), value.exitCode)
            DesktopControlExports.write(encoded, path, "qr-png", DesktopPrivateExportWriter::writeText, DesktopPrivateExportWriter::write)
        } else {
            val answer = DesktopActivationServer.requestCliExport(DesktopCliCommand.ControlSubmit(request), path,
                openingRevision = openingRevision)
            DesktopControlExports.completeStreamed(desktopCliJsonResponse(request, answer),
                if (request.command.operation in setOf(DIAGNOSTICS_EXPORT, OPERATIONS_WAIT)) "text" else "json",
                ControlCode.INCOMPATIBLE_PROTOCOL)
        }
        return ControlDocumentCodec.decodeResult(response.message)
    }
}

/** A slow mount or decoder can finish after Back. Apply its result only to the same visible picker. */
internal class TuiFileIO(
    private val scope: CoroutineScope? = null,
    val list: (Path) -> List<FileEntry> = ::listFiles,
) {
    private var active: Pair<TuiPane, Deferred<() -> Unit>>? = null

    fun loading(pane: TuiPane) = active?.first === pane

    fun <T> read(pane: TuiPane, load: () -> T, deliver: (Result<T>) -> Unit) {
        if (scope == null) {
            deliver(runCatching(load))
        } else {
            active?.second?.cancel()
            active = pane to scope.async {
                val result = runCatching(load)
                val completed = { deliver(result) }
                completed
            }
        }
    }

    fun drain(app: TuiApp) {
        val (page, task) = active ?: return
        if (page !in app.stack) {
            active = null
            task.cancel()
        } else if (page === app.pane && task.isCompleted) {
            active = null
            runBlocking { task.await() }.invoke()
            app.redraw = true
        }
    }
}

internal data class FileEntry(val path: Path, val folder: Boolean) {
    val name: String = path.fileName.toString()
}

private data class Directory(val path: Path, val entries: List<FileEntry>)

private fun listFiles(path: Path): List<FileEntry> = Files.newDirectoryStream(path).use { stream ->
    stream.mapNotNull { item ->
        when {
            Files.isDirectory(item) -> FileEntry(item, true)
            Files.isRegularFile(item) -> FileEntry(item, false)
            else -> null
        }
    }.sortedWith(compareBy({ !it.folder }, { it.name.lowercase() }, FileEntry::name))
}

private fun TuiApp.files(title: UiText, suggestion: String?, selected: (Path) -> Unit) {
    var listing = Directory(workingDirectory.toAbsolutePath().normalize(), emptyList())
    val file = TuiField(suggestion.orEmpty())
    var start = 0

    fun choose(path: Path, folder: Boolean = false) {
        fileIO.read(pane, { if (folder || Files.isDirectory(path)) Directory(path, fileIO.list(path)) else null }) { result ->
            result.fold(onFailure = { pane.error = problem(ControlCode.PERMISSION_DENIED) }, onSuccess = { loaded ->
                if (loaded == null) {
                    selected(path)
                } else {
                    listing = loaded
                    pane.search.replace("")
                    pane.searching = false
                    pane.offset = 0
                    pane.focus(null)
                    start = 0
                }
            })
        }
    }

    val picker = TuiPane("files", title, modal = true, searchable = true) {
        fun typed() {
            if (suggestion != null && pane.blocked) return
            val path = runCatching { listing.path.resolve(file.value).normalize() }.getOrNull()
            if (file.value.isBlank() || path == null) pane.error = app.problem(ControlCode.INVALID_ARGUMENT)
            else choose(path)
        }
        line(listing.path.toString(), TuiTone.ACCENT)
        if (app.fileIO.loading(pane)) {
            line(OPERATION_RUNNING)
            return@TuiPane
        }
        row(button("parent", "↑  " + label(TUI_DIRECTORY), listing.path.parent != null) {
            listing.path.parent?.let { choose(it, true) }
        }, button("home", "~") { choose(Path.of(System.getProperty("user.home")), true) },
            button("cwd", "./") { choose(workingDirectory, true) })
        field("filename", TUI_FILENAME, file, ::typed)
        if (suggestion != null) save(::typed)
        else buttons += button("open", IMPORT, file.value.isNotBlank(), action = ::typed)
        val visible = listing.entries.withIndex().filter { matches(it.value.name) }
        val count = 150
        start = start.coerceAtMost((visible.size - 1).coerceAtLeast(0) / count * count)
        val end = (start + count).coerceAtMost(visible.size)
        if (visible.size > count) row(
            button("prev", "◀", start > 0) { start -= count; pane.offset = 0 },
            TuiItem("${start + 1}–$end / ${visible.size}"),
            button("next", "▶", end < visible.size) { start += count; pane.offset = 0 })
        visible.subList(start, end).forEach { (index, entry) ->
            val folder = entry.folder
            row(button("file.$index", (if (folder) "▸ " else "  ") + entry.name + if (folder) "/" else "",
                enabled = folder || suggestion == null, tone = if (folder) TuiTone.ACCENT else TuiTone.NORMAL) {
                choose(entry.path, folder)
            })
        }
        if (visible.isEmpty()) line(TUI_EMPTY, TuiTone.MUTED)
    }
    push(picker)
    choose(listing.path, true)
}

internal fun TuiApp.openFile(title: UiText, qr: Boolean = false, selected: (String) -> Unit) {
    files(title, null) { path ->
        fileIO.read(pane, {
            if (!Files.isRegularFile(path)) throw java.nio.file.NoSuchFileException("")
            if (qr) DesktopQrImage.read(path.toString()).getOrThrow()
            else DesktopAndroidCli.readInput(path.toString()).getOrThrow()
        }) { content ->
            content.fold(onSuccess = {
                pop()
                selected(it)
            }, onFailure = {
                pane.error = problem(if (it is java.nio.file.NoSuchFileException) ControlCode.NOT_FOUND
                    else ControlCode.INVALID_ARGUMENT)
            })
        }
    }
}

internal fun TuiApp.saveFile(operation: ControlOperationId, qr: Boolean = false, operationId: String? = null) {
    val opening = guard
    val revision = opening.revision.takeIf { operation == LOCATIONS_EXPORT || operation == ROUTING_EXPORT }
    val name = when (operation) {
        LOCATIONS_EXPORT -> "locations"
        ROUTING_EXPORT -> "routing"
        DIAGNOSTICS_EXPORT, OPERATIONS_WAIT -> "diagnostics"
        else -> error("UNSUPPORTED")
    }
    val suffix = when {
        qr -> ".png"
        name == "diagnostics" -> ".txt"
        else -> ".json"
    }
    val title = if (name == "diagnostics") EXPORT_DIAGNOSTICS else EXPORT
    files(title, name + suffix) { path ->
        val command = if (operationId == null) tuiCommand(operation) else tuiCommand(operation, "id" to operationId)
        fileIO.read(pane, { Files.exists(path, java.nio.file.LinkOption.NOFOLLOW_LINKS) }) { exists ->
            if (exists.getOrDefault(true)) pane.error = problem(ControlCode.PERSISTENCE_FAILED)
            else submit(opening.request(command), TuiOutput(path, qr, revision), freezeDraft = true) { result ->
                pop()
                notice = outcome(result)
            }
        }
    }
}

internal fun TuiApp.exportDiagnostics() = saveFile(DIAGNOSTICS_EXPORT)

internal fun TuiBuilder.transfers(locations: Boolean, enabled: Boolean = true) {
    val read = if (locations) LOCATIONS_IMPORT else ROUTING_IMPORT
    val write = if (locations) LOCATIONS_EXPORT else ROUTING_EXPORT
    val opening = app.guard
    fun import(qr: Boolean) = app.openFile(IMPORT, qr) { text ->
        app.confirm(IMPORT, label(if (locations) LOCATIONS_TITLE else ROUTING_RULES_TITLE)) {
            app.send(read, "input" to text, opening = opening)
        }
    }
    row(button("import", label(IMPORT) + " · " + label(FILE), enabled) { import(false) },
        button("import.qr", label(IMPORT) + " · " + label(QR), enabled) { import(true) })
    exportButtons(write, enabled)
}

internal fun TuiBuilder.exportButtons(write: ControlOperationId, enabled: Boolean = true) {
    val available = enabled && (write != LOCATIONS_EXPORT || app.state.locations.isNotEmpty())
    row(button("export", label(EXPORT) + " · JSON", available) { app.saveFile(write) },
        button("export.qr", label(EXPORT) + " · " + label(QR), available) { app.saveFile(write, true) })
}
