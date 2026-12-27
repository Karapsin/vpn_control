package com.kardinal.vpncontrol.desktop

import com.kardinal.vpncontrol.control.ControlLogCursorJournal
import com.kardinal.vpncontrol.model.ConnectionLogEntry
import com.kardinal.vpncontrol.model.ControlValue
import java.util.UUID

/** Interactive history covers the complete retained journal. CLI pagination keeps its own default. */
internal val desktopLogArguments = mapOf("limit" to ControlValue.Text(MAX_DESKTOP_CONNECTION_LOG_ITEMS.toString()))

/** Desktop owns synchronization; cursor semantics are shared with Android. */
internal class DesktopLogCursorJournal(initial: List<ConnectionLogEntry>, capacity: Int = MAX_DESKTOP_CONNECTION_LOG_ITEMS) {
    private val journal = ControlLogCursorJournal(initial, "log-${UUID.randomUUID()}-", capacity)
    @Synchronized fun entries(): List<ConnectionLogEntry> = journal.entries()
    @Synchronized fun sync(entries: List<ConnectionLogEntry>): List<ConnectionLogEntry> = journal.sync(entries)
    @Synchronized fun read(arguments: Map<String, ControlValue>): Result<Map<String, ControlValue>> = journal.read(arguments)
}
