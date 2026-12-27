package com.kardinal.vpncontrol.desktop.tui

import com.kardinal.vpncontrol.desktop.*
import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.model.ControlOperationId.*
import com.kardinal.vpncontrol.shared.ui.UiText.*
import java.util.Locale

internal fun primary(index: Int) = TuiPane("tab.$index", tabKeys[index], searchable = index in 1..3) {
    when (index) {
        0 -> home()
        1 -> profile()
        2 -> locations()
        3 -> statistics()
        4 -> routing()
    }
}

internal fun TuiBuilder.mode(mode: AppMode) = label(if (mode == AppMode.VPN) SETTINGS_VPN_MODE else SETTINGS_PROXY_ONLY)

private fun TuiBuilder.home() {
    val current = app.state
    val runtime = current.runtime
    val running = runtime.runtimeRunning
    val active = current.locations.singleOrNull { it.active }
    val activity = current.activity
    if (app.unreadable) line(SAVED_SETTINGS_UNREADABLE, TuiTone.WARNING)
    if (app.failure != null) {
        row(button("reconnect", TUI_RECONNECT) { app.reconnect = true })
        return
    }
    app.statusFailure?.let { row(app.problem(it)) }
    line("● " + label(if (running) TUI_CONNECTED else TUI_DISCONNECTED) +
        "    " + mode(runtime.activeMode ?: runtime.configuredMode), if (running) TuiTone.SUCCESS else TuiTone.TITLE)
    if (running) line(active?.let { strings.format(ACTIVE_CONNECTION_LOCATION, it.name) }
        ?: label(ACTIVE_CONNECTION_UNKNOWN), TuiTone.ACCENT)
    line(if (activity.selectedName.isBlank()) label(SELECTED_NONE)
        else strings.format(SELECTED_LOCATION, activity.selectedName))
    if (runtime.restartRequired) {
        line(mode(runtime.configuredMode) + " · " + label(CONNECTION_RESTART_PENDING), TuiTone.WARNING)
    }
    line(label(PROFILE_SOURCE) + "  " + current.source.current.render(strings), TuiTone.MUTED)
    if (current.source.selectedOutsideCurrent) line(MISMATCH_TITLE, TuiTone.WARNING)
    activity.runtimeDetails.messages(includeMode = false).forEach { line(strings.statusMessage(it), TuiTone.MUTED) }
    activity.status?.let { line(strings.statusMessage(it.encoded())) }
    activity.benchmarkSummary?.let { line(strings.statusMessage(it.encoded())) }
    line("")
    val ready = !activity.busy && !activity.starting && app.pending == null
    row(button("connection", if (running) DISCONNECT else CONNECT, ready, TuiTone.ACCENT) {
        app.send(if (running) OFF else ON)
    }, button("restart", RESTART_NOW, running && ready) { app.send(RESTART) },
        button("best", com.kardinal.vpncontrol.shared.ui.UiText.FIND_BEST, ready) { app.send(ControlOperationId.FIND_BEST) })
    row(button("settings", ADDITIONAL_SETTINGS) { app.settings() },
        button("operations", OPERATIONS) { app.history() },
        button("updates", SETTINGS_UPDATE) { app.updates() })
    app.operations.filter { !it.phase.terminal }.forEach { job -> operationRow(job) }
    if (runtime.restartRequired) line(APP_MODE_DESKTOP_CHANGE_WARNING, TuiTone.MUTED)
}

private fun TuiBuilder.profile() {
    val current = app.state
    val opening = app.guard
    val saved = current.source.current.kind == DesktopSourceLabelKind.SAVED_LOCATIONS
    line(label(PROFILE_SOURCE) + "  " + current.source.current.render(strings), TuiTone.TITLE)
    row(button("saved", SAVED_LOCATIONS, selected = saved) {
        app.send(SOURCE_SET, "source" to "current-locations", opening = opening)
    }, button("subscription", SUBSCRIPTION, selected = !saved) {
        app.send(SOURCE_SET, "source" to "subscription", opening = opening)
    })
    row(button("subscription.add", ADD_NEW_SUBSCRIPTION, tone = TuiTone.ACCENT) { app.subscriptionEditor(null) })
    val canRefresh = current.subscriptions.isNotEmpty() && !current.activity.refreshing
    row(button("active.refresh", REFRESH_ACTIVE, !saved && canRefresh) {
        app.send(SUBSCRIPTIONS_REFRESH, "id" to "active")
    }, button("all.refresh", REFRESH_ALL, canRefresh) {
        app.send(SUBSCRIPTIONS_REFRESH, "id" to "all")
    })
    line(SUBSCRIPTIONS, TuiTone.TITLE)
    // All is a choice within the remembered subscription mode, alongside each individual source.
    row(button("all", ALL_SUBSCRIPTIONS, current.subscriptions.size > 1,
        selected = current.source.current.kind == DesktopSourceLabelKind.ALL_SUBSCRIPTIONS) {
        app.send(SOURCE_SET, "source" to "all", opening = opening)
    })
    var shown = 0
    current.subscriptions.forEachIndexed { index, source ->
        val name = source.name.ifBlank { label(SUBSCRIPTION) + " " + (index + 1) }
        if (!matches(name)) return@forEachIndexed
        shown++
        val caption = name + "  ·  " + strings.locationCountLabel(source.locationCount.toInt()) +
            if (!saved && source.selected) "  •  " + label(ACTIVE) else ""
        row(button("subscription.${source.id}", caption, selected = !saved && source.selected) {
            app.subscriptionDetails(source.id, opening)
        })
        source.refreshStatus?.let { line(strings.statusMessage(it.encoded()), TuiTone.MUTED) }
    }
    if (shown == 0) line(TUI_EMPTY, TuiTone.MUTED)
}

private fun TuiApp.subscriptionDetails(id: String, opening: TuiGuard) {
    push(TuiPane("subscription", SUBSCRIPTION, modal = true) {
        // Refresh can replace counts and status without changing the source ID or revision.
        val current = app.state.subscriptions.withIndex().singleOrNull { it.value.id == id }
            ?: return@TuiPane line(TUI_STALE, TuiTone.WARNING)
        val source = current.value
        val name = source.name.ifBlank { label(SUBSCRIPTION) + " " + (current.index + 1) }
        line(name, TuiTone.TITLE)
        line(strings.locationCountLabel(source.locationCount.toInt()))
        source.refreshStatus?.let { line(strings.statusMessage(it.encoded())) }
        if (source.refreshStatusUnavailable) line(REFRESH_STATUS_UNAVAILABLE, TuiTone.WARNING)
        row(button("use", TAP_TO_USE_SOURCE) {
            app.send(SOURCE_SET, "source" to "subscription", "subscription-id" to source.id, opening = opening) {
                app.pop(); app.notice = app.outcome(it)
            }
        })
        row(button("refresh", REFRESH_ACTIVE, !app.state.activity.refreshing) {
            app.send(SUBSCRIPTIONS_REFRESH, "id" to source.id)
        })
        row(button("edit", TUI_EDIT) { app.subscriptionEditor(source.id) })
        row(button("delete", DELETE_SUBSCRIPTION, tone = TuiTone.DANGER) {
            app.confirm(DELETE_SUBSCRIPTION, name) {
                app.send(SUBSCRIPTIONS_DELETE, "id" to source.id, opening = opening) {
                    app.pop(); app.notice = app.outcome(it)
                }
            }
        })
    })
}

private fun TuiBuilder.locations() {
    val current = app.state
    val editable = current.source.current.kind == DesktopSourceLabelKind.SAVED_LOCATIONS
    val opening = app.guard
    line(current.source.current.render(strings), TuiTone.TITLE)
    if (editable) {
        row(button("location.add", ADD_LOCATION, tone = TuiTone.ACCENT) { app.locationEditor(null) })
        transfers(locations = true)
    } else {
        line(READ_ONLY_LOCATION_TITLE, TuiTone.WARNING)
        exportButtons(LOCATIONS_EXPORT)
        row(button("saved", SAVED_LOCATIONS) { app.send(SOURCE_SET, "source" to "current-locations", opening = opening) })
    }
    val counts = current.locations.groupingBy { it.id }.eachCount()
    var shown = 0
    current.locations.forEach { entry ->
        if (!matches(entry.name + " " + entry.server + " " + entry.details)) return@forEach
        shown++
        val description = buildList {
            add("${entry.index}  ${entry.name}")
            if (entry.active) add(label(IN_USE))
            if (entry.selected) add(label(SELECTED))
            if (entry.benchmark.isNotBlank()) add(strings.statusMessage(entry.benchmark))
        }.joinToString("  ·  ")
        val id = entry.id
        row(button("location.${entry.index}.$id", description, id != null && counts[id] == 1,
            tone = if (entry.active) TuiTone.SUCCESS else TuiTone.NORMAL, selected = entry.selected) {
            app.locationDetails(checkNotNull(id), opening)
        })
    }
    if (shown == 0) line(when {
        pane.searching -> TUI_EMPTY
        editable -> NO_SAVED_LOCATIONS
        else -> NO_LOCATIONS_CACHED
    }, TuiTone.MUTED)
}

private fun TuiApp.locationDetails(id: String, opening: TuiGuard) {
    push(TuiPane("location", TAB_LOCATIONS, modal = true) {
        val current = app.state.locations.singleOrNull { it.id == id }
            ?: return@TuiPane line(TUI_STALE, TuiTone.WARNING)
        line(current.name, TuiTone.TITLE)
        if (current.server.isNotEmpty()) line(strings.format(SERVER, current.server))
        if (current.details.isNotEmpty()) line(current.details)
        if (current.benchmark.isNotEmpty()) line(strings.statusMessage(current.benchmark))
        if (current.active) line(IN_USE, TuiTone.SUCCESS)
        if (!current.editable) line(READ_ONLY_LOCATION_TITLE, TuiTone.WARNING)
        // An unsuccessful probe rules out automatic selection only.
        row(button("select", SELECT_THIS_LOCATION, tone = TuiTone.ACCENT) {
            app.send(LOCATIONS_SELECT, "id" to id, opening = opening) { app.pop(); app.notice = app.outcome(it) }
        }, button("benchmark", RECHECK_LOCATION) {
            app.send(LOCATIONS_BENCHMARK, "id" to id, opening = opening)
        })
        row(button("edit", if (current.editable) EDIT_LOCATION else TUI_REVEAL) {
            app.locationEditor(id, readOnly = !current.editable)
        })
        if (current.editable) row(button("delete", DELETE_LOCATION, tone = TuiTone.DANGER) {
            app.confirm(DELETE_LOCATION, current.name) {
                app.send(LOCATIONS_DELETE, "id" to id, opening = opening) { app.pop(); app.notice = app.outcome(it) }
            }
        })
    })
}

private fun TuiBuilder.statistics() {
    val stats = app.state.statistics
    line(SESSION, TuiTone.TITLE)
    stats.startedAtEpochMillis?.let { line(strings.format(STARTED, strings.statusTime(it))) }
    stats.stoppedAtEpochMillis?.takeIf { !stats.running }?.let { line(label(STOPPED) + "  " + strings.statusTime(it)) }
    stats.elapsedMillis?.let {
        val seconds = it / 1_000
        line(strings.format(RUNNING_FOR, String.format(Locale.ROOT, "%02d:%02d:%02d",
            seconds / 3600, seconds / 60 % 60, seconds % 60)), TuiTone.SUCCESS)
    }
    line(strings.format(SUCCESSFUL_STARTS_STOPS, stats.successfulStarts, stats.successfulStops))
    row(button("operations", OPERATIONS) { app.history() })
    line(CONNECTION_LOG, TuiTone.TITLE)
    app.logFailure?.let {
        row(app.problem(it))
        return
    }
    val messages = app.logs.asReversed().map { strings.statusTime(it.createdAtEpochMillis) + "  " + strings.statusMessage(it.message) }
        .filter(::matches)
    if (messages.isEmpty()) line(if (pane.searching) TUI_EMPTY else NO_RECENT_EVENTS, TuiTone.MUTED)
    messages.forEach { line(it) }
}

private fun TuiBuilder.routing() {
    val routing = app.state.routing
    val opening = app.guard
    line(ROUTING_RULES_TITLE, TuiTone.TITLE)
    toggle("use", IGNORE_RULES, !routing.ignoreRules) {
        app.send(ROUTING_SET, "key" to "ignore-rules", "value" to (!it).toString(), opening = opening)
    }
    line(ROUTING_DESCRIPTION_DESKTOP, TuiTone.MUTED)
    row(button("domains", label(BYPASS_DOMAINS) + " · " + strings.format(DOMAIN_RULE_COUNTS, routing.directDomainCount)) {
        app.domains()
    })
    toggle("quic", BLOCK_QUIC_UDP_443, routing.blockQuicUdp443) {
        app.send(ROUTING_SET, "key" to "block-quic-udp443", "value" to it.toString(), opening = opening)
    }
    line(if (routing.ignoreRules) IGNORE_RULES_ON_DOMAINS_ONLY else BLOCK_QUIC_UDP_443_HELP, TuiTone.MUTED)
    transfers(locations = false)
    if (app.state.runtime.restartRequired) line(CONNECTION_RESTART_PENDING, TuiTone.WARNING)
}
