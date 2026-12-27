package com.kardinal.vpncontrol.desktop.tui

import com.kardinal.vpncontrol.AppUpdatePhase
import com.kardinal.vpncontrol.AppUpdateState
import com.kardinal.vpncontrol.control.toControlValues
import com.kardinal.vpncontrol.desktop.*
import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.model.ControlOperationId.*
import com.kardinal.vpncontrol.shared.ui.UiText
import java.nio.file.Path

/** Exercise production pages and their handlers. Only explicit read requests reach the isolated owner. */
internal class TuiVisualFixture(private val scene: String) {
    val size = when (scene) {
        "actions-narrow" -> TuiSize(40, 14)
        "actions" -> TuiSize(96, 24)
        else -> TuiSize(96, 21)
    }
    private val language = when (scene) {
        "routing-rtl" -> AppLanguage.ARABIC
        "actions-narrow" -> AppLanguage.GERMAN
        else -> AppLanguage.ENGLISH
    }
    private val connected = scene in setOf("connected", "pending", "locations", "stats", "shutdown")
    private val phase = when (scene) {
        "updates", "updates-confirm" -> AppUpdatePhase.READY
        "updates-checking" -> AppUpdatePhase.CHECKING
        "updates-downloading" -> AppUpdatePhase.DOWNLOADING
        "updates-verifying" -> AppUpdatePhase.VERIFYING
        "updates-installing" -> AppUpdatePhase.INSTALLING
        "updates-failed" -> AppUpdatePhase.FAILED
        "updates-unsupported" -> AppUpdatePhase.UNSUPPORTED
        "updates-current" -> AppUpdatePhase.UP_TO_DATE
        else -> AppUpdatePhase.IDLE
    }

    private fun seed(service: DesktopAppService) {
        val source = when (scene) {
            "profile-all", "locations-subscription", "location-readonly" -> "profile-all-subscriptions"
            "profile", "subscription", "subscription-edit", "subscription-delete" -> "profile-populated"
            "profile-empty", "subscription-add" -> "profile-empty"
            "locations-empty" -> "locations-empty-desktop"
            "stats-stopped" -> "stats-stopped"
            "mismatch" -> "main-subscription-mismatch"
            else -> "profile-current-locations"
        }
        val state = visualState(source)
        val available = scene.startsWith("updates") && scene !in setOf(
            "updates-idle", "updates-checking", "updates-current", "updates-unsupported",
        )
        val update = AppUpdateState(
            phase = phase, currentVersion = "2.0.0", availableVersion = if (available) "2.0.1" else "",
            preparedAsset = if (phase == AppUpdatePhase.READY) preparedUpdateFixture("2.0.1") else null,
            downloadedBytes = if (phase == AppUpdatePhase.DOWNLOADING) 1_048_576 else 4_194_304,
            totalBytes = 4_194_304,
            releaseNotesUrl = if (available) "https://github.com/Karapsin/vpn_control/releases/tag/v2.0.1" else "",
        )
        val subscriptions = state.subscriptions.map { entry ->
            entry.copy(lastRefreshStatus = SubscriptionStatusMessages.locationsRefreshed(entry.cachedLocations.size))
        }
        service.replaceStateForVisualCapture(state.copy(
            appLanguage = language,
            appMode = if (scene in setOf("pending", "proxy")) AppMode.PROXY_ONLY else AppMode.VPN,
            isBusy = scene == "busy",
            isRefreshing = scene == "busy",
            statusMessage = if (scene == "busy") SubscriptionStatusMessages.refreshingSubscriptionNamed("Work") else "",
            routingRules = RoutingRules(directDomainSuffixes = listOf("example.org", "internal.example")),
            subscriptions = subscriptions,
            appUpdate = update,
        ), visualLocations())
    }

    private fun fixedSnapshot(owner: DesktopControllerOwner): DesktopPresentationSnapshot {
        val snapshot = owner.service.controlPresentationSnapshot(owner.controllerId)
        if (!connected) return snapshot
        val live = snapshot.withTestRuntime()
        val pending = scene == "pending"
        val runtime = live.frontend.runtime.copy(restartRequired = pending)
        val statistics = (live.values.getValue("statistics") as ControlValue.ObjectValue).values
        return live.copy(restartRequired = pending, values = live.values + mapOf(
            "runtime" to ControlValue.ObjectValue(runtime.toControlValues()),
            "statistics" to ControlValue.ObjectValue(statistics + ("elapsedMillis" to ControlValue.IntegerValue(754_000))),
        ))
    }

    private lateinit var app: TuiApp
    private var clock = 0L
    private val landmarks = linkedMapOf<String, String>()
    private var disabled = emptyMap<String, String>()
    private fun mark(id: String, key: UiText) { landmarks[id] = app.strings.get(key) }

    fun passiveId(text: String, x: Int, y: Int): String {
        if (y == 0) return "title"
        val caption = text.trim().removeSurrounding("[", "]").trim()
        disabled[caption]?.let { return "disabled.$it" }
        return landmarks.entries.firstOrNull { it.value in text }?.key ?: "text.$y.$x"
    }

    suspend fun render(service: DesktopAppService): TuiFrame {
        seed(service)
        return DesktopControllerOwner(service, DESKTOP_PREVIEW_CONTROLLER_ID).use { owner ->
            val files = TuiFileIO(list = { folder -> listOf(
                FileEntry(folder.resolve("Archive"), true),
                FileEntry(folder.resolve("Location codes"), true),
                FileEntry(folder.resolve("Berlin office.png"), false),
                FileEntry(folder.resolve("Saved locations.json"), false),
            ) })
            app = TuiApp(fixedSnapshot(owner), Path.of("/home/demo/Documents"), files) { clock }
            check(app.strings.language == language)
            navigate(owner)
            check(app.pending == null && !app.done) { "Unexpected terminal action on $scene" }
            app.render(size).also { frame ->
                val page = TuiBuilder(app, app.pane).compose()
                disabled = (page.rows.flatten() + page.footer + page.header + page.tabs)
                    .filter { it.id != null && !it.enabled }
                    .associate { it.label.trim() to checkNotNull(it.id) }
                if (app.pane.name == "confirm") mark("prompt", app.pane.title)
                check(listOf("masked-fixture-data", "/subscription-a", "/dns-query", "00000000-0000")
                    .none { it in frame.ansi })
            }
        }
    }

    private fun click(vararg ids: String) {
        for (id in ids) {
            val frame = app.render(size)
            val item = frame.targets.firstOrNull { stableTerminalId(it.id) == id }
                ?: error("Missing $id in $scene on ${app.pane.name}")
            clock += 500L
            app.event(TuiEvent.Click(item.x + item.width / 2, item.y))
        }
    }

    private fun paste(value: String) {
        app.render(size)
        app.event(TuiEvent.Text(value, paste = true))
    }

    private suspend fun read(owner: DesktopControllerOwner, expected: ControlOperationId) {
        val work = checkNotNull(app.pending)
        check(work.request.command.operation == expected)
        check(expected in setOf(SETTINGS_SHOW, SETTINGS_LANGUAGES, SSH_KEY_STATUS, CAPABILITIES,
            SUBSCRIPTIONS_SHOW, LOCATIONS_SHOW, ROUTING_SHOW, UPDATES_STATUS))
        val response = owner.submit(work.request)
        check(response.ok && response.final) { "$scene $expected ${response.code}" }
        app.complete(work, response)
    }

    private suspend fun navigate(owner: DesktopControllerOwner) {
        when (scene) {
            "home", "proxy" -> mark("disconnected", UiText.TUI_DISCONNECTED)
            "connected", "pending" -> {
                mark("connected", UiText.TUI_CONNECTED)
                landmarks["active"] = app.strings.format(UiText.ACTIVE_CONNECTION_LOCATION, "Berlin")
                if (scene == "pending") mark("pending", UiText.CONNECTION_RESTART_PENDING)
            }
            "mismatch" -> mark("mismatch", UiText.MISMATCH_TITLE)
            "unreadable" -> {
                app.unreadable = true
                mark("unreadable", UiText.SAVED_SETTINGS_UNREADABLE)
            }
            "reconnect" -> {
                app.observe(null, emptyList(), ControlCode.UNAVAILABLE)
                landmarks["unavailable"] = app.problem(ControlCode.UNAVAILABLE).label
            }
            "busy" -> {
                app.observe(app.presentation, operations().take(1), null)
                landmarks["progress"] = "66%    2 / 3"
            }
            "profile", "profile-empty", "profile-all" -> {
                click("tab.1")
                if (scene == "profile-empty") mark("empty", UiText.TUI_EMPTY)
            }
            "subscription", "subscription-edit", "subscription-delete" -> {
                click("tab.1", "subscription.visual-a")
                when (scene) {
                    "subscription-edit" -> {
                        click("edit")
                        read(owner, SUBSCRIPTIONS_SHOW)
                    }
                    "subscription-delete" -> click("delete")
                }
            }
            "subscription-add" -> {
                click("tab.1", "subscription.add")
                paste("https://example.invalid/masked-fixture-data")
                click("name")
                paste("Remote team")
            }
            "locations", "locations-empty", "locations-subscription" -> {
                click("tab.2")
                if (scene == "locations-empty") mark("empty", UiText.NO_SAVED_LOCATIONS)
                if (scene == "locations-subscription") mark("readonly", UiText.READ_ONLY_LOCATION_TITLE)
            }
            "location", "location-edit", "location-delete", "location-readonly", "location-invalid" -> {
                click("tab.2", if (scene == "location-invalid") "location.2" else "location.1")
                when (scene) {
                    "location-edit" -> {
                        click("edit")
                        read(owner, LOCATIONS_SHOW)
                    }
                    "location-delete" -> click("delete")
                    "location-readonly" -> mark("readonly", UiText.READ_ONLY_LOCATION_TITLE)
                }
            }
            "editor", "discard" -> {
                click("tab.2", "location.add")
                paste("masked-fixture-data")
                if (scene == "discard") click("back")
            }
            "stats", "stats-stopped" -> {
                val start = owner.service.state.sessionStartedAtEpochMillis
                app.logs = listOf(
                    ConnectionLogEntry("first", ConnectionStatusMessages.startingConnection(AppMode.VPN), start - 60_000),
                    ConnectionLogEntry("second", ConnectionStatusMessages.connectionStarted(AppMode.VPN), start),
                )
                if (connected) {
                    landmarks["duration"] = app.strings.format(UiText.RUNNING_FOR, "00:12:34")
                } else {
                    app.logs += ConnectionLogEntry("last", ConnectionStatusMessages.connectionStopped(AppMode.VPN), start + 600_000)
                    mark("stopped", UiText.STOPPED)
                }
                mark("log", UiText.CONNECTION_LOG)
                click("tab.3")
            }
            "routing", "routing-rtl" -> click("tab.4")
            "domains", "domains-clear" -> {
                click("tab.4", "domains")
                read(owner, ROUTING_SHOW)
                if (scene == "domains-clear") click("clear") else paste("example.net")
            }
            "actions", "actions-narrow" -> click("actions")
            "search-empty" -> {
                click("tab.2", "search")
                paste("Reykjavík")
                mark("empty", UiText.TUI_EMPTY)
            }
            "settings" -> click("settings")
            "language", "key", "capabilities" -> {
                val (id, operation) = when (scene) {
                    "language" -> "language" to SETTINGS_LANGUAGES
                    "key" -> "ssh.key" to SSH_KEY_STATUS
                    else -> "capabilities" to CAPABILITIES
                }
                click("settings", id)
                read(owner, operation)
                when (scene) {
                    "key" -> mark("key-missing", UiText.HOME_SSH_KEY_MISSING)
                    "capabilities" -> mark("scope", UiText.CAPABILITIES_STATIC)
                }
            }
            "mode", "mode-choice", "stale", "dns", "dns-choice", "dns-custom", "ssh",
            "refresh", "refresh-choice", "refresh-custom", "validation" -> settings(owner)
            "operations", "operation", "operation-cancel", "operation-export" -> {
                app.observe(app.presentation, operations(), null)
                click("operations")
                if (scene != "operations") click(if (scene == "operation-export") "job.test-export" else "job.test-refresh")
                if (scene == "operation-cancel") click("cancel")
                if (scene in setOf("operations", "operation")) landmarks["progress"] = "66%    2 / 3"
            }
            "import-picker", "export-picker", "qr-picker", "diagnostics" -> {
                when (scene) {
                    "import-picker" -> click("tab.2", "import")
                    "export-picker" -> click("tab.4", "export")
                    "qr-picker" -> click("tab.2", "export.qr")
                    else -> click("diagnostics")
                }
                landmarks["directory"] = "/home/demo/Documents"
            }
            "help" -> {
                click("tab.2", "help")
                mark("detach", UiText.TUI_DETACH)
            }
            "shutdown" -> {
                click("actions")
                app.event(TuiEvent.Scroll(app.render(size).maxOffset))
                click("shutdown")
            }
            else -> updates(owner)
        }
    }

    private suspend fun settings(owner: DesktopControllerOwner) {
        val group = if (scene == "stale") "mode" else scene.substringBefore('-')
        click("settings", group)
        read(owner, SETTINGS_SHOW)
        when (scene) {
            "mode-choice" -> click("mode")
            "dns-choice" -> click("dns.mode")
            "dns-custom" -> {
                click("dns.mode", "choice.CUSTOM_DOH", "dns.endpoint")
                paste("https://example.invalid/dns-query")
            }
            "ssh" -> {
                click("ssh.enabled", "ssh.host")
                paste("relay.example.org")
                click("ssh.user")
                paste("demo")
            }
            "refresh-choice" -> click("refresh.policy")
            "refresh-custom" -> click("refresh.policy", "choice.custom")
            "stale" -> {
                click("mode", "choice.proxy-only")
                app.observe(app.presentation.copy(configurationRevision = app.guard.revision + 1), emptyList(), null)
                click("save")
                check(app.pane.blocked && app.pane.dirty())
                mark("stale", UiText.TUI_STALE)
            }
        }
    }

    private fun operations() = listOf(
        ControlOperation("test-refresh", "request-1", SUBSCRIPTIONS_REFRESH, ControlOperationPhase.RUNNING, true, 2, 3),
        ControlOperation("test-download", "request-2", UPDATES_DOWNLOAD, ControlOperationPhase.QUEUED, true),
        ControlOperation("test-export", "request-3", DIAGNOSTICS_EXPORT, ControlOperationPhase.SUCCEEDED, false,
            result = ControlResult(app.guard.owner, "request-3", ControlCode.OK, 0, operationId = "test-export")),
    )

    private suspend fun updates(owner: DesktopControllerOwner) {
        check(scene.startsWith("updates")) { "Unimplemented terminal scene $scene" }
        click("updates")
        if (phase == AppUpdatePhase.INSTALLING) read(owner, UPDATES_STATUS)
        if (scene == "updates-confirm") {
            click("install")
            landmarks["update-state"] = app.strings.format(UiText.UPDATE_READY, "2.0.1")
            return
        }
        val (key, version) = when (phase) {
            AppUpdatePhase.IDLE -> if (scene == "updates-available") UiText.UPDATE_AVAILABLE to "2.0.1"
                else UiText.SETTINGS_CURRENT_VERSION to "2.0.0"
            AppUpdatePhase.CHECKING -> UiText.UPDATE_CHECKING to ""
            AppUpdatePhase.DOWNLOADING -> UiText.UPDATE_DOWNLOADING to "2.0.1"
            AppUpdatePhase.VERIFYING -> UiText.UPDATE_VERIFYING to ""
            AppUpdatePhase.READY -> UiText.UPDATE_READY to "2.0.1"
            AppUpdatePhase.INSTALLING -> UiText.UPDATE_INSTALLING to ""
            AppUpdatePhase.UP_TO_DATE -> UiText.UPDATE_UP_TO_DATE to "2.0.0"
            AppUpdatePhase.UNSUPPORTED -> UiText.UPDATE_UNSUPPORTED to ""
            AppUpdatePhase.FAILED -> UiText.UPDATE_FAILED to ""
        }
        landmarks["update-state"] = app.strings.format(key, version)
        if (phase == AppUpdatePhase.DOWNLOADING) landmarks["progress"] = "25%    1048576 / 4194304"
        if (phase == AppUpdatePhase.VERIFYING) landmarks["progress"] = "100%    4194304 / 4194304"
    }
}

// Use the displayed one-based row number, never a controller's per-session configuration identifier.
internal fun stableTerminalId(id: String): String =
    if (id.startsWith("location.") && id.count { it == '.' } == 2) id.substringBeforeLast('.') else id
