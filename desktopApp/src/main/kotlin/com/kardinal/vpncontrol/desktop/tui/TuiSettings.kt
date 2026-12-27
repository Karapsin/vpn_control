package com.kardinal.vpncontrol.desktop.tui

import com.kardinal.vpncontrol.HomeSshRouteLogic
import com.kardinal.vpncontrol.desktop.*
import com.kardinal.vpncontrol.desktop.DesktopSettingsDraftGroup.*
import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.model.ControlOperationId.*
import com.kardinal.vpncontrol.shared.ui.UiText
import com.kardinal.vpncontrol.shared.ui.UiText.*
import java.util.Locale

internal fun TuiApp.settings() {
    push(TuiPane("settings", ADDITIONAL_SETTINGS, searchable = true) {
        val s = app.state.settings
        val opening = app.guard
        fun entry(id: String, key: UiText, value: String = "", run: () -> Unit) {
            val text = label(key) + if (value.isBlank()) "" else "  ·  $value"
            if (matches(text)) row(button(id, text, action = run))
        }
        entry("mode", SETTINGS_VPN_PROXY_MODE, mode(app.state.runtime.configuredMode)) { app.settingsGroup(MODE) }
        entry("dns", SETTINGS_CUSTOM_DNS, label(when (s.dnsMode) {
            "custom-doh" -> DNS_MODE_DOH
            "custom-dot" -> DNS_MODE_DOT
            else -> DNS_MODE_AUTOMATIC
        })) { app.dnsSettings() }
        entry("ssh", SETTINGS_HOME_SSH_ROUTE, label(if (s.sshEnabled) SETTINGS_ENABLED else SETTINGS_DISABLED)) {
            app.settingsGroup(SSH)
        }
        entry("ssh.key", HOME_SSH_PRIVATE_KEY) { app.keyStatus() }
        if (matches(label(SETTINGS_START_ON_LOGIN))) toggle("autostart", SETTINGS_START_ON_LOGIN, s.autostart) { enabled ->
            app.send(SETTINGS_SET, "key" to "autostart", "value" to enabled.toString(), opening = opening)
        }
        entry("refresh", SETTINGS_SUBSCRIPTION_REFRESH, label(when (s.refreshPolicy) {
            "every-hour" -> REFRESH_POLICY_HOURLY
            "custom" -> REFRESH_POLICY_CUSTOM
            else -> REFRESH_POLICY_OFF
        })) { app.settingsGroup(REFRESH) }
        entry("validation", SETTINGS_LOCATION_TEST, s.validationTestHost) { app.settingsGroup(VALIDATION) }
        val configuredLanguage = if (s.language == "system") AppLanguage.SYSTEM else strings.language
        entry("language", SETTINGS_LANGUAGE, strings.languageDisplayName(configuredLanguage, Locale.getDefault().language)) {
            app.languages()
        }
        entry("settings.import", UiText.SETTINGS_APPLY) {
            app.openFile(UiText.SETTINGS_APPLY) { input ->
                app.confirm(UiText.SETTINGS_APPLY) { app.send(ControlOperationId.SETTINGS_APPLY, "input" to input, opening = opening) }
            }
        }
        entry("updates", SETTINGS_UPDATE) { app.updates() }
        entry("capabilities", UiText.CAPABILITIES) { app.capabilities() }
        if (app.state.runtime.restartRequired) line(CONNECTION_RESTART_PENDING, TuiTone.WARNING)
    })
}

private fun TuiApp.languages() {
    send(SETTINGS_LANGUAGES) { result ->
        val opening = TuiGuard(requireNotNull(result.controllerId), result.configurationRevision)
        val locale = Locale.getDefault().language
        val choices = listOf(AppLanguage.SYSTEM) + AppLanguage.selectable.filterNot { it == AppLanguage.SYSTEM }
            .sortedBy { strings.languageDisplayName(it, locale).lowercase() }
        push(TuiPane("languages", SETTINGS_LANGUAGE, modal = true, searchable = true) {
            line(SETTINGS_LANGUAGE_DIALOG_DESCRIPTION, TuiTone.MUTED)
            var shown = 0
            choices.forEach { language ->
                val code = if (language == AppLanguage.SYSTEM) "system" else language.code
                val name = strings.languageDisplayName(language, locale)
                if (matches(name) || matches(code)) {
                    shown++
                    row(button("language.$code", name, selected = code == app.state.settings.language) {
                        app.send(SETTINGS_SET, "key" to "language", "value" to code, opening = opening) {
                            app.pop()
                            app.notice = app.outcome(it)
                        }
                    })
                }
            }
            if (shown == 0) line(TUI_EMPTY)
        })
    }
}

internal fun TuiApp.keyStatus(onImported: ((ControlRequest, ControlResult) -> Unit)? = null) {
    send(SSH_KEY_STATUS) { result ->
        val present = result.data["present"] == ControlValue.BooleanValue(true)
        val opening = TuiGuard(requireNotNull(result.controllerId), result.configurationRevision)
        push(TuiPane("key", HOME_SSH_PRIVATE_KEY, modal = true) {
            line(if (present) HOME_SSH_KEY_IMPORTED else HOME_SSH_KEY_MISSING,
                if (present) TuiTone.SUCCESS else TuiTone.WARNING)
            row(button("import.key", IMPORT_PRIVATE_KEY, !pane.blocked) {
                app.openFile(IMPORT_PRIVATE_KEY) { content ->
                    app.confirm(IMPORT_PRIVATE_KEY) {
                        val request = DesktopSshKeyImportAction(opening.owner, opening.revision, content).request()
                        app.saveDraft(request, committed = onImported)
                    }
                }
            })
        })
    }
}

private fun TuiApp.dnsSettings() {
    send(SETTINGS_SHOW) { response ->
        val original = DesktopDnsDraft.from(response)
        var mode = original.mode
        val endpoint = TuiField(original.endpoint, secret = true)
        push(TuiPane("dns", SETTINGS_CUSTOM_DNS, modal = true, dirty = { mode != original.mode || endpoint.dirty }) {
            val options = listOf(DnsMode.AUTOMATIC.name to DNS_MODE_AUTOMATIC, DnsMode.CUSTOM_DOH.name to DNS_MODE_DOH,
                DnsMode.CUSTOM_DOT.name to DNS_MODE_DOT)
            choice("dns.mode", SETTINGS_CUSTOM_DNS, options, mode.name) { mode = DnsMode.valueOf(it) }
            if (mode != DnsMode.AUTOMATIC) field("dns.endpoint", DNS_SECURE_ENDPOINT, endpoint) { pane.focus("save") }
            line(DNS_APPLIES_NEW_DESKTOP_SESSIONS, TuiTone.MUTED)
            save { app.saveDraft(original.copy(mode = mode, endpoint = endpoint.value).request()) }
        })
    }
}

private fun TuiBuilder.refreshInterval(hours: TuiField) {
    val id = "refresh.custom-hours"
    field(id, CUSTOM_INTERVAL_HOURS, hours)
    val value = hours.value.replace(',', '.').toDoubleOrNull()?.takeIf { it.isFinite() }
    val minutes = value?.let(::subscriptionRefreshIntervalMinutes)
    // Adjust the scheduled whole minutes. Rounding the minimum to 0.0833 h would make Save reject it.
    fun step(name: String, delta: Int): TuiItem {
        val amount = kotlin.math.abs(delta)
        val label = (if (delta < 0) "−" else "+") + "${amount / 60}:${(amount % 60).toString().padStart(2, '0')}"
        val next = minutes?.let {
            (it.toLong() + delta).coerceIn(MIN_SUBSCRIPTION_REFRESH_MINUTES.toLong(), Int.MAX_VALUE.toLong()).toInt()
        }
        return button("$id.$name", label, enabled = next != minutes) {
            hours.replace((checkNotNull(next) / 60.0).toString())
        }
    }
    row(step("less-day", -1440), step("less-hour", -60), step("less", -1),
        step("more", 1), step("more-hour", 60), step("more-day", 1440))
    if (value != null) line(strings.refreshPolicyDisplay(SubscriptionRefreshPolicy.CUSTOM, value), TuiTone.MUTED)
    line(CUSTOM_INTERVAL_HELP, TuiTone.MUTED)
}

private fun TuiApp.settingsGroup(group: DesktopSettingsDraftGroup) {
    val title = when (group) {
        MODE -> SETTINGS_VPN_PROXY_MODE
        SSH -> SETTINGS_HOME_SSH_ROUTE
        REFRESH -> SETTINGS_SUBSCRIPTION_REFRESH
        VALIDATION -> SETTINGS_LOCATION_TEST
        LANGUAGE -> SETTINGS_LANGUAGE
    }
    send(SETTINGS_SHOW) { result ->
        var original = DesktopSettingsDraft.from(group, result)
        val fields = original.fields.mapValues { (key, value) ->
            TuiField(value, secret = key in setOf("ssh.host-keys", "validation.test-url"), multiline = key == "ssh.host-keys")
        }
        push(TuiPane(group.name.lowercase(), title, modal = true, dirty = { fields.values.any { it.dirty } }) {
            fun option(id: String, key: UiText, options: List<Pair<String, UiText>>) {
                val field = fields.getValue(id)
                choice(id, key, options, field.value, field::replace)
            }
            fun bool(id: String, key: UiText) {
                val field = fields.getValue(id)
                toggle(id, key, field.value.toBoolean()) { field.replace(it.toString()) }
            }
            fun number(id: String, key: UiText, range: IntRange = 0..Int.MAX_VALUE) {
                val field = fields.getValue(id)
                field(id, key, field)
                fun increment(amount: Int) {
                    val count = field.value.toIntOrNull() ?: return
                    val changed = (count.toLong() + amount).coerceIn(range.first.toLong(), range.last.toLong())
                    field.replace(changed.toString())
                }
                row(button("$id.less", "−") { increment(-1) }, button("$id.more", "+") { increment(1) })
            }
            when (group) {
                MODE -> {
                    option("mode", SETTINGS_VPN_PROXY_MODE, listOf("vpn" to VPN_MODE_LABEL, "proxy-only" to PROXY_ONLY))
                    line(APP_MODE_DESKTOP_CHANGE_WARNING, TuiTone.WARNING)
                }
                SSH -> {
                    bool("ssh.enabled", HOME_SSH_ENABLED)
                    field("ssh.host", HOME_SSH_HOST, fields.getValue("ssh.host"))
                    number("ssh.port", HOME_SSH_PORT, HomeSshRouteLogic.portRange)
                    field("ssh.user", HOME_SSH_USER, fields.getValue("ssh.user"))
                    field("ssh.host-keys", HOME_SSH_HOST_KEYS, fields.getValue("ssh.host-keys"))
                    line(HOME_SSH_HOST_KEYS_HELP, TuiTone.MUTED)
                    number("ssh.relay-port", HOME_SSH_RELAY_PORT, HomeSshRouteLogic.portRange)
                    row(button("key", HOME_SSH_PRIVATE_KEY) {
                        val parent = pane
                        val openingId = original.openingId
                        app.keyStatus { request, saved ->
                            if (parent in app.stack) {
                                original = original.afterSshKeyImport(openingId, request, saved) ?: original
                            }
                        }
                    })
                }
                REFRESH -> {
                    option("refresh.policy", SETTINGS_SUBSCRIPTION_REFRESH, listOf("off" to REFRESH_POLICY_OFF,
                        "every-hour" to REFRESH_POLICY_HOURLY, "custom" to REFRESH_POLICY_CUSTOM))
                    if (fields.getValue("refresh.policy").value == "custom") {
                        refreshInterval(fields.getValue("refresh.custom-hours"))
                    }
                    bool("refresh.find-best-after-refresh", FIND_BEST_AFTER_REFRESH)
                    line(if (fields.getValue("refresh.find-best-after-refresh").value.toBoolean())
                        FIND_BEST_AFTER_REFRESH_DESCRIPTION else KEEP_CURRENT_LOCATION_AFTER_REFRESH_DESCRIPTION, TuiTone.MUTED)
                }
                VALIDATION -> {
                    field("validation.test-url", TEST_SITE, fields.getValue("validation.test-url"))
                    number("validation.batch-size", BATCH_SIZE)
                    number("validation.subscription-refresh-concurrency", SUBSCRIPTION_REFRESH_CONCURRENCY)
                    number("validation.retry-count", RETRY_COUNT)
                    number("validation.active-verification-window-size", ACTIVE_VERIFICATION_WINDOW)
                }
                LANGUAGE -> error("Use the language picker")
            }
            save {
                val changed = original.copy(fields = fields.mapValues { it.value.value })
                changed.request().fold(onSuccess = { request ->
                    app.saveDraft(request) { saved ->
                        if (frontendSettingsNeedsRestart(group, saved)) app.confirm(HOME_SSH_RESTART_TITLE,
                            label(HOME_SSH_RESTART_DESCRIPTION)) { app.send(RESTART) }
                    }
                }, onFailure = { pane.error = app.problem(ControlCode.INVALID_ARGUMENT) })
            }
        })
    }
}
