package com.kardinal.vpncontrol.desktop.tui

import com.kardinal.vpncontrol.desktop.*
import com.kardinal.vpncontrol.model.*
import com.kardinal.vpncontrol.model.ControlOperationId.*
import com.kardinal.vpncontrol.shared.ui.UiText
import com.kardinal.vpncontrol.shared.ui.UiText.*

/** A draft is retained on rejection. Pending or unknown submission is never silently retried. */
internal fun TuiApp.saveDraft(
    request: ControlRequest,
    committed: ((ControlRequest, ControlResult) -> Unit)? = null,
    onSaved: (ControlResult) -> Unit = {},
) {
    if (pane.blocked) return
    submit(request, freezeDraft = true, committed = committed) { result ->
        if (result.final) {
            pop()
            notice = outcome(result)
            onSaved(result)
        } else {
            pane.blocked = true
            notice = outcome(result)
        }
    }
}

internal fun TuiApp.subscriptionEditor(id: String?) {
    fun edit(draft: DesktopSubscriptionDraft) {
        val url = TuiField(draft.source, secret = true)
        val name = TuiField(draft.name)
        push(TuiPane("subscription.edit", if (id == null) ADD_NEW_SUBSCRIPTION else RENAME_SUBSCRIPTION,
            modal = true, dirty = { url.dirty || name.dirty }) {
            line(DESKTOP_SUBSCRIPTION_URL_HELP, TuiTone.MUTED)
            field("url", SUBSCRIPTION_URL, url) { pane.focus("name") }
            row(button("source.file", FILE) { app.openFile(IMPORT) { url.replace(it.trim()) } },
                button("source.qr", QR) { app.openFile(QR, true) { url.replace(it.trim()) } })
            field("name", OPTIONAL_CUSTOM_NAME, name) { pane.focus("save") }
            save {
                app.saveDraft(draft.copy(source = url.value.trim()).editName(name.value).request()) {
                    if (app.pane.name == "subscription") app.pop()
                }
            }
        })
    }
    if (id == null) edit(DesktopSubscriptionDraft(guard.owner, guard.revision, null, "", ""))
    else send(SUBSCRIPTIONS_SHOW, "id" to id) { edit(DesktopSubscriptionDraft.from(it, id)) }
}

internal fun TuiApp.locationEditor(id: String?, readOnly: Boolean = false) {
    fun edit(draft: DesktopLocationDraft) {
        val text = TuiField(draft.content, secret = true, multiline = true)
        val title = when {
            readOnly -> READ_ONLY_LOCATION_TITLE
            id == null -> ADD_LOCATION
            else -> EDIT_LOCATION
        }
        push(TuiPane("location.edit", title, modal = true, dirty = { text.dirty }) {
            if (readOnly) {
                line(READ_ONLY_LOCATION_TITLE, TuiTone.WARNING)
                line(draft.content)
            } else {
                field("content", LOCATION_CONFIG_LABEL, text) { pane.focus("save") }
                row(button("location.file", FILE) { app.openFile(FILE) { text.replace(it) } },
                    button("location.qr", QR) { app.openFile(QR, true) { text.replace(it) } })
                line(LOCATION_CONFIG_HELP, TuiTone.MUTED)
                save {
                    app.saveDraft(draft.copy(content = text.value).request()) {
                        if (app.pane.name == "location") app.pop()
                    }
                }
            }
        })
    }
    if (id == null) edit(DesktopLocationDraft(guard.owner, guard.revision, null, ""))
    else send(LOCATIONS_SHOW, "id" to id) { edit(DesktopLocationDraft.from(it, id)) }
}

internal fun TuiApp.domains() {
    send(ROUTING_SHOW) { read ->
        val draft = DesktopFrontendRoutingDraft.from(read)
        val suffixes = RoutingRules.parseDirectDomainSuffixes(draft.domains).toMutableList()
        val input = TuiField(multiline = true)
        val opening = suffixes.toList()
        var start = 0
        push(TuiPane("domains", BYPASS_DOMAINS, modal = true, searchable = true,
            dirty = { input.dirty || suffixes != opening }) {
            fun add() {
                val combined = RoutingRules.parseDirectDomainSuffixes(suffixes + input.value)
                suffixes.clear()
                suffixes.addAll(combined)
                input.replace("")
                start = 0
            }
            field("domain", BYPASS_DOMAINS, input, ::add)
            row(button("add", "+", input.value.isNotBlank(), action = ::add),
                button("clear", CLEAR_ALL, suffixes.isNotEmpty(), TuiTone.DANGER) {
                    app.confirm(CLEAR_ALL, strings.format(DOMAIN_RULE_COUNTS, suffixes.size)) {
                        suffixes.clear()
                        start = 0
                    }
                })
            line(BYPASS_DOMAINS_DESCRIPTION, TuiTone.MUTED)
            val visible = suffixes.filter(::matches)
            // Large routing documents stay editable without laying out every row on each keystroke.
            val count = 100
            start = start.coerceAtMost((visible.size - 1).coerceAtLeast(0) / count * count)
            val end = (start + count).coerceAtMost(visible.size)
            if (visible.size > count) row(
                button("prev", "◀", start > 0) { start -= count; pane.offset = 0 },
                TuiItem("${start + 1}–$end / ${visible.size}"),
                button("next", "▶", end < visible.size) { start += count; pane.offset = 0 })
            visible.subList(start, end).forEachIndexed { index, item ->
                row(button("remove.$index", "−  $item") { suffixes.remove(item) })
            }
            if (visible.isEmpty()) line(TUI_EMPTY, TuiTone.MUTED)
            save {
                add()
                app.saveDraft(draft.copy(domains = suffixes.joinToString("\n")).request())
            }
        })
    }
}

internal fun TuiBuilder.choice(id: String, key: UiText, options: List<Pair<String, UiText>>,
    current: String, change: (String) -> Unit) {
    val index = options.indexOfFirst { it.first == current }.coerceAtLeast(0)
    val text = label(key) + "  ‹ " + label(options[index].second) + " ›"
    row(button(id, text, adjust = { change(options[Math.floorMod(index + it, options.size)].first) }) {
        app.push(TuiPane("choices", key, modal = true) {
            options.forEach { (value, label) ->
                row(button("choice.$value", label, selected = current == value) { change(value); app.pop() })
            }
        }.also { it.focus("choice.$current") })
    })
}
