package com.kardinal.vpncontrol.desktop.tui

/** Synthetic values only. The screenshots require no display, clock, controller or workspace. */
internal object TuiLayoutScenes {
    data class Scene(val size: TuiSize, val page: TuiPage, val focus: String, val offset: Int = 0) {
        fun draw() = TuiLayoutScreen(size).draw(TuiLayout.render(page, size, focus, offset, true))
    }

    val home = Scene(
        TuiSize(80, 16),
        TuiPage(
            title = "VPN Control",
            header = listOf(TuiItem("Help", "help"), TuiItem("Exit", "exit")),
            tabs = listOf(
                TuiItem("Home", "home", selected = true), TuiItem("Profile", "profile"),
                TuiItem("Locations", "locations"), TuiItem("Statistics", "stats"), TuiItem("Routing", "routing"),
            ),
            rows = listOf(
                emptyList(),
                listOf(TuiItem("● Connected", tone = TuiTone.SUCCESS), TuiItem("VPN mode", tone = TuiTone.MUTED)),
                listOf(TuiItem("Germany · Frankfurt", tone = TuiTone.TITLE)),
                emptyList(),
                listOf(TuiItem("↓ 24.8 Mbps", tone = TuiTone.ACCENT), TuiItem("↑ 3.2 Mbps", tone = TuiTone.ACCENT)),
                emptyList(),
                listOf(
                    TuiItem("Disconnect", "disconnect", tone = TuiTone.DANGER),
                    TuiItem("Restart", "restart"), TuiItem("Find Best", "best", enabled = false),
                ),
                listOf(TuiItem("Settings", "settings"), TuiItem("Operations", "operations"), TuiItem("Updates", "updates")),
            ),
            footer = listOf(
                TuiItem("Actions", "actions"), TuiItem("Search", "search"), TuiItem("Back", "back"),
                TuiItem("Diagnostics", "diagnostics"),
            ),
        ),
        "restart",
    )

    val narrow = Scene(
        TuiSize(32, 10),
        TuiPage(
            title = "Einstellungen",
            header = listOf(TuiItem("Schließen", "close")),
            rows = listOf(
                listOf(TuiItem("Sprache", "language")),
                listOf(TuiItem("Startverhalten", "startup")),
                listOf(TuiItem("Automatische Aktualisierung der Abonnements", "subscriptions")),
                listOf(TuiItem("Verbindungsüberprüfungseinstellungen", "validation")),
                listOf(TuiItem("DNS-Server", "dns")),
                listOf(TuiItem("SSH-Routing", "ssh")),
            ),
            notice = TuiItem("Neustart ausstehend", tone = TuiTone.WARNING),
            footer = listOf(TuiItem("Zurück", "back"), TuiItem("Speichern", "save")),
            modal = true,
        ),
        "validation",
    )

    val arabic = Scene(
        TuiSize(47, 11),
        TuiPage(
            title = "VPN Control",
            rtl = true,
            header = listOf(TuiItem("مساعدة", "help"), TuiItem("خروج", "exit")),
            tabs = listOf(TuiItem("الرئيسية", "home"), TuiItem("المواقع", "locations", selected = true)),
            rows = listOf(
                listOf(TuiItem("المواقع المتاحة", tone = TuiTone.TITLE)),
                listOf(TuiItem("طوكيو · 東京", "tokyo"), TuiItem("اختبار", "test")),
                listOf(TuiItem("دبي · Dubai", "dubai"), TuiItem("اتصال", "connect")),
                listOf(TuiItem("باريس · Paris", "paris")),
            ),
            footer = listOf(TuiItem("إجراءات", "actions"), TuiItem("بحث", "search"), TuiItem("رجوع", "back")),
        ),
        "tokyo",
    )

    val all = mapOf("home" to home, "narrow" to narrow, "arabic" to arabic)
}
