package com.kardinal.vpncontrol.vpn

import org.json.JSONObject

/** Only the generated mixed tunnel with an unconditional, first owner rule
 * can include the service UID. A custom or older configuration without that
 * bypass keeps its OS exclusion, including when restored from disk. */
internal fun tunnelRequiresOwner(config: JSONObject, owner: String): Boolean {
    val inbound = config.optJSONArray("inbounds")?.optJSONObject(0) ?: return false
    if (inbound.optString("type") != "tun" || inbound.optString("tag") != "tun-in" ||
        inbound.optString("stack") != "mixed") return false
    val rule = config.optJSONObject("route")?.optJSONArray("rules")?.optJSONObject(0) ?: return false
    return rule.length() == 4 && rule.optString("inbound") == "tun-in" &&
        rule.optString("package_name") == owner && rule.optString("action") == "route" &&
        rule.optString("outbound") == "direct"
}

internal fun configureTunnelApplications(
    owner: String,
    includePackages: Collection<String>,
    excludePackages: Collection<String>,
    includeOwner: Boolean,
    allow: (String) -> Boolean,
    deny: (String) -> Unit,
) {
    if (includePackages.isNotEmpty()) {
        val requested = includePackages.filter { it != owner }.distinct()
        check(requested.isNotEmpty()) { "android: allowed package list is empty after excluding $owner" }
        check(requested.count(allow) > 0) {
            "android: allowed package list does not contain any installed app after excluding $owner"
        }
        // The service never counts as a user assignment.
        if (includeOwner) check(allow(owner)) { "android: VPN service package is unavailable" }
    } else {
        val excluded = if (includeOwner) excludePackages else linkedSetOf(owner) + excludePackages
        excluded.forEach(deny)
    }
}
