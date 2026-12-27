package com.kardinal.vpncontrol.data

import com.kardinal.vpncontrol.model.RoutingRules
import com.kardinal.vpncontrol.model.DnsMode
import com.kardinal.vpncontrol.model.DnsSettings
import com.kardinal.vpncontrol.model.RoutingRuleSet
import com.kardinal.vpncontrol.model.RoutingRuleSetAction
import com.kardinal.vpncontrol.model.RoutingRuleSetFormat
import com.kardinal.vpncontrol.model.RoutingRuleSetSourceType
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

class SingBoxRouteDnsBuilderTest {
    @Test
    fun quicFallbackFollowsPlatformExceptionsAndPrecedesDirectDestinations() {
        val leading = SingBoxRouteDnsBuilder.dnsHijackRouteRule()
        val block = SingBoxRouteDnsBuilder.quicCompatibilityBlockRouteRule()
        for (ignore in listOf(false, true)) for (enabled in listOf(false, true)) {
            val rules = SingBoxRouteDnsBuilder.buildRouteDnsConfig(
                DnsSettings(), RoutingRules(ignoreRules = ignore, blockQuicUdp443 = enabled),
                leadingRouteRules = listOf(leading),
            ).route.array("rules")
            assertEquals(leading, rules.first())
            assertEquals(if (enabled && !ignore) 1 else 0, rules.count { it == block })
            if (enabled && !ignore) assertEquals(block, rules[1])
        }
    }

    @Test
    fun localDirectDomainAssetPreservesPrecedenceWithoutMaterializingDomains() {
        val domains = object : AbstractList<String>() {
            override val size: Int get() = error("Local asset must replace domain traversal")
            override fun get(index: Int): String = error("Local asset must replace domain traversal")
        }
        val config = SingBoxRouteDnsBuilder.buildRouteDnsConfig(
            dnsSettings = DnsSettings(),
            routingRules = RoutingRules(directDomainSuffixes = domains),
            leadingRouteRules = listOf(SingBoxRouteDnsBuilder.dnsHijackRouteRule()),
            directOutboundTag = "home-egress",
            localDirectDomainRuleSetPath = "/private/日本語/domains.json",
        )
        val rules = config.route.array("rules")
        assertEquals("hijack-dns", rules[0].jsonObject.string("action"))
        assertTrue("ip_cidr" in rules[1].jsonObject)
        val domainRule = rules[2].jsonObject
        assertEquals("home-egress", domainRule.string("outbound"))
        val definition = config.route.array("rule_set").single().jsonObject
        assertEquals(domainRule.string("rule_set"), definition.string("tag"))
        assertEquals("local", definition.string("type"))
        assertEquals("source", definition.string("format"))
        assertEquals("/private/日本語/domains.json", definition.string("path"))
        assertEquals(null, config.experimental)

        val ignored = SingBoxRouteDnsBuilder.buildRouteDnsConfig(
            dnsSettings = DnsSettings(),
            routingRules = RoutingRules(ignoreRules = true, directDomainSuffixes = domains),
            localDirectDomainRuleSetPath = "/private/domains.json",
        )
        assertEquals(1, ignored.route.array("rules").size)
        assertFalse("rule_set" in ignored.route)
    }

    @Test
    fun routeDnsConfigPreservesLeadingRulesDirectCidrsDomainsAndRuleSets() {
        val config = SingBoxRouteDnsBuilder.buildRouteDnsConfig(
            dnsSettings = DnsSettings(
                mode = DnsMode.CUSTOM_DOH,
                endpoint = "https://dns.example/dns-query",
            ),
            routingRules = RoutingRules(
                ignoreRules = false,
                directDomainSuffixes = listOf("local.example", "direct.example"),
                ruleSets = listOf(
                    RoutingRuleSet(
                        id = "remote-abc12345",
                        name = "Remote Ads",
                        sourceType = RoutingRuleSetSourceType.REMOTE,
                        format = RoutingRuleSetFormat.SOURCE,
                        source = "https://example.com/rules.srs",
                        action = RoutingRuleSetAction.BLOCK,
                        updateIntervalHours = 2,
                    ),
                ),
            ),
            leadingRouteRules = listOf(
                SingBoxRouteDnsBuilder.sniffRouteRule(),
                SingBoxRouteDnsBuilder.dnsHijackRouteRule(),
            ),
        )

        val routeRules = config.route.array("rules")
        val directRule = routeRules[2].jsonObject
        val directCidrs = directRule.array("ip_cidr").map { it.jsonPrimitive.content }
        val domainRule = routeRules[3].jsonObject
        val ruleSetRule = routeRules[4].jsonObject
        val ruleSetDefinition = config.route.array("rule_set").single().jsonObject

        assertEquals("secure-dns", config.dnsServerTag)
        val dnsServers = config.dns.array("servers").map { it.jsonObject }
        assertEquals("1.1.1.1", dnsServers[0].string("server"))
        assertEquals("https", dnsServers[1].string("type"))
        assertEquals("dns.example", dnsServers[1].string("server"))
        assertEquals("/dns-query", dnsServers[1].string("path"))
        assertEquals("proxy", dnsServers[1].string("detour"))
        assertEquals("bootstrap-dns", dnsServers[1].string("domain_resolver"))
        assertEquals("sniff", routeRules[0].jsonObject.string("action"))
        assertEquals("hijack-dns", routeRules[1].jsonObject.string("action"))
        assertTrue(directCidrs.contains("1.1.1.1/32"))
        assertEquals("direct", directRule.string("outbound"))
        assertEquals(
            listOf(".local.example", ".direct.example"),
            domainRule.array("domain_suffix").map { it.jsonPrimitive.content },
        )
        assertEquals("direct", domainRule.string("outbound"))
        assertEquals("block", ruleSetRule.string("outbound"))
        assertEquals("remote", ruleSetDefinition.string("type"))
        assertEquals("source", ruleSetDefinition.string("format"))
        assertEquals("direct", ruleSetDefinition.string("download_detour"))
        assertEquals("2h", ruleSetDefinition.string("update_interval"))
        assertNotNull(config.experimental?.objectValue("cache_file"))
        assertTrue(config.experimental!!.objectValue("cache_file").boolean("enabled"))
    }

    @Test
    fun ignoredRulesSkipDomainsRuleSetsAndExperimentalCache() {
        val config = SingBoxRouteDnsBuilder.buildRouteDnsConfig(
            dnsSettings = DnsSettings(),
            routingRules = RoutingRules(
                ignoreRules = true,
                directDomainSuffixes = listOf("direct.example"),
                ruleSets = listOf(
                    RoutingRuleSet(
                        id = "remote",
                        name = "Remote",
                        sourceType = RoutingRuleSetSourceType.REMOTE,
                        format = RoutingRuleSetFormat.SOURCE,
                        source = "https://example.com/rules.srs",
                        action = RoutingRuleSetAction.DIRECT,
                    ),
                ),
            ),
        )

        val routeRules = config.route.array("rules")

        assertEquals("secure-dns", config.dnsServerTag)
        val dnsServers = config.dns.array("servers").map { it.jsonObject }
        assertEquals("1.1.1.1", dnsServers[0].string("server"))
        assertEquals("https", dnsServers[1].string("type"))
        assertEquals("1.1.1.1", dnsServers[1].string("server"))
        assertEquals(1, routeRules.size)
        assertFalse("rule_set" in config.route)
        assertEquals(null, config.experimental)
    }

    @Test
    fun customDirectOutboundTagAppliesToBypassesAndRemoteDownloads() {
        val config = SingBoxRouteDnsBuilder.buildRouteDnsConfig(
            dnsSettings = DnsSettings(),
            routingRules = RoutingRules(
                directDomainSuffixes = listOf("home.example"),
                ruleSets = listOf(
                    RoutingRuleSet(
                        id = "remote-home",
                        name = "Home",
                        sourceType = RoutingRuleSetSourceType.REMOTE,
                        format = RoutingRuleSetFormat.SOURCE,
                        source = "https://example.com/rules.json",
                        action = RoutingRuleSetAction.DIRECT,
                    ),
                ),
            ),
            directOutboundTag = "home-egress",
        )

        val rules = config.route.array("rules").map { it.jsonObject }
        assertEquals("home-egress", rules.first { "ip_cidr" in it }.string("outbound"))
        assertEquals("home-egress", rules.first { "domain_suffix" in it }.string("outbound"))
        assertEquals("home-egress", rules.first { "rule_set" in it }.string("outbound"))
        assertEquals(
            "home-egress",
            config.route.array("rule_set").single().jsonObject.string("download_detour"),
        )
    }

    @Test
    fun inlineRuleSetUsesInlineDefinitionAndDoesNotEnableCacheFile() {
        val config = SingBoxRouteDnsBuilder.buildRouteDnsConfig(
            dnsSettings = DnsSettings(),
            routingRules = RoutingRules(
                ignoreRules = false,
                ruleSets = listOf(
                    RoutingRuleSet(
                        id = "inline-12345678",
                        name = "Inline Ads",
                        sourceType = RoutingRuleSetSourceType.INLINE,
                        format = RoutingRuleSetFormat.SOURCE,
                        source = """{"rules":[{"domain_suffix":["ads.example"]}]}""",
                        action = RoutingRuleSetAction.PROXY,
                    ),
                ),
            ),
        )

        val ruleSetDefinition = config.route.array("rule_set").single().jsonObject
        val ruleSetRoute = config.route.array("rules").last().jsonObject

        assertEquals("inline", ruleSetDefinition.string("type"))
        assertEquals("ruleset-inline-ads-12345678", ruleSetDefinition.string("tag"))
        assertEquals("ads.example", ruleSetDefinition.array("rules").single().jsonObject.array("domain_suffix").single().jsonPrimitive.content)
        assertFalse("url" in ruleSetDefinition)
        assertEquals("proxy", ruleSetRoute.string("outbound"))
        assertEquals(null, config.experimental)
    }

    @Test
    fun directCidrsAlwaysIncludeOnlyTheBootstrapResolver() {
        val directCidrs = SingBoxRouteDnsBuilder.directCidrs()

        assertTrue(directCidrs.contains("1.1.1.1/32"))
        assertFalse(directCidrs.contains("9.9.9.9/32"))
    }

    @Test
    fun validationDnsConfigDoesNotAddRouteRules() {
        val dns = SingBoxRouteDnsBuilder.buildValidationDnsConfig(
            settings = DnsSettings(
                mode = DnsMode.CUSTOM_DOT,
                endpoint = "tls://dns.example:853",
            ),
        )

        val servers = dns.array("servers").map { it.jsonObject }
        assertEquals("bootstrap-dns", servers[0].string("tag"))
        assertEquals("secure-dns", servers[1].string("tag"))
        assertEquals("tls", servers[1].string("type"))
        assertEquals("dns.example", servers[1].string("server"))
        assertEquals("proxy", servers[1].string("detour"))
        assertFalse("rules" in dns)
        assertTrue(dns.boolean("independent_cache"))
    }
}

private fun JsonObject.string(key: String): String {
    return this[key]!!.jsonPrimitive.content
}

private fun JsonObject.boolean(key: String): Boolean {
    return this[key]!!.jsonPrimitive.boolean
}

private fun JsonObject.objectValue(key: String): JsonObject {
    return this[key]!!.jsonObject
}

private fun JsonObject.array(key: String): JsonArray {
    return this[key]!!.jsonArray
}
