package com.kardinal.vpncontrol.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class AndroidTunnelApplicationsTest {
    private val owner = "org.example.owner"
    private val requested = "org.example.requested"
    private val excluded = "org.example.excluded"
    private val allowed = mutableListOf<String>()
    private val denied = mutableListOf<String>()

    private fun configure(keepOwner: Boolean, requestedPackages: List<String> = emptyList()) {
        configureTunnelApplications(
            owner, requestedPackages, listOf(excluded), keepOwner,
            allow = { it != "missing" && allowed.add(it) },
            deny = { denied.add(it) },
        )
    }

    @Test fun legacyMixedAddsTheListenerOnlyAfterARealInstalledAssignment() {
        configure(true, listOf(owner, requested, requested, "missing"))
        assertEquals(listOf(requested, owner), allowed)
        assertEquals(emptyList<String>(), denied)
    }

    @Test fun legacyMixedHonorsExclusionsWithoutDisablingItsTcpListener() {
        configure(true)
        assertEquals(emptyList<String>(), allowed)
        assertEquals(listOf(excluded), denied)
    }

    @Test fun ownerCannotSatisfyAnEmptyOrMissingAssignment() {
        for (keepOwner in listOf(false, true)) {
            for (missing in listOf(listOf(owner), listOf("missing", owner))) {
                assertThrows(IllegalStateException::class.java) { configure(keepOwner, missing) }
                assertEquals(emptyList<String>(), allowed)
                assertEquals(emptyList<String>(), denied)
            }
        }
    }

    @Test fun withoutAnExplicitOwnerRuleTheOsBypassIsPreserved() {
        configure(false)
        assertEquals(listOf(owner, excluded), denied)
        configure(false, listOf(requested, owner))
        assertEquals(listOf(requested), allowed)
    }
}
