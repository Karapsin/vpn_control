package com.kardinal.vpncontrol.data

import android.content.Context
import android.content.ContextWrapper
import com.kardinal.vpncontrol.model.DnsSettings
import com.kardinal.vpncontrol.model.HomeSshRouteSettings
import com.kardinal.vpncontrol.model.ProxyProfile
import com.kardinal.vpncontrol.model.ProxyProtocol
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.SocketTimeoutException
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class AndroidSshValidationRouteTest {
    private val options = HomeSshRouteRuntimeOptions(
        settings = HomeSshRouteSettings(
            enabled = true,
            host = "ssh.example",
            port = 228,
            user = "vpn",
            hostKeys = listOf("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZm"),
        ),
        privateKeyPath = "/test/key",
    )
    private val profile = ProxyProfile(
        protocol = ProxyProtocol.SOCKS,
        remarks = "fixture",
        server = "127.0.0.1",
        serverPort = 12345,
        network = "tcp",
        flow = "", security = "", sni = "", fingerprint = "", publicKey = "",
        shortId = "", path = "", hostHeader = "", serviceName = "", headerType = "", rawLink = "",
    )

    @Test fun androidBootstrapDoesNotTryToBindUnprivilegedSocketsToAnInterface() {
        val desktop = HomeSshRouteConfigBuilder.buildBootstrapProxyConfig(options, 23081)
        val android = androidSshBootstrapConfig(options, 23081)
        assertEquals(desktop - "route", android - "route")
        val route = android.getValue("route").jsonObject
        assertEquals(HomeSshRouteConfigBuilder.HOME_EGRESS_TAG, route.getValue("final").jsonPrimitive.content)
        assertTrue(desktop.getValue("route").jsonObject.getValue("auto_detect_interface").jsonPrimitive.boolean)
        assertFalse(route.getValue("auto_detect_interface").jsonPrimitive.boolean)
    }

    @Test fun candidateHttpValidationRequiresThePinnedRelay() {
        fun outbound(home: HomeSshRouteRuntimeOptions?) = Json.parseToJsonElement(
            candidateValidationConfig(profile, 24080, DnsSettings(), home),
        ).jsonObject.getValue("outbounds").jsonArray.map { it.jsonObject }
            .associateBy { it.getValue("tag").jsonPrimitive.content }
        assertFalse("detour" in outbound(null).getValue("proxy"))
        val pinned = outbound(options)
        assertEquals(HomeSshRouteConfigBuilder.HOME_EGRESS_TAG, pinned.getValue("proxy")["detour"]?.jsonPrimitive?.content)
        assertEquals(HomeSshRouteConfigBuilder.SSH_OUTBOUND_TAG, pinned.getValue(HomeSshRouteConfigBuilder.HOME_EGRESS_TAG)
            .getValue("detour").jsonPrimitive.content)
        assertEquals(options.settings.hostKeys, pinned.getValue(HomeSshRouteConfigBuilder.SSH_OUTBOUND_TAG)
            .getValue("host_key").jsonArray.map { it.jsonPrimitive.content })
    }

    @Test fun countryRequestsUseTheBootstrapProxyOnlyWhenEnabled() {
        assertNull(AndroidRemoteCountryResolver().client.proxy)
        assertEquals(
            Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", 23281)),
            AndroidRemoteCountryResolver(proxyPort = 23281).client.proxy,
        )
    }

    @Test fun unavailableRelayCannotReachAnOtherwiseOpenCandidateDirectly() = runBlocking {
        fun runtime(proxy: Int?) = ProxyValidationRuntime(
            context = object : ContextWrapper(null) { override fun getApplicationContext(): Context = this },
            browserUserAgent = "fixture",
            genericSecondaryBlockedMarkers = emptyList(),
            chatGptBlockedMarkers = emptyList(),
            bootstrapProxyPort = proxy,
        )
        val local = InetAddress.getByName("127.0.0.1")
        ServerSocket(0, 2, local).use { listener ->
            val target = profile.copy(serverPort = listener.localPort)
            val closed = ServerSocket(0, 1, local).use { it.localPort }
            val settings = ValidationRuntimeSettings(prefilterConnectTimeoutMillis = 500)
            assertNotNull(runtime(null).preflightProfile(target, settings).connectMillis)
            listener.soTimeout = 1000
            listener.accept().close()
            assertNull(runtime(closed).preflightProfile(target, settings).connectMillis)
            listener.soTimeout = 100
            assertThrows(SocketTimeoutException::class.java) { listener.accept().close() }
            Unit
        }
    }
}
