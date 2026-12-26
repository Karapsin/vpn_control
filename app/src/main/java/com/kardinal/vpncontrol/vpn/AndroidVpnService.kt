package com.kardinal.vpncontrol.vpn

import com.kardinal.vpncontrol.model.ConnectionStatusMessages
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager.NameNotFoundException
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.InetAddresses
import android.net.IpPrefix
import android.net.NetworkCapabilities
import android.net.ProxyInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.Os
import android.system.OsConstants
import android.util.Base64
import android.util.Log
import androidx.core.app.NotificationCompat
import com.kardinal.vpncontrol.data.DiagnosticsLogger
import com.kardinal.vpncontrol.AndroidApplicationOwner
import com.kardinal.vpncontrol.AndroidRuntimeKnowledge
import com.kardinal.vpncontrol.AndroidRuntimeRecovery
import com.kardinal.vpncontrol.data.RuntimeFiles
import com.kardinal.vpncontrol.model.AppMode
import io.nekohasekai.libbox.BoxService
import io.nekohasekai.libbox.InterfaceUpdateListener
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.LocalDNSTransport
import io.nekohasekai.libbox.NetworkInterface as BoxNetworkInterface
import io.nekohasekai.libbox.NetworkInterfaceIterator
import io.nekohasekai.libbox.Notification as BoxNotification
import io.nekohasekai.libbox.PlatformInterface
import io.nekohasekai.libbox.StringIterator
import io.nekohasekai.libbox.TunOptions
import io.nekohasekai.libbox.WIFIState
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.InterfaceAddress
import java.net.NetworkInterface
import java.security.KeyStore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

class AndroidVpnService : VpnService(), PlatformInterface {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val owner by lazy { AndroidApplicationOwner.get(applicationContext) }
    private val storage get() = owner.storage
    private val recovery get() = owner.runtimeRecovery
    private val connectivity by lazy { getSystemService(ConnectivityManager::class.java) }
    private val notifications by lazy { getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager }
    private val commandMutex = Mutex()
    private val lifecycleCleanup = AndroidVpnServiceCleanup(serviceScope, commandMutex) { stopVpn(it) }

    private var tunInterface: ParcelFileDescriptor? = null
    private var tunnelLink: AndroidTunnelLink? = null
    @Volatile private var includeTunnelOwner = false
    private var boxService: BoxService? = null
    private val retainedRefresh = com.kardinal.vpncontrol.AndroidRuntimeRetentionGate()
    private val retentionHost = object : com.kardinal.vpncontrol.AndroidRetainedRuntimeServices.Host {
        override suspend fun acquire(expected: com.kardinal.vpncontrol.AndroidRuntimeObservation): com.kardinal.vpncontrol.AndroidRetainedRuntimeSession? = commandMutex.withLock {
            val token = retainedRefresh.acquire(expected, owner.runtimeObserver.state.value,
                !lifecycleCleanup.finishing && boxService != null) ?: return@withLock null
            object : com.kardinal.vpncontrol.AndroidRetainedRuntimeSession {
                override suspend fun dispatch(action: com.kardinal.vpncontrol.AndroidRuntimeAction, commandId: String, preparedId: String?) {
                    serviceScope.launch {
                        commandMutex.withLock {
                            val result = runCatching {
                                retainedRefresh.checkCurrent(token, !lifecycleCleanup.finishing)
                                when (action) {
                                    com.kardinal.vpncontrol.AndroidRuntimeAction.START -> startVpn(preparedId = preparedId, commandId = commandId, retainForeground = true).getOrThrow()
                                    com.kardinal.vpncontrol.AndroidRuntimeAction.STOP -> {
                                        check(owner.runtimeCommands.claim(commandId, action, observation = owner.runtimeObserver.state.value)) { "RUNTIME_COMMAND_STALE" }
                                        stopVpn(stoppedText(currentAppMode()), retainForeground = true, commandId = commandId)
                                        check(owner.runtimeObserver.state.value.knowledge == com.kardinal.vpncontrol.AndroidRuntimeKnowledge.STOPPED) { "RUNTIME_OUTCOME_UNKNOWN" }
                                    }
                                }
                            }
                            owner.runtimeCommands.complete(commandId, result)
                        }
                    }
                }
                override suspend fun release(): Result<Unit> = commandMutex.withLock {
                    runCatching {
                        retainedRefresh.release(token)
                        if (!lifecycleCleanup.finishing && owner.runtimeObserver.state.value.knowledge == com.kardinal.vpncontrol.AndroidRuntimeKnowledge.STOPPED)
                            stopVpn(null)
                    }
                }
            }
        }
    }

    override fun onCreate() { super.onCreate(); owner.retainedRuntimeServices.register(retentionHost) }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val commandId = intent?.getStringExtra(EXTRA_COMMAND_ID)
        try {
            AndroidVpnServiceStartAdmission.dispatch(intent?.action, { showStartupForegroundNotification() }) {
                serviceScope.launch {
                    commandMutex.withLock {
                        val result = runCatching {
                            check(!lifecycleCleanup.finishing) { "RUNTIME_COMMAND_STALE" }
                            check(!retainedRefresh.occupied) { "RUNTIME_COMMAND_STALE" }
                            when (intent?.action) {
                                null -> restoreRuntime(startId)
                                ACTION_RESTORE -> restoreRuntime(startId, intent.getLongExtra(EXTRA_RESTORE_SEQUENCE, -1L))
                                ACTION_STOP -> {
                                    check(commandId == null || owner.runtimeCommands.claim(commandId,
                                        com.kardinal.vpncontrol.AndroidRuntimeAction.STOP, observation = owner.runtimeObserver.state.value)) { "RUNTIME_COMMAND_STALE" }
                                    stopVpn(stoppedText(currentAppMode()), startId, commandId = commandId)
                                    check(owner.runtimeObserver.state.value.knowledge ==
                                        com.kardinal.vpncontrol.AndroidRuntimeKnowledge.STOPPED) { "RUNTIME_OUTCOME_UNKNOWN" }
                                }
                                ACTION_START -> startVpn(startId, intent.getStringExtra(EXTRA_PREPARED_CONNECTION_ID), commandId).getOrThrow()
                                else -> error("RUNTIME_COMMAND_STALE")
                            }
                        }
                        owner.runtimeCommands.complete(commandId, result)
                    }
                }
            }
        } catch (error: Throwable) {
            Log.e(TAG, "Unable to enter foreground service", error)
            DiagnosticsLogger.append(applicationContext,
                "Unable to enter foreground service: ${error.javaClass.simpleName}")
            owner.runtimeCommands.complete(commandId, Result.failure(error))
            if (owner.runtimeObserver.state.value.knowledge ==
                com.kardinal.vpncontrol.AndroidRuntimeKnowledge.STOPPED) {
                stopSelfResult(startId)
            }
        }
        return START_STICKY
    }

    override fun onDestroy() {
        owner.retainedRuntimeServices.unregister(retentionHost)
        lifecycleCleanup.finish(null)
        super.onDestroy()
    }

    override fun onRevoke() {
        owner.retainedRuntimeServices.unregister(retentionHost)
        lifecycleCleanup.finish("VPN permission revoked")
        super.onRevoke()
    }

    private fun idleForRecovery() = !lifecycleCleanup.finishing && !retainedRefresh.occupied &&
        boxService == null && tunInterface == null && owner.runtimeObserver.state.value.knowledge == AndroidRuntimeKnowledge.STOPPED

    /** Invoked under the same command mutex as an explicit start or OFF. */
    private suspend fun restoreRuntime(startId: Int, expectedSequence: Long? = null) {
        try {
            recovery.recover(owner.commands, ::idleForRecovery, {
                storage.configurationSnapshot().value.also {
                    check(expectedSequence == null || it.runtimeStartSequence == expectedSequence)
                }
            }) {
                startVpn(startId = startId, restored = it).getOrThrow()
            }
        } catch (error: Exception) {
            // A damaged or unreadable receipt must never authorize a staged start.
            DiagnosticsLogger.append(applicationContext, "Runtime recovery failed: ${error.javaClass.simpleName}")
        } finally {
            if (idleForRecovery()) {
                // No native session to stop. A later onDestroy must not overwrite
                // unreadable storage, or disarm a newer command's reconnect intent.
                lifecycleCleanup.stopped()
                if (stopSelfResult(startId)) stopForeground(STOP_FOREGROUND_REMOVE)
            }
        }
    }

    private suspend fun startVpn(
        startId: Int? = null, preparedId: String? = null, commandId: String? = null,
        retainForeground: Boolean = false, restored: AndroidRuntimeRecovery.Record? = null,
    ): Result<Unit> {
        var replacingRuntime = false
        var pendingRuleSet: com.kardinal.vpncontrol.data.AndroidDirectDomainRuleSetStore.Lease? = null
        return try {
            DiagnosticsLogger.append(applicationContext, "AndroidVpnService.startVpn invoked")
            val state = storage.configurationSnapshot().value
            val configContent = restored?.runtimeJson ?: RuntimeFiles.runtimeConfigFile(this)
                .takeIf { it.exists() }?.readText()?.takeIf { it.isNotBlank() }
                ?: error("VPN config missing")
            fun validate(config: String) {
                pendingRuleSet = owner.directDomainRuleSets.acquireFromConfig(config)
                Libbox.checkConfig(config)
            }
            val prepared = if (restored != null) {
                check(idleForRecovery() && state.isVpnRunning)
                validate(configContent)
                restored.configuration
            } else {
                owner.runtimeCommands.prepareStartWithAssets(commandId, configContent, preparedId,
                    owner.preparedConnections, owner.runtimeObserver.state.value, ::validate)?.use { it.configuration }
            }
            val appMode = prepared?.mode ?: state.appMode
            val config = org.json.JSONObject(configContent)
            val inbounds = config.optJSONArray("inbounds")
            val needsTun = inbounds != null && (0 until inbounds.length()).any {
                inbounds.optJSONObject(it)?.optString("type") == "tun"
            }
            check(!needsTun || prepare(this) == null) { "android: missing vpn permission" }
            recovery.stage(state.runtimeStartSequence, configContent, prepared)

            replacingRuntime = true
            lifecycleCleanup.runtimeWorkStarted()
            resetRuntimeSession(commandId)
            check(owner.runtimeObserver.state.value.knowledge ==
                com.kardinal.vpncontrol.AndroidRuntimeKnowledge.STOPPED) { "RUNTIME_OUTCOME_UNKNOWN" }
            createNotificationChannel()
            showForegroundNotification(appMode, startingText(appMode))
            DefaultNetworkMonitor.start(this)

            runCatching { boxService?.close() }
            includeTunnelOwner = needsTun && tunnelRequiresOwner(config, packageName)
            val startedService = Libbox.newService(configContent, this)
            boxService = startedService
            startedService.start()
            // A TUN descriptor is the actual mode evidence; pending persisted mode is not.
            owner.runtimeObserver.started(
                startedService, if (tunInterface != null) AppMode.VPN else AppMode.PROXY_ONLY, configContent, prepared, pendingRuleSet,
            )

            pendingRuleSet = null // Ownership transferred to the observed native runtime.
            storage.updateVpnRunning(true)
            storage.updateStatus(startedText(appMode))
            showForegroundNotification(appMode, runningText(appMode))
            Result.success(Unit)
        } catch (error: Throwable) {
            owner.preparedConnections.discard(preparedId)
            Log.e(TAG, "Failed to start VPN", error)
            DiagnosticsLogger.append(applicationContext, "Failed to start VPN", error)
            val appMode = currentAppMode()
            if (replacingRuntime) {
                runCatching { stopVpn(error.message ?: ConnectionStatusMessages.connectionStartFailed(appMode), startId, retainForeground, commandId) }
            } else if (owner.runtimeObserver.state.value.knowledge ==
                com.kardinal.vpncontrol.AndroidRuntimeKnowledge.STOPPED && startId != null) {
                // A rejected fresh start must not leave an unpromoted service waiting
                // for its FGS deadline. Never stop a pre-existing/uncertain runtime here.
                stopSelfResult(startId)
            }
            pendingRuleSet?.let(owner.runtimeObserver::retainUncertainRuleSet)
            pendingRuleSet = null
            Result.failure(error)
        }
    }

    private suspend fun resetRuntimeSession(commandId: String?) {
        val hadTunnel = tunInterface != null
        val link = tunnelLink
        val boxClosed = runCatching { boxService?.close() }.isSuccess
        boxService = null

        val tunClosed = runCatching { tunInterface?.close() }.isSuccess
        tunInterface = null
        tunnelLink = null

        owner.runtimeObserver.resetCompleted(confirmNativeClose(boxClosed && tunClosed, hadTunnel, link,
            owner.runtimeCommands.closeBudgetMillis(commandId), Os::if_nametoindex))
        DefaultNetworkMonitor.stop()
    }

    private suspend fun stopVpn(statusMessage: String?, startId: Int? = null, retainForeground: Boolean = false,
        commandId: String? = null) {
        DiagnosticsLogger.append(applicationContext, "AndroidVpnService.stopVpn invoked: ${statusMessage ?: "no status"}")
        resetRuntimeSession(commandId)
        storage.updateVpnRunning(false)
        recovery.clear()
        owner.pruneDirectDomainRuleSets(storage.snapshot().runtimeConfigJson)
        if (!statusMessage.isNullOrBlank()) {
            storage.updateStatus(statusMessage)
        }
        if (retainForeground) return
        stopForeground(STOP_FOREGROUND_REMOVE)
        lifecycleCleanup.stopped()
        if (startId != null) {
            stopSelfResult(startId)
        } else {
            stopSelf()
        }
    }

    override fun localDNSTransport(): LocalDNSTransport = LocalResolver

    override fun usePlatformAutoDetectInterfaceControl(): Boolean = true

    override fun autoDetectInterfaceControl(fd: Int) {
        protect(fd)
    }

    override fun openTun(options: TunOptions): Int {
        if (prepare(this) != null) {
            error("android: missing vpn permission")
        }

        val builder = Builder()
            .setSession("VPN Control")
            .setMtu(options.mtu)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        var localAddress: InetAddress? = null
        var ipv4Prefix: Int? = null
        val inet4Address = options.inet4Address
        while (inet4Address.hasNext()) {
            val address = inet4Address.next()
            val ip = InetAddresses.parseNumericAddress(address.address())
            val prefix = address.prefix()
            if (localAddress == null) {
                localAddress = ip
                ipv4Prefix = prefix
            }
            builder.addAddress(ip, prefix)
        }

        val inet6Address = options.inet6Address
        while (inet6Address.hasNext()) {
            val address = inet6Address.next()
            val ip = InetAddresses.parseNumericAddress(address.address())
            if (localAddress == null) localAddress = ip
            builder.addAddress(ip, address.prefix())
        }

        if (options.autoRoute) {
            builder.addDnsServer(options.dnsServerAddress.value)

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                addRoutes(builder, options)
            } else {
                addLegacyRoutes(builder, options)
            }

            val includePackages = mutableListOf<String>()
            val includePackage = options.includePackage
            while (includePackage.hasNext()) {
                includePackages += includePackage.next()
            }

            val excludePackages = linkedSetOf<String>()
            val excludePackage = options.excludePackage
            while (excludePackage.hasNext()) {
                excludePackages += excludePackage.next()
            }

            configureTunnelApplications(
                packageName, includePackages, excludePackages, includeTunnelOwner,
                allow = { pkg ->
                    try {
                        builder.addAllowedApplication(pkg)
                        true
                    } catch (error: NameNotFoundException) {
                        Log.w(TAG, "Skipping unknown allowed package", error)
                        false
                    }
                },
                deny = { pkg ->
                    try {
                        builder.addDisallowedApplication(pkg)
                    } catch (error: NameNotFoundException) {
                        Log.w(TAG, "Skipping unknown disallowed package", error)
                    }
                },
            )
            DiagnosticsLogger.append(
                applicationContext,
                if (includeTunnelOwner) "VPN app traffic bypassed by the protected owner rule"
                else if (includePackages.isNotEmpty()) "VPN app traffic bypassed by omitting $packageName from allowed packages"
                else "VPN app traffic bypassed by disallowing $packageName",
            )
        }

        if (options.isHTTPProxyEnabled && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setHttpProxy(
                ProxyInfo.buildDirectProxy(
                    options.httpProxyServer,
                    options.httpProxyServerPort,
                    options.httpProxyBypassDomain.toList(),
                ),
            )
        }

        @Suppress("DEPRECATION") // Snapshot all network handles on Android 10 only.
        val previous = if (Build.VERSION.SDK_INT == Build.VERSION_CODES.Q && includeTunnelOwner && ipv4Prefix != null) {
            connectivity.allNetworks.map { it.networkHandle }.toSet()
        } else null
        val pfd = builder.establish() ?: error("android: VPN is not prepared or has been revoked")
        tunInterface = pfd
        // Resolve this activation while its address is bound. Never infer
        // ownership from a fixed tun name, or from a later default network.
        tunnelLink = try {
            localAddress?.let(NetworkInterface::getByInetAddress)?.let { network ->
                AndroidTunnelLink(network.name, network.index).takeIf {
                    it.index > 0 && Os.if_nametoindex(it.name) == it.index
                }
            }
        } catch (_: Exception) {
            null // An unconfirmed release must remain UNKNOWN.
        }
        if (previous != null) {
            // openTun is synchronous on the native start path. Query the OS
            // directly, without waiting on a callback or the app's default network.
            val link = checkNotNull(tunnelLink) { "android: VPN interface identity unavailable" }
            awaitTunnelPublication(
                link, checkNotNull(localAddress), checkNotNull(ipv4Prefix), previous,
                indexOf = { if (lifecycleCleanup.finishing) 0 else Os.if_nametoindex(it) },
                vpns = ::publishedVpns,
            )
        }
        return pfd.fd
    }

    @Suppress("DEPRECATION") // The connected-state check is specific to Android 10.
    private fun publishedVpns(): List<AndroidVpnPublication> = connectivity.allNetworks.mapNotNull { network ->
        val capabilities = connectivity.getNetworkCapabilities(network) ?: return@mapNotNull null
        if (!capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return@mapNotNull null
        val properties = connectivity.getLinkProperties(network) ?: return@mapNotNull null
        AndroidVpnPublication(
            network.networkHandle, connectivity.getNetworkInfo(network)?.isConnected == true,
            properties.interfaceName, properties.linkAddresses.map { it.address to it.prefixLength },
        )
    }

    override fun writeLog(message: String) {
        Log.d(TAG, message)
        DiagnosticsLogger.append(applicationContext, "libbox: $message")
    }

    override fun useProcFS(): Boolean = Build.VERSION.SDK_INT < Build.VERSION_CODES.Q

    override fun findConnectionOwner(
        ipProtocol: Int,
        sourceAddress: String,
        sourcePort: Int,
        destinationAddress: String,
        destinationPort: Int,
    ): Int {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            error("android: connection owner lookup requires Android 10+")
        }
        val uid = connectivity.getConnectionOwnerUid(
            ipProtocol,
            InetSocketAddress(sourceAddress, sourcePort),
            InetSocketAddress(destinationAddress, destinationPort),
        )
        if (uid == android.os.Process.INVALID_UID) {
            error("android: connection owner not found")
        }
        return uid
    }

    override fun packageNameByUid(uid: Int): String {
        return packageManager.getPackagesForUid(uid)?.firstOrNull().orEmpty()
    }

    override fun uidByPackageName(packageName: String): Int {
        return packageManager.getApplicationInfo(packageName, 0).uid
    }

    override fun startDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
        DefaultNetworkMonitor.setListener(listener)
    }

    override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
        DefaultNetworkMonitor.setListener(null)
    }

    override fun getInterfaces(): NetworkInterfaceIterator {
        val interfaces = mutableListOf<BoxNetworkInterface>()
        val linkInterfaces = NetworkInterface.getNetworkInterfaces()?.toList().orEmpty()
        for (network in connectivity.allNetworks) {
            val linkProperties = connectivity.getLinkProperties(network) ?: continue
            val capabilities = connectivity.getNetworkCapabilities(network) ?: continue
            val interfaceName = linkProperties.interfaceName ?: continue
            val networkInterface = linkInterfaces.find { it.name == interfaceName } ?: continue

            val boxInterface = BoxNetworkInterface().apply {
                name = interfaceName
                index = networkInterface.index
                mtu = runCatching { networkInterface.mtu }.getOrDefault(0)
                addresses = StringListIterator(networkInterface.interfaceAddresses.map { it.toPrefixString() })
                dnsServer = StringListIterator(linkProperties.dnsServers.mapNotNull { it.hostAddress?.substringBefore('%') })
                type = when {
                    capabilities.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI) -> Libbox.InterfaceTypeWIFI.toInt()
                    capabilities.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR) -> Libbox.InterfaceTypeCellular.toInt()
                    capabilities.hasTransport(android.net.NetworkCapabilities.TRANSPORT_ETHERNET) -> Libbox.InterfaceTypeEthernet.toInt()
                    else -> Libbox.InterfaceTypeOther.toInt()
                }
                flags = dumpFlags(networkInterface, capabilities.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET))
                metered = !capabilities.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            }
            interfaces.add(boxInterface)
        }
        return NetworkInterfaceListIterator(interfaces)
    }

    override fun underNetworkExtension(): Boolean = false

    override fun includeAllNetworks(): Boolean = false

    override fun readWIFIState(): WIFIState? = null

    override fun systemCertificates(): StringIterator {
        val certificates = mutableListOf<String>()
        val keyStore = KeyStore.getInstance("AndroidCAStore")
        keyStore.load(null, null)
        val aliases = keyStore.aliases()
        while (aliases.hasMoreElements()) {
            val cert = keyStore.getCertificate(aliases.nextElement()) ?: continue
            val body = Base64.encodeToString(cert.encoded, Base64.NO_WRAP)
            certificates.add("-----BEGIN CERTIFICATE-----\n$body\n-----END CERTIFICATE-----")
        }
        return StringListIterator(certificates)
    }

    override fun clearDNSCache() {
    }

    override fun sendNotification(notification: BoxNotification) {
        val channelId = notification.identifier.ifBlank { CHANNEL_ID }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            notifications.createNotificationChannel(
                NotificationChannel(
                    channelId,
                    notification.typeName.ifBlank { "VPN Control" },
                    NotificationManager.IMPORTANCE_DEFAULT,
                ),
            )
        }
        val builtNotification = NotificationCompat.Builder(this, channelId)
            .setContentTitle(notification.title.ifBlank { "VPN Control" })
            .setContentText(notification.body)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setAutoCancel(true)
            .build()
        notifications.notify(notification.typeID, builtNotification)
    }

    private fun addRoutes(builder: Builder, options: TunOptions) {
        val inet4RouteAddress = options.inet4RouteAddress
        if (inet4RouteAddress.hasNext()) {
            while (inet4RouteAddress.hasNext()) {
                builder.addRoute(inet4RouteAddress.next().toIpPrefix())
            }
        } else if (options.inet4Address.hasNext()) {
            builder.addRoute(IpPrefix(InetAddress.getByName("0.0.0.0"), 0))
        }

        val inet6RouteAddress = options.inet6RouteAddress
        if (inet6RouteAddress.hasNext()) {
            while (inet6RouteAddress.hasNext()) {
                builder.addRoute(inet6RouteAddress.next().toIpPrefix())
            }
        } else if (options.inet6Address.hasNext()) {
            builder.addRoute(IpPrefix(InetAddress.getByName("::"), 0))
        }

        val inet4RouteExcludeAddress = options.inet4RouteExcludeAddress
        while (inet4RouteExcludeAddress.hasNext()) {
            builder.excludeRoute(inet4RouteExcludeAddress.next().toIpPrefix())
        }

        val inet6RouteExcludeAddress = options.inet6RouteExcludeAddress
        while (inet6RouteExcludeAddress.hasNext()) {
            builder.excludeRoute(inet6RouteExcludeAddress.next().toIpPrefix())
        }
    }

    private fun addLegacyRoutes(builder: Builder, options: TunOptions) {
        val inet4RouteRange = options.inet4RouteRange
        while (inet4RouteRange.hasNext()) {
            val route = inet4RouteRange.next()
            builder.addRoute(route.address(), route.prefix())
        }

        val inet6RouteRange = options.inet6RouteRange
        while (inet6RouteRange.hasNext()) {
            val route = inet6RouteRange.next()
            builder.addRoute(route.address(), route.prefix())
        }
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        notifications.createNotificationChannel(
            NotificationChannel(CHANNEL_ID, "VPN Control", NotificationManager.IMPORTANCE_LOW),
        )
    }

    private fun showForegroundNotification(mode: AppMode, text: String) {
        promoteForeground(buildNotification(mode, text))
    }

    /** No state/storage I/O belongs before the Android foreground-service deadline. */
    private fun showStartupForegroundNotification() {
        // A delayed restoration intent can reach a service already running
        // under a newer command. Do not replace its running indication.
        owner.runtimeObserver.state.value.activeMode?.let { mode ->
            showForegroundNotification(mode, runningText(mode))
            return
        }
        createNotificationChannel()
        promoteForeground(NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("VPN Control")
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setOngoing(true)
            .build())
    }

    private fun promoteForeground(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun buildNotification(mode: AppMode, text: String): Notification {
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(notificationTitle(mode))
            .setContentText(text)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setOngoing(true)
            .build()
    }

    private fun currentAppMode(): AppMode {
        return owner.runtimeObserver.state.value.activeMode
            ?: runCatching { runBlocking { storage.snapshot().appMode } }.getOrDefault(AppMode.VPN)
    }

    private fun notificationTitle(appMode: AppMode): String {
        return when (appMode) {
            AppMode.VPN -> "VPN Control"
            AppMode.PROXY_ONLY -> "VPN Control Proxy"
        }
    }

    private fun startingText(appMode: AppMode): String {
        return when (appMode) {
            AppMode.VPN -> "VPN starting"
            AppMode.PROXY_ONLY -> "Local proxy starting"
        }
    }

    private fun runningText(appMode: AppMode): String {
        return when (appMode) {
            AppMode.VPN -> "VPN running"
            AppMode.PROXY_ONLY -> "Local proxy running"
        }
    }

    private fun startedText(appMode: AppMode): String {
        return ConnectionStatusMessages.connectionStarted(appMode)
    }

    private fun stoppedText(appMode: AppMode): String {
        return ConnectionStatusMessages.connectionStopped(appMode)
    }

    private fun dumpFlags(networkInterface: NetworkInterface, hasInternet: Boolean): Int {
        var flags = 0
        if (hasInternet) {
            flags = OsConstants.IFF_UP or OsConstants.IFF_RUNNING
        }
        if (networkInterface.isLoopback) {
            flags = flags or OsConstants.IFF_LOOPBACK
        }
        if (networkInterface.isPointToPoint) {
            flags = flags or OsConstants.IFF_POINTOPOINT
        }
        if (networkInterface.supportsMulticast()) {
            flags = flags or OsConstants.IFF_MULTICAST
        }
        return flags
    }

    private fun InterfaceAddress.toPrefixString(): String {
        val host = when (val address = address) {
            is Inet6Address -> address.hostAddress?.substringBefore('%').orEmpty()
            null -> ""
            else -> address.hostAddress.orEmpty()
        }
        return "$host/${networkPrefixLength.toInt()}"
    }

    private fun io.nekohasekai.libbox.RoutePrefix.toIpPrefix(): IpPrefix {
        return IpPrefix(InetAddress.getByName(address()), prefix())
    }

    private fun StringIterator.toList(): List<String> {
        val list = mutableListOf<String>()
        while (hasNext()) {
            list.add(next())
        }
        return list
    }

    private class StringListIterator(
        private val values: List<String>,
    ) : StringIterator {
        private var index = 0

        override fun hasNext(): Boolean = index < values.size

        override fun len(): Int = values.size

        override fun next(): String = values[index++]
    }

    private class NetworkInterfaceListIterator(
        private val values: List<BoxNetworkInterface>,
    ) : NetworkInterfaceIterator {
        private var index = 0

        override fun hasNext(): Boolean = index < values.size

        override fun next(): BoxNetworkInterface = values[index++]
    }

    companion object {
        const val EXTRA_PREPARED_CONNECTION_ID = "prepared_connection_id"
        const val EXTRA_COMMAND_ID = "runtime_command_id"
        const val EXTRA_RESTORE_SEQUENCE = "runtime_restore_sequence"
        const val ACTION_START = "com.kardinal.vpncontrol.START"
        const val ACTION_RESTORE = "com.kardinal.vpncontrol.RESTORE"
        const val ACTION_STOP = "com.kardinal.vpncontrol.STOP"
        private const val CHANNEL_ID = "vpn_control"
        private const val NOTIFICATION_ID = 1001
        private const val TAG = "AndroidVpnService"
    }
}
