package com.kardinal.vpncontrol.data

import com.kardinal.vpncontrol.model.DnsSettings
import android.content.Context
import com.kardinal.vpncontrol.model.ProfileBenchmark
import com.kardinal.vpncontrol.model.ProxyProfile
import java.io.File
import java.io.IOException
import java.io.InterruptedIOException
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.URI
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response

internal fun validationRequestFailureStage(failure: Exception): String = when (failure) {
    is javax.net.ssl.SSLException -> "request_tls"
    is java.net.ConnectException -> "request_connect"
    is SocketTimeoutException -> "request_timeout"
    is InterruptedIOException -> "request_interrupted"
    is IOException -> "request_io"
    else -> "request_error"
}

internal fun validationReadinessStage(process: Process?): String =
    if (process?.isAlive == false) "proxy_early_exit" else "proxy_not_ready"

internal fun validationHttpOutcomeStage(code: String): String? =
    if (code.length == 3 && code.first() in '2'..'3') null else "http_non_success"

data class ValidationRuntimeSettings(
    val baseHttpPort: Int = 24080,
    val subscriptionMaxTimeSeconds: Int = 20,
    val prefilterConcurrency: Int = 8,
    val prefilterConnectTimeoutMillis: Int = 1_500,
    val prefilterTimeoutMillis: Long = 2_000L,
    val testRuns: Int = 1,
    val connectTimeoutSeconds: Int = 5,
    val maxTimeSeconds: Int = 5,
    val portWaitMillis: Long = 2_000L,
    val profileTimeoutMillis: Long = 10_000L,
    val refreshTimeoutMillis: Long = 240_000L,
)

internal fun candidateValidationConfig(
    profile: ProxyProfile,
    httpPort: Int,
    dnsSettings: DnsSettings,
    homeRoute: HomeSshRouteRuntimeOptions?,
) = SingBoxConfigFactory.buildProxyValidationConfig(profile, httpPort, dnsSettings, homeRoute)

class ProxyValidationRuntime(
    private val context: Context,
    private val browserUserAgent: String,
    private val genericSecondaryBlockedMarkers: List<String>,
    private val chatGptBlockedMarkers: List<String>,
    private val candidateCountryResolver: CandidateCountryResolver = NoopCandidateCountryResolver,
    private val bootstrapProxyPort: Int? = null,
    private val reportStage: (String) -> Unit = { stage ->
        DiagnosticsLogger.append(context, "benchmark_validation=$stage")
    },
) {
    suspend fun preflightProfiles(
        profiles: List<ProxyProfile>,
        settings: ValidationRuntimeSettings,
    ): List<PreflightResult> = coroutineScope {
        val semaphore = Semaphore(settings.prefilterConcurrency)
        profiles.map { profile ->
            async(Dispatchers.IO) {
                semaphore.withPermit {
                    preflightProfile(profile, settings)
                }
            }
        }.awaitAll()
    }

    suspend fun preflightProfile(
        profile: ProxyProfile,
        settings: ValidationRuntimeSettings,
    ): PreflightResult = withContext(Dispatchers.IO) {
        try {
            var resolvedServerAddress: String? = null
            val connectMillis = withTimeout(settings.prefilterTimeoutMillis) {
                val startedAt = System.nanoTime()
                val port = bootstrapProxyPort
                val target = if (port == null) InetSocketAddress(profile.server, profile.serverPort)
                    else InetSocketAddress.createUnresolved(profile.server, profile.serverPort)
                val connection = if (port == null) Socket()
                    else Socket(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", port)))
                connection.use { socket ->
                    socket.soTimeout = settings.prefilterConnectTimeoutMillis
                    socket.connect(target, settings.prefilterConnectTimeoutMillis)
                    resolvedServerAddress = socket.inetAddress?.hostAddress
                }
                (System.nanoTime() - startedAt) / 1_000_000.0
            }
            val candidateCountry = resolvedServerAddress?.let {
                candidateCountryResolver.resolveCandidateCountryCode(it)
            }
            PreflightResult(
                profile = profile,
                connectMillis = connectMillis,
                detail = BenchmarkSearchLogic.preflightDetail(
                    profile = profile,
                    connectMillis = connectMillis,
                    candidateCountryCode = candidateCountry,
                ),
                resolvedServerAddress = resolvedServerAddress,
                candidateCountryCode = candidateCountry,
            )
        } catch (_: TimeoutCancellationException) {
            PreflightResult(
                profile = profile,
                connectMillis = null,
                detail = BenchmarkSearchLogic.preflightDetail(profile, null, "tcp_timeout"),
            )
        } catch (error: IOException) {
            PreflightResult(
                profile = profile,
                connectMillis = null,
                detail = BenchmarkSearchLogic.preflightDetail(profile, null, error.javaClass.simpleName),
            )
        }
    }

    suspend fun benchmarkCandidate(
        candidate: PreflightResult,
        idx: Int,
        dnsSettings: DnsSettings,
        benchmarkUrls: BenchmarkUrls,
        settings: ValidationRuntimeSettings,
        homeRoute: HomeSshRouteRuntimeOptions?,
    ): ProfileBenchmark = withContext(Dispatchers.IO) {
        val profile = candidate.profile
        val httpPort = settings.baseHttpPort + idx
        val binary = SingBoxInstaller.resolveBinary(context)
        val configFile = createProxyConfig(profile, httpPort, dnsSettings, homeRoute)
        var process: Process? = null

        try {
            val benchmark = withTimeoutOrNull(settings.profileTimeoutMillis) {
                process = SingBoxInstaller.process(binary, configFile).start()

                if (!waitForPort("127.0.0.1", httpPort, settings.portWaitMillis)) {
                    val readinessStage = validationReadinessStage(process)
                    reportStage(readinessStage)
                    return@withTimeoutOrNull BenchmarkSearchLogic.failedBenchmark(
                        profile, candidate, readinessStage,
                    )
                }

                val testResult = runProxyRuns(httpPort, benchmarkUrls.test, settings.testRuns, settings)
                BenchmarkSearchLogic.buildValidatedBenchmark(candidate, testResult)
            }

            benchmark ?: run {
                reportStage("validation_timeout")
                BenchmarkSearchLogic.failedBenchmark(profile, candidate, "validation_timeout")
            }
        } finally {
            process?.destroy()
            if (process?.waitFor(2, TimeUnit.SECONDS) == false) {
                process?.destroyForcibly()
            }
            configFile.delete()
        }
    }

    private fun createProxyConfig(
        profile: ProxyProfile,
        httpPort: Int,
        dnsSettings: DnsSettings,
        homeRoute: HomeSshRouteRuntimeOptions?,
    ): File {
        val json = candidateValidationConfig(profile, httpPort, dnsSettings, homeRoute)
        val temp = File.createTempFile("vpn_proxy", ".json", context.cacheDir)
        temp.writeText(json)
        return temp
    }

    internal fun runProxyRuns(
        httpPort: Int,
        url: String,
        runs: Int,
        settings: ValidationRuntimeSettings,
        request: (Int, String, ValidationRuntimeSettings) -> ProxyCallResult =
            { port, target, currentSettings -> executeProxyRequest(port, target, currentSettings) },
    ): ProxyRunResult {
        val codes = mutableListOf<String>()
        val totals = mutableListOf<Double>()

        repeat(runs) {
            var requestFailed = false
            val result = try {
                request(httpPort, url, settings)
            } catch (failure: CancellationException) {
                throw failure
            } catch (failure: Exception) {
                requestFailed = true
                reportStage(validationRequestFailureStage(failure))
                ProxyCallResult(code = "000", total = null)
            }
            if (!requestFailed) validationHttpOutcomeStage(result.code)?.let(reportStage)
            codes.add(result.code)
            result.total?.let { totals.add(it) }
        }

        return ProxyRunResult(codes = codes, totals = totals)
    }

    private fun executeProxyRequest(
        httpPort: Int,
        url: String,
        settings: ValidationRuntimeSettings,
    ): ProxyCallResult {
        val client = OkHttpClient.Builder()
            .proxy(Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", httpPort)))
            .connectTimeout(settings.connectTimeoutSeconds.toLong(), TimeUnit.SECONDS)
            .readTimeout(settings.maxTimeSeconds.toLong(), TimeUnit.SECONDS)
            .callTimeout(settings.maxTimeSeconds.toLong(), TimeUnit.SECONDS)
            .build()
        val request = Request.Builder()
            .url(url)
            .header("User-Agent", browserUserAgent)
            .header("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
            .header("Accept-Language", "en-US,en;q=0.9")
            .header("Cache-Control", "no-cache")
            .build()
        val startedAt = System.nanoTime()
        client.newCall(request).execute().use { response ->
            val duration = (System.nanoTime() - startedAt) / 1_000_000.0
            return ProxyCallResult(inspectResponseCode(url, response), duration)
        }
    }

    private fun inspectResponseCode(url: String, response: Response): String {
        val responseCode = response.code.toString()
        if (response.code !in 200..399) {
            return responseCode
        }
        val bodyPreview = runCatching { response.peekBody(64 * 1024).string() }
            .getOrNull()
            .orEmpty()
            .lowercase()
        val blockedMarkers = buildList {
            addAll(genericSecondaryBlockedMarkers)
            if (looksLikeChatGptHost(url)) {
                addAll(chatGptBlockedMarkers)
            }
        }
        val geoBlocked = blockedMarkers.any { marker -> marker in bodyPreview }
        return if (geoBlocked) "451" else responseCode
    }

    private fun looksLikeChatGptHost(url: String): Boolean {
        val host = runCatching { URI(url).host.orEmpty().lowercase() }
            .getOrDefault("")
        return host == "chatgpt.com" ||
            host.endsWith(".chatgpt.com") ||
            host == "chat.openai.com"
    }

    private suspend fun waitForPort(host: String, port: Int, timeoutMillis: Long): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMillis
        while (System.currentTimeMillis() < deadline) {
            try {
                Socket().use { socket ->
                    socket.connect(InetSocketAddress(host, port), 500)
                }
                return true
            } catch (_: IOException) {
                delay(200)
            }
        }
        return false
    }

    internal data class ProxyCallResult(
        val code: String,
        val total: Double?,
    )
}
