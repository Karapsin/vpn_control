#!/usr/bin/env python3
"""Run the actual disposable probe producer with inert constructor/native peers.

The constructor records its real admission argument; its start stops before any
network or native work. This proves caller wiring, not Windows broker acceptance.
The original hosted Windows TUN scenario remains a separate native requirement.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from test_windows_tray_notification_oracle import cached_kotlin, local_build_environment


ROOT = Path(__file__).resolve().parent.parent
PRODUCER = Path("desktopApp/src/main/kotlin/com/kardinal/vpncontrol/desktop/DesktopVpnIntegrationTest.kt")
FIXTURE = ROOT / "scripts/tests/fixtures/desktop_vpn_integration_broker"

MODELS = '''package com.kardinal.vpncontrol.model
enum class AppMode { VPN }
enum class ProxyProtocol { SOCKS }
class DnsSettings
class RoutingRules(val ignoreRules: Boolean)
class ProxyProfile(val protocol: ProxyProtocol, val remarks: String, val server: String,
    val serverPort: Int, val network: String, val flow: String, val security: String,
    val sni: String, val fingerprint: String, val publicKey: String, val shortId: String,
    val path: String, val hostHeader: String, val serviceName: String,
    val headerType: String, val rawLink: String)
'''
COROUTINES = '''package kotlinx.coroutines
fun <T> runBlocking(block: () -> T): T = block()
'''
PEERS = '''package com.kardinal.vpncontrol.desktop
import com.kardinal.vpncontrol.model.*
import java.nio.file.Path
object ConstructorObservation {
    var eligible = false
    var eligibilityCalls = 0
    var constructions = 0
    var enabled: Boolean? = null
    var starts = 0
    var stops = 0
    var networkAttempts = 0
}
object DesktopWindowsVpnBroker {
    fun isPotentiallyEligible(): Boolean {
        ConstructorObservation.eligibilityCalls++
        return ConstructorObservation.eligible
    }
}
class DesktopStateStore(val baseDir: Path)
class DesktopSingBoxResolver(val directory: Path)
class DesktopProxyRuntimeManager(runtimeConfigStore: DesktopStateStore, baseDir: Path,
    singBoxResolver: DesktopSingBoxResolver, windowsScopedRuntimeEnabled: Boolean = false) {
    init {
        ConstructorObservation.constructions++
        ConstructorObservation.enabled = windowsScopedRuntimeEnabled
    }
    fun start(profile: ProxyProfile, routingRules: RoutingRules, dnsSettings: DnsSettings,
        appMode: AppMode, activeVerificationPort: Int?): Result<Unit> {
        ConstructorObservation.starts++
        return Result.failure(IllegalStateException("INERT_STOP_BEFORE_NATIVE"))
    }
    fun currentLogFile(): Path? = null
    fun isRunning() = false
    fun stop(): Result<Unit> {
        ConstructorObservation.stops++
        return Result.failure(IllegalStateException("UNEXPECTED_STOP"))
    }
}
'''
ORACLE = '''package com.kardinal.vpncontrol.desktop
import java.nio.file.Files
import java.net.URL
import java.net.URLConnection
import java.net.URLStreamHandler
import kotlin.system.exitProcess
fun main(args: Array<String>) {
    URL.setURLStreamHandlerFactory { protocol ->
        if (protocol == "http" || protocol == "https") object : URLStreamHandler() {
            override fun openConnection(url: URL): URLConnection {
                ConstructorObservation.networkAttempts++
                error("UNEXPECTED_NETWORK")
            }
        } else null
    }
    val name = args.single()
    val root = Files.createTempDirectory("vpn-probe-constructor-")
    val state = root.resolve("state")
    var code = 0
    try {
        val valid = arrayOf(DesktopVpnIntegrationTest.ARG, "--integration-socks-port", "18081",
            "--integration-target-url", "http://127.0.0.1:1/never-requested",
            "--integration-expected-body", "unused", "--integration-state-dir", state.toString())
        when (name) {
            "eligible-true", "eligible-false" -> {
                val expected = name == "eligible-true"
                ConstructorObservation.eligible = expected
                val result = DesktopVpnIntegrationTest.execute(
                    DesktopVpnIntegrationRequest(18081, "http://127.0.0.1:1/never-requested", "unused", state))
                check(result.isFailure && result.exceptionOrNull()?.message == "INERT_STOP_BEFORE_NATIVE")
                check(ConstructorObservation.constructions == 1 && ConstructorObservation.starts == 1)
                check(ConstructorObservation.stops == 0)
                check(ConstructorObservation.enabled == expected) {
                    "CONSTRUCTOR_EXPECTED_" + expected + "_ACTUAL_" + ConstructorObservation.enabled
                }
            }
            "no-opt-in" -> {
                val out = mutableListOf<String>()
                check(DesktopVpnIntegrationTest.handleArgs(valid, getenv = { null }, printLine = out::add) == 2)
                check(out.single().contains(DesktopVpnIntegrationTest.ALLOW_ENV))
                check(ConstructorObservation.constructions == 0 && ConstructorObservation.eligibilityCalls == 0)
                check(!Files.exists(state))
            }
            "malformed" -> {
                val out = mutableListOf<String>()
                check(DesktopVpnIntegrationTest.handleArgs(arrayOf(DesktopVpnIntegrationTest.ARG,
                    "--integration-socks-port", "0"), getenv = { "1" }, printLine = out::add) == 2)
                check(out.single().contains("configuration failed"))
                check(ConstructorObservation.constructions == 0 && ConstructorObservation.eligibilityCalls == 0)
                check(!Files.exists(state))
            }
            else -> error("unknown oracle case")
        }
        check(ConstructorObservation.networkAttempts == 0)
        println("PASS " + name + " enabled=" + ConstructorObservation.enabled +
            " eligibilityCalls=" + ConstructorObservation.eligibilityCalls + " nativeActions=0")
    } catch (failure: Throwable) {
        println("FAIL " + name + " " + failure.message)
        code = 1
    } finally {
        root.toFile().deleteRecursively()
    }
    if (code != 0) exitProcess(code)
}
'''


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def fixture():
    before = FIXTURE / "DesktopVpnIntegrationTest.before.source"
    provenance = json.loads((FIXTURE / "provenance.json").read_text(encoding="utf-8"))
    if (provenance["sourcePath"] != PRODUCER.as_posix()
            or provenance["sourceSha"] != "063fff200dd4cd81b7239aa5883d5496f1e1fe1c"
            or provenance["beforeSha256"] != digest(before)):
        raise ValueError("authentic probe beforeimage provenance mismatch")
    return before


def run_variant(name, source, compiler, classpath, java, environment, work):
    folder = work / name
    folder.mkdir()
    sources = {"DesktopVpnIntegrationTest.kt": source, "Models.kt": MODELS,
               "Coroutines.kt": COROUTINES, "Peers.kt": PEERS, "ProbeOracle.kt": ORACLE}
    for filename, text in sources.items():
        (folder / filename).write_text(text, encoding="utf-8")
    jar = folder / "probe.jar"
    command = [str(java), "-cp", compiler, "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler",
               "-no-stdlib", "-no-reflect", "-classpath", classpath, "-d", str(jar),
               *(str(folder / filename) for filename in sources)]
    result = subprocess.run(command, capture_output=True, env=environment, timeout=120)
    if result.returncode:
        raise RuntimeError("actual probe compilation failed: " + result.stderr.decode(errors="replace")[-12000:])
    rows = []
    for case in ("eligible-true", "eligible-false", "no-opt-in", "malformed"):
        result = subprocess.run([str(java), "-cp", str(jar) + os.pathsep + classpath,
                                 "com.kardinal.vpncontrol.desktop.ProbeOracleKt", case],
                                capture_output=True, env=environment, timeout=30)
        rows.append({"case": case, "exitCode": result.returncode,
                     "stdout": result.stdout.decode().strip(),
                     "stderr": result.stderr.decode(errors="replace")[-2000:]})
    return {"variant": name, "producerSha256": hashlib.sha256(source.encode()).hexdigest(),
            "entireProducerCompiled": True, "nativeActions": 0, "cases": rows}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--variant", choices=("paired", "before", "current"), default="paired")
    args = parser.parse_args()
    before = fixture()
    environment = local_build_environment.apply(ROOT, dict(os.environ))
    executable = "java.exe" if os.name == "nt" else "java"
    java_home = environment.get("JAVA_HOME")
    java = Path(java_home) / "bin" / executable if java_home else shutil.which(executable)
    if not java or not Path(java).is_file():
        raise ValueError("project JDK is unavailable")
    compiler, classpath = cached_kotlin(environment)
    result = []
    with tempfile.TemporaryDirectory(prefix="vpn-probe-broker-") as temporary:
        for variant, path in (("before", before), ("current", ROOT / PRODUCER)):
            if args.variant not in ("paired", variant):
                continue
            result.append(run_variant(variant, path.read_text(encoding="utf-8"), compiler, classpath,
                                      java, environment, Path(temporary)))
    print(json.dumps(result, indent=2), flush=True)
    for row in result:
        for case in row["cases"]:
            expected_red = args.variant == "paired" and row["variant"] == "before" and case["case"] == "eligible-true"
            if expected_red:
                if case["exitCode"] != 1 or case["stdout"] != "FAIL eligible-true CONSTRUCTOR_EXPECTED_true_ACTUAL_false":
                    raise ValueError("actual before producer did not reproduce the constructor refusal")
            elif case["exitCode"] or not case["stdout"].startswith("PASS " + case["case"] + " "):
                raise ValueError("actual constructor oracle is not GREEN: " + row["variant"] + "/" + case["case"])
            if row["variant"] == "current" and case["case"].startswith("eligible-") and "eligibilityCalls=1 " not in case["stdout"]:
                raise ValueError("probe did not consult the real broker eligibility seam exactly once")


if __name__ == "__main__":
    main()
