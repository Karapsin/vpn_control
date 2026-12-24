"""Guard Android's in-memory and persisted HTTP proxy on disposable emulators."""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
from typing import TYPE_CHECKING
import uuid

from scripts import android_no_update_tls_preflight as tls
from scripts.android_parity import require

if TYPE_CHECKING:
    from scripts.android_parity import Device

# Android observes http_proxy but also creates four companion settings. Keep
# the legacy PAC field under surveillance even though the OS uses a different
# key. Only a fresh emulator with all six rows absent is admitted.
_KEYS = ("http_proxy", "global_http_proxy_host", "global_http_proxy_port",
         "global_proxy_pac_url", "global_http_proxy_exclusion_list", "global_http_proxy_pac")
PROBE_SOURCE = "agent_tools/fixtures/android_proxy_os_probe/ProxyProbe.java"


def _expected(port: int):
    host = "127.0.0.1" if port else ""
    return dict(zip(_KEYS[:5], (f"{host}:{port}", host, str(port), "", ""), strict=True))


def rows(adb):
    result = {}
    for line in adb.shell("settings", "list", "global").splitlines():
        key, sep, value = line.partition("=")
        if key in _KEYS:
            require(sep and key not in result, "Malformed or duplicate proxy row")
            result[key] = value
    for key in _KEYS:
        require(adb.shell("settings", "get", "global", key) == result.get(key, "null"),
                "Proxy settings changed between observations")
    return result


def _binder(result, correlation, port, api=35):
    require(api in (29, 35), "Unknown Android proxy format")
    exclusions = [""] if api == 29 else []
    expected = {"host": "127.0.0.1", "port": port, "exclusionList": exclusions, "pacUrl": ""} if port else None
    require(result == {"state": "observed", "schema": 1, "uid": 2000, "correlationId": correlation,
                       "reads": [{"global": expected, "defaultForShell": expected}] * 2},
            "Android's current proxy differs from persisted settings")


@contextmanager
def proxy_probe(d: Device, folder: Path):
    """Use the repository's read-only, ordinary shell ConnectivityService probe."""
    source = Path(os.environ.get("VPN_CONTROL_PARITY_PROXY_SOURCE", Path(__file__).resolve().parents[1] / PROBE_SOURCE))
    classes = folder / "probe"
    classes.mkdir(mode=0o700)
    d.command([os.environ.get("VPN_CONTROL_PARITY_JAVAC", "javac"), "--release", "8", "-d", classes, source])
    d.command([d.sdk / "build-tools/35.0.0/d8", "--min-api", "29", "--output", classes,
               classes / "ProxyProbe.class"])
    dex = classes / "classes.dex"
    digest = hashlib.sha256(dex.read_bytes()).hexdigest()
    path = "/data/local/tmp/vpn-control-proxy-" + uuid.uuid4().hex
    guest = path + "/classes.dex"
    d.verify_identity()
    d.shell("mkdir", "-m", "0700", path)
    generation = d.shell("stat", "-c", "%d:%i:%u:%a", path)
    require(re.fullmatch(r"[0-9]+:[0-9]+:2000:700", generation), "Invalid probe staging")
    d.adb_run("push", str(dex), guest)
    d.shell("chmod", "0400", guest)

    def guard():
        require(d.shell("id", "-u") == "2000" and d.shell("stat", "-c", "%d:%i:%u:%a", path) == generation
                and d.shell("sha256sum", guest).split() == [digest, guest], "Proxy probe generation changed")

    def read(port):
        guard()
        correlation = str(uuid.uuid4())
        result = d.shell("env", "CLASSPATH=" + guest, "app_process", "/system/bin", "ProxyProbe", correlation)
        _binder(json.loads(result), correlation, port, d.api)

    try:
        yield read
    finally:
        guard()
        d.shell("rm", guest)
        d.shell("rmdir", path)
        d.shell("test", "!", "-e", path)


def restore_settings(adb, read, device_port: int, guard):
    """Broadcast the cleared state *before* removing the exact OS-created rows."""
    guard()
    read(device_port)
    require(rows(adb) == _expected(device_port), "No authority to clear foreign proxy rows")
    adb.set_global_proxy(":0")
    restored = _expected(0)
    require(rows(adb) == restored, "Android did not clear the proxy")
    read(0)
    for key in _KEYS[:5]:
        guard()
        require(rows(adb) == restored, "Proxy rows changed during cleanup")
        adb.shell("settings", "delete", "global", key)
        del restored[key]
    require(not rows(adb), "Proxy rows persisted after cleanup")
    read(0)


@contextmanager
def transport(d, folder, adb, host_port, source):
    """One owned reverse route and one exact proxy setting. Retain drift for recovery."""
    d.verify_identity()
    require(adb.shell_id() == "uid=2000" and not adb.reverse_inventory() and not rows(adb),
            "The device is not a fresh proxy fixture")
    with proxy_probe(d, folder) as read:
        read(0)
        # adb tracks the requested port, not the value resolving tcp:0. A
        # second no-rebind using that literal can leave the host allowlist
        # on the previous peer even when the device reports the new route.
        # Share the peer's already bound port number with the isolated guest.
        require(type(host_port) is int and 1024 <= host_port <= 65535 and host_port not in (33651, 45635),
                "Unusable fixture port")
        port = host_port
        assigned = adb.run("reverse", "--no-rebind", f"tcp:{port}", f"tcp:{host_port}")
        mapping = {port: host_port}
        pins = {}
        binding = dict(serial=d.serial, devicePort=port, hostPort=host_port, baseSha256=source.digest,
                       expectedApi=d.api, expectedAvd=d.avd, bootId=d.boot, cli=str(d.cli), adb=str(d.adb))

        def fence(name, **extra):
            path = folder / (name + ".json")
            pins[path] = tls.private_proxy_record(path, {**binding, **extra})

        def guard():
            require(adb.shell_id() == "uid=2000" and adb.reverse_inventory() == mapping,
                    "Fixture reverse route or UID changed")
            for path, pin in pins.items():
                tls.guard_proxy_record(path, pin)

        guard()
        try:
            require(assigned in ("", str(port)), "Unexpected reverse binding response")
            fence("proxy-intent", baseline={})
            guard()
            require(not rows(adb), "Proxy settings changed before setup")
            adb.set_global_proxy(f"127.0.0.1:{port}")
            expected = _expected(port)
            require(rows(adb) == expected, "Unexpected Android proxy derivation")
            read(port)
            fence("proxy-owned", owned=expected)
            guard()
            try:
                yield
            finally:
                fence("proxy-restore-intent", owned=expected)
                restore_settings(adb, read, port, guard)
        finally:
            guard()
            adb.remove_reverse(port)
            require(not adb.reverse_inventory(), "Reverse route survived cleanup")
        fence("proxy-removed", restored={})
