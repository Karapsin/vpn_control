"""Direct desktop CLI and document probes against a disposable installed DEB."""

import ctypes
import http.server
import json
import os
import select
import socket
import ssl
import stat
import threading
import time
from pathlib import Path

import socks_http_fixture as socks
import windows_document_client as wire
from linux_acceptance_desktop_dns import dns_probe
from linux_acceptance_desktop_gui import GraphicalChecks
from linux_acceptance_desktop_session import (
    DesktopSession,
    Unknown,
    dump,
    need,
    sha,
    uid,
)


def route(names):
    return dump(
        dict(
            type="vpn_control_routing_rules",
            version=7,
            rules=dict(
                ignore_rules=False, block_quic_udp_443=False, proxy_packages=[], direct_domain_suffixes=names
            ),
        )
    )


def large(tag):
    return route([f"{tag}-{i:05d}.example.test" for i in range(50000)])


def newest_first(subscriptions, added_ids):
    """The visible list prepends an added subscription."""
    need([row["id"] for row in subscriptions] == list(reversed(added_ids)), "subscription ordering")


def routing_payload(document):
    """Only the export timestamp is generated at read time."""
    obj = json.loads(document) if isinstance(document, (str, bytes)) else document
    need(
        set(obj) - {"exported_at"} == {"type", "version", "rules"}
        and obj["type"] == "vpn_control_routing_rules"
        and obj["version"] == 7,
        "routing document",
    )
    return obj["rules"]


def stored_socks_location(line):
    """Independent expected compact stored-location bytes for the local SOCKS recipe."""
    from urllib.parse import unquote_plus, urlsplit

    parsed = urlsplit(line)
    need(
        parsed.hostname == "127.0.0.1"
        and parsed.scheme == "socks"
        and parsed.username is None
        and parsed.port,
        "fixture shape",
    )
    host, port, remark, trimmed = parsed.hostname, parsed.port, unquote_plus(parsed.fragment), line
    value = {
        "type": "socks",
        "protocol": "socks",
        "remarks": remark if remark.strip() else host,
        "uuid": "",
        "username": "",
        "server": host,
        "server_port": int(port),
        "password": "",
        "method": "",
        "network": "tcp",
        "flow": "",
        "security": "",
        "sni": "",
        "fingerprint": "chrome",
        "public_key": "",
        "short_id": "",
        "path": "",
        "host_header": "",
        "service_name": "",
        "header_type": "none",
        "alter_id": 0,
        "vmess_security": "auto",
        "plugin": "",
        "plugin_options": "",
        "raw_link": trimmed,
    }
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


class Serve(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = self.server.run.bodies.get(self.path, b"")
        self.server.run.event("fixture-start", dict(path=self.path, size=len(body), sha256=sha(body)))
        self.server.run.seen.append(self.path)
        if self.path == "/gate":
            self.server.run.arrived.set()
            need(self.server.run.release.wait(90), "fixture gate")
        self.send_response(200 if body else 404)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError as e:
            self.server.run.event("fixture-disconnect", type(e).__name__)
        else:
            self.server.run.event("fixture-complete", self.path)


class Cases(GraphicalChecks, DesktopSession):
    def C01(self):
        for arg in ["--help", "--version"]:
            need(self.call(arg, human=True, pin=False).strip(), "empty " + arg)
        need(self.data("capabilities", pin=False)["runtimeReadinessChecked"] is False, "capabilities")
        for args in [("no-such-command",), ("settings", "show", "--unknown")]:
            self.call(*args, pin=False, human=True, rc=1)
            self.call(*args, pin=False, rc=1, code="INVALID_ARGUMENT")
        self.call("status", pin=False, rc=2, code="UNAVAILABLE")
        self.call("status", pin=False, human=True, rc=2)
        need(not self.work.exists(), "unexpected startup")
        self.boot()
        self.call("routing", "set", "ignore-rules", "wrong", rc=1, code="INVALID_ARGUMENT")
        need(self.call("status", human=True), "empty status")
        r = self.rev()
        self.reader("status", "--watch")
        need(self.rev() == r, "watch mutated owner")

    def C06(self):
        self.boot()
        need(self.data("settings", "languages"), "languages")
        old = self.rev()
        self.call("settings", "set", "language", "en")
        new = self.rev()
        if old == new:
            self.call("settings", "set", "language", "de")
        current = self.data("settings", "show")
        self.call(
            "--if-revision", old, "settings", "set", "validation.batch-size", "11", rc=1, code="CONFLICT"
        )
        self.call(
            "settings", "apply", "--input", "-", inp=dump({"validation.batch-size": 11, "mode": "bad"}), rc=1
        )
        need(self.data("settings", "show") == current, "atomicity")
        self.call(
            "--if-revision",
            self.rev(),
            "settings",
            "apply",
            "--input",
            "-",
            inp=dump({"validation.batch-size": 8, "validation.retry-count": 1}),
        )
        got = self.data("settings", "show")
        need(got["validation.batch-size"] == 8 and got["validation.retry-count"] == 1, "settings readback")
        self.cold()
        need(self.data("settings", "show") == got, "cold settings")

    def C08(self):
        self.boot()
        initial = self.data("settings", "show")
        for mode, uri in [
            ("custom-dot", "https://localhost"),
            ("custom-doh", "https://user:pass@localhost"),
            ("custom-doh", "https://localhost?a=b"),
            ("custom-dot", "tls://user@localhost"),
        ]:
            self.call(
                "settings", "apply", "--input", "-", inp=dump({"dns.mode": mode, "dns.endpoint": uri}), rc=1
            )
            need(initial == self.data("settings", "show"), "invalid DNS accepted")
        self.call("settings", "set", "language", "de")
        self.close()
        doc = json.loads(self.workspace.read_bytes())
        state = doc["persisted_state"]
        state.pop("dns_mode", None)
        state.update(use_custom_dns=True, custom_dns="1.1.1.1")
        self.workspace.write_text(dump(doc))
        self.put("seed.json", self.workspace.read_bytes())
        self.boot()
        for i in range(3):
            need(self.data("settings", "show")["dns.mode"] == "automatic", "migration")
            if i < 2:
                self.cold()

    def verify(self, doc):
        rules = json.loads(doc)["rules"]
        need(self.data("routing", "show")["routing"]["rules"] == rules, "routing show")
        need(
            json.loads(self.call("routing", "export", "--output", "-", human=True))["rules"] == rules,
            "routing export",
        )

    def C07(self):
        dns_probe(self, "C07")

    def C05(self):
        self.boot()
        for flag, value, field in [
            ("ignore-rules", True, "ignore_rules"),
            ("direct-domains", ["Example.test"], "direct_domain_suffixes"),
            ("block-quic-udp443", True, "block_quic_udp_443"),
        ]:
            self.call("routing", "set", flag, dump(value))
            need(
                self.data("routing", "show")["routing"]["rules"][field]
                == (value if value is True else ["example.test"]),
                "routing set",
            )
        doc = route(["direct.test"])
        self.call("routing", "import", "--input", self.put("入力 🌍.json", doc))
        self.verify(doc)
        for f in ["json", "qr-png"]:
            path = self.root / ("输出 🌍." + f)
            self.call("routing", "export", "--format", f, "--output", path)
            self.call("routing", "set", "ignore-rules", "true")
            self.call("routing", "import", "--input" if f == "json" else "--qr-image", path)
            self.verify(doc)
        self.call("routing", "import", "--input", "-", inp="{invalid", rc=1)
        self.verify(doc)
        self.cold()
        self.verify(doc)

    def D04(self):
        self.boot()
        self.call("routing", "import", "--input", "-", inp=route(["a.test\nb.test\rc.test\td.test,e.test"]))
        doc = route([x + ".test" for x in "abcde"])
        self.verify(doc)
        self.cold()
        self.verify(doc)

    def D06(self):
        self.boot()
        old = route(["old.test"])
        new = route(["new.test"])
        self.call("routing", "import", "--input", "-", inp=old)
        before = self.workspace.read_bytes()
        self.put("before.json", before)
        prev = stat.S_IMODE(self.work.stat().st_mode)
        self.work.chmod(0o500)
        try:
            try:
                self.put(self.work / "denied", "deny")
            except PermissionError as e:
                self.event("denied", str(e))
            else:
                raise RuntimeError("deny ineffective")
            self.call("routing", "set", "direct-domains", '["new.test"]', rc=1, code="PERSISTENCE_FAILED")
            self.verify(old)
            need(self.workspace.read_bytes() == before, "disk changed")
        finally:
            self.work.chmod(prev)
        self.call("routing", "import", "--input", "-", inp=new)
        self.cold()
        self.verify(new)

    def rows(self):
        return self.data("locations", "list")["locations"]

    def export(self):
        return json.loads(self.call("locations", "export", "--output", "-", human=True))["locations"]

    def D01(self):
        self.boot()
        wire.transport_adversaries(self.client, [uid() for _ in range(8)])
        doc = large("owned")
        self.call("routing", "import", "--input", self.put("規則 🌍.json", doc))
        self.verify(doc)
        doc = large("stdin")
        self.call("routing", "import", "--input", "-", inp=doc)
        self.verify(doc)
        rid, r = (uid(), self.rev())
        doc = large("retry")
        self.put("retry.json", doc)
        saved = wire.exact_retry(self.client, rid, uid(), uid(), doc, r)
        self.event("first", saved)
        need(self.rev() == r + 1, "duplicate effects")
        wire.committed_no_op(self.client, uid(), uid(), doc, r + 1)
        wire.retained_operation(self.client, saved["operationId"], uid(), uid(), [uid(), uid()], saved)
        new = wire.request_document(
            self.client.owner, rid, "routing.import", {"input": route(["changed.test"])}, r
        )
        result = wire.load(self.client.command(new, uid())["body"])
        self.event("changed payload", result)
        need(result["code"] == "CONFLICT" and self.rev() == r + 1, "changed request accepted")
        self.verify(doc)
        self.call("source", "set", "current-locations")
        locations = [
            json.loads(stored_socks_location(f"socks://127.0.0.1:1080#東京 🌍{i:05d}")) for i in range(3000)
        ]
        doc = dump(dict(type="vpn_control_locations", version=1, locations=locations))
        need(len(doc.encode()) > wire.FRAME, "undersize")
        for mode in ["file", "stdin"]:
            if mode == "stdin":
                self.close()
                self.choose("stdin")
                self.boot()
                self.call("source", "set", "current-locations")
            self.call(
                "locations",
                "import",
                "--input",
                self.put("地点 🌍.json", doc) if mode == "file" else "-",
                inp="" if mode == "file" else doc,
            )
            need([x["name"] for x in self.rows()] == [x["remarks"] for x in locations], "list order")
            need(
                "1080" in self.data("locations", "show", locations[-1]["remarks"])["configuration"],
                "last show",
            )
            need(self.export() == locations, "export order")

    def D02(self):
        self.boot()
        marker = "dummy-" + uid()
        self.call("subscriptions", "add", "--source", "https://localhost/feed?token=" + marker)
        sync = self.root / "同步 🌍.txt"
        self.call("diagnostics", "export", "--output", sync)
        need(marker.encode() not in sync.read_bytes(), "diagnostic leak")
        adm = self.call("--async", "diagnostics", "export")
        op = adm["operationId"]
        original = self.call("operations", "wait", op)
        out = original["data"]["content"].encode()
        need(out and marker.encode() not in out, "diagnostic leak")
        self.call("routing", "set", "direct-domains", '["change.test"]')
        need(self.rev() > original["configurationRevision"], "mutation not observed")
        for verb in ["status", "wait"]:
            got = self.call("operations", verb, op)
            need(
                all(
                    (
                        got[k] == original[k]
                        for k in ("controllerId", "configurationRevision", "operationId", "data", "final")
                    )
                ),
                "lost snapshot",
            )
        dest = self.root / "診断 🌍.txt"
        self.call("operations", "wait", op, "--output", dest)
        need(
            dest.read_bytes() == out == self.call("operations", "wait", op, "--output", "-", human=True),
            "sealed bytes changed",
        )

    def D03(self):
        self.boot()
        doc = large("custom")
        self.call("routing", "import", "--input", "-", inp=doc)
        self.call("source", "set", "current-locations")
        custom = {
            "outbounds": [{"type": "socks", "tag": "proxy", "server": "127.0.0.1", "server_port": 28081}],
            "route": {"final": "proxy"},
        }
        self.call("locations", "add", "--input", "-", inp=dump(custom))
        for i in range(2):
            self.verify(doc)
            got = self.export()
            shown = self.data("locations", "show", "1")["configuration"]
            need(json.loads(shown) == custom and len(got) == 1, "custom payload")
            if i == 0:
                warm = got
                self.cold()
            else:
                need(got == warm, "cold custom")

    def D07(self):
        self.boot()
        doc = large("sealed")
        source = Path(self.put("source.json", doc))
        self.put("preserved.json", doc)
        ctx, rid = (uid(), uid())
        payload = wire.request_document(
            self.client.owner, rid, "routing.import", {"input": source.read_text()}, self.rev()
        )
        ref = self.client.upload(ctx, payload.encode())
        source.write_text(route(["modified.test"]))
        self.event("source changed", dict(sealed=sha(doc.encode()), changed=sha(source.read_bytes())))
        frame = self.client.exchange(
            ref, wire.CONTEXT + wire.fields(self.client.owner, ctx, "response", "command", "")
        )
        result = wire.load(wire.cli_response(self.client.download(frame, ctx))["body"])
        self.event("sealed result", result)
        need(result["final"] and result["code"] == "OK", "sealed failure")
        self.client.discard(ctx)
        self.verify(doc)
        contexts = [uid() for _ in range(33)]
        for c in contexts[:32]:
            self.client.begin(c)
        self.client.negative(
            wire.transfer(self.client.owner, contexts[-1], {"action": "begin", "requestId": contexts[-1]}),
            label="capacity",
        )
        probe = uid()
        cmd = wire.request_document(self.client.owner, uid(), "routing.show", {})
        try:
            reply = self.client.exchange(
                cmd, wire.CONTEXT + wire.fields(self.client.owner, probe, "response", "command", "")
            )
        except wire.ClosedFrame as e:
            need(not e.part, "partial resource response")
            self.event("response-pressure", "closed")
        else:
            self.put("resource.response", reply)
            need(not reply.startswith(wire.REFERENCE), "capacity mismatch")
            decoded = wire.cli_response(reply)
            need(not decoded["success"], "pressure reported success")
        for c in contexts[:32]:
            self.client.discard(c)
        wire.retained_operation(self.client, result["operationId"], uid(), uid(), [uid(), uid()], result)

    def D08(self):
        self.boot()
        self.second_user()
        wire.transport_adversaries(self.client, [uid() for _ in range(8)])
        doc = large("retained")
        self.call("routing", "import", "--input", "-", inp=doc)
        client = self.client
        ticket = wire.begin_expiry(client, uid())
        ctx = uid()
        frame = client.exchange(
            wire.request_document(client.owner, uid(), "routing.show", {}),
            wire.CONTEXT + wire.fields(client.owner, ctx, "response", "command", ""),
        )
        self.put("frame", frame)
        for i in range(6):
            part = client.download(frame, ctx, interrupt_after=65536 * (i + 1))
            need(part["state"] == "interrupted", "download")
            self.event("read", part)
            time.sleep(51)
        wire.finish_expiry(client, ticket)
        complete = wire.load(wire.cli_response(client.download(frame, ctx))["body"])
        need(routing_payload(complete["data"]["routing"]) == routing_payload(doc), "active response mismatch")

    def D10(self):
        self.boot()
        ticket = wire.begin_expiry(self.client, uid())
        ctx = ticket["context"]
        item = wire.manifest(
            self.client.action(
                ctx, dict(action="append", id=ticket["manifest"]["id"], offset=0, bytes="QQ==")
            )
        )
        ticket["startedMonotonicNs"] = time.monotonic_ns()
        self.event("partial upload", item)
        doc = large("lost")
        self.put("original.json", doc)
        result = wire.lose_response_and_reconcile(self.client, uid(), uid(), uid(), doc, self.rev())
        self.event("reconciled", result)
        if result["state"] != "known-final":
            raise Unknown("response loss")
        need(result["result"]["code"] == "OK", "response loss failure")
        self.verify(doc)
        context = uid()
        frame = self.client.exchange(
            wire.request_document(self.client.owner, uid(), "routing.show", {}),
            wire.CONTEXT + wire.fields(self.client.owner, context, "response", "command", ""),
        )
        partial = self.client.download(frame, context, interrupt_after=65536)
        need(isinstance(partial, dict) and partial["state"] == "interrupted", "not interrupted")
        self.event("partial download", partial)
        complete = wire.load(wire.cli_response(self.client.download(frame, context))["body"])
        need(
            routing_payload(complete["data"]["routing"]) == routing_payload(doc), "partial download mismatch"
        )
        time.sleep(max(0, 302 - (time.monotonic_ns() - ticket["startedMonotonicNs"]) / 1000000000.0))
        wire.finish_expiry(self.client, ticket)

    def D11(self):
        self.boot()
        doc = large("publish")
        self.call("routing", "import", "--input", "-", inp=doc)
        baseline = self.call("routing", "export", "--output", "-", human=True)
        dest = self.root / "輸出 🌍.json"
        published = self.call("routing", "export", "--output", dest, mask=0)
        need(published["data"]["bytes"] == dest.stat().st_size, "export size")
        need(
            stat.S_ISREG(dest.lstat().st_mode)
            and (not dest.stat().st_mode & 0o077)
            and (routing_payload(dest.read_bytes()) == routing_payload(baseline)),
            "private file",
        )
        sentinel = self.put("sentinel", "before")
        self.call("routing", "export", "--output", sentinel, rc=1, code="PERSISTENCE_FAILED")
        need(Path(sentinel).read_text() == "before", "overwrite")
        for race in ("dest", "parent"):
            folder = self.root / race
            folder.mkdir()
            output = folder / "export.json"
            libc = ctypes.CDLL(None, use_errno=True)
            fd = libc.inotify_init1(os.O_CLOEXEC)
            need(fd >= 0 and libc.inotify_add_watch(fd, bytes(folder), 256) >= 0, "inotify")
            p = self.cli("routing", "export", "--output", output)
            need(select.select([fd], [], [], 30)[0], "race timeout")
            before = os.read(fd, 4096)
            os.close(fd)
            if race == "dest":
                self.put(output, "concurrent")
            else:
                moved = self.root / "moved"
                folder.rename(moved)
                folder.mkdir()
            self.event("race", dict(kind=race, observed=before.hex()))
            result = self.read(p, rc=(0, 1))
            if race == "dest":
                need(
                    result["code"] == "PERSISTENCE_FAILED"
                    and output.read_text() == "concurrent"
                    and (list(folder.iterdir()) == [output]),
                    "dest race",
                )
            else:
                need(not list(folder.iterdir()), "escaped destination")
                if result["code"] == "OK":
                    need(
                        json.loads((moved / output.name).read_bytes())["rules"]
                        == json.loads(baseline)["rules"]
                        and len(list(moved.iterdir())) == 1,
                        "raced bytes",
                    )
                else:
                    need(not list(moved.iterdir()), "staging leak")

    def D12(self):
        self.boot()
        wire.transport_adversaries(self.client, [uid() for _ in range(8)])
        self.call("source", "set", "current-locations")
        context = uid()
        self.client.upload(context, "A🌍".encode(), split=2)
        self.client.discard(context)
        link = "socks://127.0.0.1:1080#東京 🌍"
        self.call("locations", "add", "--input", self.put("入力 🌍.txt", link))
        need(self.rows()[0]["name"] == "東京 🌍", "unicode name")
        doc = large("attached")
        self.attach()
        self.call("routing", "import", "--input", self.put("入力 🌍.json", doc))
        self.verify(doc)
        self.pickers(doc, large("from-cli"))
        need([r["name"] for r in self.rows()] == ["東京 🌍"], "picker lost Unicode location")

    def trust(self, certificate):
        self.util(
            "keytool",
            "-importcert",
            "-noprompt",
            "-alias",
            "owned-fixture",
            "-file",
            certificate,
            "-keystore",
            self.scratch / "trust.p12",
            "-storepass",
            "changeit",
        )
        self.owner_env["JAVA_TOOL_OPTIONS"] = (
            f"-Djavax.net.ssl.trustStore={self.scratch}/trust.p12 -Djavax.net.ssl.trustStorePassword=changeit"
        )

    def fixture(self):
        self.arrived = threading.Event()
        self.release = threading.Event()
        self.seen = []
        self.util(
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-sha256",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
            "-keyout",
            self.scratch / "key.pem",
            "-out",
            "cert.pem",
        )
        self.trust(self.root / "cert.pem")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.root / "cert.pem", self.scratch / "key.pem")
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Serve)
        self.server.run = self
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.base = "https://localhost:" + str(self.server.server_port)
        self.relay = socks.FixtureServer(
            "127.0.0.1",
            0,
            "owned",
            self.root / "transcript",
            forward_host="localhost",
            forward_port=self.server.server_port,
        )
        self.bodies = {"/probe": b"owned-probe", "/invalid": b"malformed input"}
        for path in ("a", "b", "c"):
            self.bodies["/" + path] = self.feed(path, 3)
        for s in [self.server, self.relay]:
            threading.Thread(target=s.serve_forever, daemon=True).start()

        def stop():
            self.release.set()
            for server in (self.server, self.relay):
                server.shutdown()
                server.server_close()

        self.stop_fixtures.append(stop)
        self.boot()
        self.call(
            "settings",
            "apply",
            "--input",
            "-",
            inp=dump(
                {
                    "refresh.policy": "off",
                    "refresh.find-best-after-refresh": False,
                    "validation.test-url": self.base + "/probe",
                }
            ),
        )

    def link(self, name):
        return f"socks://127.0.0.1:{self.relay.server_address[1]}#{name}"

    def feed(self, group, n):
        return "".join((self.link(f"{group}-{i:05d}") + "\n" for i in range(n))).encode()

    def add(self, url, name):
        return self.data("subscriptions", "add", "--source", url, "--name", name)["id"]

    def sub(self, i):
        return self.data("subscriptions", "show", i)

    def C02(self):
        self.fixture()
        urls = [self.base + "/" + x for x in "abcd"]
        qr = self.root / "訂閲 🌍.png"
        self.util("qrencode", "-o", qr, urls[3])
        ids = [
            self.add(urls[0], "東京 🌍"),
            self.data("subscriptions", "add", "--input", "-", inp=urls[1])["id"],
            self.data("subscriptions", "add", "--input", self.put("Source 東京 🌍.txt", urls[2]))["id"],
            self.data("subscriptions", "add", "--qr-image", qr)["id"],
        ]
        newest_first(self.data("subscriptions", "list")["subscriptions"], ids)
        need([self.sub(i)["source"] for i in ids] == urls, "source mismatch")
        i = ids[0]
        self.call("subscriptions", "update", i, "--name", "Renamed 🌍")
        self.call("subscriptions", "update", i, "--input", "-", inp=self.base + "/changed")
        old = self.sub(i)
        need(old["name"] == "Renamed 🌍" and old["source"] == self.base + "/changed", "edit")
        self.call("subscriptions", "update", i, "--source", "malformed", rc=1)
        need(self.sub(i) == old, "replacement atomicity")
        self.call("subscriptions", "delete", i)
        self.cold()
        newest_first(self.data("subscriptions", "list")["subscriptions"], ids[1:])

    def C03(self):
        self.fixture()
        denied = socket.socket()
        denied.bind(("127.0.0.1", 0))
        a, b, c = [self.add(self.base + "/" + p, p) for p in "abc"]
        self.call("source", "set", "subscription", a)
        self.call("source", "set", "current-locations")
        self.call("source", "set", "subscription")
        need(self.data("source", "show")["subscriptionId"] == a, "remembered selection")
        self.call("subscriptions", "refresh", a)
        self.call("subscriptions", "refresh", "active")
        self.call("source", "set", "all")
        need(self.data("source", "show")["subscriptionId"] == "__all_subscriptions__", "all selection")
        self.call("subscriptions", "refresh", "all")
        need([x["name"] for x in self.rows()] == [f"{g}-{i:05d}" for g in "cba" for i in range(3)], "order")
        self.call("subscriptions", "update", b, "--source", self.base + "/invalid")
        self.call(
            "subscriptions",
            "update",
            c,
            "--source",
            f"https://localhost:{denied.getsockname()[1]}/unavailable",
        )
        partial = self.data("subscriptions", "refresh", "all", rc=1, code="RUNTIME_FAILED")
        need(partial["code"] == "PARTIAL_FAILURE" and partial["sources"] == [
            dict(id=c, ok=False, locationCount=None, failureReason="CONNECTIVITY"),
            dict(id=b, ok=False, locationCount=None, failureReason="PARSE"),
            dict(id=a, ok=True, locationCount=3, failureReason=None),
        ], "partial refresh result")
        need(
            [self.sub(i)["failureReason"] for i in [a, b, c]] == [None, "PARSE", "CONNECTIVITY"],
            "partial failures",
        )
        for i, p in [(b, "b"), (c, "c")]:
            self.call("subscriptions", "update", i, "--source", self.base + "/" + p)
        self.call("subscriptions", "refresh", "all")
        need(all((self.sub(i)["refreshStatus"] == "OK" for i in [a, b, c])), "retry")
        denied.close()

    def C04(self):
        self.fixture()
        self.call("source", "set", "current-locations")
        self.call("locations", "add", "--input", "-", inp=self.link("One"))
        self.call("locations", "add", "--input", self.put("東京 🌍.txt", self.link("Two")))
        self.call("locations", "update", "One", "--input", "-", inp=self.link("Edited"))
        need([x["name"] for x in self.rows()] == ["Edited", "Two"], "edit")
        self.call("locations", "select", "Two")
        self.call("locations", "select", "1")
        need(self.data("status")["selectedLocationId"] == self.rows()[0]["id"], "selector")
        self.call("locations", "benchmark", "Edited")
        need("/probe" in self.seen, "benchmark fixture")
        self.call("locations", "delete", "Two")
        prior = self.export()
        self.call("locations", "add", "--input", "-", inp="malformed", rc=1)
        need(self.export() == prior, "invalid changed")
        for f in ["json", "qr-png"]:
            output = self.root / ("東京 🌍." + f)
            self.call("locations", "export", "--output", output, "--format", f)
            self.call("locations", "delete", "Edited")
            self.call("locations", "import", "--input" if f == "json" else "--qr-image", output)
            self.cold()
            need(self.export() == prior, "independent readback")
        subid = self.add(self.base + "/a", "Owned")
        self.call("source", "set", "subscription", subid)
        self.call("subscriptions", "refresh", subid)
        self.call("locations", "delete", "1", rc=1, code="READ_ONLY_SOURCE")

    def D05(self):
        self.fixture()
        self.bodies["/cache"] = self.feed("owned", 2500)
        url = self.base + "/cache"
        i = self.add(url, "Owned")
        expected = [stored_socks_location(line) for line in self.bodies["/cache"].decode().splitlines()]
        self.put("recipe", self.bodies["/cache"])
        self.call("source", "set", "subscription", i)
        self.call("subscriptions", "refresh", i)

        def check(stage):
            doc = json.loads(self.workspace.read_bytes())
            cached = doc["persisted_state"]["subscriptions"][0]["cached_locations"]
            records = [x["raw_link"] for x in doc["locations"] if x.get("source_url") == url]
            self.event("cache", dict(stage=stage, count=len(cached), sha=sha("\n".join(cached).encode())))
            need(cached == records == expected, "cache equality")
            if stage != "closed":
                need(self.export() == list(map(json.loads, expected)), "cache export")

        check("warm")
        self.stop_fixtures.pop()()
        self.close()
        check("closed")
        pristine = self.workspace.read_bytes()
        pos = pristine.index(b'"cached_locations"') + 30
        for name, bad in [
            ("invalid", pristine[:pos] + b"\xff" + pristine[pos + 1 :]),
            ("truncated", pristine[:pos]),
            ("garbage", pristine + b"garbage"),
        ]:
            self.choose(name)
            self.work.mkdir()
            self.put(self.workspace, bad)
            self.put(name + ".before", bad)
            self.boot()
            self.attach()
            self.expect("unreadable data", name)
            kept = list(self.work.glob("workspace.json.unreadable-*"))
            need(len(kept) == 1 and kept[0].read_bytes() == bad, "kept bytes")
            need(self.call("status")["warnings"] == ["UNREADABLE_WORKSPACE_KEPT"], "warning")
            message = "SAVED_SETTINGS_UNREADABLE_DEFAULTS_LOADED(" + kept[0].name + ")"
            need(
                any((e["message"] == message for e in self.data("logs", "--limit", "200")["entries"])),
                "typed warning",
            )
            need(not self.data("subscriptions", "list")["subscriptions"], "fallback")
            self.close()
        self.choose("main")
        self.boot()
        check("cold")

    def longjob(self, disconnect):
        self.fixture()
        n = 3000 if disconnect else 5
        self.bodies["/gate"] = self.feed("first", n)
        self.put("first", self.bodies["/gate"])
        i = self.add(self.base + "/gate", "Gated")
        self.call("source", "set", "subscription", i)
        for cancel in (False, True):
            self.arrived.clear()
            self.release.clear()
            if cancel:
                self.bodies["/gate"] = self.feed("second", n)
            adm = self.call("--async", "subscriptions", "refresh", i)
            op = adm["operationId"]
            need(self.arrived.wait(12), "request not gated")
            if disconnect and (not cancel):
                p = self.cli("operations", "wait", op)
                time.sleep(1)
                need(p.poll() is None, "early waiter exit")
                p.terminate()
                self.finish(p)
            need(
                any(
                    (
                        x.get("id") == op or x.get("operationId") == op
                        for x in self.data("operations", "list")["operations"]
                    )
                ),
                "operation list",
            )
            pending = self.call("operations", "status", op, code="ACCEPTED")
            detail = pending["data"]
            need(not pending["final"] and detail["id"] == op and detail["phase"] == "running"
                 and detail["operation"] == "subscriptions.refresh" and detail["cancellable"],
                 "operation progress")
            self.rev()
            if cancel:
                self.call("operations", "cancel", op)
            self.release.set()
            settled = self.call("operations", "wait", op, rc=130 if cancel else 0)
            need(settled["final"] and settled["code"] == ("CANCELLED" if cancel else "OK"), "terminal result")
            time.sleep(1)
            again = self.call("operations", "wait", op, rc=130 if cancel else 0)
            need(again["data"] == settled["data"] and again["code"] == settled["code"], "changed result")
            need([x["name"] for x in self.rows()] == [f"first-{j:05d}" for j in range(n)], "late write")
        self.call("subscriptions", "refresh", i)
        need([x["name"] for x in self.rows()] == [f"second-{j:05d}" for j in range(n)], "followup")

    def C10(self):
        self.longjob(False)

    def D09(self):
        self.longjob(True)

    def start_traffic(self):
        directory = self.scratch / "traffic"
        directory.mkdir(mode=0o700)
        tool = [
            "python3",
            "-IB",
            self.source / "scripts/integration/linux_acceptance_traffic.py",
            "--directory",
            directory,
        ]
        fixture = self.start([*tool, "serve"])
        for _ in range(100):
            if (directory / "ready.json").exists():
                break
            need(fixture.poll() is None, "traffic listener")
            time.sleep(0.1)
        ready = json.loads((directory / "ready.json").read_bytes())
        need(ready["pid"] == fixture.pid and ready["boot"] == self.request["bootId"], "fixture identity")

        def stop():
            (directory / "stop").touch(exist_ok=False)
            need(self.finish(fixture, 20)[0] == 0, "traffic fixture exit")
            for name in ("ready.json", "traffic.jsonl", "probes.jsonl"):
                self.put(name, (directory / name).read_bytes())

        self.stop_fixtures.append(stop)

        self.util(*tool, "self", "A")
        self.trust(directory / "traffic.crt")
        return directory, tool, ready

    def C09(self):
        directory, tool, ready = self.start_traffic()

        def probe():
            self.util(*tool, "proxy", "A", self.work)

        self.boot()
        marker = "synthetic-" + uid()
        self.call("subscriptions", "add", "--source", "https://localhost/feed?token=" + marker)
        self.call(
            "settings",
            "apply",
            "--input",
            "-",
            inp=dump(
                {
                    "mode": "proxy-only",
                    "validation.test-url": ready["url"],
                    "refresh.policy": "off",
                    "refresh.find-best-after-refresh": False,
                }
            ),
        )
        self.call("source", "set", "current-locations")
        self.call("locations", "add", "--input", "-", inp="socks://127.0.0.1:28081#A")
        self.call("locations", "select", "A")
        self.call("routing", "set", "ignore-rules", "true")
        self.call("on")
        need(self.data("status")["runtimeRunning"], "start")
        self.record_runtime()
        probe()
        self.reader("status", "--watch")
        self.reader("logs", "--follow", "--limit", "5")
        before = self.data("stats")
        for _ in range(6):
            probe()
        time.sleep(1)
        after = self.data("stats")
        # Desktop reports session counters. Use an independent byte witness for the probes.
        need(
            before["running"]
            and after["running"]
            and before["startedAtEpochMillis"] == after["startedAtEpochMillis"]
            and before["successfulStarts"] == after["successfulStarts"] == 1
            and before["successfulStops"] == after["successfulStops"] == 0
            and before["elapsedMillis"] < after["elapsedMillis"],
            "session counters",
        )
        logs = self.data("logs", "--limit", "5")
        need(len(logs["entries"]) <= 5 and marker not in dump(logs), "log leak")
        dest = self.root / "diagnostics 東京.txt"
        self.call("diagnostics", "export", "--output", dest)
        op = self.call("--async", "diagnostics", "export")["operationId"]
        diag = self.call("operations", "wait", op)
        need(marker not in diag["data"]["content"] and marker not in dest.read_text(), "marker leak")
        self.gui_diagnostics(marker)
        probe()
        self.call("off")
        need(not self.data("status")["runtimeRunning"], "stop")
        samples = [json.loads(line) for line in (directory / "probes.jsonl").read_text().splitlines()]
        rows = [json.loads(line) for line in (directory / "traffic.jsonl").read_text().splitlines()]
        keys = [s["token"] for s in samples if s["mode"] == "proxy" and s["success"]]
        need(len(keys) == len(set(keys)) == 8, "traffic sample count")
        total = 0
        for key in keys:
            path = "/traffic/" + key
            body = f"vpn-control-A {path}\n".encode()
            need(
                sum(e.get("path") == path and e.get("sha256") == sha(body) and e["via"] == "A" for e in rows)
                == 1,
                "probe bytes",
            )
            total += len(body)
        self.event("session", dict(before=before, after=after, probeBytes=total))

    def I01(self):
        from linux_acceptance_ubuntu_install import smoke

        smoke(self)

    def external(self):
        if self.request["caseId"] in ("C19", "C20"):
            from linux_acceptance_ssh import exercise
        else:
            from linux_acceptance_tray import exercise
        return exercise(self)

    O04 = O05 = O06 = C19 = C20 = external

    def run(self, case):
        if case in ("O04", "O05", "O06", "C19", "C20"):
            return self.external()
        if case in ("D05", "D12", "C09"):
            self.display()
        getattr(self, case)()
        self.close()
        if case in ("C05", "C08"):
            self.choose("traffic")
            dns_probe(self, case)
            self.close()
        if case in ("C02", "C03", "C04", "C05", "C06", "C07", "C08", "C10"):
            self.choose("gui")
            self.display()
            self.compare_gui(case)
            self.close()
