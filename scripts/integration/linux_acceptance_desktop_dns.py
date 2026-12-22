"""The guest SOCKS fixture answers DNS in process, with no external upstream.

Only the child process sees the generated certificate. A special-use .test name
returns loopback so direct and proxy routes reach different HTTP listeners.
"""

import base64
import ipaddress
import json
import socketserver
import ssl
import threading
import traceback

from linux_acceptance_desktop_session import dump, need, uid


def dns_probe(r, case):
    import dns.message
    import dns.rrset
    import h2.config
    import h2.connection
    import h2.events

    listener = relay = doh = dot = None
    events = []

    def log(kind, **kw):
        events.append((kind, kw))
        r.event(kind, kw)

    def answer(body):
        q = dns.message.from_wire(body)
        (item,) = q.question
        qname = str(item.name)
        need(qname.endswith(".route.test."), "foreign DNS")
        response = dns.message.make_response(q)
        if item.rdtype == 1:
            response.answer.append(dns.rrset.from_text(item.name, 30, "IN", "A", "127.0.0.1"))
        raw = response.to_wire()
        log("dns", name=qname, queryType=item.rdtype, query=body.hex(), answer=raw.hex())
        return raw

    def read(s, n):
        out = b""
        while len(out) < n:
            got = s.recv(n - len(out))
            if not got:
                raise EOFError
            out += got
        return out

    def respond(s, via):
        request = b""
        while b"\r\n\r\n" not in request and len(request) < 8192:
            request += read(s, 1)
        method, path, _ = request.split(b"\r\n")[0].decode().split()
        log("destination", via=via, path=path)
        body = (via + path).encode()
        s.sendall(
            b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: "
            + str(len(body)).encode()
            + b"\r\n\r\n"
            + body
        )

    class Direct(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(8)
            respond(self.request, "direct")

    class Relay(socketserver.BaseRequestHandler):
        def handle(self):
            try:
                s = self.request
                s.settimeout(12)
                need(read(s, 1) == b"\x05", "client")
                read(s, read(s, 1)[0])
                s.sendall(b"\x05\x00")
                need(read(s, 3) == b"\x05\x01\x00", "connect")
                kind = read(s, 1)[0]
                host = (
                    read(s, read(s, 1)[0]).decode()
                    if kind == 3
                    else str(ipaddress.ip_address(read(s, {1: 4, 4: 16}[kind])))
                )
                port = int.from_bytes(read(s, 2), "big")
                log("relay", host=host, port=port)
                if port == listener.server_address[1] and host.endswith(".proxy.test"):
                    s.sendall(b"\x05\x00\x00\x01" + bytes(6))
                    respond(s, "proxy")
                    return
                if (host, port) not in [("1.1.1.1", 443), ("192.0.2.23", 443), ("192.0.2.24", 853)]:
                    s.sendall(b"\x05\x02\x00\x01" + bytes(6))
                    return
                s.sendall(b"\x05\x00\x00\x01" + bytes(6))
                with (dot if port == 853 else doh).wrap_socket(s, server_side=True) as sock:
                    if port == 853:
                        while True:
                            ans = answer(read(sock, int.from_bytes(read(sock, 2), "big")))
                            sock.sendall(len(ans).to_bytes(2, "big") + ans)
                    conn = h2.connection.H2Connection(
                        config=h2.config.H2Configuration(client_side=False, header_encoding="utf-8")
                    )
                    conn.initiate_connection()
                    sock.sendall(conn.data_to_send())
                    chunks = {}
                    paths = {}
                    while True:
                        raw = sock.recv(65536)
                        if not raw:
                            return
                        for e in conn.receive_data(raw):
                            if isinstance(e, h2.events.RequestReceived):
                                sid = e.stream_id
                                headers = dict(e.headers)
                                paths[sid] = headers[":path"]
                                chunks[sid] = b""
                                log("https", path=paths[sid], method=headers[":method"])
                            if isinstance(e, h2.events.DataReceived):
                                chunks[e.stream_id] += e.data
                                conn.acknowledge_received_data(e.flow_controlled_length, e.stream_id)
                            if isinstance(e, h2.events.StreamEnded):
                                sid = e.stream_id
                                if paths[sid].startswith("/dns-query?dns="):
                                    chunks[sid] = base64.urlsafe_b64decode(paths[sid].split("=")[1] + "===")
                                ans = answer(chunks[sid])
                                conn.send_headers(
                                    sid,
                                    [
                                        (":status", "200"),
                                        ("content-type", "application/dns-message"),
                                        ("content-length", str(len(ans))),
                                    ],
                                )
                                conn.send_data(sid, ans, end_stream=True)
                        sock.sendall(conn.data_to_send())
            except EOFError:
                return
            except Exception:
                log("fixture error", trace=traceback.format_exc())

    def setup():
        nonlocal listener, relay, doh, dot
        r.util(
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
            "/CN=fixture.test",
            "-addext",
            "subjectAltName=IP:1.1.1.1,IP:192.0.2.23,IP:192.0.2.24",
            "-keyout",
            r.scratch / "resolver.key",
            "-out",
            "resolver.crt",
        )
        r.owner_env["SSL_CERT_FILE"] = str(r.root / "resolver.crt")
        doh, dot = [ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER) for _ in range(2)]
        for ctx in (doh, dot):
            ctx.load_cert_chain(r.root / "resolver.crt", r.scratch / "resolver.key")
        doh.set_alpn_protocols(["h2"])
        dot.set_alpn_protocols(["dot"])
        listener, relay = [
            socketserver.ThreadingTCPServer(("127.0.0.1", 0), handler) for handler in [Direct, Relay]
        ]
        for s in (listener, relay):
            threading.Thread(target=s.serve_forever, daemon=True).start()

    def probe(tag, ip, port):
        events.clear()
        r.call("on")
        need(r.data("status")["runtimeRunning"], "start")

        (cfg,) = (r.work / "runtime").rglob("config.json")
        doc = json.loads(cfg.read_bytes())
        (p,) = [
            i["listen_port"]
            for i in doc["inbounds"]
            if i.get("tag") == "mixed-in" and i.get("listen") == "127.0.0.1"
        ]
        r.record_runtime()
        r.put("config-" + tag + ".json", cfg.read_bytes())
        dnsconfig = doc["dns"]
        (server,) = [s for s in dnsconfig["servers"] if s["tag"] == "secure-dns"]
        need(
            server["server"] == ip
            and server["server_port"] == port
            and server["detour"] == "proxy"
            and dnsconfig["strategy"] == "ipv4_only"
            and dnsconfig["final"] == "secure-dns",
            "config",
        )
        ok = True
        for dest, via in [("route", "direct"), ("proxy", "proxy")]:
            key = "/" + uid()
            rc, out, err = r.finish(
                r.start(
                    [
                        "curl",
                        "-sS",
                        "--fail",
                        "--max-time",
                        "7",
                        "--noproxy",
                        "",
                        "--proxy",
                        f"socks5h://127.0.0.1:{p}",
                        f"http://{tag}.{dest}.test:{listener.server_address[1]}{key}",
                    ]
                )
            )
            if rc or out != (via + key).encode() or err:
                ok = False
        if port == 443:
            ok = ok and any(k == "https" and x["path"].partition("?")[0] == "/dns-query" for k, x in events)
        r.call("off")
        need(not r.data("status")["runtimeRunning"], "stop")
        need(
            ok
            and any(k == "relay" and x["host"] == ip and x["port"] == port for k, x in events)
            and any(
                k == "dns" and x["queryType"] == 1 and x["name"] == tag + ".route.test." for k, x in events
            ),
            "probe failed",
        )

    setup()
    r.boot()
    r.call("settings", "set", "mode", "proxy-only")
    r.call("source", "set", "current-locations")
    r.call("locations", "add", "--input", "-", inp=f"socks://127.0.0.1:{relay.server_address[1]}#Owned")
    r.call("locations", "select", "Owned")
    r.call("routing", "set", "ignore-rules", "false")
    r.call("routing", "set", "direct-domains", '["route.test"]')

    def stop():
        for fixture in (listener, relay):
            fixture.shutdown()
            fixture.server_close()

    r.stop_fixtures.append(stop)
    if case == "C05":
        probe("routing", "1.1.1.1", 443)
        return
    for tag, mode, ip, port, endpoint in [
        ("auto", "automatic", "1.1.1.1", 443, ""),
        ("doh", "custom-doh", "192.0.2.23", 443, "https://192.0.2.23"),
        ("dot", "custom-dot", "192.0.2.24", 853, "tls://192.0.2.24"),
    ]:
        if case == "C08":
            break
        if endpoint:
            r.call(
                "settings", "apply", "--input", "-", inp=dump({"dns.mode": mode, "dns.endpoint": endpoint})
            )
        need(r.data("settings", "show")["dns.mode"] == mode, "mode")
        probe(tag, ip, port)
    if case == "C07":
        return
    r.close()
    doc = json.loads(r.workspace.read_bytes())
    state = doc["persisted_state"]
    for key in ("dns_mode", "custom_dns_endpoint", "legacy_custom_dns_address"):
        state.pop(key, None)
    state.update(use_custom_dns=True, custom_dns="192.0.2.99")
    r.workspace.write_text(dump(doc))
    r.put("legacy.json", r.workspace.read_bytes())
    for i in range(3):
        r.boot()
        need(r.data("settings", "show")["dns.mode"] == "automatic", "migration")
        probe("legacy" + str(i), "1.1.1.1", 443)
        if i < 2:
            r.close()
