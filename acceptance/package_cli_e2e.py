"""Exercise the installed mirror, HTTP forwarding, SOCKS authentication, traffic reports and DNS on loopback."""

import asyncio
from contextlib import asynccontextmanager, contextmanager, ExitStack, suppress
import ctypes
import http.client
import http.server
from io import BytesIO
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import select
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
from urllib.parse import parse_qs, urlsplit


LOOPBACK = "127.0.0.1"
TOML_TIMEOUT_MS = 1500
ORIGIN_DELAY = 3 * TOML_TIMEOUT_MS / 1000
IO_TIMEOUT = 15
TRAFFIC_INTERVAL_SECONDS = 1
DENIED_BODIES = {400: b"<h1>Bad Request</h1>", 403: b"<h1>Forbidden</h1>"}
SAMPLE_ARGS = ("rhttp", "-c", "rhttp.toml", "-p", LOOPBACK + ":0")
LISTENING = {
    service: re.compile(rb"\b" + label + rb" listening on 127\.0\.0\.1:(\d+)\s*$", re.MULTILINE)
    for service, label in (("rhttp", b"rhttp"), ("http", b"http proxy"), ("sps", b"sps"),
                           ("socks", b"socks5 proxy"), ("dns", b"dns proxy"))
}


class Failure(Exception):
    """Only fixed, public criteria may be reported."""


class PortCollision(Failure):
    pass


def certificate(binary, work, env, prefix, name):
    ca_prefix = prefix.with_name(prefix.name + "-ca")
    subprocess.run([binary, "keygen", "-C", ca_prefix, "-n", name + " CA"], cwd=work, env=env,
                   timeout=10, check=True, capture_output=True)
    subprocess.run([binary, "keygen", "--sign", "--ca", ca_prefix, "-C", prefix, "-n", name],
                   cwd=work, env=env, timeout=10, check=True, capture_output=True)
    return prefix.with_suffix(".crt"), prefix.with_suffix(".key"), ca_prefix.with_suffix(".crt")


@contextmanager
def https_origin(address, cert, key, *, stall=None):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)

    class Origin(http.server.ThreadingHTTPServer):
        daemon_threads = False

        def hold(self, phase):
            if phase != self.stall:
                return False
            self.held_at = time.monotonic()
            if self.release.wait(ORIGIN_DELAY):
                return True
            self.delay_elapsed.set()
            return False

        def record_sni(self, sock, name, _context):
            sock.mirror_sni = self.last_sni = name
            self.hold("tls")

        def get_request(self):
            sock, peer = super().get_request()
            with self.lock:
                self.accepts += 1
            sock.settimeout(IO_TIMEOUT)
            try:
                return tls.wrap_socket(sock, server_side=True), peer
            except OSError:
                sock.close()
                raise

        def snapshot(self):
            with self.lock:
                return self.accepts, tuple(self.requests)

        def handle_error(self, *_):
            self.handler_failed.set()

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            reply = secrets.token_bytes(96)
            record = (self.command, self.path, self.headers["Host"], getattr(self.connection, "mirror_sni", None),
                      body, reply)
            with self.server.lock:
                self.server.requests.append(record)
            if self.headers.get("X-Package-Probe") == self.server.denied_probe:
                self.server.denied_seen.set()
            if self.server.hold("headers"):
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.flush()
            if self.server.hold("body"):
                return
            self.wfile.write(reply)

        do_POST = do_GET

        def log_message(self, *_):
            pass

    with Origin(address, Handler) as server, socket.socket(socket.AF_INET, socket.SOCK_STREAM) as target:
        # Only the TOML upstream listens. The target supplies the Host and TLS identity.
        target.bind((LOOPBACK, 0))
        server.target_host = f"localhost:{target.getsockname()[1]}"
        server.lock = threading.Lock()
        server.accepts, server.requests = 0, []
        server.stall, server.last_sni = stall, None
        server.held_at, server.release = None, threading.Event()
        server.delay_elapsed = threading.Event()
        tls.sni_callback = server.record_sni
        server.handler_failed = threading.Event()
        server.denied_probe, server.denied_seen = secrets.token_hex(16), threading.Event()
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield server
        finally:
            server.release.set()
            server.shutdown()
            thread.join()
    # server_close has joined every request handler, including any late forbidden request.
    if server.denied_seen.is_set():
        raise Failure("denied-probe-recorded-at-origin")
    if stall == "tls" and server.requests:
        raise Failure("tls-timeout-forwarded-http")


def exchange(origin, port, path, *, host=None, method="GET", body=None, origin_host=None,
             origin_path=None, sni="localhost", trust=None, status=200):
    before_accepts, before = origin.snapshot()
    if trust is None:
        client = http.client.HTTPConnection(LOOPBACK, port, timeout=IO_TIMEOUT)
    else:
        client = http.client.HTTPSConnection(LOOPBACK, port, timeout=IO_TIMEOUT, context=trust)
    denied = status in DENIED_BODIES
    try:
        headers = {"Host": host} if host else {}
        headers["X-Package-Probe"] = origin.denied_probe if denied else secrets.token_hex(16)
        client.request(method, path, body=body, headers=headers)
        response = client.getresponse()
        if response.status == 502 and origin.stall in ("tls", "headers"):
            if origin.held_at is None:
                raise Failure("502-before-origin-reached-stalled-phase")
            # The proxy starts its deadline slightly before the origin thread observes that phase.
            if time.monotonic() - origin.held_at < 0.75 * TOML_TIMEOUT_MS / 1000 or origin.delay_elapsed.is_set():
                raise Failure("502-outside-toml-timeout-window")
            origin.release.set()
        received = response.read(65537)
        if response.length not in (None, 0):
            raise Failure("incomplete-client-response-body")
    except (OSError, http.client.HTTPException) as exc:
        accepts, after = origin.snapshot()
        if status == 200 and accepts > before_accepts and after == before:
            raise Failure("origin-accepted-without-https-request") from exc
        raise Failure("client-http-exchange") from exc
    finally:
        client.close()
    accepts, after = origin.snapshot()
    if response.status != status:
        raise Failure("client-status")
    if denied:
        if accepts != before_accepts or after != before:
            raise Failure("denied-request-reached-origin")
        if received != DENIED_BODIES[status]:
            raise Failure("denied-response-body")
        return
    if status == 502 and origin.stall == "headers":
        if received:
            raise Failure("header-timeout-502-nonempty-body")
        if "Content-Type" in response.headers:
            raise Failure("header-timeout-502-has-content-type")
    if status == 502 and origin.stall != "headers":
        if accepts == before_accepts or after != before:
            raise Failure("expected-origin-connection-without-http")
        if origin.stall == "tls" and origin.last_sni != sni:
            raise Failure("origin-sni")
        return
    records = after[len(before):]
    if len(records) != 1:
        raise Failure("origin-request-count")
    verb, uri, authority, server_name, request_body, sent = records[0]
    if (verb, uri) != (method, origin_path or path):
        raise Failure("origin-method-or-raw-uri")
    if authority != (origin_host or origin.target_host):
        raise Failure("origin-host")
    if sni is not None and server_name != sni:
        raise Failure("origin-sni")
    if request_body != (body or b"") or (status == 200 and received != sent):
        raise Failure("request-or-reply-body")
    if origin.stall == "body" and not origin.delay_elapsed.is_set():
        raise Failure("body-arrived-before-post-flush-delay")


@asynccontextmanager
async def foreground(binary, cwd, env, *args):
    proc = await asyncio.create_subprocess_exec(
        binary, *args, cwd=cwd, env=env, stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
    try:
        yield proc
    finally:
        if proc.returncode is None:
            try:
                proc.terminate()
                await asyncio.wait_for(proc.wait(), 6)
            except ProcessLookupError:
                await asyncio.wait_for(proc.wait(), 3)
            except TimeoutError:
                proc.kill()
                await asyncio.wait_for(proc.wait(), 3)
                raise Failure("proxy-shutdown-deadline") from None
    if proc.returncode:
        raise Failure("proxy-shutdown")


async def listeners(proc, expected=(), *, service="rhttp"):
    seen = set()
    async with asyncio.timeout(10):
        while line := await proc.stdout.readline():
            if b"bind: address already in use" in line and any(
                    f"{LOOPBACK}:{port}:".encode() in line for port in expected):
                raise PortCollision("toml-listener-port-in-use")
            match = LISTENING[service].search(line)
            if match:
                port = int(match[1])
                if not expected:
                    return port
                if port not in expected:
                    raise Failure("unexpected-toml-listener")
                seen.add(port)
                if seen == set(expected):
                    return
    raise Failure("proxy-listener-start")


async def exercise(installed, work, env):
    binary = installed / "proxy"
    required = "blocked direct hosts resolve.rules rewriter.rules stop only ip.allow ip.deny ip.limit auth-file rhttp.toml"
    if any(not (installed / name).is_file() for name in required.split()):
        raise Failure("missing-configuration-file")
    with (installed / "rhttp.toml").open("rb") as stream:
        host, = tomllib.load(stream)["host"]
    target, bind = urlsplit(host["target"]), urlsplit(host["bind"])
    if (target.scheme != "https" or not ipaddress.ip_address(target.hostname).is_loopback
            or host["upstream"] != target.netloc or bind.scheme != "http"):
        raise Failure("sample-origin-configuration")
    cert, key, ca = certificate(binary, work, env, work / "sample-origin", target.hostname)
    with https_origin((target.hostname, target.port or 443), cert, key) as origin:
        async with foreground(binary, installed, {**env, "SSL_CERT_FILE": str(ca)}, *SAMPLE_ARGS) as proc:
            port = await listeners(proc)
            uri = "/package/item%2Fsub?q=a%2Bb"
            exchange(origin, port, uri, host=bind.netloc, method="POST", body=secrets.token_bytes(64),
                     origin_host=target.netloc, origin_path=target.path.removesuffix("/") + uri, sni=None)


def configure_mirror(work, origin):
    # Hold both kernel-assigned ports while writing TOML. The CLI has no socket activation.
    with ExitStack() as guards:
        ports = []
        for _ in range(2):
            sock = guards.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            sock.bind((LOOPBACK, 0))
            ports.append(sock.getsockname()[1])
        http_addr, https_addr = (f"{LOOPBACK}:{p}" for p in ports)
        (work / "github.toml").write_text(f"""\
[[host]]
bind = "http://{http_addr}/"
bind-alias = ["http://{http_addr} mirror.test:{ports[0]}"]
bind-path = ["/snail007/", "/private/"]
target = "https://{origin.target_host}/"
upstream = "{LOOPBACK}:{origin.server_port}"
timeout = {TOML_TIMEOUT_MS}
403 = ["^/private(/|$)"]

[[host]]
bind = "https://{https_addr}/archive/"
tlscert = "frontend.crt"
tlskey = "frontend.key"
target = "https://{origin.target_host}/earlier/"
upstream = "{LOOPBACK}:{origin.server_port}"
timeout = {TOML_TIMEOUT_MS}
403 = ["^/archive/"]

[[host]]
bind = "https://{https_addr}/mount/"
tlscert = "frontend.crt"
tlskey = "frontend.key"
target = "https://{origin.target_host}/secure/"
upstream = "{LOOPBACK}:{origin.server_port}"
timeout = {TOML_TIMEOUT_MS}
""", encoding="ascii")
    return tuple(ports)


@asynccontextmanager
async def mirror_cli(binary, work, env, origin):
    for attempt in range(3):
        ports = configure_mirror(work, origin)
        try:
            async with foreground(binary, work, env, "rhttp", "-c", "github.toml") as proc:
                await listeners(proc, ports)
                yield ports
            return
        except PortCollision:
            if attempt == 2:
                raise


def report_failure(stage, exc):
    reason = str(exc) if isinstance(exc, Failure) else "fixture-or-process"
    print(f"stage={stage} result=FAIL criterion={reason}", flush=True)


def dns_txt_exchange(port, upstream, ident, labels, transport):
    txt_in = struct.pack("!HH", 16, 1)
    qname = b"".join(bytes([len(label)]) + label for label in labels) + b"\0"
    question = qname + txt_in
    qend = 12 + len(question)
    tcp = transport == "tcp"
    opt = b"\0" + struct.pack("!HHIH", 41, 1232, 0, 0) if tcp else b""
    query = struct.pack("!6H", ident, 0x0100, 1, 0, 0, bool(opt)) + question + opt
    chunks = [secrets.token_bytes(200) for _ in range(3)] if tcp else [secrets.token_bytes(24)]
    rdata = b"".join(bytes([len(chunk)]) + chunk for chunk in chunks)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as client:
        client.settimeout(IO_TIMEOUT)
        client.connect((LOOPBACK, port))
        client.sendall(struct.pack("!H", len(query)) + query if tcp else query)
        # A proxy rejecting the question can reply before the upstream receives anything.
        ready, _, _ = select.select([upstream, client], [], [], IO_TIMEOUT)
        if not ready:
            raise Failure("dns-upstream-question-deadline")
        early_reply = client in ready
        if not early_reply:
            forwarded, peer = upstream.recvfrom(65535)
            if (len(forwarded) < qend or forwarded[2] & 0xf8 or forwarded[4:6] != b"\0\1"
                    or forwarded[12:qend].lower() != question):
                raise Failure("dns-upstream-txt-question")
            if tcp and (forwarded[10:12] != b"\0\1" or forwarded[qend:] != opt):
                raise Failure("dns-upstream-missing-advertised-udp-size")
            # The resolver echoes the upstream transaction ID. The client must get its own ID back.
            header = forwarded[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, bool(opt))
            answer = b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 60, len(rdata)) + rdata
            upstream.sendto(header + forwarded[12:qend] + answer + opt, peer)
        try:
            if tcp:
                with client.makefile("rb") as stream:
                    prefix = stream.read(2)
                    if len(prefix) != 2:
                        raise Failure("dns-client-short-tcp-prefix")
                    size = int.from_bytes(prefix, "big")
                    reply = stream.read(size)
                    if len(reply) != size:
                        raise Failure("dns-client-short-tcp-frame")
            else:
                reply = client.recv(65535)
        except TimeoutError:
            raise Failure("dns-client-reply-deadline") from None

    if len(reply) < 12:
        raise Failure("dns-client-short-header")
    txid, flags, qd, an, ns, ar = struct.unpack_from("!6H", reply)
    if txid != ident or not flags & 0x8000:
        raise Failure("dns-client-transaction")
    if flags & 15 == 1:
        raise Failure("dns-client-formerr-before-upstream-answer" if early_reply else "dns-client-formerr")
    if early_reply:
        raise Failure("dns-client-reply-before-upstream-answer")
    if flags & 0x7a0f or (qd, an, ns, ar) != (1, 1, 0, bool(opt)) or reply[12:qend].lower() != question:
        raise Failure("dns-client-header-or-question")
    # The answer owner may spell out labels or point to any remaining suffix of the question.
    pos, suffix = qend, 12
    for label in (*labels, b""):
        if reply[pos:pos + 2] == struct.pack("!H", 0xc000 | suffix):
            pos += 2
            break
        size = len(label) + 1
        if reply[pos:pos + size].lower() != bytes([len(label)]) + label:
            raise Failure("dns-client-answer-owner")
        pos += size
        suffix += size
    if (reply[pos:pos + 4] != txt_in or reply[pos + 8:pos + 10] != struct.pack("!H", len(rdata))
            or reply[pos + 10:] != rdata + opt):
        raise Failure("dns-client-txt-record")


async def package_dns(binary, work, env):
    # Same printable spelling, different DNS labels. Both must reach this resolver in the same proxy run.
    cases = (("ordinary-txt", (b"alpha", b"beta", b"test"), "udp"),
             ("literal-dot-txt", (b"alpha.beta", b"test"), "udp"),
             ("tcp-listener-txt", (b"stream", b"beta", b"test"), "tcp"))
    outcomes = {}
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream:
            upstream.bind((LOOPBACK, 0))
            upstream.settimeout(IO_TIMEOUT)
            resolver = f"{LOOPBACK}#{upstream.getsockname()[1]}"
            async with foreground(binary, work, env, "dns", "-p", LOOPBACK + ":0", "--default", "direct",
                                  "-q", resolver, "-f", "") as proc:
                port = await listeners(proc, service="dns")
                for ident, (name, labels, transport) in enumerate(cases, 1):
                    try:
                        await asyncio.to_thread(dns_txt_exchange, port, upstream, ident, labels, transport)
                    except (Failure, OSError) as exc:
                        outcomes[name] = exc
                    else:
                        outcomes[name] = None
                    if proc.returncode is not None:
                        raise Failure("dns-cli-exited")
    except (Failure, OSError) as exc:
        report_failure("package.dns.process", exc)
        for name, error in outcomes.items():
            if error is not None:
                report_failure("package.dns." + name, error)
        return False
    for name, error in outcomes.items():
        stage = "package.dns." + name
        if error is None:
            print(f"stage={stage} result=PASS criterion=udp-upstream-question-and-client-txt-reply", flush=True)
        else:
            report_failure(stage, error)
    return all(error is None for error in outcomes.values())


async def forward_https(binary, work, env, origin):
    authority = f"localhost:{origin.server_port}"
    passed = True
    for service in ("http", "sps"):
        stage = f"package.forward.{service}"
        path = f"/{service}/item%2Fsub?q=a%2Bb&ref=x%26y"
        try:
            async with foreground(binary, work, env, service, "-p", LOOPBACK + ":0") as proc:
                port = await listeners(proc, service=service)
                await asyncio.to_thread(exchange, origin, port, f"https://{authority}{path}",
                                        host=authority, origin_host=authority, origin_path=path)
        except (Failure, OSError) as exc:
            report_failure(stage, exc)
            passed = False
        else:
            print(f"stage={stage} result=PASS criterion=tls-origin-get-host-uri-sni-and-reply", flush=True)
    return passed


async def socks_traffic_batch(mode, reader, method, url, raw_headers):
    if mode in ("normal", "fast"):
        if method != "GET":
            raise Failure("socks-traffic-expected-get")
        query = parse_qs(url.query, keep_blank_values=True, max_num_fields=32)
        if any(len(values) != 1 for values in query.values()):
            raise Failure("socks-traffic-duplicate-query-field")
        record = {key: values[0] for key, values in query.items()}
        if not re.fullmatch(r"[0-9]+", record.get("bytes", "")):
            raise Failure("socks-traffic-invalid-delta")
        record["bytes"] = int(record["bytes"])
        return [record]

    headers = http.client.parse_headers(BytesIO(raw_headers))
    if method != "POST" or headers.get_content_type() != "application/json":
        raise Failure("socks-traffic-expected-json-post")
    size = int(headers.get("Content-Length", 0))
    if not 0 < size <= 65536:
        raise Failure("socks-traffic-batch-size")
    batch = json.loads(await reader.readexactly(size))
    if not isinstance(batch, list):
        raise Failure("socks-traffic-expected-json-array")
    return batch


def socks_traffic_delta(batch, expected):
    if isinstance(batch, Failure):
        raise batch
    amount = 0
    for row in batch:
        if (not isinstance(row, dict) or row.get("sniff_domain", "") != ""
                or any(row.get(key) != value for key, value in expected.items())):
            raise Failure("socks-traffic-identity-or-endpoints")
        delta = row.get("bytes")
        if type(delta) is not int or delta < 0:
            raise Failure("socks-traffic-invalid-delta")
        amount += delta
    return amount


async def socks_payload(reader, writer, peer, request_size, reply_size, *, user_total_rate=0):
    request, reply = secrets.token_bytes(request_size), secrets.token_bytes(reply_size)
    started = time.monotonic()
    writer.write(request)
    await writer.drain()
    loop = asyncio.get_running_loop()
    data = bytearray()
    while len(data) < len(request):
        chunk = await loop.sock_recv(peer, len(request) - len(data))
        if not chunk:
            break
        data.extend(chunk)
    upload_seconds = time.monotonic() - started
    if data != request:
        raise Failure("socks-origin-request")
    await loop.sock_sendall(peer, reply)
    received = await reader.readexactly(len(reply))
    if received != reply:
        raise Failure("socks-origin-reply")
    if user_total_rate:
        # Start with a full one-second bucket and allow 20% tolerance on the refill time.
        refill_seconds = (len(data) - user_total_rate) / user_total_rate
        print(f"stage=package.socks-auth result=INFO criterion=user-total-rate-upload "
              f"upload_bytes={len(data)} elapsed_ms={upload_seconds * 1000:.0f}", flush=True)
        if upload_seconds < 0.8 * refill_seconds:
            raise Failure("socks-user-total-rate-upload-too-fast")
    return len(data) + len(received)


async def socks_auth_exchange(port, origin, methods, identity, allowed, reports, user_total_rate, normal_release=None):
    reader, writer = await asyncio.open_connection(LOOPBACK, port)
    try:
        client_port = writer.get_extra_info("sockname")[1]
        username, password = (value.encode("ascii") for value in identity)
        connect = b"\x05\x01\x00\x01" + socket.inet_aton(LOOPBACK) + origin.getsockname()[1].to_bytes(2, "big")
        writer.write(bytes((5, len(methods))) + methods)
        await writer.drain()
        selected = await reader.readexactly(2)
        if selected != (b"\x05\x02" if username else b"\x05\x00"):
            raise Failure(f"socks-auth-unexpected-method-{selected.hex()}")
        if username:
            writer.write(bytes((1, len(username))) + username + bytes((len(password),)) + password)
            await writer.drain()
            version, status = await reader.readexactly(2)
            if version != 1 or (status == 0) != allowed:
                raise Failure("socks-auth-credential-status")
        if not allowed:
            # Require an explicit refusal first. A subsequent CONNECT must yield no reply or origin connection.
            with suppress(BrokenPipeError, ConnectionResetError):
                writer.write(connect + secrets.token_bytes(37))
                await writer.drain()
            with suppress(BrokenPipeError, ConnectionResetError):
                if await reader.read(1):
                    raise Failure("socks-denied-stream-continued")
            return client_port, None

        writer.write(connect)
        await writer.drain()
        version, status, reserved, atyp = await reader.readexactly(4)
        if (version, status, reserved) != (5, 0, 0):
            raise Failure("socks-origin-connect-status")
        size = {1: 4, 4: 16}.get(atyp)
        if atyp == 3:
            size = (await reader.readexactly(1))[0]
        if not size:
            raise Failure("socks-origin-bound-address")
        await reader.readexactly(size + 2)

        peer, (out_host, out_port) = await asyncio.get_running_loop().sock_accept(origin)
        with peer:
            first = await socks_payload(reader, writer, peer, 37, 53)
            if reports is None:
                return client_port, None
            target = f"{LOOPBACK}:{origin.getsockname()[1]}"
            fields = {"id": "socks", "username": identity[0], "client_addr": f"{LOOPBACK}:{client_port}",
                      "server_addr": f"{LOOPBACK}:{port}", "target_addr": target, "upstream": "",
                      "out_local_addr": f"{out_host}:{out_port}", "out_remote_addr": target}
            if normal_release is not None:
                # A short connection would let fast mode produce exactly the same final GET.
                try:
                    async with asyncio.timeout(3 * TRAFFIC_INTERVAL_SECONDS):
                        early = await reports.get()
                except TimeoutError:
                    pass
                else:
                    if isinstance(early, Failure):
                        raise early
                    raise Failure("socks-normal-report-before-close")
                second = await socks_payload(reader, writer, peer, 79, 127)
                normal_release.set()
                return client_port, (fields, 0, first + second)
            live = 0
            try:
                async with asyncio.timeout(IO_TIMEOUT):
                    while live < first or not reports.empty():
                        live += socks_traffic_delta(await reports.get(), fields)
                        if live > first:
                            raise Failure("socks-traffic-live-byte-count")
            except TimeoutError:
                raise Failure("socks-traffic-live-deadline") from None
            # The second exchange proves that the first delta arrived on a still-usable tunnel.
            upload_size = 4 * user_total_rate if user_total_rate else 79
            second = await socks_payload(reader, writer, peer, upload_size, 127, user_total_rate=user_total_rate)
            return client_port, (fields, live, first + second)
    finally:
        writer.close()
        with suppress(BrokenPipeError, ConnectionResetError):
            await writer.wait_closed()


@asynccontextmanager
async def package_socks_listener(binary, work, env, args):
    async with foreground(binary, work, env, "socks", "-p", LOOPBACK + ":0", *args) as proc:
        yield proc, await listeners(proc, service="socks")


async def socks_auth_case(binary, work, env, methods, identity, valid_identity, allowed, traffic_mode, user_total_rate,
                          *, launch=package_socks_listener):
    calls = []
    reports = asyncio.Queue() if traffic_mode else None
    normal_release = asyncio.Event() if traffic_mode == "normal" else None
    handlers = []

    async def collect(reader, writer):
        try:
            async with asyncio.timeout(IO_TIMEOUT):
                head = await reader.readuntil(b"\r\n\r\n")
                line, raw_headers = head.split(b"\r\n", 1)
                method, raw, _ = line.decode("ascii").split()
                url = urlsplit(raw)
                status = b"204 No Content"
                policy_header = b""
                if method == "GET" and url.path == "/auth":
                    query = parse_qs(url.query, keep_blank_values=True, max_num_fields=32)
                    calls.append(query)
                    # Anonymous access stays enabled even in the bad-password case.
                    account = (query.get("user"), query.get("pass"))
                    if account not in (([""], [""]), ([valid_identity[0]], [valid_identity[1]])):
                        status = b"403 Forbidden"
                    elif user_total_rate and account[0] == [valid_identity[0]]:
                        policy_header = f"userTotalRate: {user_total_rate}\r\n".encode("ascii")
                elif url.path == "/traffic" and reports is not None:
                    if normal_release is not None and not normal_release.is_set():
                        raise Failure("socks-normal-report-before-close")
                    reports.put_nowait(await socks_traffic_batch(traffic_mode, reader, method, url, raw_headers))
                else:
                    raise Failure("socks-unexpected-callback")
                writer.write(b"HTTP/1.1 " + status + b"\r\n" + policy_header + b"Content-Length: 0\r\nConnection: close\r\n\r\n")
                await writer.drain()
        except (Failure, EOFError, OSError, ValueError, http.client.HTTPException, asyncio.LimitOverrunError) as exc:
            if reports is None:
                calls.append({})
            else:
                reports.put_nowait(exc if isinstance(exc, Failure) else Failure("socks-invalid-callback"))
        finally:
            writer.close()

    def accept_callback(reader, writer):
        handlers.append(asyncio.create_task(collect(reader, writer)))

    api = await asyncio.start_server(accept_callback, LOOPBACK, 0)
    try:
        url = f"http://{LOOPBACK}:{api.sockets[0].getsockname()[1]}"
        args = ["--auth-url", url + "/auth", "--auth-nouser"]
        if traffic_mode:
            mode = "normal" if normal_release is not None else "fast"
            args.extend(["--traffic-url", url + "/traffic", "--traffic-mode", mode,
                         "--traffic-interval", str(TRAFFIC_INTERVAL_SECONDS)])
            if traffic_mode == "fast-global":
                args.append("--fast-global")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as origin:
            origin.bind((LOOPBACK, 0))
            origin.listen()
            origin.setblocking(False)
            async with launch(binary, work, env, args) as (proc, port):
                try:
                    async with asyncio.timeout(2 * IO_TIMEOUT if traffic_mode else IO_TIMEOUT):
                        client_port, receipt = await socks_auth_exchange(
                            port, origin, methods, identity, allowed, reports, user_total_rate, normal_release)
                        if normal_release is not None:
                            fields, _, transferred = receipt
                            try:
                                async with asyncio.timeout(IO_TIMEOUT):
                                    record = await reports.get()
                            except TimeoutError:
                                raise Failure("socks-normal-close-report-deadline") from None
                            receipt = fields, socks_traffic_delta(record, fields), transferred
                except TimeoutError:
                    raise Failure("socks-exchange-deadline") from None
                except EOFError:
                    raise Failure("socks-incomplete-protocol-or-payload") from None
                if proc.returncode is not None:
                    raise Failure("socks-cli-exited")
            # The CLI has exited. An extra or denied dial would still be in this listener's accept queue.
            if select.select([origin], [], [], 0)[0]:
                raise Failure("socks-unexpected-origin-connection")
    finally:
        api.close()
        await api.wait_closed()
        # Include any callback already accepted when the CLI exited.
        await asyncio.gather(*handlers)
    if len(calls) != 1:
        raise Failure("socks-auth-api-call-count")
    expected = {"user": identity[0], "pass": identity[1], "service": "socks", "sps": "0", "target": "",
                "client_addr": f"{LOOPBACK}:{client_port}", "local_addr": f"{LOOPBACK}:{port}"}
    if any(calls[0].get(key) != [value] for key, value in expected.items()):
        raise Failure("socks-auth-api-identity-or-endpoints")
    if reports is not None:
        fields, reported, transferred = receipt
        while not reports.empty():
            reported += socks_traffic_delta(reports.get_nowait(), fields)
            if normal_release is not None:
                raise Failure("socks-normal-duplicate-report")
        if reported != transferred:
            raise Failure("socks-traffic-final-byte-count")


async def socks_optional_auth(binary, work, env):
    valid = ("package+user", secrets.token_hex(16))
    cases = (
        ("credentials-only", b"\x02", valid, True, "fast", 8192),
        ("both-methods", b"\x00\x02", valid, True, "fast-global", 0),
        ("anonymous", b"\x00", ("", ""), True, "normal", 0),
        ("bad-password", b"\x00\x02", (valid[0], "wrong-" + valid[1]), False, None, 0),
    )
    passed = True
    for name, methods, identity, allowed, traffic_mode, user_total_rate in cases:
        stage = f"package.socks-auth.{name}"
        try:
            await socks_auth_case(binary, work, env, methods, identity, valid, allowed, traffic_mode, user_total_rate)
        except (Failure, EOFError, OSError) as exc:
            report_failure(stage, exc)
            passed = False
        else:
            criterion = "api-identity-and-origin-round-trip" if allowed else "api-refusal-closed-stream-and-no-origin"
            if traffic_mode == "normal":
                criterion = "api-identity-normal-get-once-on-close-and-exact-bytes"
            elif traffic_mode:
                criterion = f"api-identity-{traffic_mode}-live-delta-and-final-total"
            if user_total_rate:
                criterion += "-rate-limited-upload"
            print(f"stage={stage} result=PASS criterion={criterion}", flush=True)
    return passed


def mirror_requests(origin, ports, trust):
    http_port, https_port = ports
    alias = f"mirror.test:{http_port}"
    return run_mirror_cases(origin, (
        ("get", http_port, "/snail007/", {}),
        ("alias", http_port, "/snail007/item%2Fsub?q=a%2Bb&ref=x%26y", {
            "host": alias, "method": "POST", "body": secrets.token_bytes(81)}),
        ("alias-wrong-port", http_port, "/snail007/", {"host": f"mirror.test:{https_port}", "status": 400}),
        ("unknown-host", http_port, "/snail007/unknown", {"host": f"unknown.test:{http_port}", "status": 400}),
        ("bind-path", http_port, "/outside/item", {"status": 400}),
        ("forbidden", http_port, "/private/item", {"status": 403}),
        ("https", https_port, "/snail007/", {"trust": trust, "origin_path": "/secure/snail007/"}),
        ("non-root-bind", https_port, "/mount/item%2Fsub?q=a%2Bb&q=x%26y", {
            "trust": trust, "origin_path": "/secure/mount/item%2Fsub?q=a%2Bb&q=x%26y"}),
        ("last-host-wins", https_port, "/archive/from-first?rev=1", {
            "trust": trust, "origin_path": "/secure/archive/from-first?rev=1"}),
        ("other-vhost", https_port, "/snail007/other", {
            "trust": trust, "host": f"{LOOPBACK}:{http_port}", "status": 400}),
    ))


async def authority_requests(binary, work, env, origin):
    # The sample's -p override lets Host distinguish :80 from an omitted port on an unprivileged listener.
    bare, explicit = "LocalHost", f"{LOOPBACK}:80"
    wrong_cert = f"{LOOPBACK}:{origin.server_port}"
    bindings = (
        (bare, f"{origin.target_host}/bare/"),
        (explicit, f"{origin.target_host}/explicit/"),
        (wrong_cert, f"{LOOPBACK}/"),
    )
    # The shipped rhttp.toml lives in the installed directory. This one lives in the temporary CLI cwd.
    with (work / "rhttp.toml").open("x", encoding="ascii") as stream:
        for authority, target in bindings:
            stream.write(f'[[host]]\nbind = "http://{authority}/"\ntarget = "https://{target}"\n'
                         f'upstream = "{LOOPBACK}:{origin.server_port}"\ntimeout = {TOML_TIMEOUT_MS}\n\n')
    async with foreground(binary, work, env, *SAMPLE_ARGS) as proc:
        port = await listeners(proc)
        cases = (
            ("bare-authority", port, "/item", {"host": bare, "origin_path": "/bare/item"}),
            ("authority-case", port, "/item", {"host": bare.lower(), "origin_path": "/bare/item"}),
            ("authority-added-default-port", port, "/item", {"host": bare + ":80", "status": 400}),
            ("explicit-authority", port, "/item", {"host": explicit, "origin_path": "/explicit/item"}),
            ("authority-omitted-default-port", port, "/item", {"host": LOOPBACK, "status": 400}),
            ("wrong-certificate", port, "/wrong-cert/item", {"host": wrong_cert, "status": 502}),
        )
        return await asyncio.to_thread(run_mirror_cases, origin, cases)


def run_mirror_cases(origin, cases):
    success = True
    for name, port, path, options in cases:
        stage = "package.mirror." + name
        try:
            exchange(origin, port, path, **options)
        except (Failure, OSError, http.client.HTTPException) as exc:
            report_failure(stage, exc)
            success = False
        else:
            status = options.get("status", 200)
            criterion = f"{status}-exact-html-and-no-origin" if status in DENIED_BODIES else "client-and-origin"
            print(f"stage={stage} result=PASS criterion={criterion}", flush=True)
    return success


async def mirror_timeouts(binary, work, env, cert, key):
    cases = (
        ("tls", 502, "client-hello-then-502-before-http"),
        ("headers", 502, "tls-get-then-empty-502-without-content-type"),
        ("body", 200, "flushed-headers-then-delayed-complete-body"),
    )
    passed = True
    for phase, status, criterion in cases:
        stage = f"package.mirror.slow-{phase}"
        try:
            # A timeout may mark this upstream unhealthy. Each phase owns its proxy and origin.
            with https_origin((LOOPBACK, 0), cert, key, stall=phase) as origin:
                async with mirror_cli(binary, work, env, origin) as ports:
                    await asyncio.to_thread(exchange, origin, ports[0], f"/snail007/slow-{phase}", status=status)
            if origin.handler_failed.is_set():
                raise Failure("timed-origin-handler")
        except (Failure, OSError, http.client.HTTPException) as exc:
            report_failure(stage, exc)
            passed = False
        else:
            print(f"stage={stage} result=PASS criterion={criterion}", flush=True)
    return passed


def child_pids():
    return set(map(int, Path("/proc/thread-self/children").read_text().split()))


def stop_daemon(pid):
    fd = os.pidfd_open(pid)
    try:
        for sig, seconds in ((signal.SIGTERM, 7), (signal.SIGKILL, 3)):
            try:
                signal.pidfd_send_signal(fd, sig)
            except ProcessLookupError:
                pass
            if select.select([fd], [], [], seconds)[0]:
                _, status = os.waitpid(pid, 0)
                return sig == signal.SIGTERM and os.waitstatus_to_exitcode(status) == 0
        return False
    finally:
        os.close(fd)


def daemon_exchange(binary, work, env, ports, origin):
    # On the hosted Linux runner, adopt the detached child even if startup fails before the PID receipt.
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
        raise Failure("daemon-child-ownership")
    existing = child_pids()
    log = work / "github.log"
    notify = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
    if notify < 0:
        raise Failure("daemon-log-watch")
    try:
        if libc.inotify_add_watch(notify, os.fsencode(work), 0x102) < 0:  # IN_CREATE | IN_MODIFY
            raise Failure("daemon-log-watch")
        parent = subprocess.run([binary, "rhttp", "-c", "github.toml", "--daemon", "--log", log.name],
                                cwd=work, env=env, capture_output=True, timeout=10)
        receipt = re.search(rb"^daemon started, pid: ([1-9]\d*)$", parent.stdout, re.MULTILINE)
        if parent.returncode or not receipt or child_pids() - existing != {int(receipt[1])}:
            raise Failure("daemon-parent-exit-or-child-ownership")
        deadline = time.monotonic() + 10
        while True:
            if log.is_file():
                with log.open("rb") as stream:
                    if {int(p) for p in LISTENING["rhttp"].findall(stream.read(65536))} == set(ports):
                        break
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([notify], [], [], remaining)[0]:
                raise Failure("daemon-log-listeners")
            os.read(notify, 4096)
        exchange(origin, ports[0], "/snail007/")
    finally:
        os.close(notify)
        clean = True
        for pid in child_pids() - existing:
            clean = stop_daemon(pid) and clean
        if not clean and sys.exc_info()[0] is None:
            raise Failure("daemon-shutdown")
    with ExitStack() as guards:
        for port in ports:
            sock = guards.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((LOOPBACK, port))
            sock.listen()


async def mirror_routes(binary, work, env, origin, trust):
    forward_passed = await forward_https(binary, work, env, origin)
    try:
        async with mirror_cli(binary, work, env, origin) as ports:
            success = await asyncio.to_thread(mirror_requests, origin, ports, trust)
    except (Failure, OSError) as exc:
        report_failure("package.mirror.foreground", exc)
        success = False
    else:
        try:
            daemon_exchange(binary, work, env, ports, origin)
        except (Failure, OSError, subprocess.SubprocessError) as exc:
            report_failure("package.mirror.daemon", exc)
            success = False
        else:
            print("stage=package.mirror.daemon result=PASS criterion=parent-exit-log-data-and-port-release", flush=True)
    try:
        authority_passed = await authority_requests(binary, work, env, origin)
    except (Failure, OSError) as exc:
        report_failure("package.mirror.authority", exc)
        authority_passed = False
    return success and forward_passed and authority_passed


async def mirror(binary, work, env):
    origin_cert, origin_key, origin_ca = certificate(binary, work, env, work / "mirror-origin", "localhost")
    front_cert, _, front_ca = certificate(binary, work, env, work / "frontend", LOOPBACK)
    trust = ssl.create_default_context(cafile=str(front_ca))
    env = {**env, "SSL_CERT_FILE": str(origin_ca)}
    try:
        with https_origin((LOOPBACK, 0), origin_cert, origin_key) as origin:
            routes_passed = await mirror_routes(binary, work, env, origin, trust)
        if origin.handler_failed.is_set():
            raise Failure("origin-handler")
    except (Failure, OSError) as exc:
        report_failure("package.mirror.origin", exc)
        routes_passed = False
    timeouts_passed = await mirror_timeouts(binary, work, env, origin_cert, origin_key)
    return routes_passed and timeouts_passed


async def main(installed, work):
    env = {"PATH": os.defpath, "HOME": str(work), "TMPDIR": str(work), "LC_ALL": "C"}
    try:
        await exercise(installed, work, env)
    except (Failure, KeyError, ValueError, TypeError, OSError, subprocess.SubprocessError) as exc:
        report_failure("package.sample", exc)
        sample_passed = False
    else:
        print("stage=package.sample result=PASS criterion=installed-cli-shipped-config-https-origin", flush=True)
        sample_passed = True
    binary = installed / "proxy"
    dns_passed = await package_dns(binary, work, env)
    socks_passed = await socks_optional_auth(binary, work, env)
    mirror_passed = await mirror(binary, work, env)
    passed = sample_passed and dns_passed and socks_passed and mirror_passed
    verdict = "PASS" if passed else "FAIL"
    print(f"stage=package result={verdict} criterion=shipped-config-mirror-forward-https-socks-auth-and-dns", flush=True)
    return 0 if passed else 1


if __name__ == "__main__":
    try:
        with tempfile.TemporaryDirectory() as work:
            sys.exit(asyncio.run(main(Path(sys.argv[1]).resolve(strict=True), Path(work))))
    except Exception as err:
        # The workflow publishes fixed criteria even for unexpected fixture failures.
        report_failure("package", err)
        sys.exit(1)
