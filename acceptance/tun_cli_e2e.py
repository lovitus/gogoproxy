"""Linux source binding and TUN CLI acceptance in a hosted private netns."""

import base64
import contextlib
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import secrets
import selectors
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time
from urllib.parse import parse_qs, urlsplit


TARGET = "198.51.100.42"
LOCAL = "192.0.2.1"
PEER = "192.0.2.2"
TUN = "gp-test"


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def run(args):
    return subprocess.run(args, check=True, capture_output=True, timeout=8).stdout


@contextlib.contextmanager
def child(args):
    proc = subprocess.Popen(
        args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        bufsize=0, start_new_session=True,
    )
    try:
        yield proc
    finally:
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=3)
            raise ValueError("child-shutdown-timeout") from None
        finally:
            proc.stdin.close()
            proc.stdout.close()


def line(proc, timeout=8):
    with selectors.DefaultSelector() as sel:
        sel.register(proc.stdout, selectors.EVENT_READ)
        check(sel.select(timeout), "child-readiness-timeout")
    data = proc.stdout.readline(4096)
    check(data.endswith(b"\n"), "child-exited-before-readiness")
    return data


class TCPOrigin(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(6)
        with self.request.makefile("rb") as stream:
            request = stream.read(4096)  # The response depends on FIN arriving.
        if request:
            self.request.sendall(self.client_address[0].encode() + b"/" + request)


class TCPDigestOrigin(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(20)
        head = bytearray()
        while len(head) < 8:
            part = self.request.recv(8 - len(head))
            if not part:
                return
            head.extend(part)
        (expected,) = struct.unpack("!Q", bytes(head))
        hasher = hashlib.sha256()
        remaining = expected
        while remaining > 0:
            chunk = self.request.recv(min(65536, remaining))
            if not chunk:
                return
            hasher.update(chunk)
            remaining -= len(chunk)
        self.request.sendall(hasher.digest())


class UDPOrigin(socketserver.BaseRequestHandler):
    def handle(self):
        payload, sock = self.request
        sock.sendto(self.client_address[0].encode() + b"/" + payload, self.client_address)


def serve_peer():
    os.unshare(os.CLONE_NEWNET)
    print("namespace", flush=True)
    check(sys.stdin.buffer.readline() == b"start\n", "peer-start")
    with contextlib.ExitStack() as stack:
        origins = [
            stack.enter_context(impl((TARGET, 0), handler))
            for impl, handler in ((socketserver.TCPServer, TCPOrigin),
                                  (socketserver.UDPServer, UDPOrigin),
                                  (socketserver.UDPServer, UDPOrigin),
                                  (socketserver.TCPServer, TCPDigestOrigin))
        ]
        for origin in origins:
            threading.Thread(target=origin.serve_forever, daemon=True).start()
        print(json.dumps([origin.server_address[1] for origin in origins]), flush=True)
        sys.stdin.buffer.read()


def rules():
    return [json.loads(run(["ip", af, "-j", "rule", "show"])) for af in ("-4", "-6")]


def add_sentinel(priority, source):
    run(["ip", "rule", "add", "pref", str(priority), "from", source + "/32", "table", "main"])


def tcp_udp_roundtrip(ports, via_socks):
    # Connections opened by the SOCKS process originate in the peer namespace.
    def verify(reply, request):
        addr, sep, body = reply.partition(b"/")
        check(sep and body == request, "application-payload")
        expected = (PEER.encode(), TARGET.encode()) if via_socks else (LOCAL.encode(),)
        check(addr in expected, "origin-observed-wrong-egress")

    token = secrets.token_bytes(87)
    with socket.create_connection((TARGET, ports[0]), timeout=6) as conn:
        conn.sendall(token)
        conn.shutdown(socket.SHUT_WR)
        with conn.makefile("rb") as stream:
            verify(stream.read(4096), token)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(6)
        requests = {port: secrets.token_bytes(103) for port in ports[1:3]}
        for port, payload in requests.items():
            sock.sendto(payload, (TARGET, port))
        for _ in ports[1:3]:
            reply, (addr, port) = sock.recvfrom(4096)
            check(addr == TARGET and port in requests, "udp-reply-source")
            verify(reply, requests.pop(port))


def tun_perf_benchmark(ports, stack):
    total_bytes = 8 * 1024 * 1024
    block = secrets.token_bytes(1024 * 1024)
    view = memoryview(block)
    hasher = hashlib.sha256()
    with socket.create_connection((TARGET, ports[3]), timeout=20) as conn:
        conn.settimeout(20)
        with contextlib.suppress(OSError):
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        t0 = time.perf_counter()
        conn.sendall(struct.pack("!Q", total_bytes))
        sent = 0
        while sent < total_bytes:
            off = sent % len(block)
            step = min(65536, len(block) - off, total_bytes - sent)
            chunk = view[off : off + step]
            hasher.update(chunk)
            conn.sendall(chunk)
            sent += step
        digest = bytearray()
        while len(digest) < 32:
            part = conn.recv(32 - len(digest))
            check(bool(part), "tun-perf-tcp-truncated")
            digest.extend(part)
        elapsed = max(time.perf_counter() - t0, 1e-6)
    check(bytes(digest) == hasher.digest(), "tun-perf-sha-mismatch")
    mbps = (total_bytes / (1024.0 * 1024.0)) / elapsed
    print(f"stage=tun.{stack}-tcp-throughput.L result=INFO criterion=l-{mbps:.2f}mbps-8mib-{elapsed:.2f}s", flush=True)

    pad = secrets.token_bytes(252)
    latencies = []
    prefix = LOCAL.encode() + b"/"
    udp_count = 100
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(10)
        t0 = time.perf_counter()
        for seq in range(udp_count):
            payload = struct.pack("!I", seq) + pad
            t_pkt = time.perf_counter()
            sock.sendto(payload, (TARGET, ports[1]))
            reply, (addr, port) = sock.recvfrom(4096)
            check(addr == TARGET and port == ports[1], "tun-perf-udp-source")
            check(reply == prefix + payload, "tun-perf-udp-payload")
            latencies.append(time.perf_counter() - t_pkt)
        udp_elapsed = max(time.perf_counter() - t0, 1e-6)
    ordered = sorted(latencies)
    idx = min(len(ordered) - 1, max(0, int(0.95 * len(ordered) + 0.999999) - 1))
    p95_ms = ordered[idx] * 1000.0
    pps = udp_count / udp_elapsed
    print(f"stage=tun.{stack}-udp-rps.L result=INFO criterion=l-{pps:.1f}pps-p95-{p95_ms:.2f}ms-100pkts", flush=True)


def exercise_bind_aliases(candidate, tcp_port, ns):
    first, second = "203.0.113.11", "203.0.113.12"
    user, password = b"fixture", secrets.token_hex(12).encode()
    credentials = user + b":" + password
    target = f"{TARGET}:{tcp_port}".encode()

    def check_origin(port, protocol, expected):
        with socket.create_connection((LOCAL, port), timeout=5) as conn, conn.makefile("rb") as stream:
            if protocol == "http":
                conn.sendall(b"CONNECT " + target + b" HTTP/1.1\r\nHost: " + target
                             + b"\r\nProxy-Authorization: Basic " + base64.b64encode(credentials) + b"\r\n\r\n")
                status = stream.readline(4096).split()
                check(len(status) > 1 and status[1] == (b"200" if expected else b"502"), "bind-http-status")
                http.client.parse_headers(stream)
                if not expected:
                    return
            else:
                conn.sendall(b"\x05\x01\x02")
                check(stream.read(2) == b"\x05\x02", "bind-socks-method")
                conn.sendall(b"\x01" + bytes([len(user)]) + user + bytes([len(password)]) + password)
                check(stream.read(2) == b"\x01\x00", "bind-socks-auth")
                conn.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(TARGET) + tcp_port.to_bytes(2, "big"))
                check(stream.read(4) == b"\x05\x00\x00\x01" and len(stream.read(6)) == 6, "bind-socks-connect")
            payload = secrets.token_bytes(96)
            conn.sendall(payload)
            conn.shutdown(socket.SHUT_WR)
            check(stream.read(4096) == expected.encode() + b"/" + payload, "bind-origin-source-or-payload")

    run(ns + ["ip", "route", "add", "203.0.113.0/24", "via", LOCAL, "dev", "gp-in"])
    run(["ip", "addr", "add", first + "/32", "dev", "gp-out", "label", "gp-out:1"])
    with child([candidate, "sps", "-p", f"{LOCAL}:7777,{LOCAL}:7778", "-a", credentials.decode(),
                "--bind-listen", "--bind-ip", "gp-out:1:7777", "--bind-ip", "gp-out:*:7778",
                "--bind-refresh", "1ms"]) as proxy:
        for _ in range(2):
            check(b"sps listening" in line(proxy), "bind-sps-listener")
        check_origin(7777, "http", first)
        check_origin(7778, "socks", first)
        run(["ip", "addr", "add", second + "/32", "dev", "gp-out", "label", "gp-out:2"])
        run(["ip", "addr", "del", first + "/32", "dev", "gp-out"])
        time.sleep(0.02)  # Let the configured 1 ms address snapshot expire.
        check_origin(7777, "http", None)
        check_origin(7778, "http", second)
        run(["ip", "addr", "del", second + "/32", "dev", "gp-out"])
        time.sleep(0.02)
        check_origin(7778, "http", None)
    run(ns + ["ip", "route", "del", "203.0.113.0/24"])
    print("stage=bind.alias result=PASS criterion=origin-source-refresh-and-empty-pool", flush=True)


def exercise_bind_families(candidate):
    v4, v6 = "127.0.0.91", "2001:db8::91"
    pool = f"[{v6}],{v4}:*"
    try:
        run(["ip", "-6", "addr", "add", v6 + "/128", "dev", "lo", "nodad"])
    except (OSError, subprocess.SubprocessError):
        print("stage=bind.family result=BLOCKED criterion=ipv6-loopback-alias-unavailable", flush=True)
        sys.exit(1)

    def authority(host, port):
        return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"

    def entry(proc, host):
        marker = b"listening on " + authority(host, "").encode()
        log = line(proc)
        check(marker in log, "bind-proxy-listener")
        return host, int(log.split(marker, 1)[1].strip())

    def exchange(origin, client, expected_source):
        request, reply = secrets.token_bytes(93), secrets.token_bytes(79)
        client.settimeout(4)
        client.sendall(request)
        if origin.type == socket.SOCK_STREAM:
            client.shutdown(socket.SHUT_WR)
            try:
                peer, address = origin.accept()
            except TimeoutError:
                raise ValueError("bind-origin-missed-tcp-connection") from None
            with peer, peer.makefile("rb") as stream:
                peer.settimeout(4)
                check(address[0] == expected_source, "bind-wrong-tcp-source")
                check(stream.read(len(request) + 1) == request, "bind-origin-tcp-request")
                peer.sendall(reply)
            with client.makefile("rb") as stream:
                check(stream.read(len(reply) + 1) == reply, "bind-client-tcp-reply")
        else:
            try:
                payload, address = origin.recvfrom(1024)
            except TimeoutError:
                raise ValueError("bind-origin-missed-udp-datagram") from None
            check(address[0] == expected_source, "bind-wrong-udp-source")
            check(payload == request, "bind-origin-udp-request")
            origin.sendto(reply, address)
            check(client.recv(1024) == reply, "bind-client-udp-reply")

    for kind, command in ((socket.SOCK_STREAM, "tcp"), (socket.SOCK_DGRAM, "udp")):
        for ingress, target, source in (("127.0.0.1", "::1", v6), ("::1", "127.0.0.1", v4)):
            incoming = socket.AF_INET6 if ":" in ingress else socket.AF_INET
            outgoing = socket.AF_INET6 if ":" in target else socket.AF_INET
            with socket.socket(outgoing, kind) as origin:
                origin.bind((target, 0))
                origin.settimeout(4)
                if kind == socket.SOCK_STREAM:
                    origin.listen()
                destination = target, origin.getsockname()[1]
                try:
                    with socket.socket(outgoing, kind) as control:
                        control.settimeout(4)
                        control.bind((source, 0))
                        control.connect(destination)
                        exchange(origin, control, source)
                except (OSError, ValueError):
                    print("stage=bind.family result=BLOCKED criterion=direct-source-positive-control", flush=True)
                    sys.exit(1)
                with child([candidate, command, "-p", authority(ingress, 0), "-P", authority(*destination),
                            "-T", command, "--bind-listen", "--bind-ip", pool]) as proxy:
                    with socket.socket(incoming, kind) as client:
                        client.settimeout(4)
                        client.connect(entry(proxy, ingress))
                        exchange(origin, client, source)
    print("stage=bind.family result=PASS criterion=both-ip-families-origin-source-and-reply", flush=True)

    # The real first hop is IPv6. The requested destination is IPv4.
    # The jumper accepts only the configured IPv6 source, not the default ::1.
    with socket.socket() as origin, child([candidate, "http", "-p", "[::1]:0",
                                          "--ip-allow", "str://" + v6, "--intelligent", "direct"]) as jumper:
        origin.bind(("127.0.0.1", 0))
        origin.listen()
        origin.settimeout(4)
        destination = authority(*origin.getsockname())
        hop = entry(jumper, "::1")
        header = f"CONNECT {destination} HTTP/1.1\r\nHost: {destination}\r\n\r\n".encode()
        with socket.create_connection(hop, timeout=4, source_address=(v6, 0)) as control:
            control.sendall(header)
            with control.makefile("rb") as response:
                status = response.readline(4096).split()
                check(len(status) > 1 and status[1] == b"200", "bind-jumper-positive-control")
                http.client.parse_headers(response)
            exchange(origin, control, "127.0.0.1")
        with child([candidate, "tcp", "-p", "127.0.0.1:0", "-T", "tcp", "-P", destination,
                    "--jumper", "http://" + authority(*hop), "--bind-ip", pool]) as proxy:
            with socket.create_connection(entry(proxy, "127.0.0.1"), timeout=4) as client:
                exchange(origin, client, "127.0.0.1")
    print("stage=bind.jumper result=PASS criterion=ipv6-first-hop-ipv4-target-and-reply", flush=True)


def exercise_socks_udp_ingress(candidate, service, shared):
    entries = {"127.0.0.2": "first", "127.0.0.3": "second"}
    password = secrets.token_hex(12)
    reports = []

    class Report(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            url = urlsplit(self.path)
            if url.path == "/traffic":
                reports.append(parse_qs(url.query))
            self.send_response(204)
            self.end_headers()

        def log_message(self, *_):
            pass

    def endpoint(addr):
        return f"{addr[0]}:{addr[1]}"

    with contextlib.ExitStack() as stack:
        api = stack.enter_context(http.server.HTTPServer(("127.0.0.1", 0), Report))
        api.timeout = 4
        args = [candidate, service, "-p", ",".join(ip + ":0" for ip in entries), "--udp", "--bind-listen",
                "--traffic-url", f"http://127.0.0.1:{api.server_port}/traffic"]
        if shared:
            args.extend(["--udp-port", "0"])
        for user in entries.values():
            args.extend(["-a", user + ":" + password])
        proc = stack.enter_context(child(args))
        origin, client = [stack.enter_context(socket.socket(type=socket.SOCK_DGRAM)) for _ in range(2)]
        for sock in (origin, client):
            sock.bind(("127.0.0.1", 0))
            sock.settimeout(4)
        target = origin.getsockname()
        header = b"\0\0\0\x01" + socket.inet_aton(target[0]) + target[1].to_bytes(2, "big")
        announced, replies, peers = {}, {}, {}
        for _ in entries:
            log = line(proc)
            check(b" listening on " in log, "socks-udp-listen")
            host, port = log.rsplit(b" listening on ", 1)[1].strip().decode().split(":")
            check(host in entries and host not in announced, "socks-udp-control-address")
            control = stack.enter_context(socket.create_connection((host, int(port)), timeout=4))
            reader = stack.enter_context(control.makefile("rb"))
            control.sendall(b"\x05\x01\x02")
            check(reader.read(2) == b"\x05\x02", "socks-udp-auth-method")
            user = entries[host].encode()
            control.sendall(b"\x01" + bytes([len(user)]) + user + bytes([len(password)]) + password.encode())
            check(reader.read(2) == b"\x01\0", "socks-udp-auth-user")
            control.sendall(b"\x05\x03\0\x01" + socket.inet_aton(client.getsockname()[0])
                            + client.getsockname()[1].to_bytes(2, "big"))
            reply = reader.read(10)
            check(len(reply) == 10 and reply[:8] == b"\x05\0\0\x01" + socket.inet_aton(host),
                  "socks-udp-advertised-address")
            announced[host] = (host, int.from_bytes(reply[8:], "big"))
        if shared:
            check(len({port for _, port in announced.values()}) == 1, "socks-udp-shared-port")
        requests = {ip: secrets.token_bytes(41 + i) for i, ip in enumerate(entries)}
        for ip, entry in announced.items():
            client.sendto(header + requests[ip], entry)
        # Both associations have the same client tuple and target. Hold both replies at the origin.
        for _ in entries:
            try:
                body, peer = origin.recvfrom(512)
            except TimeoutError:
                raise ValueError("socks-udp-association-missed-origin") from None
            ip = peer[0]
            check(ip not in peers and requests.get(ip) == body, "socks-udp-origin-source-or-payload")
            peers[ip] = peer
        for ip in reversed(peers):
            replies[ip] = secrets.token_bytes(67)
            origin.sendto(replies[ip], peers[ip])
        pending = set(entries)
        for _ in entries:
            body, source = client.recvfrom(512)
            ip = source[0]
            check(ip in pending and source == announced[ip] and body == header + replies[ip], "socks-udp-reply")
            pending.remove(ip)
        for _ in entries:
            api.handle_request()
        check(len(reports) == len(entries), "socks-udp-report-count")
        pending = set(entries)
        for report in reports:
            ip = report.get("server_addr", [""])[0].partition(":")[0]
            check(ip in pending, "socks-udp-report-ingress")
            expected = {"id": service, "username": entries[ip], "client_addr": endpoint(client.getsockname()),
                        "server_addr": endpoint(announced[ip]), "out_local_addr": endpoint(peers[ip]),
                        "target_addr": endpoint(target), "out_remote_addr": endpoint(target),
                        "bytes": str(len(requests[ip]) + len(replies[ip]))}
            check(all(report.get(key) == [value] for key, value in expected.items()), "socks-udp-report-fields")
            pending.remove(ip)
    mode = "shared" if shared else "dedicated"
    print(f"stage=bind.{service}.udp.{mode} result=PASS criterion=two-ingresses-one-client-and-traffic", flush=True)


def exercise(candidate, ports, stack, via_socks, socks5_addr=None):
    args = [candidate, "tun", "--stack", stack, "--name", TUN, "--auto-route"]
    if via_socks:
        args.extend(["--socks5", socks5_addr or (PEER + ":1080")])
    baseline = rules()
    with child(args) as proc:
        # An older CLI may lack the readiness message. In that case evaluate
        # the actual kernel route, so the regression fails on routing behavior.
        with contextlib.suppress(ValueError):
            line(proc)
        path = json.loads(run(["ip", "-j", "route", "get", TARGET]))
        check(path[0]["dev"] == TUN, "kernel-route-misses-tun")
        # Netlink follows this process's network namespace even when /sys
        # was mounted by its parent before unshare().
        def rx_packets():
            link, = json.loads(run(["ip", "-j", "-s", "link", "show", "dev", TUN]))
            stats = link.get("stats64") or link.get("stats")
            check(stats is not None and isinstance(stats.get("rx", {}).get("packets"), int),
                  "tun-receive-counter-unavailable")
            return stats["rx"]["packets"]

        before = rx_packets()
        tcp_udp_roundtrip(ports, via_socks)
        check(rx_packets() > before, "tun-return-path")
        if stack in ("mixed", "gvisor") and not via_socks:
            tun_perf_benchmark(ports, stack)
        add_sentinel(9001, "203.0.113.99")
        proc.send_signal(signal.SIGTERM)
        check(proc.wait(timeout=5) == 0, "tun-graceful-exit")
    check(TUN not in dict(socket.if_nameindex()).values(), "tun-device-retained")
    # Removing this exact rule also proves the candidate preserved a rule
    # installed at a neighboring priority while it was running.
    run(["ip", "rule", "del", "pref", "9001", "from", "203.0.113.99/32", "table", "main"])
    check(rules() == baseline, "policy-rules-changed-after-stop")
    restored = json.loads(run(["ip", "-j", "route", "get", TARGET]))
    check(restored[0]["dev"] == "gp-out", "underlay-not-restored")


def suite(candidate, host_namespace, family):
    check(os.readlink("/proc/self/ns/net") != host_namespace, "separate-namespace-required")
    check([name for _, name in socket.if_nameindex()] == ["lo"], "fresh-namespace-required")
    run(["ip", "link", "set", "lo", "up"])
    with child([sys.executable, "-I", "-B", __file__, "peer"]) as peer:
        check(line(peer) == b"namespace\n", "peer-namespace")
        ns = ["nsenter", "--target", str(peer.pid), "--net", "--"]
        run(["ip", "link", "add", "gp-out", "type", "veth", "peer", "name", "gp-in", "netns", str(peer.pid)])
        run(["ip", "addr", "add", LOCAL + "/30", "dev", "gp-out"])
        run(["ip", "link", "set", "gp-out", "up"])
        run(ns + ["ip", "link", "set", "lo", "up"])
        run(ns + ["ip", "addr", "add", TARGET + "/32", "dev", "lo"])
        run(ns + ["ip", "addr", "add", PEER + "/30", "dev", "gp-in"])
        run(ns + ["ip", "link", "set", "gp-in", "up"])
        run(["ip", "route", "add", "default", "via", PEER, "dev", "gp-out"])
        add_sentinel(1, "203.0.113.97")
        add_sentinel(9000, "203.0.113.98")
        peer.stdin.write(b"start\n")
        ports = json.loads(line(peer))
        if family in ("bind", "all"):
            exercise_bind_aliases(candidate, ports[0], ns)
            exercise_bind_families(candidate)
            for service in ("socks", "sps"):
                for shared in (True, False):
                    exercise_socks_udp_ingress(candidate, service, shared)
        if family == "bind":
            return
        if not Path("/dev/net/tun").is_char_device():
            print("stage=tun result=BLOCKED criterion=tun-device-unavailable", flush=True)
            sys.exit(1)
        baseline = rules()
        # A /32 leaves no peer address for the system stack. Creation has
        # already acquired its device when stack initialization fails.
        rejected = subprocess.run(
            [candidate, "tun", "--name", TUN, "--stack", "system", "--inet4", "198.18.0.1/32", "--auto-route"],
            capture_output=True, timeout=8,
        )
        check(rejected.returncode != 0 and TUN not in dict(socket.if_nameindex()).values(), "startup-rollback")
        check(rules() == baseline, "startup-rollback-damaged-rules")
        with child(ns + [candidate, "socks", "-t", "tcp", "-p", PEER + ":1080", "--udp"]) as socks:
            check(b"listening" in line(socks).lower(), "socks-listener")
            for stack in ("system", "mixed", "gvisor"):
                for via_socks in (False, True):
                    exercise(candidate, ports, stack, via_socks)
                    mode = "socks" if via_socks else "direct"
                    print(f"stage=tun.{stack}.{mode} result=PASS criterion=tcp-udp-egress-and-rollback", flush=True)
        auth_user = "tunuser"
        auth_pass = secrets.token_hex(12)
        with child(ns + [candidate, "socks", "-t", "tcp", "-p", PEER + ":1081",
                         "-a", f"{auth_user}:{auth_pass}", "--udp"]) as auth_socks:
            check(b"listening" in line(auth_socks).lower(), "socks-auth-listener")
            # Confirm the upstream genuinely rejects anonymous SOCKS5 connections.
            with socket.create_connection((PEER, 1081), timeout=4) as probe, probe.makefile("rb") as stream:
                probe.sendall(b"\x05\x01\x00")
                check(stream.read(2) == b"\x05\xff", "socks-auth-anonymous-rejected")
            exercise(candidate, ports, "system", True, socks5_addr=f"{auth_user}:{auth_pass}@{PEER}:1081")
            print("stage=tun.system.socks-auth result=PASS criterion=authenticated-socks-tcp-udp-egress-and-rollback", flush=True)
            exercise(candidate, ports, "gvisor", True, socks5_addr=f"socks5://{auth_user}:{auth_pass}@{PEER}:1081")
            print("stage=tun.gvisor.socks-auth-url result=PASS criterion=authenticated-socks-url-tcp-udp-egress-and-rollback", flush=True)


if __name__ == "__main__":
    if sys.argv[1] == "peer":
        serve_peer()
    else:
        try:
            family = sys.argv[3] if len(sys.argv) > 3 else "all"
            check(family in ("bind", "tun", "all"), "unknown-namespace-suite")
            suite(str(Path(sys.argv[1]).resolve(strict=True)), sys.argv[2], family)
        except ValueError as exc:
            reason = str(exc)
            if not reason.isascii() or not reason.replace("-", "").isalpha():
                reason = "unexpected-fixture-data"
            print(f"stage=tun result=FAIL criterion={reason}", flush=True)
            sys.exit(1)
        except (OSError, subprocess.SubprocessError, http.client.HTTPException, KeyError, IndexError):
            print("stage=tun result=FAIL criterion=namespace-or-socket-exchange", flush=True)
            sys.exit(1)
        print("stage=run result=PASS criterion=selected-matrix", flush=True)
