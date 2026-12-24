#!/usr/bin/env python3
"""Head-to-head CLI performance benchmark suite: official v15.2 (U) vs candidate (L).

Run with Python 3.12+ stdlib only as a non-root user on isolated loopback (lo):
  python3 -I -B acceptance/perf_cli_e2e.py --upstream <U_bin> --candidate <L_bin>

Emits sanitized stage=<name> result=<PASS|FAIL|INFO|BASELINE_FAIL> criterion=<details>
lines matching tunnel_cli_e2e.py conventions, ending with:
  stage=run result=PASS|FAIL criterion=perf-matrix
"""

import argparse
import asyncio
import base64
import contextlib
import ctypes
import hashlib
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import struct
import sys
import tempfile
import time
from typing import NamedTuple
from urllib.parse import parse_qs, urlsplit


LOOPBACK = "127.0.0.1"
UPSTREAM_SHA256 = "56fbaeb7b87c5c1edfd34def168a58c0235e7fb84aba00feee6120b6ec67707e"
MAX_FD_DELTA = 48
RATIO_MIN = 0.75
P2P_FLOOR_MBPS = 5.0
STREAM_FLOOR_MBPS = 10.0
ENC_FLOOR_MBPS = 5.0
KCP_FLOOR_MBPS = 2.0
RPS_FLOOR = 50.0
SOCK_CHUNK = 65536
SCENARIO_TIMEOUT = 120
TRIAL_TIMEOUT = 45
OVERALL_TIMEOUT = 680

# Pre-generated uncompressible 1 MiB random payload block so Python RNG is never a bottleneck.
RANDOM_BLOCK = secrets.token_bytes(1024 * 1024)
RANDOM_VIEW = memoryview(RANDOM_BLOCK)
UDP_PAD = secrets.token_bytes(248)
HTTP_PAD = secrets.token_hex(240).encode("ascii")


class CheckFailed(Exception):
    """Fixed, public criterion failure."""


def sanitize_criterion(text):
    cleaned = re.sub(r"[^a-z0-9.-]+", "-", str(text).lower()).strip(".-")
    return cleaned or "ok"


def report(stage, verdict, criterion):
    crit = sanitize_criterion(criterion)
    prefix = f"stage={stage} result={verdict} criterion="
    if len(prefix) + len(crit) > 180:
        crit = crit[: 180 - len(prefix)].rstrip(".-") or "ok"
    print(prefix + crit, flush=True)


class Arguments(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "stage=setup result=FAIL criterion=arguments\n")


def preflight(args):
    if sys.platform != "linux" or sys.version_info < (3, 11):
        raise CheckFailed("linux-python311-required")
    if os.geteuid() == 0:
        raise CheckFailed("nonroot-required")
    if {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise CheckFailed("loopback-only-network-required")
    status = Path("/proc/self/status").read_text().splitlines()
    if not any(line.split() == ["CapEff:", "0000000000000000"] for line in status):
        raise CheckFailed("unprivileged-process-required")
    if ctypes.CDLL(None).prctl(38, 1, 0, 0, 0) != 0:
        raise CheckFailed("no-new-privileges")

    binaries = {}
    for label, value in (("U", args.upstream), ("L", args.candidate)):
        if not value:
            raise CheckFailed("executable-required")
        path = Path(value).resolve(strict=True)
        if not path.is_file() or not os.access(path, os.X_OK):
            raise CheckFailed("executable-input")
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        if label == "U" and digest != UPSTREAM_SHA256:
            raise CheckFailed("upstream-v15.2-digest")
        if label == "L" and digest == UPSTREAM_SHA256:
            raise CheckFailed("distinct-candidate-required")
        binaries[label] = path
    return binaries


class Flow(NamedTuple):
    on_loopback: bool
    local_port: int
    remote_port: int
    state: str


def owned_sockets(pid, proto):
    proc = Path("/proc") / str(pid)
    sockets = set()
    for fd in (proc / "fd").iterdir():
        with contextlib.suppress(FileNotFoundError):
            link = os.readlink(fd)
            if link.startswith("socket:["):
                sockets.add(link[8:-1])
    local_addresses = {"0100007F", "0000000000000000FFFF00000100007F"}
    flows = []
    for table in (proto, proto + "6"):
        try:
            rows = (proc / "net" / table).read_text().splitlines()[1:]
        except FileNotFoundError:
            continue
        for row in rows:
            fields = row.split()
            if fields[9] not in sockets:
                continue
            host, port = fields[1].split(":")
            peer_port = fields[2].split(":")[1]
            flows.append(Flow(host in local_addresses, int(port, 16), int(peer_port, 16), fields[3]))
    return flows


def count_open_fds(pid):
    fd_dir = Path("/proc") / str(pid) / "fd"
    if not fd_dir.is_dir():
        return None
    try:
        return sum(1 for _ in fd_dir.iterdir())
    except OSError:
        return None


def sum_role_fds(roles):
    total = 0
    found = False
    for proc in roles.values():
        if proc.returncode is not None:
            continue
        n = count_open_fds(proc.pid)
        if n is not None:
            total += n
            found = True
    return total if found else None


@contextlib.contextmanager
def paused_bridge(bridge):
    os.kill(bridge.pid, signal.SIGSTOP)
    try:
        status = os.waitid(os.P_PID, bridge.pid, os.WSTOPPED | os.WEXITED | os.WNOWAIT)
        if status.si_code != os.CLD_STOPPED:
            raise CheckFailed("bridge-stop-not-wstopped")
        yield
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.kill(bridge.pid, signal.SIGCONT)


async def wait_for_sockets(roles, checks, max_wait=6.0, settle=0.15):
    deadline = asyncio.get_running_loop().time() + max_wait
    while True:
        for role, proc in roles.items():
            if proc.returncode is not None:
                raise CheckFailed(f"{role}-exited-before-ready")
        try:
            if all(
                any(predicate(flow) for flow in owned_sockets(roles[role].pid, proto))
                for role, proto, predicate in checks
            ):
                if settle > 0:
                    await asyncio.sleep(settle)
                return
        except OSError:
            pass
        now = asyncio.get_running_loop().time()
        if now >= deadline:
            raise CheckFailed("socket-readiness-timeout")
        await asyncio.sleep(min(0.05, deadline - now))


async def spawn(roles, role, binary, arguments, work, capture=False):
    env = {"HOME": work, "TMPDIR": work, "PATH": os.defpath, "LC_ALL": "C"}
    child = asyncio.create_task(asyncio.create_subprocess_exec(
        str(binary), *arguments, cwd=work, env=env,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE if capture else asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.STDOUT if capture else asyncio.subprocess.DEVNULL,
        start_new_session=True, close_fds=True,
    ))
    try:
        roles[role] = await asyncio.shield(child)
    except asyncio.CancelledError:
        roles[role] = await child
        raise


async def stop_roles(roles):
    if not roles:
        return

    def signal_groups(sig):
        for proc in roles.values():
            with contextlib.suppress(ProcessLookupError):
                os.killpg(proc.pid, sig)

    waits = [asyncio.create_task(proc.wait()) for proc in roles.values()]
    try:
        signal_groups(signal.SIGTERM)
        await asyncio.wait(waits, timeout=2)
    finally:
        signal_groups(signal.SIGKILL)
        _, pending = await asyncio.wait(waits, timeout=2)
        if pending:
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            raise CheckFailed("child-cleanup-deadline")


async def finish(roles):
    cleanup = asyncio.create_task(stop_roles(roles))
    try:
        await asyncio.shield(cleanup)
    except asyncio.CancelledError:
        await cleanup
        raise
    except OSError:
        raise CheckFailed("child-cleanup-failed") from None


async def run_cli(binary, arguments, work, *, label="U", capture=True, check=True):
    roles = {}
    out = bytearray()
    side = "candidate" if label == "L" else "upstream"
    try:
        async with asyncio.timeout(10):
            await spawn(roles, side, binary, arguments, work, capture=capture)
            proc = roles[side]
            if capture:
                while chunk := await proc.stdout.read(8192):
                    if len(out) + len(chunk) > 65536:
                        raise CheckFailed(f"{side}-cli-output-limit")
                    out.extend(chunk)
            code = await proc.wait()
            if check and code != 0:
                raise CheckFailed(f"{side}-cli-exit")
    except TimeoutError:
        raise CheckFailed(f"{side}-cli-deadline") from None
    finally:
        await finish(roles)
    return code, bytes(out)


def help_flags(output):
    return set(re.findall(
        rb"(?m)^[ \t]*(?:-[A-Za-z0-9?],?[ \t]+)?--(?:\[no-\])?([a-z][a-z0-9-]*)\b",
        output,
    ))


def reserve_port(sock_type=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, sock_type) as s:
        s.bind((LOOPBACK, 0))
        return s.getsockname()[1]


def reserve_dual_port():
    for _ in range(64):
        tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            tcp.bind((LOOPBACK, 0))
            port = tcp.getsockname()[1]
            udp.bind((LOOPBACK, port))
            return port
        except OSError:
            continue
        finally:
            tcp.close()
            udp.close()
    raise CheckFailed("dual-port-unavailable")


def percentile_ms(samples, pct=95.0):
    if not samples:
        return 0.0
    ordered = sorted(samples)
    idx = min(len(ordered) - 1, max(0, int((pct / 100.0) * len(ordered) + 0.999999) - 1))
    return ordered[idx] * 1000.0


async def sock_read_exact(loop, sock, size):
    buf = bytearray()
    while len(buf) < size:
        chunk = await loop.sock_recv(sock, size - len(buf))
        if not chunk:
            raise CheckFailed("truncated-stream")
        buf.extend(chunk)
    return bytes(buf)


class TCPDigestOrigin:
    """High-throughput asyncio TCP sink that hashes every byte and returns SHA-256."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((LOOPBACK, 0))
        self.sock.listen(128)
        self.sock.setblocking(False)
        self.port = self.sock.getsockname()[1]
        self._tasks = set()
        self._accept_task = None

    async def start(self):
        self._accept_task = asyncio.create_task(self._accept_loop())

    async def _accept_loop(self):
        loop = asyncio.get_running_loop()
        while True:
            try:
                conn, _ = await loop.sock_accept(self.sock)
            except asyncio.CancelledError:
                return
            except OSError:
                return
            conn.setblocking(False)
            with contextlib.suppress(OSError):
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            task = asyncio.create_task(self._handle(conn))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)

    async def _handle(self, conn):
        loop = asyncio.get_running_loop()
        try:
            with conn:
                header = await sock_read_exact(loop, conn, 16)
                expected_bytes, nonce = struct.unpack("!Q8s", header)
                # Ack header immediately so P2P barrier callers know the direct stream is live.
                await loop.sock_sendall(conn, nonce)
                hasher = hashlib.sha256()
                hasher.update(nonce)
                remaining = expected_bytes
                while remaining > 0:
                    data = await loop.sock_recv(conn, min(SOCK_CHUNK, remaining))
                    if not data:
                        return
                    hasher.update(data)
                    remaining -= len(data)
                await loop.sock_sendall(conn, hasher.digest())
        except (asyncio.CancelledError, CheckFailed, OSError):
            pass

    async def close(self):
        if self._accept_task is not None:
            self._accept_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._accept_task
        self.sock.close()
        for task in list(self._tasks):
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)


class HTTPEchoOrigin:
    """Fast raw-socket HTTP/1.1 origin verifying path nonces without per-req overhead."""

    def __init__(self):
        self.server = None
        self.port = 0

    async def start(self):
        self.server = await asyncio.start_server(self._handle, LOOPBACK, 0, backlog=256)
        self.port = self.server.sockets[0].getsockname()[1]

    async def _handle(self, reader, writer):
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            lines = head.split(b"\r\n")
            first_line = lines[0]
            parts = first_line.split()
            path = parts[1] if len(parts) >= 2 else b"/"
            if path.startswith(b"http://"):
                slash = path.find(b"/", 7)
                path = path[slash:] if slash >= 0 else b"/"
            nonce = None
            for hdr in lines[1:]:
                if hdr.lower().startswith(b"x-bench-nonce:"):
                    nonce = hdr.split(b":", 1)[1].strip()
                    break
            if nonce is not None:
                body = b"ok:" + path + b":" + nonce + b":" + HTTP_PAD
            else:
                body = b"ok:" + path + b":" + HTTP_PAD
            resp = (
                b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
                b"Content-Length: " + str(len(body)).encode("ascii")
                + b"\r\nConnection: close\r\n\r\n" + body
            )
            writer.write(resp)
            await writer.drain()
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, OSError):
            pass
        finally:
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()

    async def close(self):
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()


class UDPEchoProtocol(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.transport.sendto(data, addr)


class UDPEchoOrigin:
    def __init__(self):
        self.transport = None
        self.port = 0

    async def start(self):
        loop = asyncio.get_running_loop()
        self.transport, _ = await loop.create_datagram_endpoint(
            UDPEchoProtocol, local_addr=(LOOPBACK, 0),
        )
        self.port = self.transport.get_extra_info("sockname")[1]

    async def close(self):
        if self.transport is not None:
            self.transport.close()


async def open_proxy_stream(loop, mode, proxy_port, target_port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setblocking(False)
    try:
        with contextlib.suppress(OSError):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        await loop.sock_connect(sock, (LOOPBACK, proxy_port))
        if mode == "http":
            req = (
                f"CONNECT {LOOPBACK}:{target_port} HTTP/1.1\r\n"
                f"Host: {LOOPBACK}:{target_port}\r\n\r\n"
            ).encode("ascii")
            await loop.sock_sendall(sock, req)
            buf = bytearray()
            while b"\r\n\r\n" not in buf:
                chunk = await loop.sock_recv(sock, 4096)
                if not chunk:
                    raise CheckFailed("http-connect-eof")
                buf.extend(chunk)
                if len(buf) > 16384:
                    raise CheckFailed("http-connect-header-limit")
            if not re.match(rb"HTTP/1\.[01] 200\b", bytes(buf)):
                raise CheckFailed("http-connect-status")
        elif mode == "socks5":
            await loop.sock_sendall(sock, b"\x05\x01\x00")
            if await sock_read_exact(loop, sock, 2) != b"\x05\x00":
                raise CheckFailed("socks5-greeting")
            await loop.sock_sendall(
                sock,
                b"\x05\x01\x00\x01" + socket.inet_aton(LOOPBACK) + struct.pack("!H", target_port),
            )
            head = await sock_read_exact(loop, sock, 4)
            if head[:2] != b"\x05\x00":
                raise CheckFailed("socks5-connect-status")
            atyp = head[3]
            if atyp == 1:
                await sock_read_exact(loop, sock, 6)
            elif atyp == 4:
                await sock_read_exact(loop, sock, 18)
            elif atyp == 3:
                dlen = (await sock_read_exact(loop, sock, 1))[0]
                await sock_read_exact(loop, sock, dlen + 2)
            else:
                raise CheckFailed("socks5-connect-atyp")
        elif mode != "raw":
            raise CheckFailed("unknown-stream-mode")
        return sock
    except Exception:
        sock.close()
        raise


async def send_hashed_stream(loop, sock, total_bytes, nonce):
    hasher = hashlib.sha256()
    hasher.update(nonce)
    sent = 0
    block_len = len(RANDOM_BLOCK)
    while sent < total_bytes:
        offset = sent % block_len
        step = min(SOCK_CHUNK, block_len - offset, total_bytes - sent)
        chunk = RANDOM_VIEW[offset : offset + step]
        hasher.update(chunk)
        await loop.sock_sendall(sock, chunk)
        sent += step
    digest = await sock_read_exact(loop, sock, 32)
    if digest != hasher.digest():
        raise CheckFailed("sha256-integrity-mismatch")


async def run_stream_throughput_trial(mode, proxy_port, target_port, streams, bytes_per_stream):
    loop = asyncio.get_running_loop()

    async def one_stream(idx):
        nonce = struct.pack("!II", idx, secrets.randbits(32))
        sock = await open_proxy_stream(loop, mode, proxy_port, target_port)
        try:
            await loop.sock_sendall(sock, struct.pack("!Q8s", bytes_per_stream, nonce))
            if await sock_read_exact(loop, sock, 8) != nonce:
                raise CheckFailed("stream-barrier-mismatch")
            await send_hashed_stream(loop, sock, bytes_per_stream, nonce)
        finally:
            sock.close()

    t0 = time.perf_counter()
    async with asyncio.timeout(TRIAL_TIMEOUT):
        await asyncio.gather(*(one_stream(i) for i in range(streams)))
    elapsed = max(time.perf_counter() - t0, 1e-6)
    total_mib = (streams * bytes_per_stream) / (1024.0 * 1024.0)
    return total_mib / elapsed


async def run_http_rps_trial(proxy_port, origin_port, total_requests, workers, *, forward_proxy, extra_headers=b"", fixed_path=None):
    per_worker = total_requests // workers
    extra = total_requests % workers
    latencies = []

    async def worker(wid, count):
        local_lats = []
        for seq in range(count):
            if fixed_path is not None:
                path = fixed_path
                nonce = f"{wid}-{seq}-{secrets.token_hex(4)}".encode("ascii")
                nonce_hdr = b"X-Bench-Nonce: " + nonce + b"\r\n"
                expected_body = b"ok:" + path + b":" + nonce + b":" + HTTP_PAD
            else:
                path = f"/item/{wid}-{seq}-{secrets.token_hex(4)}".encode("ascii")
                nonce_hdr = b""
                expected_body = b"ok:" + path + b":" + HTTP_PAD
            if forward_proxy:
                req_target = f"http://{LOOPBACK}:{origin_port}".encode("ascii") + path
                host_hdr = f"{LOOPBACK}:{origin_port}".encode("ascii")
            else:
                req_target = path
                host_hdr = f"{LOOPBACK}:{proxy_port}".encode("ascii")
            req = (
                b"GET " + req_target + b" HTTP/1.1\r\n"
                b"Host: " + host_hdr + b"\r\n"
                + extra_headers
                + nonce_hdr
                + b"Connection: close\r\n\r\n"
            )
            t_req = time.perf_counter()
            reader, writer = await asyncio.open_connection(LOOPBACK, proxy_port)
            try:
                writer.write(req)
                await writer.drain()
                head = await reader.readuntil(b"\r\n\r\n")
                if not re.match(rb"HTTP/1\.[01] 200\b", head):
                    raise CheckFailed("http-rps-non-200")
                cl_match = re.search(rb"(?im)^content-length:\s*(\d+)\s*$", head)
                if cl_match:
                    body = await reader.readexactly(int(cl_match.group(1)))
                else:
                    body = await reader.read()
                if body != expected_body:
                    raise CheckFailed("http-rps-body-mismatch")
            finally:
                writer.close()
                with contextlib.suppress(OSError):
                    await writer.wait_closed()
            local_lats.append(time.perf_counter() - t_req)
        return local_lats

    counts = [per_worker + (1 if i < extra else 0) for i in range(workers)]
    t0 = time.perf_counter()
    async with asyncio.timeout(TRIAL_TIMEOUT):
        results = await asyncio.gather(*(worker(i, c) for i, c in enumerate(counts) if c > 0))
    elapsed = max(time.perf_counter() - t0, 1e-6)
    for part in results:
        latencies.extend(part)
    return total_requests / elapsed, percentile_ms(latencies, 95.0)


async def run_socks_udp_rps_trial(entry_port, origin_port, total_packets, workers):
    loop = asyncio.get_running_loop()
    per_worker = total_packets // workers
    extra = total_packets % workers
    s5_hdr = b"\x00\x00\x00\x01" + socket.inet_aton(LOOPBACK) + struct.pack("!H", origin_port)

    async def worker(wid, count):
        local_lats = []
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_sock:
            udp_sock.bind((LOOPBACK, 0))
            udp_sock.setblocking(False)
            reader, writer = await asyncio.open_connection(LOOPBACK, entry_port)
            try:
                writer.write(b"\x05\x01\x00")
                await writer.drain()
                if await reader.readexactly(2) != b"\x05\x00":
                    raise CheckFailed("socks-udp-greeting")
                caddr = socket.inet_aton(LOOPBACK) + struct.pack("!H", udp_sock.getsockname()[1])
                writer.write(b"\x05\x03\x00\x01" + caddr)
                await writer.drain()
                head = await reader.readexactly(4)
                if head not in (b"\x05\x00\x00\x01", b"\x05\x00\x00\x04"):
                    raise CheckFailed("socks-udp-associate")
                await reader.readexactly(4 if head[3] == 1 else 16)
                relay_port = int.from_bytes(await reader.readexactly(2), "big")
                relay = (LOOPBACK, relay_port)
                for seq in range(count):
                    payload = struct.pack("!II", wid, seq) + UDP_PAD
                    pkt = s5_hdr + payload
                    t_pkt = time.perf_counter()
                    await loop.sock_sendto(udp_sock, pkt, relay)
                    resp, _ = await loop.sock_recvfrom(udp_sock, 65535)
                    if resp != pkt:
                        raise CheckFailed("socks-udp-payload-mismatch")
                    local_lats.append(time.perf_counter() - t_pkt)
            finally:
                writer.close()
                with contextlib.suppress(OSError):
                    await writer.wait_closed()
        return local_lats

    counts = [per_worker + (1 if i < extra else 0) for i in range(workers)]
    t0 = time.perf_counter()
    async with asyncio.timeout(TRIAL_TIMEOUT):
        results = await asyncio.gather(*(worker(i, c) for i, c in enumerate(counts) if c > 0))
    elapsed = max(time.perf_counter() - t0, 1e-6)
    latencies = [lat for part in results for lat in part]
    return total_packets / elapsed, percentile_ms(latencies, 95.0)


async def run_raw_udp_rps_trial(entry_port, total_packets, workers):
    loop = asyncio.get_running_loop()
    per_worker = total_packets // workers
    extra = total_packets % workers

    async def worker(wid, count):
        local_lats = []
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_sock:
            udp_sock.bind((LOOPBACK, 0))
            udp_sock.setblocking(False)
            dest = (LOOPBACK, entry_port)
            for seq in range(count):
                payload = struct.pack("!II", wid, seq) + UDP_PAD
                t_pkt = time.perf_counter()
                await loop.sock_sendto(udp_sock, payload, dest)
                resp, _ = await loop.sock_recvfrom(udp_sock, 65535)
                if resp != payload:
                    raise CheckFailed("raw-udp-payload-mismatch")
                local_lats.append(time.perf_counter() - t_pkt)
        return local_lats

    counts = [per_worker + (1 if i < extra else 0) for i in range(workers)]
    t0 = time.perf_counter()
    async with asyncio.timeout(TRIAL_TIMEOUT):
        results = await asyncio.gather(*(worker(i, c) for i, c in enumerate(counts) if c > 0))
    elapsed = max(time.perf_counter() - t0, 1e-6)
    latencies = [lat for part in results for lat in part]
    return total_packets / elapsed, percentile_ms(latencies, 95.0)


def check_fd_gate(stage, u_delta, l_delta, *, max_delta=MAX_FD_DELTA):
    parts = []
    if u_delta is not None:
        parts.append(f"u-delta-{u_delta}")
    if l_delta is not None:
        parts.append(f"l-delta-{l_delta}")
    if parts:
        report(f"{stage}.fd", "INFO", "-".join(parts))
    if l_delta is not None and l_delta > max_delta:
        report(f"{stage}.fd", "FAIL", f"candidate-fd-leak-delta-{l_delta}-max-{max_delta}")
        return False
    return True


def evaluate_comparative(stage, u_res, l_res, unit, *, floor_l, has_p95=False):
    """Evaluate U vs L best-of-2 results with strict attribution."""
    u_val, u_p95, u_err = u_res
    l_val, l_p95, l_err = l_res
    if l_err is not None:
        if u_err is not None:
            report(f"{stage}.upstream", "BASELINE_FAIL", u_err)
        report(stage, "FAIL", l_err)
        return False
    if u_err is not None:
        report(f"{stage}.upstream", "BASELINE_FAIL", u_err)
        if has_p95:
            report(f"{stage}.metrics", "INFO", f"u-baseline-fail-l-{l_val:.1f}{unit}-p95-{l_p95:.2f}ms")
        else:
            report(f"{stage}.metrics", "INFO", f"u-baseline-fail-l-{l_val:.2f}{unit}")
        if l_val < floor_l:
            report(stage, "FAIL", f"candidate-{l_val:.2f}{unit}-below-floor-{floor_l:.2f}{unit}")
            return False
        report(stage, "PASS", f"upstream-baseline-failed-candidate-{l_val:.2f}{unit}")
        return True
    ratio = l_val / u_val if u_val > 0 else 0.0
    if has_p95:
        report(
            f"{stage}.metrics",
            "INFO",
            f"u-{u_val:.1f}{unit}-p95-{u_p95:.2f}ms-l-{l_val:.1f}{unit}-p95-{l_p95:.2f}ms-ratio-{ratio:.2f}",
        )
    else:
        report(
            f"{stage}.metrics",
            "INFO",
            f"u-{u_val:.2f}{unit}-l-{l_val:.2f}{unit}-ratio-{ratio:.2f}",
        )
    if ratio >= RATIO_MIN:
        report(stage, "PASS", f"ratio-{ratio:.2f}-min-{RATIO_MIN:.2f}")
        return True
    report(stage, "FAIL", f"ratio-{ratio:.2f}-below-{RATIO_MIN:.2f}")
    return False


async def run_interleaved(u_ctx, l_ctx, warmup_fn, trial_fn, *, has_p95=False):
    """Run interleaved warmup + 2 measured trials for U and L, returning best-of-2."""
    state = {
        "U": {"vals": [], "p95s": [], "err": u_ctx.get("err")},
        "L": {"vals": [], "p95s": [], "err": l_ctx.get("err")},
    }
    for label, ctx in (("U", u_ctx), ("L", l_ctx)):
        if state[label]["err"] is not None:
            continue
        try:
            await warmup_fn(ctx)
        except (CheckFailed, OSError, EOFError, TimeoutError, asyncio.IncompleteReadError) as exc:
            state[label]["err"] = str(exc) if isinstance(exc, CheckFailed) else f"warmup-{type(exc).__name__.lower()}"
    for _ in range(2):
        for label, ctx in (("U", u_ctx), ("L", l_ctx)):
            if state[label]["err"] is not None:
                continue
            try:
                res = await trial_fn(ctx)
                if has_p95:
                    val, p95 = res
                    state[label]["vals"].append(val)
                    state[label]["p95s"].append(p95)
                else:
                    state[label]["vals"].append(res)
                    state[label]["p95s"].append(0.0)
            except (CheckFailed, OSError, EOFError, TimeoutError, asyncio.IncompleteReadError) as exc:
                state[label]["err"] = str(exc) if isinstance(exc, CheckFailed) else f"trial-{type(exc).__name__.lower()}"

    out = {}
    for label in ("U", "L"):
        st = state[label]
        if st["err"] is not None or not st["vals"]:
            out[label] = (0.0, 0.0, st["err"] or "no-samples")
        else:
            best_idx = max(range(len(st["vals"])), key=lambda i: st["vals"][i])
            out[label] = (st["vals"][best_idx], st["p95s"][best_idx], None)
    return out["U"], out["L"]


async def drain_and_fd_delta(roles, baseline):
    if baseline is None:
        return None
    await asyncio.sleep(0.35)
    after = sum_role_fds(roles)
    if after is None:
        return None
    return max(0, after - baseline)


def median_avg_ms(samples):
    if not samples:
        return 0.0, 0.0
    ordered = sorted(samples)
    mid = len(ordered) // 2
    if len(ordered) % 2 == 1:
        med = ordered[mid]
    else:
        med = 0.5 * (ordered[mid - 1] + ordered[mid])
    avg = sum(ordered) / len(ordered)
    return med * 1000.0, avg * 1000.0


def evaluate_single_l(stage, val, p95, err, unit, *, floor_l, has_p95=False):
    """Evaluate a candidate-only (L) best-of-2 benchmark against a floor."""
    if err is not None:
        report(stage, "FAIL", err)
        return False
    if has_p95:
        report(
            f"{stage}.metrics",
            "INFO",
            f"l-{val:.1f}{unit}-p95-{p95:.2f}ms-floor-{floor_l:.1f}{unit}",
        )
    else:
        report(
            f"{stage}.metrics",
            "INFO",
            f"l-{val:.2f}{unit}-floor-{floor_l:.2f}{unit}",
        )
    if val < floor_l:
        report(stage, "FAIL", f"candidate-{val:.2f}{unit}-below-floor-{floor_l:.2f}{unit}")
        return False
    report(stage, "PASS", f"candidate-{val:.2f}{unit}")
    return True


async def run_single_l_trials(ctx, warmup_fn, trial_fn, *, has_p95=False):
    """Run warmup + 2 measured trials for a single L context, returning best-of-2."""
    if ctx.get("err") is not None:
        return 0.0, 0.0, ctx["err"]
    try:
        await warmup_fn(ctx)
        vals, p95s = [], []
        for _ in range(2):
            res = await trial_fn(ctx)
            if has_p95:
                vals.append(res[0])
                p95s.append(res[1])
            else:
                vals.append(res)
                p95s.append(0.0)
        best_idx = max(range(len(vals)), key=lambda i: vals[i])
        return vals[best_idx], p95s[best_idx], None
    except (CheckFailed, OSError, EOFError, TimeoutError, asyncio.IncompleteReadError) as exc:
        return 0.0, 0.0, str(exc) if isinstance(exc, CheckFailed) else f"trial-{type(exc).__name__.lower()}"


def dns_encode_name(name):
    return b"".join(bytes([len(lbl)]) + lbl.encode("ascii") for lbl in name.split(".")) + b"\x00"


def dns_build_question(name, typ=1):
    return dns_encode_name(name) + struct.pack("!HH", typ, 1)


def dns_wire_name_end(packet, offset):
    jumped = False
    after_ptr = None
    seen_steps = 0
    while offset < len(packet) and seen_steps < 128:
        seen_steps += 1
        size = packet[offset]
        if size & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                raise CheckFailed("dns-invalid-pointer")
            if not jumped:
                after_ptr = offset + 2
                jumped = True
            offset = ((size & 0x3F) << 8) | packet[offset + 1]
            continue
        offset += 1 + size
        if offset > len(packet):
            raise CheckFailed("dns-truncated-name")
        if size == 0:
            return after_ptr if jumped else offset
    raise CheckFailed("dns-name-loop")


def dns_verify_a_reply(reply, question, tid, expected_ip):
    if len(reply) < 12 + len(question):
        raise CheckFailed("dns-short-reply")
    rid, flags, qd, an, _, _ = struct.unpack_from("!6H", reply, 0)
    if rid != tid:
        raise CheckFailed("dns-txid-mismatch")
    if (flags & 0x8000) == 0 or (flags & 0x000F) != 0:
        raise CheckFailed(f"dns-bad-flags-rcode-{flags & 0x000F}")
    end = 12 + len(question)
    if qd != 1 or reply[12:end].lower() != question.lower() or an < 1:
        raise CheckFailed("dns-question-or-ancount")
    pos = end
    for _ in range(an):
        pos = dns_wire_name_end(reply, pos)
        if pos + 10 > len(reply):
            raise CheckFailed("dns-short-rr")
        rtype, rclass, _, rdlen = struct.unpack_from("!HHIH", reply, pos)
        pos += 10
        if pos + rdlen > len(reply):
            raise CheckFailed("dns-short-rdata")
        rdata = reply[pos : pos + rdlen]
        pos += rdlen
        if rtype == 1 and rclass == 1 and rdata == expected_ip:
            return
    raise CheckFailed("dns-answer-ip-mismatch")


class DNSBenchProtocol(asyncio.DatagramProtocol):
    def __init__(self, origin):
        self.origin = origin
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        if len(data) < 17:
            return
        try:
            qend = dns_wire_name_end(data, 12)
        except CheckFailed:
            return
        if qend + 4 > len(data):
            return
        self.origin.query_count += 1
        question = data[12 : qend + 4]
        header = data[:2] + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + self.origin.answer_ip
        self.transport.sendto(header + question + answer, addr)


class DNSBenchOrigin:
    def __init__(self, answer_ip="192.0.2.99"):
        self.answer_ip = socket.inet_aton(answer_ip)
        self.transport = None
        self.port = 0
        self.query_count = 0

    async def start(self):
        loop = asyncio.get_running_loop()
        self.transport, _ = await loop.create_datagram_endpoint(
            lambda: DNSBenchProtocol(self), local_addr=(LOOPBACK, 0),
        )
        self.port = self.transport.get_extra_info("sockname")[1]

    async def close(self):
        if self.transport is not None:
            self.transport.close()


async def run_dns_qps_trial(entry_port, queries, transport, workers):
    loop = asyncio.get_running_loop()
    chunks = [[] for _ in range(workers)]
    for i, item in enumerate(queries):
        chunks[i % workers].append(item)
    salt = secrets.randbelow(30000) + 1

    async def worker(wid, batch):
        local_lats = []
        if transport == "udp":
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.bind((LOOPBACK, 0))
                sock.setblocking(False)
                sock.connect((LOOPBACK, entry_port))
                for seq, (domain, expected_ip) in enumerate(batch):
                    tid = ((salt + wid * 2048 + seq) % 65535) + 1
                    question = dns_build_question(domain, 1)
                    pkt = struct.pack("!6H", tid, 0x0100, 1, 0, 0, 0) + question
                    t_q = time.perf_counter()
                    await loop.sock_sendall(sock, pkt)
                    reply = await loop.sock_recv(sock, 4096)
                    dns_verify_a_reply(reply, question, tid, expected_ip)
                    local_lats.append(time.perf_counter() - t_q)
        else:
            for seq, (domain, expected_ip) in enumerate(batch):
                tid = ((salt + wid * 2048 + seq) % 65535) + 1
                question = dns_build_question(domain, 1)
                pkt = struct.pack("!6H", tid, 0x0100, 1, 0, 0, 0) + question
                t_q = time.perf_counter()
                reader, writer = await asyncio.open_connection(LOOPBACK, entry_port)
                try:
                    writer.write(struct.pack("!H", len(pkt)) + pkt)
                    await writer.drain()
                    (rlen,) = struct.unpack("!H", await reader.readexactly(2))
                    reply = await reader.readexactly(rlen)
                finally:
                    writer.close()
                    with contextlib.suppress(OSError):
                        await writer.wait_closed()
                dns_verify_a_reply(reply, question, tid, expected_ip)
                local_lats.append(time.perf_counter() - t_q)
        return local_lats

    t0 = time.perf_counter()
    async with asyncio.timeout(TRIAL_TIMEOUT):
        results = await asyncio.gather(*(worker(i, b) for i, b in enumerate(chunks) if b))
    elapsed = max(time.perf_counter() - t0, 1e-6)
    latencies = [lat for part in results for lat in part]
    return len(queries) / elapsed, percentile_ms(latencies, 95.0)


class AuthCallbackOrigin:
    """In-process HTTP auth callback for --auth-url + --auth-cache benchmarking."""

    def __init__(self, expected_user, expected_pass):
        self.expected_user = expected_user
        self.expected_pass = expected_pass
        self.server = None
        self.port = 0
        self.calls = 0

    async def start(self):
        self.server = await asyncio.start_server(self._handle, LOOPBACK, 0, backlog=128)
        self.port = self.server.sockets[0].getsockname()[1]

    async def _handle(self, reader, writer):
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            first_line = head.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
            parts = first_line.split()
            raw_path = parts[1] if len(parts) >= 2 else "/"
            parsed = urlsplit(raw_path)
            qs = parse_qs(parsed.query)
            self.calls += 1
            if (
                parsed.path == "/auth"
                and qs.get("user") == [self.expected_user]
                and qs.get("pass") == [self.expected_pass]
            ):
                resp = b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"
            else:
                resp = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            writer.write(resp)
            await writer.drain()
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, OSError):
            pass
        finally:
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()

    async def close(self):
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()


class PrimedTCPDigestOrigin:
    """Two-phase TCP sink: drains primer bytes, acks nonce, then hashes measured bytes."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((LOOPBACK, 0))
        self.sock.listen(16)
        self.sock.setblocking(False)
        self.port = self.sock.getsockname()[1]
        self._tasks = set()
        self._accept_task = None

    async def start(self):
        self._accept_task = asyncio.create_task(self._accept_loop())

    async def _accept_loop(self):
        loop = asyncio.get_running_loop()
        while True:
            try:
                conn, _ = await loop.sock_accept(self.sock)
            except (asyncio.CancelledError, OSError):
                return
            conn.setblocking(False)
            with contextlib.suppress(OSError):
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            task = asyncio.create_task(self._handle(conn))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)

    async def _handle(self, conn):
        loop = asyncio.get_running_loop()
        try:
            with conn:
                header = await sock_read_exact(loop, conn, 24)
                primer_bytes, measured_bytes, nonce = struct.unpack("!QQ8s", header)
                rem = primer_bytes
                while rem > 0:
                    data = await loop.sock_recv(conn, min(SOCK_CHUNK, rem))
                    if not data:
                        return
                    rem -= len(data)
                await loop.sock_sendall(conn, nonce)
                hasher = hashlib.sha256()
                hasher.update(nonce)
                rem = measured_bytes
                while rem > 0:
                    data = await loop.sock_recv(conn, min(SOCK_CHUNK, rem))
                    if not data:
                        return
                    hasher.update(data)
                    rem -= len(data)
                await loop.sock_sendall(conn, hasher.digest())
        except (asyncio.CancelledError, CheckFailed, OSError):
            pass

    async def close(self):
        if self._accept_task is not None:
            self._accept_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._accept_task
        self.sock.close()
        for task in list(self._tasks):
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)


# ---------------------------------------------------------------------------
# Scenario 1: perf.http-connect-throughput (4 x 8 MiB = 32 MiB)
# ---------------------------------------------------------------------------
async def scenario_http_connect_throughput(binaries, work):
    stage = "perf.http-connect-throughput"
    origin = TCPDigestOrigin()
    await origin.start()
    roles_u, roles_l = {}, {}
    try:
        ctxs = {}
        for label, roles in (("U", roles_u), ("L", roles_l)):
            port = reserve_port()
            ctx = {"port": port, "roles": roles, "err": None, "base_fd": None}
            try:
                await spawn(roles, "http", binaries[label], [
                    "http", "-p", f"{LOOPBACK}:{port}", "--max-conns-rate", "0",
                ], work)
                await wait_for_sockets(roles, [("http", "tcp", lambda f, p=port: f.local_port == p and f.state == "0A")])
                ctx["base_fd"] = sum_role_fds(roles)
            except (CheckFailed, OSError, TimeoutError) as exc:
                ctx["err"] = str(exc) if isinstance(exc, CheckFailed) else "start-failed"
            ctxs[label] = ctx

        u_res, l_res = await run_interleaved(
            ctxs["U"], ctxs["L"],
            lambda c: run_stream_throughput_trial("http", c["port"], origin.port, 2, 1024 * 1024),
            lambda c: run_stream_throughput_trial("http", c["port"], origin.port, 4, 8 * 1024 * 1024),
        )
        u_fd = await drain_and_fd_delta(roles_u, ctxs["U"]["base_fd"])
        l_fd = await drain_and_fd_delta(roles_l, ctxs["L"]["base_fd"])
        ok = evaluate_comparative(stage, u_res, l_res, "mbps", floor_l=STREAM_FLOOR_MBPS)
        ok &= check_fd_gate(stage, u_fd, l_fd)
        return ok
    finally:
        await finish(roles_u)
        await finish(roles_l)
        await origin.close()


# ---------------------------------------------------------------------------
# Scenario 2: perf.http-forward-rps (300 GET requests across 12 workers)
# ---------------------------------------------------------------------------
async def scenario_http_forward_rps(binaries, work):
    stage = "perf.http-forward-rps"
    origin = HTTPEchoOrigin()
    await origin.start()
    roles_u, roles_l = {}, {}
    try:
        ctxs = {}
        for label, roles in (("U", roles_u), ("L", roles_l)):
            port = reserve_port()
            ctx = {"port": port, "roles": roles, "err": None, "base_fd": None}
            try:
                await spawn(roles, "http", binaries[label], [
                    "http", "-p", f"{LOOPBACK}:{port}", "--max-conns-rate", "0",
                ], work)
                await wait_for_sockets(roles, [("http", "tcp", lambda f, p=port: f.local_port == p and f.state == "0A")])
                ctx["base_fd"] = sum_role_fds(roles)
            except (CheckFailed, OSError, TimeoutError) as exc:
                ctx["err"] = str(exc) if isinstance(exc, CheckFailed) else "start-failed"
            ctxs[label] = ctx

        u_res, l_res = await run_interleaved(
            ctxs["U"], ctxs["L"],
            lambda c: run_http_rps_trial(c["port"], origin.port, 24, 6, forward_proxy=True),
            lambda c: run_http_rps_trial(c["port"], origin.port, 300, 12, forward_proxy=True),
            has_p95=True,
        )
        u_fd = await drain_and_fd_delta(roles_u, ctxs["U"]["base_fd"])
        l_fd = await drain_and_fd_delta(roles_l, ctxs["L"]["base_fd"])
        ok = evaluate_comparative(stage, u_res, l_res, "rps", floor_l=RPS_FLOOR, has_p95=True)
        ok &= check_fd_gate(stage, u_fd, l_fd)
        return ok
    finally:
        await finish(roles_u)
        await finish(roles_l)
        await origin.close()


# ---------------------------------------------------------------------------
# Scenario 3: perf.socks5-tcp-throughput (4 x 8 MiB = 32 MiB)
# ---------------------------------------------------------------------------
async def scenario_socks5_tcp_throughput(binaries, work):
    stage = "perf.socks5-tcp-throughput"
    origin = TCPDigestOrigin()
    await origin.start()
    roles_u, roles_l = {}, {}
    try:
        ctxs = {}
        for label, roles in (("U", roles_u), ("L", roles_l)):
            port = reserve_port()
            ctx = {"port": port, "roles": roles, "err": None, "base_fd": None}
            try:
                await spawn(roles, "socks", binaries[label], [
                    "socks", "-p", f"{LOOPBACK}:{port}", "--max-conns-rate", "0",
                ], work)
                await wait_for_sockets(roles, [("socks", "tcp", lambda f, p=port: f.local_port == p and f.state == "0A")])
                ctx["base_fd"] = sum_role_fds(roles)
            except (CheckFailed, OSError, TimeoutError) as exc:
                ctx["err"] = str(exc) if isinstance(exc, CheckFailed) else "start-failed"
            ctxs[label] = ctx

        u_res, l_res = await run_interleaved(
            ctxs["U"], ctxs["L"],
            lambda c: run_stream_throughput_trial("socks5", c["port"], origin.port, 2, 1024 * 1024),
            lambda c: run_stream_throughput_trial("socks5", c["port"], origin.port, 4, 8 * 1024 * 1024),
        )
        u_fd = await drain_and_fd_delta(roles_u, ctxs["U"]["base_fd"])
        l_fd = await drain_and_fd_delta(roles_l, ctxs["L"]["base_fd"])
        ok = evaluate_comparative(stage, u_res, l_res, "mbps", floor_l=STREAM_FLOOR_MBPS)
        ok &= check_fd_gate(stage, u_fd, l_fd)
        return ok
    finally:
        await finish(roles_u)
        await finish(roles_l)
        await origin.close()


# ---------------------------------------------------------------------------
# Scenario 4: perf.socks5-udp-cached-rps (300 UDP datagrams + uncached vs cached)
# ---------------------------------------------------------------------------
async def scenario_socks5_udp_cached_rps(binaries, work):
    stage = "perf.socks5-udp-cached-rps"
    origin = UDPEchoOrigin()
    await origin.start()
    roles_u, roles_l, roles_uncached = {}, {}, {}
    try:
        ctxs = {}
        for label, roles in (("U", roles_u), ("L", roles_l)):
            p_port = reserve_port()
            e_port = reserve_port()
            ctx = {"port": e_port, "roles": roles, "err": None, "base_fd": None}
            try:
                await spawn(roles, "parent", binaries[label], [
                    "socks", "-p", f"{LOOPBACK}:{p_port}", "--udp", "--max-conns-rate", "0",
                ], work)
                await spawn(roles, "entry", binaries[label], [
                    "socks", "-p", f"{LOOPBACK}:{e_port}", "-P", f"{LOOPBACK}:{p_port}",
                    "--always", "--udp", "--udp-port-cache", "--max-conns-rate", "0",
                ], work)
                await wait_for_sockets(roles, [
                    ("parent", "tcp", lambda f, p=p_port: f.local_port == p and f.state == "0A"),
                    ("entry", "tcp", lambda f, p=e_port: f.local_port == p and f.state == "0A"),
                ])
                ctx["base_fd"] = sum_role_fds(roles)
            except (CheckFailed, OSError, TimeoutError) as exc:
                ctx["err"] = str(exc) if isinstance(exc, CheckFailed) else "start-failed"
            ctxs[label] = ctx

        u_res, l_res = await run_interleaved(
            ctxs["U"], ctxs["L"],
            lambda c: run_socks_udp_rps_trial(c["port"], origin.port, 20, 4),
            lambda c: run_socks_udp_rps_trial(c["port"], origin.port, 300, 4),
            has_p95=True,
        )
        u_fd = await drain_and_fd_delta(roles_u, ctxs["U"]["base_fd"])
        l_fd = await drain_and_fd_delta(roles_l, ctxs["L"]["base_fd"])
        ok = evaluate_comparative(stage, u_res, l_res, "pps", floor_l=RPS_FLOOR, has_p95=True)
        # AssociationCache intentionally keeps pooled parent sockets (<= 12 keys * 4 FDs = 48 FDs)
        # alive until idle TTL; allow 80 while still catching any per-datagram FD leak.
        ok &= check_fd_gate(stage, u_fd, l_fd, max_delta=80)

        # Also benchmark L without --udp-port-cache on the same 300-datagram workload to prove cached mode is faster.
        if l_res[2] is None:
            try:
                p_port = reserve_port()
                e_port = reserve_port()
                await spawn(roles_uncached, "parent", binaries["L"], [
                    "socks", "-p", f"{LOOPBACK}:{p_port}", "--udp", "--max-conns-rate", "0",
                ], work)
                await spawn(roles_uncached, "entry", binaries["L"], [
                    "socks", "-p", f"{LOOPBACK}:{e_port}", "-P", f"{LOOPBACK}:{p_port}",
                    "--always", "--udp", "--max-conns-rate", "0",
                ], work)
                await wait_for_sockets(roles_uncached, [
                    ("parent", "tcp", lambda f, p=p_port: f.local_port == p and f.state == "0A"),
                    ("entry", "tcp", lambda f, p=e_port: f.local_port == p and f.state == "0A"),
                ])
                await run_socks_udp_rps_trial(e_port, origin.port, 20, 4)
                samples = []
                for _ in range(2):
                    samples.append(await run_socks_udp_rps_trial(e_port, origin.port, 300, 4))
                uncached_pps, uncached_p95 = max(samples, key=lambda x: x[0])
                cached_pps = l_res[0]
                speedup = cached_pps / uncached_pps if uncached_pps > 0 else 0.0
                report(
                    f"{stage}.cache-gain.metrics",
                    "INFO",
                    f"cached-{cached_pps:.1f}pps-uncached-{uncached_pps:.1f}pps-p95-{uncached_p95:.2f}ms-speedup-{speedup:.2f}x",
                )
                if cached_pps > uncached_pps:
                    report(f"{stage}.cache-gain", "PASS", f"cached-faster-{speedup:.2f}x")
                else:
                    report(f"{stage}.cache-gain", "FAIL", f"cached-not-faster-{speedup:.2f}x")
                    ok = False
            except (CheckFailed, OSError, EOFError, TimeoutError, asyncio.IncompleteReadError) as exc:
                reason = str(exc) if isinstance(exc, CheckFailed) else f"uncached-{type(exc).__name__.lower()}"
                report(f"{stage}.cache-gain", "FAIL", reason)
                ok = False
        return ok
    finally:
        await finish(roles_uncached)
        await finish(roles_u)
        await finish(roles_l)
        await origin.close()


# ---------------------------------------------------------------------------
# Scenario 5: perf.sps-ss-gcm (16 MiB TCP stream + 200 SS UDP datagrams)
# ---------------------------------------------------------------------------
async def scenario_sps_ss_gcm(binaries, work):
    stage = "perf.sps-ss-gcm"
    key = secrets.token_hex(12)
    method = "aes-256-gcm"
    ok = True

    # Part A: 16 MiB TCP stream (UU vs LL)
    tcp_origin = TCPDigestOrigin()
    await tcp_origin.start()
    roles_u, roles_l = {}, {}
    try:
        ctxs = {}
        for label, roles in (("U", roles_u), ("L", roles_l)):
            p_port = reserve_port()
            e_port = reserve_port()
            ctx = {"port": e_port, "roles": roles, "err": None, "base_fd": None}
            try:
                await spawn(roles, "parent", binaries[label], [
                    "sps", "-p", f"{LOOPBACK}:{p_port}", "-t", "tcp",
                    "-h", method, "-j", key, "--max-conns-rate", "0",
                ], work)
                await spawn(roles, "entry", binaries[label], [
                    "sps", "-p", f"{LOOPBACK}:{e_port}", "-t", "tcp", "-T", "tcp",
                    "-S", "ss", "-P", f"{LOOPBACK}:{p_port}", "-H", method, "-J", key,
                    "--max-conns-rate", "0",
                ], work)
                await wait_for_sockets(roles, [
                    ("parent", "tcp", lambda f, p=p_port: f.local_port == p and f.state == "0A"),
                    ("entry", "tcp", lambda f, p=e_port: f.local_port == p and f.state == "0A"),
                ])
                ctx["base_fd"] = sum_role_fds(roles)
            except (CheckFailed, OSError, TimeoutError) as exc:
                ctx["err"] = str(exc) if isinstance(exc, CheckFailed) else "start-failed"
            ctxs[label] = ctx

        u_res, l_res = await run_interleaved(
            ctxs["U"], ctxs["L"],
            lambda c: run_stream_throughput_trial("http", c["port"], tcp_origin.port, 2, 512 * 1024),
            lambda c: run_stream_throughput_trial("http", c["port"], tcp_origin.port, 4, 4 * 1024 * 1024),
        )
        u_fd = await drain_and_fd_delta(roles_u, ctxs["U"]["base_fd"])
        l_fd = await drain_and_fd_delta(roles_l, ctxs["L"]["base_fd"])
        ok &= evaluate_comparative(f"{stage}.tcp", u_res, l_res, "mbps", floor_l=ENC_FLOOR_MBPS)
        ok &= check_fd_gate(f"{stage}.tcp", u_fd, l_fd)
    finally:
        await finish(roles_u)
        await finish(roles_l)
        await tcp_origin.close()

    # Part B: 200 SS-GCM UDP datagrams (common L SS-UDP client -> U vs L --ssudp server)
    udp_origin = UDPEchoOrigin()
    await udp_origin.start()
    roles_u, roles_l = {}, {}
    try:
        ctxs = {}
        for label, roles in (("U", roles_u), ("L", roles_l)):
            p_port = reserve_dual_port()
            e_port = reserve_port()
            ctx = {"port": e_port, "roles": roles, "err": None, "base_fd": None}
            try:
                await spawn(roles, "parent", binaries[label], [
                    "sps", "-p", f"{LOOPBACK}:{p_port}", "-t", "tcp", "--ssudp",
                    "-h", method, "-j", key, "--max-conns-rate", "0",
                ], work)
                await spawn(roles, "entry", binaries["L"], [
                    "sps", "-p", f"{LOOPBACK}:{e_port}", "--udp", "--udp-port", "0",
                    "--jumper", f"ss://{method}:{key}@{LOOPBACK}:{p_port}",
                    "--max-conns-rate", "0",
                ], work)
                await wait_for_sockets(roles, [
                    ("parent", "udp", lambda f, p=p_port: f.local_port == p and f.state == "07"),
                    ("entry", "tcp", lambda f, p=e_port: f.local_port == p and f.state == "0A"),
                ])
                ctx["base_fd"] = sum_role_fds(roles)
            except (CheckFailed, OSError, TimeoutError) as exc:
                ctx["err"] = str(exc) if isinstance(exc, CheckFailed) else "start-failed"
            ctxs[label] = ctx

        u_res, l_res = await run_interleaved(
            ctxs["U"], ctxs["L"],
            lambda c: run_socks_udp_rps_trial(c["port"], udp_origin.port, 20, 4),
            lambda c: run_socks_udp_rps_trial(c["port"], udp_origin.port, 200, 4),
            has_p95=True,
        )
        u_fd = await drain_and_fd_delta(roles_u, ctxs["U"]["base_fd"])
        l_fd = await drain_and_fd_delta(roles_l, ctxs["L"]["base_fd"])
        ok &= evaluate_comparative(f"{stage}.udp", u_res, l_res, "pps", floor_l=RPS_FLOOR, has_p95=True)
        ok &= check_fd_gate(f"{stage}.udp", u_fd, l_fd)
    finally:
        await finish(roles_u)
        await finish(roles_l)
        await udp_origin.close()

    report(stage, "PASS" if ok else "FAIL", "ss-gcm-tcp-and-udp-benchmarked")
    return ok


# ---------------------------------------------------------------------------
# Scenario 6: perf.tcp-udp-forward (32 MiB TCP stream + 300 UDP datagrams)
# ---------------------------------------------------------------------------
async def scenario_tcp_udp_forward(binaries, work, tcp_has_rate_flag):
    stage = "perf.tcp-udp-forward"
    ok = True

    # Part A: proxy tcp 32 MiB stream (4 x 8 MiB)
    tcp_origin = TCPDigestOrigin()
    await tcp_origin.start()
    roles_u, roles_l = {}, {}
    try:
        ctxs = {}
        for label, roles in (("U", roles_u), ("L", roles_l)):
            e_port = reserve_port()
            ctx = {"port": e_port, "roles": roles, "err": None, "base_fd": None}
            args = [
                "tcp", "-p", f"{LOOPBACK}:{e_port}", "-t", "tcp", "-T", "tcp",
                "-P", f"{LOOPBACK}:{tcp_origin.port}",
            ]
            if tcp_has_rate_flag.get(label):
                args.extend(["--max-conns-rate", "0"])
            try:
                await spawn(roles, "tcp", binaries[label], args, work)
                await wait_for_sockets(roles, [("tcp", "tcp", lambda f, p=e_port: f.local_port == p and f.state == "0A")])
                ctx["base_fd"] = sum_role_fds(roles)
            except (CheckFailed, OSError, TimeoutError) as exc:
                ctx["err"] = str(exc) if isinstance(exc, CheckFailed) else "start-failed"
            ctxs[label] = ctx

        u_res, l_res = await run_interleaved(
            ctxs["U"], ctxs["L"],
            lambda c: run_stream_throughput_trial("raw", c["port"], tcp_origin.port, 2, 1024 * 1024),
            lambda c: run_stream_throughput_trial("raw", c["port"], tcp_origin.port, 4, 8 * 1024 * 1024),
        )
        u_fd = await drain_and_fd_delta(roles_u, ctxs["U"]["base_fd"])
        l_fd = await drain_and_fd_delta(roles_l, ctxs["L"]["base_fd"])
        ok &= evaluate_comparative(f"{stage}.tcp", u_res, l_res, "mbps", floor_l=STREAM_FLOOR_MBPS)
        ok &= check_fd_gate(f"{stage}.tcp", u_fd, l_fd)
    finally:
        await finish(roles_u)
        await finish(roles_l)
        await tcp_origin.close()

    # Part B: proxy udp 300 datagrams
    udp_origin = UDPEchoOrigin()
    await udp_origin.start()
    roles_u, roles_l = {}, {}
    try:
        ctxs = {}
        for label, roles in (("U", roles_u), ("L", roles_l)):
            e_port = reserve_port(socket.SOCK_DGRAM)
            ctx = {"port": e_port, "roles": roles, "err": None, "base_fd": None}
            try:
                await spawn(roles, "udp", binaries[label], [
                    "udp", "-p", f"{LOOPBACK}:{e_port}", "-T", "udp",
                    "-P", f"{LOOPBACK}:{udp_origin.port}",
                ], work)
                await wait_for_sockets(roles, [("udp", "udp", lambda f, p=e_port: f.local_port == p and f.state == "07")])
                ctx["base_fd"] = sum_role_fds(roles)
            except (CheckFailed, OSError, TimeoutError) as exc:
                ctx["err"] = str(exc) if isinstance(exc, CheckFailed) else "start-failed"
            ctxs[label] = ctx

        u_res, l_res = await run_interleaved(
            ctxs["U"], ctxs["L"],
            lambda c: run_raw_udp_rps_trial(c["port"], 20, 4),
            lambda c: run_raw_udp_rps_trial(c["port"], 300, 4),
            has_p95=True,
        )
        u_fd = await drain_and_fd_delta(roles_u, ctxs["U"]["base_fd"])
        l_fd = await drain_and_fd_delta(roles_l, ctxs["L"]["base_fd"])
        ok &= evaluate_comparative(f"{stage}.udp", u_res, l_res, "pps", floor_l=RPS_FLOOR, has_p95=True)
        ok &= check_fd_gate(f"{stage}.udp", u_fd, l_fd)
    finally:
        await finish(roles_u)
        await finish(roles_l)
        await udp_origin.close()

    report(stage, "PASS" if ok else "FAIL", "tcp-and-udp-forward-benchmarked")
    return ok


# ---------------------------------------------------------------------------
# Scenario 7: perf.mux-tls-throughput (bridge+server+client TLS, 4 x 4 MiB = 16 MiB)
# ---------------------------------------------------------------------------
async def scenario_mux_tls_throughput(binaries, work):
    stage = "perf.mux-tls-throughput"
    origin = TCPDigestOrigin()
    await origin.start()
    roles_u, roles_l = {}, {}
    try:
        cert_prefix = Path(work) / "perf-mux"
        code, _ = await run_cli(binaries["U"], ["keygen", "-C", str(cert_prefix)], work, label="U", check=False)
        if code != 0 or not cert_prefix.with_suffix(".crt").is_file():
            await run_cli(binaries["L"], ["keygen", "-C", str(cert_prefix)], work, label="L")
        cert = str(cert_prefix.with_suffix(".crt"))
        key = str(cert_prefix.with_suffix(".key"))

        ctxs = {}
        for label, roles in (("U", roles_u), ("L", roles_l)):
            b_port = reserve_port()
            e_port = reserve_port()
            tkey = secrets.token_hex(8)
            ctx = {"port": e_port, "roles": roles, "err": None, "base_fd": None}
            try:
                await spawn(roles, "bridge", binaries[label], [
                    "bridge", "-t", "tls", "-C", cert, "-K", key, "-p", f"{LOOPBACK}:{b_port}",
                ], work)
                await wait_for_sockets(roles, [("bridge", "tcp", lambda f, p=b_port: f.local_port == p and f.state == "0A")])
                await spawn(roles, "client", binaries[label], [
                    "client", "-T", "tls", "-C", cert, "-K", key, "--k", tkey, "-P", f"{LOOPBACK}:{b_port}",
                ], work)
                await spawn(roles, "server", binaries[label], [
                    "server", "-T", "tls", "-C", cert, "-K", key, "--k", tkey, "-P", f"{LOOPBACK}:{b_port}",
                    "-r", f"tcp://{LOOPBACK}:{e_port}@{LOOPBACK}:{origin.port}",
                ], work)
                await wait_for_sockets(
                    roles,
                    [
                        ("server", "tcp", lambda f, p=e_port: f.local_port == p and f.state == "0A"),
                        ("client", "tcp", lambda f, p=b_port: f.on_loopback and f.remote_port == p and f.state == "01"),
                    ],
                    max_wait=8.0,
                    settle=1.0 if label == "U" else 0.5,
                )
                ctx["base_fd"] = sum_role_fds(roles)
            except (CheckFailed, OSError, TimeoutError) as exc:
                ctx["err"] = str(exc) if isinstance(exc, CheckFailed) else "start-failed"
            ctxs[label] = ctx

        u_res, l_res = await run_interleaved(
            ctxs["U"], ctxs["L"],
            lambda c: run_stream_throughput_trial("raw", c["port"], origin.port, 2, 512 * 1024),
            lambda c: run_stream_throughput_trial("raw", c["port"], origin.port, 4, 4 * 1024 * 1024),
        )
        u_fd = await drain_and_fd_delta(roles_u, ctxs["U"]["base_fd"])
        l_fd = await drain_and_fd_delta(roles_l, ctxs["L"]["base_fd"])
        ok = evaluate_comparative(stage, u_res, l_res, "mbps", floor_l=ENC_FLOOR_MBPS)
        ok &= check_fd_gate(stage, u_fd, l_fd)
        return ok
    finally:
        await finish(roles_u)
        await finish(roles_l)
        await origin.close()


# ---------------------------------------------------------------------------
# Scenario 8: perf.p2p-direct-throughput (LLL P2P direct, SIGSTOP bridge, 4 x 4 MiB = 16 MiB)
# ---------------------------------------------------------------------------
async def scenario_p2p_direct_throughput(binaries, work):
    stage = "perf.p2p-direct-throughput"
    origin = TCPDigestOrigin()
    await origin.start()
    roles = {}
    try:
        b_port = reserve_dual_port()
        e_port = reserve_port()
        tkey = secrets.token_hex(8)
        await spawn(roles, "bridge", binaries["L"], [
            "bridge", "-t", "tcp", "--p2p", "-p", f"{LOOPBACK}:{b_port}",
        ], work)
        await wait_for_sockets(roles, [
            ("bridge", "tcp", lambda f: f.local_port == b_port and f.state == "0A"),
            ("bridge", "udp", lambda f: f.local_port == b_port and f.state == "07"),
        ])
        await spawn(roles, "client", binaries["L"], [
            "client", "-T", "tcp", "--p2p", "--k", tkey, "-P", f"{LOOPBACK}:{b_port}",
        ], work)
        await spawn(roles, "server", binaries["L"], [
            "server", "-T", "tcp", "--p2p", "--k", tkey, "-P", f"{LOOPBACK}:{b_port}",
            "-r", f"ptcp://{LOOPBACK}:{e_port}@{LOOPBACK}:{origin.port}",
        ], work)
        await wait_for_sockets(
            roles,
            [
                ("server", "tcp", lambda f: f.local_port == e_port and f.state == "0A"),
                ("client", "tcp", lambda f: f.on_loopback and f.remote_port == b_port and f.state == "01"),
            ],
            max_wait=8.0,
            settle=0.8,
        )
        base_fd = sum_role_fds(roles)
        loop = asyncio.get_running_loop()

        async def run_paused_trial(streams, bytes_per_stream):
            conns = []
            try:
                async with asyncio.timeout(TRIAL_TIMEOUT):
                    # Open all streams and confirm direct pairing via 8-byte barrier before SIGSTOP.
                    for idx in range(streams):
                        nonce = struct.pack("!II", idx, secrets.randbits(32))
                        sock = await open_proxy_stream(loop, "raw", e_port, origin.port)
                        conns.append((sock, nonce))
                        await loop.sock_sendall(sock, struct.pack("!Q8s", bytes_per_stream, nonce))
                        if await sock_read_exact(loop, sock, 8) != nonce:
                            raise CheckFailed("p2p-barrier-mismatch")
                    # Freeze bridge with SIGSTOP and prove 100% direct transfer while paused.
                    with paused_bridge(roles["bridge"]):
                        t0 = time.perf_counter()
                        await asyncio.gather(*(
                            send_hashed_stream(loop, sock, bytes_per_stream, nonce)
                            for sock, nonce in conns
                        ))
                        elapsed = max(time.perf_counter() - t0, 1e-6)
                    total_mib = (streams * bytes_per_stream) / (1024.0 * 1024.0)
                    return total_mib / elapsed
            finally:
                for sock, _ in conns:
                    sock.close()

        # Warmup direct P2P session & verify bridge pause works on warmup too.
        await run_paused_trial(1, 64 * 1024)
        samples = [await run_paused_trial(4, 4 * 1024 * 1024) for _ in range(2)]
        best_mbps = max(samples)
        l_fd = await drain_and_fd_delta(roles, base_fd)
        report(f"{stage}.metrics", "INFO", f"lll-{best_mbps:.2f}mbps-floor-{P2P_FLOOR_MBPS:.2f}mbps")
        ok = best_mbps >= P2P_FLOOR_MBPS
        if ok:
            report(stage, "PASS", f"direct-sigstop-bridge-{best_mbps:.2f}mbps")
        else:
            report(stage, "FAIL", f"direct-sigstop-bridge-{best_mbps:.2f}mbps-below-{P2P_FLOOR_MBPS:.2f}mbps")
        ok &= check_fd_gate(stage, None, l_fd)
        return ok
    except (CheckFailed, OSError, EOFError, TimeoutError, asyncio.IncompleteReadError) as exc:
        reason = str(exc) if isinstance(exc, CheckFailed) else f"p2p-{type(exc).__name__.lower()}"
        report(stage, "FAIL", reason)
        return False
    finally:
        await finish(roles)
        await origin.close()


# ---------------------------------------------------------------------------
# Scenario 9: perf.rhttp-rps (300 requests across 12 workers)
# ---------------------------------------------------------------------------
async def scenario_rhttp_rps(binaries, work):
    stage = "perf.rhttp-rps"
    origin = HTTPEchoOrigin()
    await origin.start()
    roles_u, roles_l = {}, {}
    try:
        ctxs = {}
        for label, roles in (("U", roles_u), ("L", roles_l)):
            port = reserve_port()
            cfg_path = Path(work) / f"rhttp-{label}.toml"
            cfg_path.write_text(
                f'[[host]]\n'
                f'bind = "http://{LOOPBACK}:{port}/"\n'
                f'target = "http://{LOOPBACK}:{origin.port}/"\n'
                f'upstream = "{LOOPBACK}:{origin.port}"\n'
                f'timeout = 5000\n',
                encoding="ascii",
            )
            ctx = {"port": port, "roles": roles, "err": None, "base_fd": None}
            try:
                await spawn(roles, "rhttp", binaries[label], ["rhttp", "-c", str(cfg_path)], work)
                await wait_for_sockets(roles, [("rhttp", "tcp", lambda f, p=port: f.local_port == p and f.state == "0A")])
                ctx["base_fd"] = sum_role_fds(roles)
            except (CheckFailed, OSError, TimeoutError) as exc:
                ctx["err"] = str(exc) if isinstance(exc, CheckFailed) else "start-failed"
            ctxs[label] = ctx

        u_res, l_res = await run_interleaved(
            ctxs["U"], ctxs["L"],
            lambda c: run_http_rps_trial(c["port"], origin.port, 24, 6, forward_proxy=False),
            lambda c: run_http_rps_trial(c["port"], origin.port, 300, 12, forward_proxy=False),
            has_p95=True,
        )
        u_fd = await drain_and_fd_delta(roles_u, ctxs["U"]["base_fd"])
        l_fd = await drain_and_fd_delta(roles_l, ctxs["L"]["base_fd"])
        ok = evaluate_comparative(stage, u_res, l_res, "rps", floor_l=RPS_FLOOR, has_p95=True)
        ok &= check_fd_gate(stage, u_fd, l_fd)
        return ok
    finally:
        await finish(roles_u)
        await finish(roles_l)
        await origin.close()


# ---------------------------------------------------------------------------
# Scenario 10: perf.sps-protocol-convert (HTTP->SOCKS, SOCKS->HTTP, SOCKS->SS)
# ---------------------------------------------------------------------------
async def scenario_sps_protocol_convert(binaries, work):
    stage = "perf.sps-protocol-convert"
    origin = TCPDigestOrigin()
    await origin.start()
    ss_method = "chacha20-ietf-poly1305"
    ss_key = secrets.token_hex(12)
    cases = [
        ("http-to-socks", "http", "socks", [], ["-S", "socks"], STREAM_FLOOR_MBPS),
        ("socks-to-http", "socks5", "http", [], ["-S", "http"], STREAM_FLOOR_MBPS),
        (
            "socks-to-ss",
            "socks5",
            "sps",
            ["-t", "tcp", "-h", ss_method, "-j", ss_key],
            ["-t", "tcp", "-T", "tcp", "-S", "ss", "-H", ss_method, "-J", ss_key],
            ENC_FLOOR_MBPS,
        ),
    ]
    ok = True
    try:
        for name, client_mode, parent_svc, parent_extra, entry_extra, floor_l in cases:
            sub_stage = f"{stage}.{name}"
            roles_u, roles_l = {}, {}
            try:
                ctxs = {}
                for label, roles in (("U", roles_u), ("L", roles_l)):
                    p_port = reserve_port()
                    e_port = reserve_port()
                    ctx = {"port": e_port, "roles": roles, "err": None, "base_fd": None}
                    try:
                        await spawn(roles, "parent", binaries[label], [
                            parent_svc, "-p", f"{LOOPBACK}:{p_port}", *parent_extra, "--max-conns-rate", "0",
                        ], work)
                        await spawn(roles, "entry", binaries[label], [
                            "sps", "-p", f"{LOOPBACK}:{e_port}", *entry_extra,
                            "-P", f"{LOOPBACK}:{p_port}", "--max-conns-rate", "0",
                        ], work)
                        await wait_for_sockets(roles, [
                            ("parent", "tcp", lambda f, p=p_port: f.local_port == p and f.state == "0A"),
                            ("entry", "tcp", lambda f, p=e_port: f.local_port == p and f.state == "0A"),
                        ])
                        ctx["base_fd"] = sum_role_fds(roles)
                    except (CheckFailed, OSError, TimeoutError) as exc:
                        ctx["err"] = str(exc) if isinstance(exc, CheckFailed) else "start-failed"
                    ctxs[label] = ctx

                u_res, l_res = await run_interleaved(
                    ctxs["U"], ctxs["L"],
                    lambda c, m=client_mode: run_stream_throughput_trial(m, c["port"], origin.port, 2, 512 * 1024),
                    lambda c, m=client_mode: run_stream_throughput_trial(m, c["port"], origin.port, 4, 4 * 1024 * 1024),
                )
                u_fd = await drain_and_fd_delta(roles_u, ctxs["U"]["base_fd"])
                l_fd = await drain_and_fd_delta(roles_l, ctxs["L"]["base_fd"])
                ok &= evaluate_comparative(sub_stage, u_res, l_res, "mbps", floor_l=floor_l)
                ok &= check_fd_gate(sub_stage, u_fd, l_fd)
            finally:
                await finish(roles_u)
                await finish(roles_l)
        report(stage, "PASS" if ok else "FAIL", "sps-protocol-convert-benchmarked")
        return ok
    finally:
        await origin.close()


# ---------------------------------------------------------------------------
# Scenario 11: perf.transports-stream (2-hop http across tls, tcps, ws, wss)
# ---------------------------------------------------------------------------
async def scenario_transports_stream(binaries, work):
    stage = "perf.transports-stream"
    origin = TCPDigestOrigin()
    await origin.start()
    cert_prefix = Path(work) / "perf-stream-tr"
    code, _ = await run_cli(binaries["U"], ["keygen", "-C", str(cert_prefix)], work, label="U", check=False)
    if code != 0 or not cert_prefix.with_suffix(".crt").is_file():
        await run_cli(binaries["L"], ["keygen", "-C", str(cert_prefix)], work, label="L")
    cert_args = ["-C", str(cert_prefix.with_suffix(".crt")), "-K", str(cert_prefix.with_suffix(".key"))]
    pw = secrets.token_hex(12)
    profiles = [
        ("tls", "tls", cert_args, cert_args),
        (
            "tcps",
            "tcps",
            ["--local-tcps-method", "aes-192-cfb", "-w", pw],
            ["--parent-tcps-method", "aes-192-cfb", "-W", pw],
        ),
        ("ws", "ws", [], []),
        ("wss", "wss", cert_args, cert_args),
    ]
    ok = True
    try:
        for name, transport, local_flags, parent_flags in profiles:
            sub_stage = f"{stage}.{name}"
            roles_u, roles_l = {}, {}
            try:
                ctxs = {}
                for label, roles in (("U", roles_u), ("L", roles_l)):
                    p_port = reserve_port()
                    e_port = reserve_port()
                    ctx = {"port": e_port, "roles": roles, "err": None, "base_fd": None}
                    try:
                        await spawn(roles, "parent", binaries[label], [
                            "http", "-p", f"{LOOPBACK}:{p_port}", "-t", transport,
                            *local_flags, "--max-conns-rate", "0",
                        ], work)
                        await spawn(roles, "entry", binaries[label], [
                            "http", "-p", f"{LOOPBACK}:{e_port}", "-t", "tcp", "--always",
                            "-P", f"{LOOPBACK}:{p_port}", "-T", transport,
                            *parent_flags, "--max-conns-rate", "0",
                        ], work)
                        await wait_for_sockets(roles, [
                            ("parent", "tcp", lambda f, p=p_port: f.local_port == p and f.state == "0A"),
                            ("entry", "tcp", lambda f, p=e_port: f.local_port == p and f.state == "0A"),
                        ])
                        ctx["base_fd"] = sum_role_fds(roles)
                    except (CheckFailed, OSError, TimeoutError) as exc:
                        ctx["err"] = str(exc) if isinstance(exc, CheckFailed) else "start-failed"
                    ctxs[label] = ctx

                u_res, l_res = await run_interleaved(
                    ctxs["U"], ctxs["L"],
                    lambda c: run_stream_throughput_trial("http", c["port"], origin.port, 2, 512 * 1024),
                    lambda c: run_stream_throughput_trial("http", c["port"], origin.port, 4, 4 * 1024 * 1024),
                )
                u_fd = await drain_and_fd_delta(roles_u, ctxs["U"]["base_fd"])
                l_fd = await drain_and_fd_delta(roles_l, ctxs["L"]["base_fd"])
                ok &= evaluate_comparative(sub_stage, u_res, l_res, "mbps", floor_l=ENC_FLOOR_MBPS)
                ok &= check_fd_gate(sub_stage, u_fd, l_fd)
            finally:
                await finish(roles_u)
                await finish(roles_l)
        report(stage, "PASS" if ok else "FAIL", "stream-transports-benchmarked")
        return ok
    finally:
        await origin.close()


# ---------------------------------------------------------------------------
# Scenario 12: perf.transports-mux-udp (2-hop http across kcp, quic, h2, h2c)
# ---------------------------------------------------------------------------
async def scenario_transports_mux_udp(binaries, work):
    stage = "perf.transports-mux-udp"
    origin = TCPDigestOrigin()
    await origin.start()
    cert_prefix = Path(work) / "perf-mux-tr"
    await run_cli(binaries["L"], ["keygen", "-C", str(cert_prefix), "-n", LOOPBACK], work, label="L")
    cert_args = ["-C", str(cert_prefix.with_suffix(".crt")), "-K", str(cert_prefix.with_suffix(".key"))]
    ok = True
    try:
        # Part A: KCP (U vs L, 8 MiB = 4 x 2 MiB)
        sub_kcp = f"{stage}.kcp"
        roles_u, roles_l = {}, {}
        try:
            ctxs = {}
            for label, roles in (("U", roles_u), ("L", roles_l)):
                p_port = reserve_port(socket.SOCK_DGRAM)
                e_port = reserve_port()
                ctx = {"port": e_port, "roles": roles, "err": None, "base_fd": None}
                try:
                    await spawn(roles, "parent", binaries[label], [
                        "http", "-p", f"{LOOPBACK}:{p_port}", "-t", "kcp", "--max-conns-rate", "0",
                    ], work)
                    await spawn(roles, "entry", binaries[label], [
                        "http", "-p", f"{LOOPBACK}:{e_port}", "-t", "tcp", "--always",
                        "-P", f"{LOOPBACK}:{p_port}", "-T", "kcp", "--max-conns-rate", "0",
                    ], work)
                    await wait_for_sockets(roles, [
                        ("parent", "udp", lambda f, p=p_port: f.local_port == p and f.state == "07"),
                        ("entry", "tcp", lambda f, p=e_port: f.local_port == p and f.state == "0A"),
                    ], settle=0.35)
                    ctx["base_fd"] = sum_role_fds(roles)
                except (CheckFailed, OSError, TimeoutError) as exc:
                    ctx["err"] = str(exc) if isinstance(exc, CheckFailed) else "start-failed"
                ctxs[label] = ctx

            u_res, l_res = await run_interleaved(
                ctxs["U"], ctxs["L"],
                lambda c: run_stream_throughput_trial("http", c["port"], origin.port, 2, 256 * 1024),
                lambda c: run_stream_throughput_trial("http", c["port"], origin.port, 4, 2 * 1024 * 1024),
            )
            u_fd = await drain_and_fd_delta(roles_u, ctxs["U"]["base_fd"])
            l_fd = await drain_and_fd_delta(roles_l, ctxs["L"]["base_fd"])
            ok &= evaluate_comparative(sub_kcp, u_res, l_res, "mbps", floor_l=KCP_FLOOR_MBPS)
            ok &= check_fd_gate(sub_kcp, u_fd, l_fd)
        finally:
            await finish(roles_u)
            await finish(roles_l)

        # Parts B/C/D: QUIC, H2, H2C (L-only, 8 MiB = 4 x 2 MiB)
        for name, proto, flags, floor_l in (
            ("quic", "udp", cert_args, ENC_FLOOR_MBPS),
            ("h2", "tcp", cert_args, ENC_FLOOR_MBPS),
            ("h2c", "tcp", [], STREAM_FLOOR_MBPS),
        ):
            sub_stage = f"{stage}.{name}"
            roles = {}
            try:
                p_port = reserve_port(socket.SOCK_DGRAM if proto == "udp" else socket.SOCK_STREAM)
                e_port = reserve_port()
                ctx = {"port": e_port, "roles": roles, "err": None, "base_fd": None}
                try:
                    await spawn(roles, "parent", binaries["L"], [
                        "http", "-p", f"{LOOPBACK}:{p_port}", "-t", name, *flags, "--max-conns-rate", "0",
                    ], work)
                    await spawn(roles, "entry", binaries["L"], [
                        "http", "-p", f"{LOOPBACK}:{e_port}", "-t", "tcp", "--always",
                        "-P", f"{LOOPBACK}:{p_port}", "-T", name, *flags, "--max-conns-rate", "0",
                    ], work)
                    p_state = "07" if proto == "udp" else "0A"
                    await wait_for_sockets(roles, [
                        ("parent", proto, lambda f, p=p_port, s=p_state: f.local_port == p and f.state == s),
                        ("entry", "tcp", lambda f, p=e_port: f.local_port == p and f.state == "0A"),
                    ], settle=0.35 if proto == "udp" else 0.15)
                    ctx["base_fd"] = sum_role_fds(roles)
                except (CheckFailed, OSError, TimeoutError) as exc:
                    ctx["err"] = str(exc) if isinstance(exc, CheckFailed) else "start-failed"

                l_val, l_p95, l_err = await run_single_l_trials(
                    ctx,
                    lambda c: run_stream_throughput_trial("http", c["port"], origin.port, 2, 256 * 1024),
                    lambda c: run_stream_throughput_trial("http", c["port"], origin.port, 4, 2 * 1024 * 1024),
                )
                l_fd = await drain_and_fd_delta(roles, ctx["base_fd"])
                ok &= evaluate_single_l(sub_stage, l_val, l_p95, l_err, "mbps", floor_l=floor_l)
                ok &= check_fd_gate(sub_stage, None, l_fd)
            finally:
                await finish(roles)

        report(stage, "PASS" if ok else "FAIL", "mux-udp-transports-benchmarked")
        return ok
    finally:
        await origin.close()


# ---------------------------------------------------------------------------
# Scenario 13: perf.stream-compress-encrypt (Snappy -m/-M & AES -z/-Z, 16 MiB)
# ---------------------------------------------------------------------------
async def scenario_stream_compress_encrypt(binaries, work):
    stage = "perf.stream-compress-encrypt"
    origin = TCPDigestOrigin()
    await origin.start()
    pw = secrets.token_hex(12)
    profiles = [
        ("snappy", ["-m"], ["-M"]),
        ("aes", ["-z", pw], ["-Z", pw]),
        ("combined", ["-m", "-z", pw], ["-M", "-Z", pw]),
    ]
    ok = True
    try:
        for name, local_flags, parent_flags in profiles:
            sub_stage = f"{stage}.{name}"
            roles_u, roles_l = {}, {}
            try:
                ctxs = {}
                for label, roles in (("U", roles_u), ("L", roles_l)):
                    p_port = reserve_port()
                    e_port = reserve_port()
                    ctx = {"port": e_port, "roles": roles, "err": None, "base_fd": None}
                    try:
                        await spawn(roles, "parent", binaries[label], [
                            "http", "-p", f"{LOOPBACK}:{p_port}", "-t", "tcp",
                            *local_flags, "--max-conns-rate", "0",
                        ], work)
                        await spawn(roles, "entry", binaries[label], [
                            "http", "-p", f"{LOOPBACK}:{e_port}", "-t", "tcp", "--always",
                            "-P", f"{LOOPBACK}:{p_port}", "-T", "tcp",
                            *parent_flags, "--max-conns-rate", "0",
                        ], work)
                        await wait_for_sockets(roles, [
                            ("parent", "tcp", lambda f, p=p_port: f.local_port == p and f.state == "0A"),
                            ("entry", "tcp", lambda f, p=e_port: f.local_port == p and f.state == "0A"),
                        ])
                        ctx["base_fd"] = sum_role_fds(roles)
                    except (CheckFailed, OSError, TimeoutError) as exc:
                        ctx["err"] = str(exc) if isinstance(exc, CheckFailed) else "start-failed"
                    ctxs[label] = ctx

                u_res, l_res = await run_interleaved(
                    ctxs["U"], ctxs["L"],
                    lambda c: run_stream_throughput_trial("http", c["port"], origin.port, 2, 512 * 1024),
                    lambda c: run_stream_throughput_trial("http", c["port"], origin.port, 4, 4 * 1024 * 1024),
                )
                u_fd = await drain_and_fd_delta(roles_u, ctxs["U"]["base_fd"])
                l_fd = await drain_and_fd_delta(roles_l, ctxs["L"]["base_fd"])
                ok &= evaluate_comparative(sub_stage, u_res, l_res, "mbps", floor_l=ENC_FLOOR_MBPS)
                ok &= check_fd_gate(sub_stage, u_fd, l_fd)
            finally:
                await finish(roles_u)
                await finish(roles_l)
        report(stage, "PASS" if ok else "FAIL", "stream-compress-encrypt-benchmarked")
        return ok
    finally:
        await origin.close()


# ---------------------------------------------------------------------------
# Scenario 14: perf.mux-udp-rps (bridge/server/client plain + --c compressed)
# ---------------------------------------------------------------------------
async def scenario_mux_udp_rps(binaries, work):
    stage = "perf.mux-udp-rps"
    origin = UDPEchoOrigin()
    await origin.start()
    ok = True
    try:
        # Part A: Plain TCP mux UDP (UUU vs LLL, 200 packets)
        sub_plain = f"{stage}.plain"
        roles_u, roles_l = {}, {}
        try:
            ctxs = {}
            for label, roles in (("U", roles_u), ("L", roles_l)):
                b_port = reserve_port()
                e_port = reserve_port(socket.SOCK_DGRAM)
                tkey = secrets.token_hex(8)
                ctx = {"port": e_port, "roles": roles, "err": None, "base_fd": None}
                try:
                    await spawn(roles, "bridge", binaries[label], [
                        "bridge", "-t", "tcp", "-p", f"{LOOPBACK}:{b_port}",
                    ], work)
                    await wait_for_sockets(roles, [("bridge", "tcp", lambda f, p=b_port: f.local_port == p and f.state == "0A")])
                    await spawn(roles, "client", binaries[label], [
                        "client", "-T", "tcp", "--k", tkey, "-P", f"{LOOPBACK}:{b_port}",
                    ], work)
                    await spawn(roles, "server", binaries[label], [
                        "server", "-T", "tcp", "--k", tkey, "-P", f"{LOOPBACK}:{b_port}",
                        "-r", f"udp://{LOOPBACK}:{e_port}@{LOOPBACK}:{origin.port}",
                    ], work)
                    await wait_for_sockets(
                        roles,
                        [
                            ("server", "udp", lambda f, p=e_port: f.local_port == p and f.state == "07"),
                            ("client", "tcp", lambda f, p=b_port: f.on_loopback and f.remote_port == p and f.state == "01"),
                        ],
                        max_wait=8.0,
                        settle=1.0 if label == "U" else 0.5,
                    )
                    ctx["base_fd"] = sum_role_fds(roles)
                except (CheckFailed, OSError, TimeoutError) as exc:
                    ctx["err"] = str(exc) if isinstance(exc, CheckFailed) else "start-failed"
                ctxs[label] = ctx

            u_res, l_res = await run_interleaved(
                ctxs["U"], ctxs["L"],
                lambda c: run_raw_udp_rps_trial(c["port"], 20, 4),
                lambda c: run_raw_udp_rps_trial(c["port"], 200, 4),
                has_p95=True,
            )
            u_fd = await drain_and_fd_delta(roles_u, ctxs["U"]["base_fd"])
            l_fd = await drain_and_fd_delta(roles_l, ctxs["L"]["base_fd"])
            ok &= evaluate_comparative(sub_plain, u_res, l_res, "pps", floor_l=RPS_FLOOR, has_p95=True)
            ok &= check_fd_gate(sub_plain, u_fd, l_fd)
        finally:
            await finish(roles_u)
            await finish(roles_l)

        # Part B: Snappy compressed mux UDP (--c, LLL, 200 packets)
        sub_comp = f"{stage}.compressed"
        roles_comp = {}
        try:
            b_port = reserve_port()
            e_port = reserve_port(socket.SOCK_DGRAM)
            tkey = secrets.token_hex(8)
            ctx = {"port": e_port, "roles": roles_comp, "err": None, "base_fd": None}
            try:
                await spawn(roles_comp, "bridge", binaries["L"], [
                    "bridge", "-t", "tcp", "-p", f"{LOOPBACK}:{b_port}",
                ], work)
                await wait_for_sockets(roles_comp, [("bridge", "tcp", lambda f, p=b_port: f.local_port == p and f.state == "0A")])
                await spawn(roles_comp, "client", binaries["L"], [
                    "client", "-T", "tcp", "--c", "--k", tkey, "-P", f"{LOOPBACK}:{b_port}",
                ], work)
                await spawn(roles_comp, "server", binaries["L"], [
                    "server", "-T", "tcp", "--c", "--k", tkey, "-P", f"{LOOPBACK}:{b_port}",
                    "-r", f"udp://{LOOPBACK}:{e_port}@{LOOPBACK}:{origin.port}",
                ], work)
                await wait_for_sockets(
                    roles_comp,
                    [
                        ("server", "udp", lambda f, p=e_port: f.local_port == p and f.state == "07"),
                        ("client", "tcp", lambda f, p=b_port: f.on_loopback and f.remote_port == p and f.state == "01"),
                    ],
                    max_wait=8.0,
                    settle=0.5,
                )
                ctx["base_fd"] = sum_role_fds(roles_comp)
            except (CheckFailed, OSError, TimeoutError) as exc:
                ctx["err"] = str(exc) if isinstance(exc, CheckFailed) else "start-failed"

            l_val, l_p95, l_err = await run_single_l_trials(
                ctx,
                lambda c: run_raw_udp_rps_trial(c["port"], 20, 4),
                lambda c: run_raw_udp_rps_trial(c["port"], 200, 4),
                has_p95=True,
            )
            l_fd = await drain_and_fd_delta(roles_comp, ctx["base_fd"])
            ok &= evaluate_single_l(sub_comp, l_val, l_p95, l_err, "pps", floor_l=RPS_FLOOR, has_p95=True)
            ok &= check_fd_gate(sub_comp, None, l_fd)
        finally:
            await finish(roles_comp)

        report(stage, "PASS" if ok else "FAIL", "mux-udp-rps-benchmarked")
        return ok
    finally:
        await origin.close()


# ---------------------------------------------------------------------------
# Scenario 15: perf.multi-tunnel (tbridge/tserver/tclient TLS/plain TCP + UDP)
# ---------------------------------------------------------------------------
async def scenario_multi_tunnel(binaries, work):
    stage = "perf.multi-tunnel"
    ok = True

    # Part A: 16 MiB TCP over native default TLS (UUU vs LLL; omits -t/-T since
    # official v15.2 tbridge/tserver/tclient use -t for timeout and TLS by default)
    tcp_origin = TCPDigestOrigin()
    await tcp_origin.start()
    roles_u, roles_l = {}, {}
    roles_plain = {}
    try:
        cert_prefix = Path(work) / "perf-multi"
        code, _ = await run_cli(binaries["U"], ["keygen", "-C", str(cert_prefix)], work, label="U", check=False)
        if code != 0 or not cert_prefix.with_suffix(".crt").is_file():
            await run_cli(binaries["L"], ["keygen", "-C", str(cert_prefix)], work, label="L")
        cert = str(cert_prefix.with_suffix(".crt"))
        key = str(cert_prefix.with_suffix(".key"))

        ctxs = {}
        for label, roles in (("U", roles_u), ("L", roles_l)):
            b_port = reserve_port()
            e_port = reserve_port()
            tkey = secrets.token_hex(8)
            ctx = {"port": e_port, "roles": roles, "err": None, "base_fd": None}
            try:
                await spawn(roles, "tbridge", binaries[label], [
                    "tbridge", "-C", cert, "-K", key, "-p", f"{LOOPBACK}:{b_port}",
                ], work)
                await wait_for_sockets(roles, [("tbridge", "tcp", lambda f, p=b_port: f.local_port == p and f.state == "0A")])
                await spawn(roles, "tclient", binaries[label], [
                    "tclient", "-C", cert, "-K", key, "--k", tkey, "-P", f"{LOOPBACK}:{b_port}",
                ], work)
                await spawn(roles, "tserver", binaries[label], [
                    "tserver", "-C", cert, "-K", key, "--k", tkey, "-P", f"{LOOPBACK}:{b_port}",
                    "-r", f"tcp://{LOOPBACK}:{e_port}@{LOOPBACK}:{tcp_origin.port}",
                ], work)
                await wait_for_sockets(
                    roles,
                    [
                        ("tserver", "tcp", lambda f, p=e_port: f.local_port == p and f.state == "0A"),
                        ("tclient", "tcp", lambda f, p=b_port: f.on_loopback and f.remote_port == p and f.state == "01"),
                    ],
                    max_wait=8.0,
                    settle=1.0 if label == "U" else 0.5,
                )
                ctx["base_fd"] = sum_role_fds(roles)
            except (CheckFailed, OSError, TimeoutError) as exc:
                ctx["err"] = str(exc) if isinstance(exc, CheckFailed) else "start-failed"
            ctxs[label] = ctx

        u_res, l_res = await run_interleaved(
            ctxs["U"], ctxs["L"],
            lambda c: run_stream_throughput_trial("raw", c["port"], tcp_origin.port, 2, 512 * 1024),
            lambda c: run_stream_throughput_trial("raw", c["port"], tcp_origin.port, 4, 4 * 1024 * 1024),
        )
        u_fd = await drain_and_fd_delta(roles_u, ctxs["U"]["base_fd"])
        l_fd = await drain_and_fd_delta(roles_l, ctxs["L"]["base_fd"])
        ok &= evaluate_comparative(f"{stage}.tls-tcp", u_res, l_res, "mbps", floor_l=ENC_FLOOR_MBPS)
        ok &= check_fd_gate(f"{stage}.tls-tcp", u_fd, l_fd)

        # Part A2: 16 MiB TCP over plain TCP (LLL; candidate extension -t tcp / -T tcp)
        b_port = reserve_port()
        e_port = reserve_port()
        tkey = secrets.token_hex(8)
        pctx = {"port": e_port, "roles": roles_plain, "err": None, "base_fd": None}
        try:
            await spawn(roles_plain, "tbridge", binaries["L"], [
                "tbridge", "-t", "tcp", "-p", f"{LOOPBACK}:{b_port}",
            ], work)
            await wait_for_sockets(roles_plain, [("tbridge", "tcp", lambda f, p=b_port: f.local_port == p and f.state == "0A")])
            await spawn(roles_plain, "tclient", binaries["L"], [
                "tclient", "-T", "tcp", "--k", tkey, "-P", f"{LOOPBACK}:{b_port}",
            ], work)
            await spawn(roles_plain, "tserver", binaries["L"], [
                "tserver", "-T", "tcp", "--k", tkey, "-P", f"{LOOPBACK}:{b_port}",
                "-r", f"tcp://{LOOPBACK}:{e_port}@{LOOPBACK}:{tcp_origin.port}",
            ], work)
            await wait_for_sockets(
                roles_plain,
                [
                    ("tserver", "tcp", lambda f, p=e_port: f.local_port == p and f.state == "0A"),
                    ("tclient", "tcp", lambda f, p=b_port: f.on_loopback and f.remote_port == p and f.state == "01"),
                ],
                max_wait=8.0,
                settle=0.5,
            )
            pctx["base_fd"] = sum_role_fds(roles_plain)
        except (CheckFailed, OSError, TimeoutError) as exc:
            pctx["err"] = str(exc) if isinstance(exc, CheckFailed) else "start-failed"

        l_val, l_p95, l_err = await run_single_l_trials(
            pctx,
            lambda c: run_stream_throughput_trial("raw", c["port"], tcp_origin.port, 2, 512 * 1024),
            lambda c: run_stream_throughput_trial("raw", c["port"], tcp_origin.port, 4, 4 * 1024 * 1024),
        )
        p_fd = await drain_and_fd_delta(roles_plain, pctx["base_fd"])
        ok &= evaluate_single_l(f"{stage}.plain-tcp", l_val, l_p95, l_err, "mbps", floor_l=STREAM_FLOOR_MBPS)
        ok &= check_fd_gate(f"{stage}.plain-tcp", None, p_fd)
    finally:
        await finish(roles_u)
        await finish(roles_l)
        await finish(roles_plain)
        await tcp_origin.close()

    # Part B: 200 UDP packets (LLL)
    udp_origin = UDPEchoOrigin()
    await udp_origin.start()
    roles_udp = {}
    try:
        b_port = reserve_port()
        e_port = reserve_port(socket.SOCK_DGRAM)
        tkey = secrets.token_hex(8)
        ctx = {"port": e_port, "roles": roles_udp, "err": None, "base_fd": None}
        try:
            await spawn(roles_udp, "tbridge", binaries["L"], [
                "tbridge", "-t", "tcp", "-p", f"{LOOPBACK}:{b_port}",
            ], work)
            await wait_for_sockets(roles_udp, [("tbridge", "tcp", lambda f, p=b_port: f.local_port == p and f.state == "0A")])
            await spawn(roles_udp, "tclient", binaries["L"], [
                "tclient", "-T", "tcp", "--k", tkey, "-P", f"{LOOPBACK}:{b_port}",
            ], work)
            await spawn(roles_udp, "tserver", binaries["L"], [
                "tserver", "-T", "tcp", "--k", tkey, "-P", f"{LOOPBACK}:{b_port}",
                "-r", f"udp://{LOOPBACK}:{e_port}@{LOOPBACK}:{udp_origin.port}",
            ], work)
            await wait_for_sockets(
                roles_udp,
                [
                    ("tserver", "udp", lambda f, p=e_port: f.local_port == p and f.state == "07"),
                    ("tclient", "tcp", lambda f, p=b_port: f.on_loopback and f.remote_port == p and f.state == "01"),
                ],
                max_wait=8.0,
                settle=0.5,
            )
            ctx["base_fd"] = sum_role_fds(roles_udp)
        except (CheckFailed, OSError, TimeoutError) as exc:
            ctx["err"] = str(exc) if isinstance(exc, CheckFailed) else "start-failed"

        l_val, l_p95, l_err = await run_single_l_trials(
            ctx,
            lambda c: run_raw_udp_rps_trial(c["port"], 20, 4),
            lambda c: run_raw_udp_rps_trial(c["port"], 200, 4),
            has_p95=True,
        )
        l_fd = await drain_and_fd_delta(roles_udp, ctx["base_fd"])
        ok &= evaluate_single_l(f"{stage}.udp", l_val, l_p95, l_err, "pps", floor_l=RPS_FLOOR, has_p95=True)
        # tunnel2 retains one dedicated bridge TCP connection + target UDP socket per
        # distinct client UDP source until udpIdleTimeout (12 sources * 5 FDs = 60 FDs);
        # allow 80 matching socks5-udp-cached while still catching per-datagram leaks.
        ok &= check_fd_gate(f"{stage}.udp", None, l_fd, max_delta=80)
    finally:
        await finish(roles_udp)
        await udp_origin.close()

    report(stage, "PASS" if ok else "FAIL", "multi-tunnel-benchmarked")
    return ok


# ---------------------------------------------------------------------------
# Scenario 16: perf.p2p-direct-udp-rps (LLL pudp://, SIGSTOP bridge, 200 pkts)
# ---------------------------------------------------------------------------
async def scenario_p2p_direct_udp_rps(binaries, work):
    stage = "perf.p2p-direct-udp-rps"
    origin = UDPEchoOrigin()
    await origin.start()
    roles = {}
    worker_socks = []
    try:
        b_port = reserve_dual_port()
        e_port = reserve_port(socket.SOCK_DGRAM)
        tkey = secrets.token_hex(8)
        await spawn(roles, "bridge", binaries["L"], [
            "bridge", "-t", "tcp", "--p2p", "-p", f"{LOOPBACK}:{b_port}",
        ], work)
        await wait_for_sockets(roles, [
            ("bridge", "tcp", lambda f: f.local_port == b_port and f.state == "0A"),
            ("bridge", "udp", lambda f: f.local_port == b_port and f.state == "07"),
        ])
        await spawn(roles, "client", binaries["L"], [
            "client", "-T", "tcp", "--p2p", "--k", tkey, "-P", f"{LOOPBACK}:{b_port}",
        ], work)
        await spawn(roles, "server", binaries["L"], [
            "server", "-T", "tcp", "--p2p", "--k", tkey, "-P", f"{LOOPBACK}:{b_port}",
            "-r", f"pudp://{LOOPBACK}:{e_port}@{LOOPBACK}:{origin.port}",
        ], work)
        await wait_for_sockets(
            roles,
            [
                ("server", "udp", lambda f: f.local_port == e_port and f.state == "07"),
                ("client", "tcp", lambda f: f.on_loopback and f.remote_port == b_port and f.state == "01"),
            ],
            max_wait=8.0,
            settle=0.8,
        )
        base_fd = sum_role_fds(roles)
        loop = asyncio.get_running_loop()
        dest = (LOOPBACK, e_port)
        workers = 4
        for _ in range(workers):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind((LOOPBACK, 0))
            s.setblocking(False)
            worker_socks.append(s)

        # Warm each worker's source port so its direct P2P UDP stream is active before SIGSTOP.
        async with asyncio.timeout(15):
            for wid, sock in enumerate(worker_socks):
                warm_pkt = struct.pack("!II", wid, 0xFFFF0000 + wid) + UDP_PAD
                await loop.sock_sendto(sock, warm_pkt, dest)
                resp, _ = await loop.sock_recvfrom(sock, 65535)
                if resp != warm_pkt:
                    raise CheckFailed("p2p-udp-warmup-mismatch")

        async def run_paused_udp(total_packets, salt):
            per_worker = total_packets // workers
            extra = total_packets % workers

            async def worker(wid, count):
                sock = worker_socks[wid]
                local_lats = []
                for seq in range(count):
                    payload = struct.pack("!II", salt + wid, seq) + UDP_PAD
                    t_pkt = time.perf_counter()
                    await loop.sock_sendto(sock, payload, dest)
                    resp, _ = await loop.sock_recvfrom(sock, 65535)
                    if resp != payload:
                        raise CheckFailed("p2p-udp-payload-mismatch")
                    local_lats.append(time.perf_counter() - t_pkt)
                return local_lats

            counts = [per_worker + (1 if i < extra else 0) for i in range(workers)]
            async with asyncio.timeout(TRIAL_TIMEOUT):
                with paused_bridge(roles["bridge"]):
                    t0 = time.perf_counter()
                    parts = await asyncio.gather(*(worker(i, c) for i, c in enumerate(counts) if c > 0))
                    elapsed = max(time.perf_counter() - t0, 1e-6)
            latencies = [lat for part in parts for lat in part]
            return total_packets / elapsed, percentile_ms(latencies, 95.0)

        await run_paused_udp(8, 100)
        samples = [await run_paused_udp(200, 200 + i * 10) for i in range(2)]
        best_pps, best_p95 = max(samples, key=lambda x: x[0])
        for sock in worker_socks:
            sock.close()
        worker_socks.clear()
        l_fd = await drain_and_fd_delta(roles, base_fd)
        report(
            f"{stage}.metrics",
            "INFO",
            f"lll-{best_pps:.1f}pps-p95-{best_p95:.2f}ms-floor-{RPS_FLOOR:.1f}pps",
        )
        ok = best_pps >= RPS_FLOOR
        if ok:
            report(stage, "PASS", f"direct-sigstop-bridge-{best_pps:.1f}pps")
        else:
            report(stage, "FAIL", f"direct-sigstop-bridge-{best_pps:.1f}pps-below-{RPS_FLOOR:.1f}pps")
        ok &= check_fd_gate(stage, None, l_fd)
        return ok
    except (CheckFailed, OSError, EOFError, TimeoutError, asyncio.IncompleteReadError) as exc:
        reason = str(exc) if isinstance(exc, CheckFailed) else f"p2p-udp-{type(exc).__name__.lower()}"
        report(stage, "FAIL", reason)
        return False
    finally:
        for sock in worker_socks:
            sock.close()
        await finish(roles)
        await origin.close()


# ---------------------------------------------------------------------------
# Scenario 17: perf.dns-qps (300 cached UDP, 200 TCP, 200 fwd+hosts UDP)
# ---------------------------------------------------------------------------
async def scenario_dns_qps(binaries, work):
    stage = "perf.dns-qps"
    origin = DNSBenchOrigin(answer_ip="192.0.2.99")
    await origin.start()
    roles_u, roles_l = {}, {}
    ok = True
    try:
        up_ip = socket.inet_aton("192.0.2.99")
        host_ip = socket.inet_aton("192.0.2.42")
        fwd_file = Path(work) / "dns-forward.rules"
        fwd_file.write_text(
            f"*.cached.bench.test {LOOPBACK}:{origin.port}\n"
            f"*.fwd.bench.test {LOOPBACK}:{origin.port}\n",
            encoding="ascii",
        )
        hosts_file = Path(work) / "dns-hosts.txt"
        hosts_file.write_text("192.0.2.42 host.bench.test\n", encoding="ascii")

        ctxs = {}
        for label, roles in (("U", roles_u), ("L", roles_l)):
            port = reserve_dual_port()
            cache_file = Path(work) / f"dns-cache-{label}.dat"
            ctx = {"port": port, "roles": roles, "err": None, "base_fd": None, "label": label}
            try:
                await spawn(roles, "dns", binaries[label], [
                    "dns", "--default", "direct", "-p", f"{LOOPBACK}:{port}",
                    "-q", f"{LOOPBACK}#{origin.port}", "-f", str(cache_file), "-e", "240",
                    "--hosts", str(hosts_file), "--forward", str(fwd_file),
                ], work)
                checks = [("dns", "udp", lambda f, p=port: f.local_port == p and f.state == "07")]
                if label == "L":
                    checks.append(("dns", "tcp", lambda f, p=port: f.local_port == p and f.state == "0A"))
                await wait_for_sockets(roles, checks, max_wait=6.0, settle=0.2)
                ctx["base_fd"] = sum_role_fds(roles)
            except (CheckFailed, OSError, TimeoutError) as exc:
                ctx["err"] = str(exc) if isinstance(exc, CheckFailed) else "start-failed"
            ctxs[label] = ctx

        # Part A: 300 cached UDP queries
        cached_warm = [("hot.cached.bench.test", up_ip)] * 8
        cached_batch = [("hot.cached.bench.test", up_ip)] * 300

        async def cached_trial(c):
            before = origin.query_count
            res = await run_dns_qps_trial(c["port"], cached_batch, "udp", 8)
            if c["label"] == "L" and origin.query_count != before:
                raise CheckFailed("dns-cache-miss-during-cached-trial")
            return res

        u_res, l_res = await run_interleaved(
            ctxs["U"], ctxs["L"],
            lambda c: run_dns_qps_trial(c["port"], cached_warm, "udp", 1),
            cached_trial,
            has_p95=True,
        )
        ok &= evaluate_comparative(f"{stage}.udp-cached", u_res, l_res, "qps", floor_l=RPS_FLOOR, has_p95=True)

        # Part B: 200 TCP DNS queries (note U may lack TCP DNS listener -> clean BASELINE_FAIL)
        tcp_seq = [0]

        def make_tcp_queries(count):
            tcp_seq[0] += 1
            tag = tcp_seq[0]
            return [(f"tcp-{tag}-{i}.fwd.bench.test", up_ip) for i in range(count)]

        u_res, l_res = await run_interleaved(
            ctxs["U"], ctxs["L"],
            lambda c: run_dns_qps_trial(c["port"], make_tcp_queries(16), "tcp", 4),
            lambda c: run_dns_qps_trial(c["port"], make_tcp_queries(200), "tcp", 8),
            has_p95=True,
        )
        ok &= evaluate_comparative(f"{stage}.tcp", u_res, l_res, "qps", floor_l=RPS_FLOOR, has_p95=True)

        # Part C: 200 forwarded + --hosts UDP queries
        fwd_seq = [0]

        def make_fwd_hosts_queries(count):
            fwd_seq[0] += 1
            tag = fwd_seq[0]
            out = []
            for i in range(count):
                if i % 2 == 0:
                    out.append((f"fwd-{tag}-{i}.fwd.bench.test", up_ip))
                else:
                    out.append(("host.bench.test", host_ip))
            return out

        u_res, l_res = await run_interleaved(
            ctxs["U"], ctxs["L"],
            lambda c: run_dns_qps_trial(c["port"], make_fwd_hosts_queries(16), "udp", 4),
            lambda c: run_dns_qps_trial(c["port"], make_fwd_hosts_queries(200), "udp", 8),
            has_p95=True,
        )
        ok &= evaluate_comparative(f"{stage}.udp-forward-hosts", u_res, l_res, "qps", floor_l=RPS_FLOOR, has_p95=True)

        u_fd = await drain_and_fd_delta(roles_u, ctxs["U"]["base_fd"])
        l_fd = await drain_and_fd_delta(roles_l, ctxs["L"]["base_fd"])
        ok &= check_fd_gate(stage, u_fd, l_fd)
        report(stage, "PASS" if ok else "FAIL", "dns-qps-benchmarked")
        return ok
    finally:
        await finish(roles_u)
        await finish(roles_l)
        await origin.close()


# ---------------------------------------------------------------------------
# Scenario 18: perf.lb-methods-rps (http 6 LB methods + rhttp batch)
# ---------------------------------------------------------------------------
async def scenario_lb_methods_rps(binaries, work):
    stage = "perf.lb-methods-rps"
    origin1 = HTTPEchoOrigin()
    origin2 = HTTPEchoOrigin()
    await origin1.start()
    await origin2.start()
    parent_roles = {}
    ok = True
    try:
        p1 = reserve_port()
        p2 = reserve_port()
        await spawn(parent_roles, "p1", binaries["L"], [
            "http", "-p", f"{LOOPBACK}:{p1}", "--max-conns-rate", "0",
        ], work)
        await spawn(parent_roles, "p2", binaries["L"], [
            "http", "-p", f"{LOOPBACK}:{p2}", "--max-conns-rate", "0",
        ], work)
        await wait_for_sockets(parent_roles, [
            ("p1", "tcp", lambda f: f.local_port == p1 and f.state == "0A"),
            ("p2", "tcp", lambda f: f.local_port == p2 and f.state == "0A"),
        ])

        # Comparative http 2-parent pool across 5 LB methods
        for method in ("roundrobin", "leastconn", "leasttime", "hash", "weight"):
            sub_stage = f"{stage}.http-{method}"
            p1_spec = f"{LOOPBACK}:{p1}?w=2" if method == "weight" else f"{LOOPBACK}:{p1}"
            p2_spec = f"{LOOPBACK}:{p2}?w=1" if method == "weight" else f"{LOOPBACK}:{p2}"
            roles_u, roles_l = {}, {}
            try:
                ctxs = {}
                for label, roles in (("U", roles_u), ("L", roles_l)):
                    e_port = reserve_port()
                    ctx = {"port": e_port, "roles": roles, "err": None, "base_fd": None}
                    try:
                        await spawn(roles, "entry", binaries[label], [
                            "http", "-p", f"{LOOPBACK}:{e_port}", "-T", "tcp", "--always",
                            "-P", p1_spec, "-P", p2_spec,
                            "--lb-method", method, "--lb-retrytime", "200", "--max-conns-rate", "0",
                        ], work)
                        await wait_for_sockets(
                            roles,
                            [("entry", "tcp", lambda f, p=e_port: f.local_port == p and f.state == "0A")],
                            settle=0.65,
                        )
                        ctx["base_fd"] = sum_role_fds(roles)
                    except (CheckFailed, OSError, TimeoutError) as exc:
                        ctx["err"] = str(exc) if isinstance(exc, CheckFailed) else "start-failed"
                    ctxs[label] = ctx

                u_res, l_res = await run_interleaved(
                    ctxs["U"], ctxs["L"],
                    lambda c: run_http_rps_trial(c["port"], origin1.port, 16, 4, forward_proxy=True),
                    lambda c: run_http_rps_trial(c["port"], origin1.port, 120, 8, forward_proxy=True),
                    has_p95=True,
                )
                u_fd = await drain_and_fd_delta(roles_u, ctxs["U"]["base_fd"])
                l_fd = await drain_and_fd_delta(roles_l, ctxs["L"]["base_fd"])
                ok &= evaluate_comparative(sub_stage, u_res, l_res, "rps", floor_l=RPS_FLOOR, has_p95=True)
                ok &= check_fd_gate(sub_stage, u_fd, l_fd)
            finally:
                await finish(roles_u)
                await finish(roles_l)

        # http --lb-method batch (L)
        sub_hbatch = f"{stage}.http-batch"
        roles_hb = {}
        try:
            e_port = reserve_port()
            ctx = {"port": e_port, "roles": roles_hb, "err": None, "base_fd": None}
            try:
                await spawn(roles_hb, "entry", binaries["L"], [
                    "http", "-p", f"{LOOPBACK}:{e_port}", "-T", "tcp", "--always",
                    "-P", f"{LOOPBACK}:{p1}", "-P", f"{LOOPBACK}:{p2}",
                    "--lb-method", "batch", "--lb-retrytime", "200", "--max-conns-rate", "0",
                ], work)
                await wait_for_sockets(
                    roles_hb,
                    [("entry", "tcp", lambda f, p=e_port: f.local_port == p and f.state == "0A")],
                    settle=0.65,
                )
                ctx["base_fd"] = sum_role_fds(roles_hb)
            except (CheckFailed, OSError, TimeoutError) as exc:
                ctx["err"] = str(exc) if isinstance(exc, CheckFailed) else "start-failed"

            l_val, l_p95, l_err = await run_single_l_trials(
                ctx,
                lambda c: run_http_rps_trial(c["port"], origin1.port, 16, 4, forward_proxy=True),
                lambda c: run_http_rps_trial(c["port"], origin1.port, 120, 8, forward_proxy=True),
                has_p95=True,
            )
            l_fd = await drain_and_fd_delta(roles_hb, ctx["base_fd"])
            ok &= evaluate_single_l(sub_hbatch, l_val, l_p95, l_err, "rps", floor_l=RPS_FLOOR, has_p95=True)
            ok &= check_fd_gate(sub_hbatch, None, l_fd)
        finally:
            await finish(roles_hb)

        # rhttp --lb-method batch (U vs L)
        sub_rbatch = f"{stage}.rhttp-batch"
        roles_u, roles_l = {}, {}
        try:
            ctxs = {}
            for label, roles in (("U", roles_u), ("L", roles_l)):
                port = reserve_port()
                cfg_path = Path(work) / f"rhttp-batch-{label}.toml"
                cfg_path.write_text(
                    f'[[host]]\n'
                    f'bind = "http://{LOOPBACK}:{port}/"\n'
                    f'target = "http://{LOOPBACK}:{origin1.port}/"\n'
                    f'upstream = "{LOOPBACK}:{origin1.port} {LOOPBACK}:{origin2.port}"\n'
                    f'timeout = 5000\n',
                    encoding="ascii",
                )
                ctx = {"port": port, "roles": roles, "err": None, "base_fd": None}
                try:
                    await spawn(roles, "rhttp", binaries[label], [
                        "rhttp", "-c", str(cfg_path), "--lb-method", "batch",
                    ], work)
                    await wait_for_sockets(
                        roles,
                        [("rhttp", "tcp", lambda f, p=port: f.local_port == p and f.state == "0A")],
                    )
                    ctx["base_fd"] = sum_role_fds(roles)
                except (CheckFailed, OSError, TimeoutError) as exc:
                    ctx["err"] = str(exc) if isinstance(exc, CheckFailed) else "start-failed"
                ctxs[label] = ctx

            u_res, l_res = await run_interleaved(
                ctxs["U"], ctxs["L"],
                lambda c: run_http_rps_trial(c["port"], origin1.port, 16, 4, forward_proxy=False),
                lambda c: run_http_rps_trial(c["port"], origin1.port, 120, 8, forward_proxy=False),
                has_p95=True,
            )
            u_fd = await drain_and_fd_delta(roles_u, ctxs["U"]["base_fd"])
            l_fd = await drain_and_fd_delta(roles_l, ctxs["L"]["base_fd"])
            ok &= evaluate_comparative(sub_rbatch, u_res, l_res, "rps", floor_l=RPS_FLOOR, has_p95=True)
            ok &= check_fd_gate(sub_rbatch, u_fd, l_fd)
        finally:
            await finish(roles_u)
            await finish(roles_l)

        report(stage, "PASS" if ok else "FAIL", "lb-methods-rps-benchmarked")
        return ok
    finally:
        await finish(parent_roles)
        await origin1.close()
        await origin2.close()


# ---------------------------------------------------------------------------
# Scenario 19: perf.jumper-chain (http --jumper http:// & socks --jumper socks5://)
# ---------------------------------------------------------------------------
async def scenario_jumper_chain(binaries, work):
    stage = "perf.jumper-chain"
    origin = TCPDigestOrigin()
    await origin.start()
    ok = True
    try:
        for name, svc, scheme, client_mode in (
            ("http", "http", "http", "http"),
            ("socks", "socks", "socks5", "socks5"),
        ):
            sub_stage = f"{stage}.{name}"
            roles_u, roles_l = {}, {}
            try:
                ctxs = {}
                for label, roles in (("U", roles_u), ("L", roles_l)):
                    p_port = reserve_port()
                    j_port = reserve_port()
                    e_port = reserve_port()
                    ctx = {"port": e_port, "roles": roles, "err": None, "base_fd": None}
                    try:
                        await spawn(roles, "parent", binaries[label], [
                            svc, "-p", f"{LOOPBACK}:{p_port}", "-t", "tcp", "--max-conns-rate", "0",
                        ], work)
                        await spawn(roles, "jump", binaries[label], [
                            svc, "-p", f"{LOOPBACK}:{j_port}", "--max-conns-rate", "0",
                        ], work)
                        await spawn(roles, "entry", binaries[label], [
                            svc, "-t", "tcp", "-p", f"{LOOPBACK}:{e_port}", "--always",
                            "-P", f"{LOOPBACK}:{p_port}", "-T", "tcp",
                            "--jumper", f"{scheme}://{LOOPBACK}:{j_port}", "--max-conns-rate", "0",
                        ], work)
                        await wait_for_sockets(roles, [
                            ("parent", "tcp", lambda f, p=p_port: f.local_port == p and f.state == "0A"),
                            ("jump", "tcp", lambda f, p=j_port: f.local_port == p and f.state == "0A"),
                            ("entry", "tcp", lambda f, p=e_port: f.local_port == p and f.state == "0A"),
                        ])
                        ctx["base_fd"] = sum_role_fds(roles)
                    except (CheckFailed, OSError, TimeoutError) as exc:
                        ctx["err"] = str(exc) if isinstance(exc, CheckFailed) else "start-failed"
                    ctxs[label] = ctx

                u_res, l_res = await run_interleaved(
                    ctxs["U"], ctxs["L"],
                    lambda c, m=client_mode: run_stream_throughput_trial(m, c["port"], origin.port, 2, 512 * 1024),
                    lambda c, m=client_mode: run_stream_throughput_trial(m, c["port"], origin.port, 4, 4 * 1024 * 1024),
                )
                u_fd = await drain_and_fd_delta(roles_u, ctxs["U"]["base_fd"])
                l_fd = await drain_and_fd_delta(roles_l, ctxs["L"]["base_fd"])
                ok &= evaluate_comparative(sub_stage, u_res, l_res, "mbps", floor_l=STREAM_FLOOR_MBPS)
                ok &= check_fd_gate(sub_stage, u_fd, l_fd)
            finally:
                await finish(roles_u)
                await finish(roles_l)
        report(stage, "PASS" if ok else "FAIL", "jumper-chain-benchmarked")
        return ok
    finally:
        await origin.close()


# ---------------------------------------------------------------------------
# Scenario 20: perf.auth-acl-ratelimit (Basic+ACL, --auth-url cache, socks -l 4M)
# ---------------------------------------------------------------------------
async def scenario_auth_acl_ratelimit(binaries, work):
    stage = "perf.auth-acl-ratelimit"
    ok = True
    secret = secrets.token_hex(12)
    cred = f"bench:{secret}"
    auth_hdr = b"Proxy-Authorization: Basic " + base64.b64encode(cred.encode("ascii")) + b"\r\n"

    # Part A: Basic Auth + ACL (-a + --only + --ip-allow, 200 reqs, U vs L)
    http_origin = HTTPEchoOrigin()
    await http_origin.start()
    roles_u, roles_l = {}, {}
    try:
        only_file = Path(work) / "only.txt"
        only_file.write_text(LOOPBACK + "\n", encoding="ascii")
        allow_file = Path(work) / "ip-allow.txt"
        allow_file.write_text(LOOPBACK + "\n", encoding="ascii")

        ctxs = {}
        for label, roles in (("U", roles_u), ("L", roles_l)):
            port = reserve_port()
            ctx = {"port": port, "roles": roles, "err": None, "base_fd": None}
            try:
                await spawn(roles, "http", binaries[label], [
                    "http", "-p", f"{LOOPBACK}:{port}", "-a", cred,
                    "--only", str(only_file), "--ip-allow", str(allow_file),
                    "--max-conns-rate", "0",
                ], work)
                await wait_for_sockets(roles, [("http", "tcp", lambda f, p=port: f.local_port == p and f.state == "0A")])
                ctx["base_fd"] = sum_role_fds(roles)
            except (CheckFailed, OSError, TimeoutError) as exc:
                ctx["err"] = str(exc) if isinstance(exc, CheckFailed) else "start-failed"
            ctxs[label] = ctx

        # Verify unauthenticated request is rejected with 407 on L.
        if ctxs["L"]["err"] is None:
            try:
                reader, writer = await asyncio.open_connection(LOOPBACK, ctxs["L"]["port"])
                try:
                    writer.write(
                        f"GET http://{LOOPBACK}:{http_origin.port}/denied HTTP/1.1\r\n"
                        f"Host: {LOOPBACK}:{http_origin.port}\r\nConnection: close\r\n\r\n".encode("ascii")
                    )
                    await writer.drain()
                    head = await reader.readuntil(b"\r\n\r\n")
                    if not re.match(rb"HTTP/1\.[01] 407\b", head):
                        ctxs["L"]["err"] = "basic-auth-not-enforced"
                finally:
                    writer.close()
                    with contextlib.suppress(OSError):
                        await writer.wait_closed()
            except (OSError, EOFError, asyncio.IncompleteReadError):
                ctxs["L"]["err"] = "basic-auth-probe-io"

        u_res, l_res = await run_interleaved(
            ctxs["U"], ctxs["L"],
            lambda c: run_http_rps_trial(c["port"], http_origin.port, 16, 4, forward_proxy=True, extra_headers=auth_hdr),
            lambda c: run_http_rps_trial(c["port"], http_origin.port, 200, 8, forward_proxy=True, extra_headers=auth_hdr),
            has_p95=True,
        )
        u_fd = await drain_and_fd_delta(roles_u, ctxs["U"]["base_fd"])
        l_fd = await drain_and_fd_delta(roles_l, ctxs["L"]["base_fd"])
        ok &= evaluate_comparative(f"{stage}.basic-acl", u_res, l_res, "rps", floor_l=RPS_FLOOR, has_p95=True)
        ok &= check_fd_gate(f"{stage}.basic-acl", u_fd, l_fd)
    finally:
        await finish(roles_u)
        await finish(roles_l)

    # Part B: --auth-url + --auth-cache 60 (L, 200 reqs)
    auth_api = AuthCallbackOrigin("bench", secret)
    await auth_api.start()
    roles_auth = {}
    try:
        port = reserve_port()
        ctx = {"port": port, "roles": roles_auth, "err": None, "base_fd": None}
        try:
            await spawn(roles_auth, "http", binaries["L"], [
                "http", "-p", f"{LOOPBACK}:{port}",
                "--auth-url", f"http://{LOOPBACK}:{auth_api.port}/auth",
                "--auth-cache", "60", "--max-conns-rate", "0",
            ], work)
            await wait_for_sockets(roles_auth, [("http", "tcp", lambda f, p=port: f.local_port == p and f.state == "0A")])
            ctx["base_fd"] = sum_role_fds(roles_auth)
            # Prime cache with 1 serial request before concurrent load.
            await run_http_rps_trial(
                port, http_origin.port, 1, 1,
                forward_proxy=True, extra_headers=auth_hdr, fixed_path=b"/cached-bench",
            )
        except (CheckFailed, OSError, TimeoutError) as exc:
            ctx["err"] = str(exc) if isinstance(exc, CheckFailed) else "start-failed"

        l_val, l_p95, l_err = await run_single_l_trials(
            ctx,
            lambda c: run_http_rps_trial(
                c["port"], http_origin.port, 16, 4,
                forward_proxy=True, extra_headers=auth_hdr, fixed_path=b"/cached-bench",
            ),
            lambda c: run_http_rps_trial(
                c["port"], http_origin.port, 200, 8,
                forward_proxy=True, extra_headers=auth_hdr, fixed_path=b"/cached-bench",
            ),
            has_p95=True,
        )
        if l_err is None and (auth_api.calls < 1 or auth_api.calls > 4):
            l_err = f"auth-cache-unexpected-calls-{auth_api.calls}"
        l_fd = await drain_and_fd_delta(roles_auth, ctx["base_fd"])
        sub_auth = f"{stage}.auth-url-cached"
        if l_err is not None:
            report(sub_auth, "FAIL", l_err)
            ok = False
        else:
            report(
                f"{sub_auth}.metrics",
                "INFO",
                f"l-{l_val:.1f}rps-p95-{l_p95:.2f}ms-authcalls-{auth_api.calls}-floor-{RPS_FLOOR:.1f}rps",
            )
            if l_val < RPS_FLOOR:
                report(sub_auth, "FAIL", f"candidate-{l_val:.1f}rps-below-floor-{RPS_FLOOR:.1f}rps")
                ok = False
            else:
                report(sub_auth, "PASS", f"cached-authcalls-{auth_api.calls}-{l_val:.1f}rps")
        ok &= check_fd_gate(sub_auth, None, l_fd)
    finally:
        await finish(roles_auth)
        await auth_api.close()
        await http_origin.close()

    # Part C: socks rate-limiter accuracy (-l 4M, 8 MiB steady-state transfer)
    rl_origin = PrimedTCPDigestOrigin()
    await rl_origin.start()
    roles_rl = {}
    sub_rl = f"{stage}.socks-ratelimit"
    try:
        port = reserve_port()
        await spawn(roles_rl, "socks", binaries["L"], [
            "socks", "-p", f"{LOOPBACK}:{port}", "-l", "4M", "--max-conns-rate", "0",
        ], work)
        await wait_for_sockets(roles_rl, [("socks", "tcp", lambda f, p=port: f.local_port == p and f.state == "0A")])
        base_fd = sum_role_fds(roles_rl)
        loop = asyncio.get_running_loop()
        primer_bytes = 4 * 1024 * 1024
        measured_bytes = 8 * 1024 * 1024
        nonce = secrets.token_bytes(8)
        async with asyncio.timeout(TRIAL_TIMEOUT):
            sock = await open_proxy_stream(loop, "socks5", port, rl_origin.port)
            try:
                await loop.sock_sendall(sock, struct.pack("!QQ8s", primer_bytes, measured_bytes, nonce))
                sent = 0
                block_len = len(RANDOM_BLOCK)
                while sent < primer_bytes:
                    off = sent % block_len
                    step = min(SOCK_CHUNK, block_len - off, primer_bytes - sent)
                    await loop.sock_sendall(sock, RANDOM_VIEW[off : off + step])
                    sent += step
                if await sock_read_exact(loop, sock, 8) != nonce:
                    raise CheckFailed("ratelimit-primer-barrier")
                t0 = time.perf_counter()
                await send_hashed_stream(loop, sock, measured_bytes, nonce)
                elapsed = max(time.perf_counter() - t0, 1e-6)
            finally:
                sock.close()
        mbps = (measured_bytes / (1024.0 * 1024.0)) / elapsed
        report(
            f"{sub_rl}.metrics",
            "INFO",
            f"l-{mbps:.2f}mbps-8mib-{elapsed:.2f}s-target-4.00mbps",
        )
        if 2.0 <= mbps <= 5.5:
            report(sub_rl, "PASS", f"bounded-{mbps:.2f}mbps-in-2.0-5.5")
        else:
            report(sub_rl, "FAIL", f"rate-{mbps:.2f}mbps-outside-2.0-5.5")
            ok = False
        l_fd = await drain_and_fd_delta(roles_rl, base_fd)
        ok &= check_fd_gate(sub_rl, None, l_fd)
    except (CheckFailed, OSError, EOFError, TimeoutError, asyncio.IncompleteReadError) as exc:
        reason = str(exc) if isinstance(exc, CheckFailed) else f"ratelimit-{type(exc).__name__.lower()}"
        report(sub_rl, "FAIL", reason)
        ok = False
    finally:
        await finish(roles_rl)
        await rl_origin.close()

    report(stage, "PASS" if ok else "FAIL", "auth-acl-ratelimit-benchmarked")
    return ok


# ---------------------------------------------------------------------------
# Scenario 21: perf.tools-keygen (keygen latency, tools -a s5udp, tools -a port)
# ---------------------------------------------------------------------------
async def scenario_tools_keygen(binaries, work):
    stage = "perf.tools-keygen"
    ok = True

    # Part A: keygen latency over 3 interleaved runs (U vs L)
    sub_kg = f"{stage}.keygen"
    kg_samples = {"U": [], "L": []}
    kg_err = {"U": None, "L": None}
    for i in range(3):
        for label in ("U", "L"):
            if kg_err[label] is not None:
                continue
            prefix = Path(work) / f"kg-{label}-{i}"
            try:
                t0 = time.perf_counter()
                code, _ = await run_cli(binaries[label], ["keygen", "-C", str(prefix)], work, label=label, check=False)
                dt = time.perf_counter() - t0
                if code != 0 or not prefix.with_suffix(".crt").is_file() or not prefix.with_suffix(".key").is_file():
                    kg_err[label] = "keygen-failed"
                elif prefix.with_suffix(".crt").stat().st_size == 0 or prefix.with_suffix(".key").stat().st_size == 0:
                    kg_err[label] = "keygen-empty-output"
                else:
                    kg_samples[label].append(dt)
            except (CheckFailed, OSError, TimeoutError) as exc:
                kg_err[label] = str(exc) if isinstance(exc, CheckFailed) else "keygen-io"

    if kg_err["L"] is not None or not kg_samples["L"]:
        if kg_err["U"] is not None:
            report(f"{sub_kg}.upstream", "BASELINE_FAIL", kg_err["U"])
        report(sub_kg, "FAIL", kg_err["L"] or "no-samples")
        ok = False
    else:
        l_med, l_avg = median_avg_ms(kg_samples["L"])
        if kg_err["U"] is not None or not kg_samples["U"]:
            report(f"{sub_kg}.upstream", "BASELINE_FAIL", kg_err["U"] or "no-samples")
            report(f"{sub_kg}.metrics", "INFO", f"u-baseline-fail-l-med-{l_med:.1f}ms-avg-{l_avg:.1f}ms")
        else:
            u_med, u_avg = median_avg_ms(kg_samples["U"])
            report(
                f"{sub_kg}.metrics",
                "INFO",
                f"u-med-{u_med:.1f}ms-avg-{u_avg:.1f}ms-l-med-{l_med:.1f}ms-avg-{l_avg:.1f}ms",
            )
        if l_med < 5000.0:
            report(sub_kg, "PASS", f"keygen-med-{l_med:.1f}ms")
        else:
            report(sub_kg, "FAIL", f"keygen-slow-{l_med:.1f}ms")
            ok = False

    # Part B: tools -a s5udp latency (U vs L against resident L socks --udp + in-process UDP DNS mock)
    sub_s5 = f"{stage}.s5udp"
    dns_ip = "203.0.113.42"
    dns_origin = DNSBenchOrigin(answer_ip=dns_ip)
    await dns_origin.start()
    s5_roles = {}
    try:
        s5_port = reserve_port()
        await spawn(s5_roles, "socks", binaries["L"], [
            "socks", "-p", f"{LOOPBACK}:{s5_port}", "--udp", "--max-conns-rate", "0",
        ], work)
        await wait_for_sockets(s5_roles, [("socks", "tcp", lambda f, p=s5_port: f.local_port == p and f.state == "0A")])
        base_fd = sum_role_fds(s5_roles)
        s5_samples = {"U": [], "L": []}
        s5_err = {"U": None, "L": None}
        args_s5 = [
            "tools", "-a", "s5udp",
            "--s5addr", f"{LOOPBACK}:{s5_port}",
            "--s5dns", f"{LOOPBACK}:{dns_origin.port}",
            "--s5domain", "s5udp.bench.test",
        ]
        for _ in range(3):
            for label in ("U", "L"):
                if s5_err[label] is not None:
                    continue
                try:
                    t0 = time.perf_counter()
                    code, out = await run_cli(binaries[label], args_s5, work, label=label, check=False)
                    dt = time.perf_counter() - t0
                    if code != 0:
                        s5_err[label] = "s5udp-exit"
                    elif dns_ip.encode("ascii") not in out:
                        s5_err[label] = "s5udp-missing-record"
                    else:
                        s5_samples[label].append(dt)
                except (CheckFailed, OSError, TimeoutError) as exc:
                    s5_err[label] = str(exc) if isinstance(exc, CheckFailed) else "s5udp-io"

        if s5_err["L"] is not None or not s5_samples["L"]:
            if s5_err["U"] is not None:
                report(f"{sub_s5}.upstream", "BASELINE_FAIL", s5_err["U"])
            report(sub_s5, "FAIL", s5_err["L"] or "no-samples")
            ok = False
        else:
            l_med, l_avg = median_avg_ms(s5_samples["L"])
            if s5_err["U"] is not None or not s5_samples["U"]:
                report(f"{sub_s5}.upstream", "BASELINE_FAIL", s5_err["U"] or "no-samples")
                report(f"{sub_s5}.metrics", "INFO", f"u-baseline-fail-l-med-{l_med:.1f}ms-avg-{l_avg:.1f}ms")
            else:
                u_med, u_avg = median_avg_ms(s5_samples["U"])
                report(
                    f"{sub_s5}.metrics",
                    "INFO",
                    f"u-med-{u_med:.1f}ms-avg-{u_avg:.1f}ms-l-med-{l_med:.1f}ms-avg-{l_avg:.1f}ms",
                )
            if l_med < 5000.0:
                report(sub_s5, "PASS", f"s5udp-med-{l_med:.1f}ms")
            else:
                report(sub_s5, "FAIL", f"s5udp-slow-{l_med:.1f}ms")
                ok = False
        l_fd = await drain_and_fd_delta(s5_roles, base_fd)
        ok &= check_fd_gate(sub_s5, None, l_fd)
    except (CheckFailed, OSError, TimeoutError) as exc:
        report(sub_s5, "FAIL", str(exc) if isinstance(exc, CheckFailed) else "s5udp-setup-failed")
        ok = False
    finally:
        await finish(s5_roles)
        await dns_origin.close()

    # Part C: tools -a port latency (L, 3 runs)
    sub_port = f"{stage}.port"
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind((LOOPBACK, 0))
        listener.listen(8)
        open_port = listener.getsockname()[1]
        port_samples = []
        port_err = None
        for _ in range(3):
            try:
                t0 = time.perf_counter()
                code, out = await run_cli(
                    binaries["L"],
                    ["tools", "-a", "port", "-H", LOOPBACK, "-p", str(open_port), "-t", "2s"],
                    work, label="L", check=False,
                )
                dt = time.perf_counter() - t0
                if code != 0 or b"OPEN" not in out:
                    port_err = "tools-port-failed"
                    break
                port_samples.append(dt)
            except (CheckFailed, OSError, TimeoutError) as exc:
                port_err = str(exc) if isinstance(exc, CheckFailed) else "tools-port-io"
                break
    if port_err is not None or not port_samples:
        report(sub_port, "FAIL", port_err or "no-samples")
        ok = False
    else:
        l_med, l_avg = median_avg_ms(port_samples)
        report(f"{sub_port}.metrics", "INFO", f"l-med-{l_med:.1f}ms-avg-{l_avg:.1f}ms")
        if l_med < 5000.0:
            report(sub_port, "PASS", f"port-open-med-{l_med:.1f}ms")
        else:
            report(sub_port, "FAIL", f"port-slow-{l_med:.1f}ms")
            ok = False

    report(stage, "PASS" if ok else "FAIL", "tools-keygen-benchmarked")
    return ok


async def main(args):
    loop = asyncio.get_running_loop()
    running = asyncio.current_task()

    def cancel_once():
        if not running.cancelling():
            running.cancel()

    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, cancel_once)
    try:
        binaries = preflight(args)
        report("setup", "PASS", "pinned-upstream-distinct-candidate-isolated-loopback")

        with tempfile.TemporaryDirectory(prefix="goproxy-perf-") as fixture:
            tcp_has_rate_flag = {}
            for label in ("U", "L"):
                _, out = await run_cli(binaries[label], ["tcp", "--help"], fixture, label=label, check=False)
                tcp_has_rate_flag[label] = b"max-conns-rate" in help_flags(out)

            scenarios = [
                ("perf.http-connect-throughput", lambda w: scenario_http_connect_throughput(binaries, w)),
                ("perf.http-forward-rps", lambda w: scenario_http_forward_rps(binaries, w)),
                ("perf.socks5-tcp-throughput", lambda w: scenario_socks5_tcp_throughput(binaries, w)),
                ("perf.socks5-udp-cached-rps", lambda w: scenario_socks5_udp_cached_rps(binaries, w)),
                ("perf.sps-ss-gcm", lambda w: scenario_sps_ss_gcm(binaries, w)),
                ("perf.tcp-udp-forward", lambda w: scenario_tcp_udp_forward(binaries, w, tcp_has_rate_flag)),
                ("perf.mux-tls-throughput", lambda w: scenario_mux_tls_throughput(binaries, w)),
                ("perf.p2p-direct-throughput", lambda w: scenario_p2p_direct_throughput(binaries, w)),
                ("perf.rhttp-rps", lambda w: scenario_rhttp_rps(binaries, w)),
                ("perf.sps-protocol-convert", lambda w: scenario_sps_protocol_convert(binaries, w)),
                ("perf.transports-stream", lambda w: scenario_transports_stream(binaries, w)),
                ("perf.transports-mux-udp", lambda w: scenario_transports_mux_udp(binaries, w)),
                ("perf.stream-compress-encrypt", lambda w: scenario_stream_compress_encrypt(binaries, w)),
                ("perf.mux-udp-rps", lambda w: scenario_mux_udp_rps(binaries, w)),
                ("perf.multi-tunnel", lambda w: scenario_multi_tunnel(binaries, w)),
                ("perf.p2p-direct-udp-rps", lambda w: scenario_p2p_direct_udp_rps(binaries, w)),
                ("perf.dns-qps", lambda w: scenario_dns_qps(binaries, w)),
                ("perf.lb-methods-rps", lambda w: scenario_lb_methods_rps(binaries, w)),
                ("perf.jumper-chain", lambda w: scenario_jumper_chain(binaries, w)),
                ("perf.auth-acl-ratelimit", lambda w: scenario_auth_acl_ratelimit(binaries, w)),
                ("perf.tools-keygen", lambda w: scenario_tools_keygen(binaries, w)),
            ]

            all_ok = True
            t_start = time.perf_counter()
            async with asyncio.timeout(OVERALL_TIMEOUT):
                for name, fn in scenarios:
                    try:
                        with tempfile.TemporaryDirectory(prefix="goproxy-perf-case-", dir=fixture) as case_work:
                            async with asyncio.timeout(SCENARIO_TIMEOUT):
                                passed = await fn(case_work)
                                all_ok &= bool(passed)
                    except TimeoutError:
                        report(name, "FAIL", "scenario-deadline")
                        all_ok = False
                    except CheckFailed as exc:
                        reason = str(exc)
                        report(name, "FAIL", reason)
                        if reason.startswith("child-cleanup-"):
                            return 1
                        all_ok = False
                    except OSError:
                        report(name, "FAIL", "scenario-io-error")
                        all_ok = False
            wall = time.perf_counter() - t_start
            report("perf.walltime", "INFO", f"elapsed-{wall:.1f}s")
            return 0 if all_ok else 1
    finally:
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.remove_signal_handler(sig)


if __name__ == "__main__":
    parser = Arguments(prog="perf_cli_e2e", allow_abbrev=False)
    parser.add_argument("--upstream", required=True, help="official v15.2 executable")
    parser.add_argument("--candidate", "--local", required=True, help="candidate executable")
    cli_args = parser.parse_args()
    exit_code = 1
    try:
        exit_code = asyncio.run(main(cli_args))
    except CheckFailed as error:
        report("setup", "FAIL", str(error))
    except (KeyboardInterrupt, asyncio.CancelledError):
        report("run", "FAIL", "interrupted")
    except TimeoutError:
        report("run", "FAIL", "overall-deadline")
    except OSError:
        report("setup", "FAIL", "local-resource-unavailable")
    except Exception:
        report("run", "FAIL", "internal-error")
    report("run", "PASS" if exit_code == 0 else "FAIL", "perf-matrix")
    sys.exit(exit_code)
