#!/usr/bin/env python3
"""Hosted CLI interop test for the free v15.2 Linux amd64 release.

Run with Python 3.11+ as a non-root user in a network namespace containing
only lo (for example, a workflow container started with --network none).
Stage the executables required by the selected family before entering that namespace.

python3 tunnel_cli_e2e.py --upstream /bin/upstream-proxy --candidate /bin/local-proxy
The default --scope supported exercises candidate tunnels and the synthetic
cluster controller independently. --scope vendor selects strict v15.2 matrices.
Other switches include --family rhttp (or all), --udp and --plain-only.
The rhttp fixture binds HTTP port 80 as the unprivileged workflow user and
resolves its synthetic virtual host on loopback.
The redir family also requires the workflow's source-scoped netns NAT rule.

Matrix letters are ordered server, bridge, client. U is the pinned free CLI
and L is the candidate. Vendor scope selects the transport from U's help.
Supported scope uses L's help and certificates. By default its multi family
checks plaintext and the original default TLS transport.
The transport suite runs a real HTTP proxy chain. Its two letters denote
the entry and parent processes, in that order.
Both scopes require the candidate DNS controls, negative cases and healthy
fixtures. Supported scope reports the recorded missing official DNS positives
as blocked comparisons. A valid reference still requires parity, including
resolver answers, CONNECT termination and actual origin replies. Vendor scope
also fails the matrix for a missing official positive.
"""

import argparse
import asyncio
import base64
from collections import Counter
import contextlib
import ctypes
from dataclasses import dataclass, field
from datetime import datetime
import errno
import gzip
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
from typing import NamedTuple
from urllib.parse import parse_qs, unquote_to_bytes, urlencode, urlsplit


LOOPBACK = "127.0.0.1"
UPSTREAM_SHA256 = "56fbaeb7b87c5c1edfd34def168a58c0235e7fb84aba00feee6120b6ec67707e"
FAMILIES = {"mux": ("server", "bridge", "client"), "multi": ("tserver", "tbridge", "tclient")}
CASES = ("UUU", "LLL", "LUU", "ULU", "UUL")  # server, bridge, client
REQUEST_SIZE = 513
REPLY_SIZE = 769
UDP_CASES = ("udp", "udp-sources", "udp-empty-request", "udp-empty-reply", "udp-default-flag")
BRIDGE_HEAD_START = 2
ROUTE_HEAD_START = 6
EXCHANGE_TIMEOUT = 12
RUN_TIMEOUT = 680


class CheckFailed(Exception):
    """Only raise with a fixed, public criterion name."""


def report(stage, verdict, criterion):
    print(f"stage={stage} result={verdict} criterion={criterion}", flush=True)


class Arguments(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "stage=setup result=FAIL criterion=arguments\n")


def preflight(args, *, candidate_only=False):
    if sys.platform != "linux" or sys.version_info < (3, 11):
        raise CheckFailed("linux-python311-required")
    if os.geteuid() == 0:
        raise CheckFailed("nonroot-required")
    if {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise CheckFailed("loopback-only-network-required")
    status = Path("/proc/self/status").read_text().splitlines()
    if not any(line.split() == ["CapEff:", "0000000000000000"] for line in status):
        raise CheckFailed("unprivileged-process-required")
    # Linux PR_SET_NO_NEW_PRIVS is inherited across both fork and exec.
    if ctypes.CDLL(None).prctl(38, 1, 0, 0, 0) != 0:
        raise CheckFailed("no-new-privileges")

    inputs = {"L": args.candidate} if candidate_only else {"U": args.upstream, "L": args.candidate}
    binaries = {}
    for label, value in inputs.items():
        if not value:
            raise CheckFailed("upstream-executable-required")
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


def owned_sockets(pid, proto, *, local_host=LOOPBACK):
    """Intersect namespace socket tables with this child's open descriptors."""
    proc = Path("/proc") / str(pid)
    sockets = set()
    for fd in (proc / "fd").iterdir():
        with contextlib.suppress(FileNotFoundError):
            link = os.readlink(fd)
            if link.startswith("socket:["):
                sockets.add(link[8:-1])
    # Linux amd64 procfs encodes 127.0.0.1, its IPv4-mapped form and ::1 this way.
    local_addresses = ({"00000000000000000000000001000000"} if local_host == "::1" else
                       {"0100007F", "0000000000000000FFFF00000100007F"})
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


def verify_path(roles, proto, entry_port, bridge_port, target_port, peer, mapping_tap=None):
    try:
        tcp = {role: owned_sockets(proc.pid, "tcp") for role, proc in roles.items()}
        route = tcp if proto == "tcp" else {
            role: owned_sockets(roles[role].pid, "udp") for role in ("server", "client")
        }
    except OSError:
        raise CheckFailed("socket-ownership-unavailable") from None
    # TCP_LISTEN = 0A, UDP unconnected = 07, TCP_ESTABLISHED = 01.
    if Flow(True, bridge_port, 0, "0A") not in tcp["bridge"]:
        raise CheckFailed("bridge-loopback-listener")
    if Flow(True, entry_port, 0, "0A" if proto == "tcp" else "07") not in route["server"]:
        raise CheckFailed("server-loopback-listener")
    bridge_peers = {
        flow.remote_port for flow in tcp["bridge"]
        if flow.on_loopback and flow.local_port == bridge_port and flow.state == "01"
    }
    for role in ("server", "client"):
        port, peers = bridge_port, bridge_peers
        if mapping_tap is not None and role == "server":
            port = mapping_tap.port
            peers = {src for src, dst in mapping_tap.links if dst in bridge_peers}
        if not any(
            flow.on_loopback and flow.state == "01" and flow.remote_port == port
            and flow.local_port in peers for flow in tcp[role]
        ):
            raise CheckFailed(f"{role}-bridge-connection")
    # A UDP client can use either a connected socket or sendto/recvfrom.
    remote_ports = {target_port, 0} if proto == "udp" else {target_port}
    if peer[0] != LOOPBACK or not any(
        flow.local_port == peer[1] and flow.remote_port in remote_ports for flow in route["client"]
    ):
        raise CheckFailed("target-peer-is-not-cli-client")


async def read_exact(sock, size):
    loop = asyncio.get_running_loop()
    data = bytearray()
    while len(data) < size:
        part = await loop.sock_recv(sock, size - len(data))
        if not part:
            raise CheckFailed("truncated-tcp-message")
        data.extend(part)
    return bytes(data)


async def close_checked_stream(client, origin, criterion, *, finish_both=False):
    loop = asyncio.get_running_loop()
    client.shutdown(socket.SHUT_WR)
    if finish_both:
        origin.shutdown(socket.SHUT_WR)
    if await loop.sock_recv(origin, 1):
        raise CheckFailed(criterion + "-trailing-bytes-at-origin")
    origin.close()
    if await loop.sock_recv(client, 1):
        raise CheckFailed(criterion + "-trailing-bytes-at-entry")
    client.close()


@contextlib.contextmanager
def paused_bridge(bridge):
    os.kill(bridge.pid, signal.SIGSTOP)
    try:
        status = os.waitid(os.P_PID, bridge.pid, os.WSTOPPED | os.WEXITED | os.WNOWAIT)
        if status.si_code != os.CLD_STOPPED:
            raise CheckFailed("bridge-stop-before-direct-reply")
        yield
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.kill(bridge.pid, signal.SIGCONT)


async def wait_for_sockets(roles, checks, max_wait=BRIDGE_HEAD_START, settle=0.15):
    """Poll /proc socket tables until expected sockets appear or max_wait elapses."""
    deadline = asyncio.get_running_loop().time() + max_wait
    while True:
        for role, proc in roles.items():
            if proc.returncode is not None:
                raise CheckFailed(f"{role}-exited-before-request")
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


async def tcp_exchange(target, entry, bridge, roles, *, direct=False, timeout=EXCHANGE_TIMEOUT,
                       mapping_tap=None, udp_bridge=False, shared_direct=False):
    loop = asyncio.get_running_loop()
    request = secrets.token_bytes(REQUEST_SIZE)
    target_verified = asyncio.Event()
    first_reply = asyncio.Event()
    paused = contextlib.ExitStack()

    async def serve_target():
        conn, peer = await loop.sock_accept(target)
        with conn:
            conn.setblocking(False)
            received = await read_exact(conn, REQUEST_SIZE)
            if received != request:
                raise CheckFailed("target-request-mismatch")
            if udp_bridge:
                if Flow(True, bridge[1], 0, "07") not in owned_sockets(roles["bridge"].pid, "udp"):
                    raise CheckFailed("bridge-shared-udp-listener")
                if Flow(True, entry[1], 0, "0A") not in owned_sockets(roles["server"].pid, "tcp"):
                    raise CheckFailed("server-loopback-listener")
                if Flow(True, peer[1], target.getsockname()[1], "01") not in owned_sockets(roles["client"].pid, "tcp"):
                    raise CheckFailed("target-peer-is-not-cli-client")
            else:
                verify_path(roles, "tcp", entry[1], bridge[1], target.getsockname()[1], peer, mapping_tap)
            target_verified.set()
            if direct:
                paused.enter_context(paused_bridge(roles["bridge"]))
            reply = secrets.token_bytes(REPLY_SIZE)
            await loop.sock_sendall(conn, reply)
            if shared_direct:
                await first_reply.wait()
                paused.close()
                roles["bridge"].terminate()
                try:
                    async with asyncio.timeout(5):
                        if await roles["bridge"].wait() != 0:
                            raise CheckFailed("shared-bridge-graceful-exit")
                except TimeoutError:
                    raise CheckFailed("shared-bridge-stop-with-active-connection") from None
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as released:
                    try:
                        released.bind(bridge)
                    except OSError:
                        raise CheckFailed("shared-bridge-port-still-bound") from None
                    challenge = secrets.token_bytes(64)
                    await loop.sock_sendall(conn, challenge)
                    if await read_exact(conn, len(challenge)) != challenge[::-1]:
                        raise CheckFailed("direct-data-after-bridge-shutdown")
            return reply

    async def probe_entry():
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind((LOOPBACK, 0))
            probe.setblocking(False)
            try:
                await loop.sock_connect(probe, entry)
            except OSError:
                raise CheckFailed("entry-connect-failed") from None
            await loop.sock_sendall(probe, request)
            reply = await read_exact(probe, REPLY_SIZE)
            if shared_direct:
                first_reply.set()
                challenge = await read_exact(probe, 64)
                await loop.sock_sendall(probe, challenge[::-1])
            return reply

    tasks = [asyncio.create_task(serve_target()), asyncio.create_task(probe_entry())]
    try:
        async with asyncio.timeout(timeout):
            sent, received = await asyncio.gather(*tasks)
        if received != sent:
            raise CheckFailed("entry-reply-mismatch")
        return request
    except TimeoutError:
        criterion = "entry-reply-timeout" if target_verified.is_set() else "target-request-timeout"
        raise CheckFailed(criterion) from None
    finally:
        paused.close()
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def udp_exchange(profile, target, entry, bridge, roles, *, verify_target=None, direct=False, mapping_tap=None):
    loop = asyncio.get_running_loop()
    count = 2 if profile == "udp-sources" else 1
    with contextlib.ExitStack() as stack:
        probes = []
        for _ in range(count):
            sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            sock.bind((LOOPBACK, 0))
            sock.setblocking(False)
            probes.append(sock)
        criterion = "udp-target-request-timeout"
        try:
            async with asyncio.timeout(EXCHANGE_TIMEOUT):
                for _ in range(2 if count == 2 else 1):
                    expected = {}
                    for index, probe in enumerate(probes):
                        request = b"" if profile == "udp-empty-request" else secrets.token_bytes(REQUEST_SIZE + index)
                        expected[request] = index
                        # sendto(b"", ...) submits a real zero-length datagram.
                        if probe.sendto(request, entry) != len(request):
                            raise CheckFailed("udp-short-send")
                    returns = []
                    replies = {}
                    criterion = "udp-target-request-timeout"
                    for _ in probes:
                        payload, peer = await loop.sock_recvfrom(target, 65535)
                        if payload not in expected:
                            raise CheckFailed("udp-target-payload-or-duplicate")
                        index = expected.pop(payload)
                        if verify_target is None:
                            verify_path(roles, "udp", entry[1], bridge[1], target.getsockname()[1], peer, mapping_tap)
                        else:
                            verify_target(peer)
                        reply = b"" if profile == "udp-empty-reply" else secrets.token_bytes(REPLY_SIZE + index)
                        returns.append((peer, reply))
                        replies[index] = reply
                    # Reverse arrival order so a relay using the most recent sender fails.
                    if direct:
                        stack.enter_context(paused_bridge(roles["bridge"]))
                    for peer, reply in reversed(returns):
                        if target.sendto(reply, peer) != len(reply):
                            raise CheckFailed("udp-short-reply")
                    criterion = "udp-entry-reply-timeout"
                    for index, probe in enumerate(probes):
                        received, sender = await loop.sock_recvfrom(probe, 65535)
                        if sender != entry:
                            raise CheckFailed("udp-reply-source")
                        if received != replies[index]:
                            raise CheckFailed("udp-reply-payload-or-recipient")
        except TimeoutError:
            raise CheckFailed(criterion) from None


async def spawn(roles, role, binary, arguments, work, capture=False, *, ca_file=None, extra_env=None):
    env = {"HOME": work, "TMPDIR": work, "PATH": os.defpath, "LC_ALL": "C"}
    if ca_file:
        env["SSL_CERT_FILE"] = str(ca_file)
    if extra_env:
        env.update(extra_env)
    child = asyncio.create_task(asyncio.create_subprocess_exec(
        str(binary), *arguments, cwd=work,
        env=env,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE if capture else asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.STDOUT if capture else asyncio.subprocess.DEVNULL,
        start_new_session=True, close_fds=True,
    ))
    try:
        roles[role] = await asyncio.shield(child)
    except asyncio.CancelledError:
        # Keep ownership if termination arrives while the executable is being launched.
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
        # Also remove any helpers left in our sessions after their leaders exited.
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


async def upstream_command(binary, arguments, work, *, capture=False, check=True, label="U"):
    roles = {}
    output = bytearray()
    side = "candidate" if label == "L" else "upstream"
    try:
        async with asyncio.timeout(10):
            await spawn(roles, side, binary, arguments, work, capture)
            proc = roles[side]
            if capture:
                while block := await proc.stdout.read(8192):
                    if len(output) + len(block) > 65536:
                        raise CheckFailed(f"{side}-help-size")
                    output.extend(block)
            code = await proc.wait()
            if check and code != 0:
                raise CheckFailed(f"{side}-cli-exit")
    except TimeoutError:
        raise CheckFailed(f"{side}-cli-deadline") from None
    finally:
        await finish(roles)
    return code, bytes(output)


def help_flags(output):
    # Both classic kingpin and Cobra print one definition per line. Only names
    # from option declarations count; references in prose have no effect.
    return set(re.findall(
        rb"(?m)^[ \t]*(?:-[A-Za-z0-9?],?[ \t]+)?--(?:\[no-\])?([a-z][a-z0-9-]*)\b", output
    ))


async def check_bridge_discovery(address):
    loop = asyncio.get_running_loop()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((LOOPBACK, 0))
        sock.setblocking(False)
        await loop.sock_sendto(sock, b"hello", address)
        async with asyncio.timeout(3):
            reply, source = await loop.sock_recvfrom(sock, 128)
        if source != address or reply != f"{LOOPBACK}:{sock.getsockname()[1]}".encode():
            raise CheckFailed("bridge-udp-mapped-address")


async def check_discovery_denial(address):
    loop = asyncio.get_running_loop()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.2", 0))
        sock.setblocking(False)
        await loop.sock_sendto(sock, b"hello", address)
        # A successful request from an allowed source brackets the denied packet.
        await check_bridge_discovery(address)
        try:
            async with asyncio.timeout(0.5):
                await loop.sock_recvfrom(sock, 128)
        except TimeoutError:
            return
        raise CheckFailed("discovery-replied-to-denied-address")


class DiscoveryFixture(asyncio.DatagramProtocol):
    def __init__(self, mode):
        self.mode = mode
        self.startup = None
        self.startup_answers = 0
        self.discovery_peers = set()
        self.punchers = set()
        self.sealed = False
        self.hellos = 0
        self.late_hellos = 0
        self.roles = None
        self.discovery_owners = {}
        self.barrier = None
        self.server_pid = None
        self.dial_peer = None
        self.dropped_punch = False
        self.saw_kcp = False
        self.recovered_punch = False

    def connection_made(self, transport):
        self.transport = transport

    async def answer_client_startup(self):
        # The pinned client probes a temporary socket before registration.
        # Hold the reply until spawn has recorded its PID. No server exists yet.
        try:
            async with asyncio.timeout(3):
                peer = await self.startup
        except TimeoutError:
            raise CheckFailed("client-startup-discovery-timeout") from None
        if self.udp_owners(peer) != ("client",):
            raise CheckFailed("client-startup-discovery-ownership")
        self.startup = None
        self.transport.sendto(f"{peer[0]}:{peer[1]}".encode(), peer)
        self.startup_answers += 1

    def udp_owners(self, peer):
        if peer[0] != LOOPBACK:
            return ()
        try:
            return tuple(role for role in ("server", "client") if role in self.roles
                         and any(f.local_port == peer[1] for f in owned_sockets(self.roles[role].pid, "udp")))
        except OSError:
            return ()

    def datagram_received(self, data, peer):
        if self.barrier is not None and data == self.barrier:
            self.transport.sendto(data, peer)
            return
        if data == b"hello":
            if self.startup is not None:
                if not self.startup.done():
                    self.startup.set_result(peer)
                return
            self.hellos += 1
            if self.sealed:
                self.late_hellos += 1
                return
            if self.mode == "once" and (peer in self.discovery_peers or len(self.discovery_peers) >= 2):
                return
            if self.roles is not None:
                self.discovery_owners[peer] = self.udp_owners(peer)
            # A failed attempt sends both peers to this sink. A retry can then
            # learn its real address and establish a connection.
            drop = self.mode in ("drop", "loss") or self.mode == "retry" and len(self.punchers) < 2
            host, port = self.transport.get_extra_info("sockname") if drop else peer
            if self.mode == "loss" and peer not in self.discovery_peers and self.server_pid is not None:
                if any(f.local_port == peer[1] for f in owned_sockets(self.server_pid, "udp")):
                    self.dial_peer = peer
            self.discovery_peers.add(peer)
            self.transport.sendto(f"{host}:{port}".encode(), peer)
            return
        if peer not in self.discovery_peers:
            return
        if data in (b"punching", b"goproxy-p2p-ping"):
            self.punchers.add(peer)
        if self.mode == "loss" and len(self.discovery_peers) == 2:
            if peer == self.dial_peer:
                if data == b"punching" and not self.saw_kcp:
                    self.dropped_punch = True
                    return
                if data == b"punching":
                    self.recovered_punch = True
                else:
                    self.saw_kcp = True
            other, = self.discovery_peers - {peer}
            self.transport.sendto(data, other)

    async def drain(self):
        # Both senders have exited. Drain their queued loopback datagrams with one fixture-only marker.
        self.barrier = secrets.token_bytes(24)
        address = self.transport.get_extra_info("sockname")
        loop = asyncio.get_running_loop()
        with socket.socket(type=socket.SOCK_DGRAM) as sock:
            sock.bind((LOOPBACK, 0))
            sock.setblocking(False)
            try:
                async with asyncio.timeout(3):
                    await loop.sock_sendto(sock, self.barrier, address)
                    data, peer = await loop.sock_recvfrom(sock, 128)
            except OSError as exc:
                raise CheckFailed("reuse-discovery-observer-unconfirmed") from exc
            if peer != address or data != self.barrier:
                raise CheckFailed("reuse-discovery-observer-unconfirmed")


async def reused_tcp_exchange(targets, entries, bridge, roles, reflector, stage, *, single_session):
    await tcp_exchange(targets[0], entries[0], bridge, roles, direct=True)
    report(stage + ".warm", "PASS", "independent-reply-while-bridge-paused")
    if len(reflector.discovery_peers) < 2:
        raise CheckFailed("reuse-first-peer-addresses")
    if single_session:
        # A child can send its first hello before spawn() records its PID.
        owners = {reflector.discovery_owners[p] or reflector.udp_owners(p) for p in reflector.discovery_peers}
        if owners != {("server",), ("client",)}:
            raise CheckFailed("reuse-discovery-peer-ownership-unconfirmed")
        reflector.sealed = True
    loop = asyncio.get_running_loop()
    criterion = "reuse-concurrent-targets"
    try:
        async with asyncio.timeout(EXCHANGE_TIMEOUT):
            with contextlib.ExitStack() as stack:
                probes, backends = [], []
                requests = [secrets.token_bytes(REQUEST_SIZE) for _ in entries]

                for entry, target, packet in zip(entries, targets, requests, strict=True):
                    sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
                    sock.setblocking(False)
                    await loop.sock_connect(sock, entry)
                    await loop.sock_sendall(sock, packet)
                    probes.append(sock)
                    # Keep the first confirmed stream open and silent while opening the second.
                    conn, peer = await loop.sock_accept(target)
                    stack.enter_context(conn)
                    conn.setblocking(False)
                    verify_path(roles, "tcp", entry[1], bridge[1], target.getsockname()[1], peer)
                    if await read_exact(conn, len(packet)) != packet:
                        raise CheckFailed("reuse-request-delivered-to-wrong-target")
                    backends.append(conn)
                criterion = "reuse-replies-with-bridge-paused"
                with paused_bridge(roles["bridge"]):
                    for index in (1, 0):
                        reply = secrets.token_bytes(REPLY_SIZE)
                        await loop.sock_sendall(backends[index], reply)
                        if await read_exact(probes[index], REPLY_SIZE) != reply:
                            raise CheckFailed("reuse-response-delivered-to-wrong-entry")
                    criterion = "reuse-first-stream-eof"
                    await close_checked_stream(probes[0], backends[0], criterion)
                    criterion = "reuse-sibling-after-stream-closure"
                    request, reply = secrets.token_bytes(97), secrets.token_bytes(107)
                    await loop.sock_sendall(probes[1], request)
                    if await read_exact(backends[1], len(request)) != request:
                        raise CheckFailed(criterion)
                    await loop.sock_sendall(backends[1], reply)
                    if await read_exact(probes[1], len(reply)) != reply:
                        raise CheckFailed(criterion)
                    criterion = "reuse-second-stream-eof"
                    await close_checked_stream(probes[1], backends[1], criterion)
    except TimeoutError:
        raise CheckFailed(criterion) from None


class MappingTap:
    """Forward real bridge control connections and record their kernel endpoints."""

    def __init__(self, bridge):
        self.bridge = bridge
        self.links = {}
        self.handlers = set()
        self.port = None
        self.on_reply = None

    async def accept(self, reader, writer):
        handler = asyncio.current_task()
        self.handlers.add(handler)
        upstream = None
        try:
            remote, upstream = await asyncio.open_connection(*self.bridge)
            source = writer.get_extra_info("peername")[1]
            dest = upstream.get_extra_info("sockname")[1]
            link = (source, dest)
            capture = self.links[link] = bytearray()

            async def forward(src, dst, prefix=None):
                split_reg = prefix is not None
                while data := await src.read(65536):
                    if prefix is not None and len(prefix) < 65536:
                        prefix.extend(data[:65536-len(prefix)])
                    if split_reg:
                        split_reg = False
                        reg_end = 1
                        if len(data) >= 1 and data[0] == 4:
                            ok = True
                            for _ in range(2):
                                if reg_end + 8 > len(data):
                                    ok = False
                                    break
                                size, = struct.unpack_from("<Q", data, reg_end)
                                reg_end += 8 + size
                                if size == 0 or size > 8192 or reg_end > len(data):
                                    ok = False
                                    break
                            if ok and reg_end < len(data):
                                dst.write(data[:reg_end])
                                await dst.drain()
                                await asyncio.sleep(0.05)
                                data = data[reg_end:]
                    dst.write(data)
                    observe = self.on_reply if prefix is None else None
                    submitted = asyncio.get_running_loop().time() if observe else None
                    await dst.drain()
                    if observe:
                        observe((source, dest), data, submitted)
                dst.write_eof()

            try:
                async with asyncio.TaskGroup() as relay:
                    relay.create_task(forward(reader, upstream, capture))
                    relay.create_task(forward(remote, writer))
            except* OSError:
                pass
        except OSError:
            pass
        finally:
            if upstream is not None:
                upstream.close()
            writer.close()
            self.handlers.discard(handler)

    async def close(self):
        handlers = list(self.handlers)
        for task in handlers:
            task.cancel()
        await asyncio.gather(*handlers, return_exceptions=True)

    def verify(self, key, mapping, target, payload, *, fallback=False):
        def fields(data, offset, count):
            result = []
            for _ in range(count):
                if offset + 8 > len(data):
                    return None
                size, = struct.unpack_from("<Q", data, offset)
                offset += 8
                if size == 0 or size > 8192:
                    raise CheckFailed("mapping-field-length")
                if offset + size > len(data):
                    return None
                result.append(bytes(data[offset:offset + size]))
                offset += size
            return result, offset

        saw_direct = saw_payload = False
        for wire in self.links.values():
            registration = fields(wire, 1, 2)
            if not registration:
                continue
            values, offset = registration
            if wire[0] != 4 or values != [key.encode(), mapping.encode()]:
                raise CheckFailed("mapping-id-in-server-registration")
            streams = {}
            while offset + 8 <= len(wire):
                version, command, length, stream = struct.unpack_from("<BBHI", wire, offset)
                offset += 8
                if offset + length > len(wire):
                    break
                if version != 1:
                    raise CheckFailed("mapping-smux-version")
                if command == 2:
                    streams.setdefault(stream, bytearray()).extend(wire[offset:offset + length])
                offset += length
            for data in streams.values():
                result = fields(data, 0, 3)
                if result is None:
                    continue
                header, offset = result
                if not re.fullmatch(rb"[0-9a-f]{40}", header[0]):
                    raise CheckFailed("mapping-flow-id-format")
                if fallback and header[1:] == [f"p2t:{target}".encode(), mapping.encode()]:
                    saw_direct = True
                    continue
                if header[1:] != [f"tcp:{target}".encode(), mapping.encode()]:
                    raise CheckFailed("mapping-id-in-business-stream")
                if data[offset:] == payload:
                    saw_payload = True
        if fallback and not saw_direct:
            raise CheckFailed("missing-direct-control-before-relay")
        if saw_payload:
            return
        raise CheckFailed("mapping-id-and-origin-payload-on-same-stream")


async def one_case(binaries, names, matrix, profile, link, cert_args, work, *, reuse_udp=False):
    roles = {}
    udp_bridge = link in ("kcp", "quic")
    proto = "tcp" if profile.startswith("tcp") else "udp"
    direct = profile.endswith("-p2p")
    shared_direct = udp_bridge and direct
    fallback = profile.endswith("-fallback")
    dropped = profile == "tcp-drop-fallback"
    retry = profile == "tcp-retry-p2p"
    reuse = profile in ("tcp-reuse-p2p", "tcp-targets-p2p")
    single_session = profile == "tcp-reuse-p2p"
    loss = profile == "tcp-loss-p2p"
    key_mismatch = profile == "tcp-key-fallback"
    kind = socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM
    control = contextlib.AsyncExitStack()
    reflector = None
    tcp_proven = False
    try:
        async with contextlib.AsyncExitStack() as stack:
            def reserve(sock_type):
                sock = stack.enter_context(socket.socket(socket.AF_INET, sock_type))
                sock.bind((LOOPBACK, 0))
                sock.setblocking(False)
                return sock

            if reuse:
                bridge_guard, bridge_udp_guard = stack.enter_context(dns_listen_sockets())
            else:
                bridge_guard = reserve(socket.SOCK_DGRAM if udp_bridge else socket.SOCK_STREAM)
            entry_guard = reserve(kind)
            target = reserve(kind)
            bridge, entry = bridge_guard.getsockname(), entry_guard.getsockname()
            udp_route = None
            if proto == "tcp":
                target.listen(1)
            if reuse:
                second_entry = reserve(kind)
                second_target = reserve(kind)
                second_target.listen(1)
                second_address = second_entry.getsockname()
                second_route = f"ptcp://{LOOPBACK}:{second_address[1]}@{LOOPBACK}:{second_target.getsockname()[1]}"
                if reuse_udp:
                    udp_guard = reserve(socket.SOCK_DGRAM)
                    udp_target = reserve(socket.SOCK_DGRAM)
                    udp_route = udp_target, udp_guard.getsockname()
            parent = f"{LOOPBACK}:{bridge[1]}"
            target_host = "" if profile in ("tcp", "udp-default-flag") else LOOPBACK
            route = f"{LOOPBACK}:{entry[1]}@{target_host}:{target.getsockname()[1]}"
            if profile != "udp-default-flag":
                route = f"{'p' if direct or fallback else ''}{proto}://{route}"
            key = secrets.token_hex(12)
            server, bridge_cmd, client = names
            bridge_guard.close()
            carrier = "tcp" if link == "plain" else link
            local_transport, parent_transport = list(cert_args), list(cert_args)
            if link == "plain" or udp_bridge or (link == "tls" and server == "server"):
                local_transport.extend(["-t", carrier])
                parent_transport.extend(["-T", carrier])
            if shared_direct:
                local_transport.extend(["--ip-deny", "str://127.0.0.2"])
            discovery_args = []
            discovery = bridge
            if link == "quic":
                discovery_args = ["--p2p-port", str(bridge[1])]
            if profile == "tcp-port-p2p":
                port_guard = reserve(socket.SOCK_DGRAM)
                discovery = port_guard.getsockname()
                discovery_args = ["--p2p-port", str(discovery[1])]
                port_guard.close()
            if direct or dropped or key_mismatch:
                local_transport.append("--p2p")
                local_transport.extend(discovery_args)
            if reuse:
                # Leave the default UDP discovery port to the observer. Both
                # endpoints still register directly with the real TCP bridge.
                alternate = reserve(socket.SOCK_DGRAM)
                local_transport.extend(["--p2p-port", str(alternate.getsockname()[1])])
                alternate.close()
            await spawn(roles, "bridge", binaries[matrix[1]], [bridge_cmd, *local_transport, "-p", parent], work)
            if direct or fallback:
                await asyncio.sleep(BRIDGE_HEAD_START)
            else:
                b_proto = "udp" if udp_bridge else "tcp"
                b_state = "07" if udp_bridge else "0A"
                await wait_for_sockets(
                    roles,
                    [("bridge", b_proto, lambda f: f.local_port == bridge[1] and f.state == b_state)],
                    max_wait=BRIDGE_HEAD_START, settle=0.15,
                )
            if (direct or dropped or key_mismatch) and not reuse:
                await check_bridge_discovery(discovery)
            if shared_direct:
                await check_discovery_denial(discovery)
            endpoint_args = [*parent_transport, "--k", key]
            if direct or fallback:
                endpoint_args.append("--p2p")
            mapping_tap = None
            if reuse:
                if dns_cli_state(roles["bridge"], bridge[1]) != "owned-listener-live":
                    raise CheckFailed("reuse-bridge-listener-unavailable")
                sink, reflector = await asyncio.get_running_loop().create_datagram_endpoint(
                    lambda: DiscoveryFixture("once" if single_session else "map"), sock=bridge_udp_guard.dup())
                control.callback(sink.close)
                if single_session:
                    reflector.roles = roles
            elif dropped or retry or key_mismatch or loss:
                mode = {"tcp-drop-fallback": "drop", "tcp-retry-p2p": "retry", "tcp-loss-p2p": "loss"}
                reflector = DiscoveryFixture(mode.get(profile, "map"))
                sink, _ = await asyncio.get_running_loop().create_datagram_endpoint(
                    lambda: reflector, local_addr=(LOOPBACK, 0))
                stack.callback(sink.close)
                discovery_args = ["--p2p-port", str(sink.get_extra_info("sockname")[1])]
                endpoint_args.extend(["--timeout", "2000"])
            endpoint_args.extend(discovery_args)
            if profile in ("tcp-compressed", "udp-compressed"):
                endpoint_args.append("--c")
            server_extra, client_extra = [], []
            if retry:
                server_extra.extend(["--p2p-retry", "1"])
            if retry or key_mismatch:
                # Private one-run keys are discarded with the fixture directory.
                shared = secrets.token_bytes(16)
                for role, extra in (("client", client_extra), ("server", server_extra)):
                    path = Path(work) / f"direct-{role}.key"
                    path.write_bytes(secrets.token_bytes(16) if key_mismatch and role == "server" else shared)
                    extra.extend(["--p2p-key-file", str(path)])
            endpoint_parent = f":{bridge[1]}" if shared_direct else parent
            server_parent = endpoint_parent
            if profile == "tcp-mapping" or fallback:
                mapping = str(secrets.randbelow(900000) + 100000)
                mapping_tap = MappingTap(bridge)
                # Stop the CLI peers before awaiting the tap's active connections.
                tap = await control.enter_async_context(await asyncio.start_server(mapping_tap.accept, LOOPBACK, 0))
                control.push_async_callback(mapping_tap.close)
                mapping_tap.port = tap.sockets[0].getsockname()[1]
                server_parent = f"{LOOPBACK}:{mapping_tap.port}"
                server_extra.extend(["--server-id", mapping])
                if profile == "tcp-fallback":
                    server_extra.extend(["--p2p-port", str(bridge[1])])
            if matrix[2] == "U" and (reuse or dropped):
                reflector.roles = roles
                reflector.startup = asyncio.get_running_loop().create_future()
            await spawn(roles, "client", binaries[matrix[2]], [client, *endpoint_args, "-P", endpoint_parent, *client_extra], work)
            if reflector is not None and reflector.startup is not None:
                await reflector.answer_client_startup()
            entry_guard.close()
            server_args = [server, *endpoint_args, "-P", server_parent, *server_extra, "-r", route]
            if reuse:
                second_entry.close()
                server_args.extend(["-r", second_route])
                if udp_route is not None:
                    udp_guard.close()
                    server_args.extend(["-r", f"pudp://{LOOPBACK}:{udp_route[1][1]}@{LOOPBACK}:{udp_target.getsockname()[1]}"])
            if profile == "udp-default-flag":
                server_args.append("--udp")
            await spawn(roles, "server", binaries[matrix[0]], server_args, work)
            if loss:
                reflector.server_pid = roles["server"].pid
            if direct or fallback:
                await asyncio.sleep(ROUTE_HEAD_START)
            else:
                s_proto = "tcp" if proto == "tcp" else "udp"
                s_state = "0A" if proto == "tcp" else "07"
                checks = [("server", s_proto, lambda f: f.local_port == entry[1] and f.state == s_state)]
                if not udp_bridge:
                    checks.append(
                        ("client", "tcp", lambda f: f.on_loopback and f.remote_port == bridge[1] and f.state == "01"),
                    )
                await wait_for_sockets(
                    roles, checks, max_wait=ROUTE_HEAD_START, settle=3.0 if (udp_bridge or "U" in matrix) else 0.8,
                )
            for role, proc in roles.items():
                if proc.returncode is not None:
                    raise CheckFailed(f"{role}-exited-before-request")
            if reuse:
                stage = f"p2p.{profile}.{matrix}"
                await reused_tcp_exchange((target, second_target), (entry, second_address), bridge, roles,
                                          reflector, stage, single_session=single_session)
                tcp_proven = True
                report(stage + ".tcp", "PASS", "two-targets-reverse-replies-eof-and-surviving-stream")
                if udp_route is not None:
                    udp_target, udp_entry = udp_route
                    report(stage + ".udp", "START", "udp-on-warmed-tunnel")
                    await udp_exchange("udp-p2p", udp_target, udp_entry, bridge, roles, direct=True)
                    report(stage + ".udp", "PASS", "udp-target-and-entry-reply-with-bridge-paused")
            elif proto == "tcp":
                payload = await tcp_exchange(target, entry, bridge, roles, direct=direct,
                                             timeout=35 if dropped else EXCHANGE_TIMEOUT,
                                             mapping_tap=mapping_tap, udp_bridge=udp_bridge,
                                             shared_direct=shared_direct)
                if mapping_tap is not None:
                    mapping_tap.verify(key, mapping, f"{LOOPBACK}:{target.getsockname()[1]}", payload, fallback=fallback)
                if (dropped or retry) and len(reflector.punchers) < 2:
                    raise CheckFailed("missing-peer-udp-punches-before-relay")
                if key_mismatch and len(reflector.discovery_peers) < 2:
                    raise CheckFailed("missing-direct-attempt-before-key-fallback")
                if loss and not (reflector.dropped_punch and reflector.saw_kcp and reflector.recovered_punch):
                    raise CheckFailed("missing-directional-punch-loss-or-recovery")
                if profile == "tcp-fallback" and any(owned_sockets(roles[r].pid, "udp") for r in ("server", "client")):
                    raise CheckFailed("p2p-disabled-bridge-did-not-use-relay")
            else:
                udp_verify = None
                if udp_bridge:
                    target_port = target.getsockname()[1]

                    def verify_kcp_udp(peer):
                        if Flow(True, bridge[1], 0, "07") not in owned_sockets(roles["bridge"].pid, "udp"):
                            raise CheckFailed("bridge-shared-udp-listener")
                        if Flow(True, entry[1], 0, "07") not in owned_sockets(roles["server"].pid, "udp"):
                            raise CheckFailed("server-loopback-listener")
                        if peer[0] != LOOPBACK or not any(
                            f.local_port == peer[1] and f.remote_port in (target_port, 0)
                            for f in owned_sockets(roles["client"].pid, "udp")
                        ):
                            raise CheckFailed("target-peer-is-not-cli-client")

                    udp_verify = verify_kcp_udp
                try:
                    await udp_exchange(profile, target, entry, bridge, roles, verify_target=udp_verify, direct=direct)
                except CheckFailed as exc:
                    if profile == "udp-default-flag" and str(exc) == "udp-target-request-timeout":
                        pid = roles["server"].pid
                        if (Flow(True, entry[1], 0, "0A") in owned_sockets(pid, "tcp") and
                                Flow(True, entry[1], 0, "07") not in owned_sockets(pid, "udp")):
                            raise CheckFailed("udp-flag-opened-tcp-listener-only") from None
                    raise
            if any(proc.returncode is not None for role, proc in roles.items() if not (shared_direct and role == "bridge")):
                raise CheckFailed("role-exited-during-exchange")
    finally:
        try:
            if dropped and reflector is not None:
                report(f"p2p.{profile}.{matrix}.discovery", "INFO",
                       f"startup-{reflector.startup_answers}.hellos-{reflector.hellos}."
                       f"answered-peers-{len(reflector.discovery_peers)}.punchers-{len(reflector.punchers)}")
            if reuse and reflector is not None:
                # Drain discovery before stopping the real bridge, so teardown
                # cannot cause another registration or another address lookup.
                await finish({name: roles.pop(name) for name in tuple(roles) if name != "bridge"})
                await reflector.drain()
                stage = f"p2p.{profile}.{matrix}.discovery"
                report(stage, "INFO",
                       f"startup-{reflector.startup_answers}.hellos-{reflector.hellos}."
                       f"answered-peers-{len(reflector.discovery_peers)}."
                       f"hellos-after-seal-{reflector.late_hellos}")
                if single_session:
                    if reflector.late_hellos:
                        report(stage, "BASELINE_FAIL" if matrix == "UUU" else "FAIL", "new-hello-after-warmup")
                    elif tcp_proven:
                        report(stage, "PASS", "one-answer-per-role-and-no-new-hello")
                    else:
                        report(stage, "BLOCKED", "two-target-tcp-flow-unproven")
        finally:
            try:
                await finish(roles)
            finally:
                await control.aclose()
    if single_session and reflector.late_hellos:
        raise CheckFailed("reuse-attempted-new-address-discovery")


@dataclass
class ConnectProgress:
    phase: str = "entry-open"
    status: str = "no-status"
    request_sent: float | None = None


async def chain_connect(reader, writer, service, target_host, target_port, progress=None):
    measure_reply = progress is not None
    if progress is None:
        progress = ConnectProgress()
    if service == "socks":
        progress.phase = "socks-greeting"
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        if await reader.readexactly(2) != b"\x05\x00":
            raise CheckFailed("entry-socks-greeting")
        if target_host == LOOPBACK:
            address = b"\x01" + socket.inet_aton(LOOPBACK)
        else:
            name = target_host.encode("ascii")
            address = bytes([3, len(name)]) + name
        request = b"\x05\x01\x00" + address + struct.pack("!H", target_port)
    else:
        addr = f"{target_host}:{target_port}"
        request = f"CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n".encode("ascii")
    progress.phase = "connect-write"
    writer.write(request)
    if measure_reply:
        progress.request_sent = asyncio.get_running_loop().time()
    await writer.drain()
    progress.phase = "connect-reply"
    if service == "socks":
        ver, code, reserved, atyp = await reader.readexactly(4)
        if (ver, reserved) != (5, 0) or atyp not in (1, 3, 4) or (code and not measure_reply):
            raise CheckFailed("entry-socks-connect")
        progress.status = f"socks-{code}"
        progress.phase = "socks-bound-address"
        size = (await reader.readexactly(1))[0] if atyp == 3 else {1: 4, 4: 16}[atyp]
        if not size and measure_reply:
            raise CheckFailed("entry-socks-connect")
        await reader.readexactly(size + 2)
        progress.phase = "connect-reply"
        if code:
            raise CheckFailed("entry-socks-connect")
    else:
        head = await reader.readuntil(b"\r\n\r\n")
        if not measure_reply:
            if not re.match(rb"HTTP/1\.[01] 2[0-9]{2}(?: |\r)", head):
                raise CheckFailed("entry-connect-status")
            return
        status = re.fullmatch(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: [^\r\n]*)?", head.partition(b"\r\n")[0])
        if not status:
            raise CheckFailed("entry-connect-status")
        code = int(status[1])
        progress.status = f"http-{code}"
        if not 200 <= code < 300:
            raise CheckFailed("entry-connect-status")


async def chain_exchange(roles, service, entry_port, target, expected_peer, large, *, target_host=LOOPBACK):
    loop = asyncio.get_running_loop()
    target_port = target.getsockname()[1]
    reader, writer = await asyncio.open_connection(LOOPBACK, entry_port)
    try:
        if service != "tcp":
            await chain_connect(reader, writer, service, target_host, target_port)
        message = secrets.token_bytes(32771 if large else REQUEST_SIZE)
        writer.write(message)
        await writer.drain()
        while True:
            conn, addr = await loop.sock_accept(target)
            with conn:
                first = await loop.sock_recv(conn, len(message))
                if not first:
                    continue
                if first + await read_exact(conn, len(message) - len(first)) != message:
                    raise CheckFailed("target-request-mismatch")
                peers = (expected_peer,) if isinstance(expected_peer, str) else expected_peer
                flow = Flow(True, addr[1], target_port, "01")
                owners = [name for name in peers if flow in owned_sockets(roles[name].pid, "tcp")]
                if addr[0] != LOOPBACK or len(owners) != 1:
                    raise CheckFailed("unexpected-target-connection-owner")
                reply = secrets.token_bytes(49157 if large else REPLY_SIZE)
                await loop.sock_sendall(conn, reply)
                if await reader.readexactly(len(reply)) != reply:
                    raise CheckFailed("entry-reply-mismatch")
                return owners[0]
    finally:
        writer.close()
        await writer.wait_closed()


async def proxy_chain(binaries, matrix, transport, local_flags, parent_flags, work,
                      *, routing=("--always",), expected_peer="parent", service="http", check_probe=False,
                      parent_url=None):
    roles = {}
    loop = asyncio.get_running_loop()
    try:
        with contextlib.ExitStack() as stack:
            def reserve(kind=socket.SOCK_STREAM):
                sock = stack.enter_context(socket.socket(socket.AF_INET, kind))
                sock.bind((LOOPBACK, 0))
                sock.setblocking(False)
                return sock

            entry_guard = reserve()
            parent_guard = reserve(socket.SOCK_DGRAM if transport in ("kcp", "quic") else socket.SOCK_STREAM)
            target = reserve()
            entry_port, parent_port = (s.getsockname()[1] for s in (entry_guard, parent_guard))
            target.listen(4)
            parent = f"{LOOPBACK}:{parent_port}"
            if service == "tcp":
                local_flags = [*local_flags, "-P", f"{LOOPBACK}:{target.getsockname()[1]}", "-T", "tcp"]
            parent_guard.close()
            await spawn(roles, "parent", binaries[matrix[1]],
                        [service, "-p", parent, "-t", transport, *local_flags], work)
            entry_guard.close()
            await spawn(roles, "entry", binaries[matrix[0]], [
                service, "-t", "tcp", "-p", f"{LOOPBACK}:{entry_port}", *routing,
                "-P", parent_url.format(parent=parent) if parent_url else parent,
                "-T", "tcp" if parent_url else transport, *parent_flags,
            ], work)
            if check_probe:
                await asyncio.sleep(BRIDGE_HEAD_START)
            else:
                p_proto = "udp" if transport in ("kcp", "quic") else "tcp"
                p_state = "07" if p_proto == "udp" else "0A"
                await wait_for_sockets(
                    roles,
                    [
                        ("parent", p_proto, lambda f: f.local_port == parent_port and f.state == p_state),
                        ("entry", "tcp", lambda f: f.local_port == entry_port and f.state == "0A"),
                    ],
                    max_wait=BRIDGE_HEAD_START,
                    settle=0.35 if transport in ("kcp", "quic") else 0.15,
                )
            if any(proc.returncode is not None for proc in roles.values()):
                raise CheckFailed("proxy-exited-before-request")
            async with asyncio.timeout(EXCHANGE_TIMEOUT):
                await chain_exchange(roles, service, entry_port, target, expected_peer, transport in ("kcp", "quic", "h2", "h2c", "tcps"))
                if check_probe:
                    probe, _ = await loop.sock_accept(target)
                    with probe:
                        if await loop.sock_recv(probe, 1):
                            raise CheckFailed("unexpected-probe-payload")
                    other = reserve()
                    other.listen(1)
                    await chain_exchange(roles, service, entry_port, other, "entry", False)
    finally:
        await finish(roles)


async def http_plain_get_chain(binaries, matrix, work):
    roles = {}
    token = secrets.token_hex(8)
    body = secrets.token_bytes(641)
    origin_error = None
    origin_seen = False

    async def handle_origin(reader, writer):
        nonlocal origin_error, origin_seen
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            first_line = head.split(b"\r\n", 1)[0]
            if not first_line.startswith(f"GET /{token} HTTP/1.".encode("ascii")):
                origin_error = "plain-http-request-line"
                return
            peer = writer.get_extra_info("peername")
            local = writer.get_extra_info("sockname")
            flow = Flow(True, peer[1], local[1], "01")
            if peer[0] != LOOPBACK or flow not in owned_sockets(roles["parent"].pid, "tcp"):
                origin_error = "plain-http-unexpected-owner"
                return
            origin_seen = True
            header = (
                f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n"
            ).encode("ascii")
            writer.write(header + body)
            await writer.drain()
        except (OSError, EOFError, asyncio.LimitOverrunError):
            origin_error = origin_error or "plain-http-origin-io"
        finally:
            writer.close()

    try:
        async with contextlib.AsyncExitStack() as stack:
            origin = await stack.enter_async_context(await asyncio.start_server(handle_origin, LOOPBACK, 0))
            target_port = origin.sockets[0].getsockname()[1]
            with socket.socket() as pg, socket.socket() as eg:
                pg.bind((LOOPBACK, 0))
                eg.bind((LOOPBACK, 0))
                parent_port, entry_port = pg.getsockname()[1], eg.getsockname()[1]
            parent = f"{LOOPBACK}:{parent_port}"
            await spawn(roles, "parent", binaries[matrix[1]], ["http", "-p", parent, "-t", "tcp"], work)
            await spawn(roles, "entry", binaries[matrix[0]], [
                "http", "-t", "tcp", "-p", f"{LOOPBACK}:{entry_port}", "--always", "-P", parent, "-T", "tcp",
            ], work)
            await wait_for_sockets(
                roles,
                [
                    ("parent", "tcp", lambda f: f.local_port == parent_port and f.state == "0A"),
                    ("entry", "tcp", lambda f: f.local_port == entry_port and f.state == "0A"),
                ],
                max_wait=BRIDGE_HEAD_START, settle=0.15,
            )
            reader, writer = await asyncio.open_connection(LOOPBACK, entry_port)
            try:
                req = (
                    f"GET http://{LOOPBACK}:{target_port}/{token} HTTP/1.1\r\n"
                    f"Host: {LOOPBACK}:{target_port}\r\nConnection: close\r\n\r\n"
                ).encode("ascii")
                writer.write(req)
                await writer.drain()
                resp_head = await reader.readuntil(b"\r\n\r\n")
                if not re.match(rb"HTTP/1\.[01] 200\b", resp_head):
                    raise CheckFailed("plain-http-status")
                if await reader.readexactly(len(body)) != body:
                    raise CheckFailed("plain-http-body-mismatch")
            finally:
                writer.close()
                await writer.wait_closed()
            if origin_error:
                raise CheckFailed(origin_error)
            if not origin_seen:
                raise CheckFailed("plain-http-origin-not-reached")
    finally:
        await finish(roles)


async def proxy_chain_expect_failure(binaries, matrix, transport, local_flags, parent_flags, work):
    roles = {}
    loop = asyncio.get_running_loop()
    try:
        with contextlib.ExitStack() as stack:
            def reserve():
                sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
                sock.bind((LOOPBACK, 0))
                sock.setblocking(False)
                return sock

            entry_guard, parent_guard, target = reserve(), reserve(), reserve()
            entry_port, parent_port = entry_guard.getsockname()[1], parent_guard.getsockname()[1]
            target.listen(2)
            parent = f"{LOOPBACK}:{parent_port}"
            parent_guard.close()
            await spawn(roles, "parent", binaries[matrix[1]],
                        ["http", "-p", parent, "-t", transport, *local_flags], work, capture=True)
            entry_guard.close()
            await spawn(roles, "entry", binaries[matrix[0]], [
                "http", "-t", "tcp", "-p", f"{LOOPBACK}:{entry_port}", "--always",
                "-P", parent, "-T", transport, *parent_flags,
            ], work, capture=True)
            await wait_for_sockets(
                roles,
                [
                    ("parent", "tcp", lambda f: f.local_port == parent_port and f.state == "0A"),
                    ("entry", "tcp", lambda f: f.local_port == entry_port and f.state == "0A"),
                ],
                max_wait=BRIDGE_HEAD_START, settle=0.15,
            )
            origin_reached = asyncio.Event()

            async def watch_target():
                try:
                    conn, _ = await loop.sock_accept(target)
                    origin_reached.set()
                    conn.close()
                except asyncio.CancelledError:
                    return

            watcher = asyncio.create_task(watch_target())
            try:
                addr = f"{LOOPBACK}:{target.getsockname()[1]}"
                reader, writer = await asyncio.open_connection(LOOPBACK, entry_port)
                try:
                    writer.write(f"CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n".encode("ascii"))
                    await writer.drain()
                    async with asyncio.timeout(5):
                        line = await reader.readline()
                    if line.startswith(b"HTTP/1.1 200") or line.startswith(b"HTTP/1.0 200"):
                        raise CheckFailed("untrusted-tls-cert-accepted")
                    if line and not (line.startswith(b"HTTP/1.1 ") or line.startswith(b"HTTP/1.0 ")):
                        raise CheckFailed("unexpected-proxy-response")
                finally:
                    writer.close()
                    with contextlib.suppress(OSError):
                        await writer.wait_closed()
                if origin_reached.is_set():
                    raise CheckFailed("untrusted-tls-cert-reached-origin")
                for role, proc in roles.items():
                    if proc.returncode is not None:
                        raise CheckFailed(f"{role}-exited-during-tls-rejection")
            finally:
                watcher.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await watcher
            # Verify at least one side logged an explicit TLS/certificate rejection.
            await finish(roles)
            diag = b""
            for proc in roles.values():
                if proc.stdout is not None:
                    with contextlib.suppress(OSError, TimeoutError):
                        diag += await asyncio.wait_for(proc.stdout.read(), 2)
            roles.clear()
            lower_diag = diag.lower()
            if not any(tok in lower_diag for tok in (b"certificate", b"x509", b"tls:", b"unknown authority", b"bad cert")):
                raise CheckFailed("missing-tls-rejection-diagnostic")
    finally:
        if roles:
            await finish(roles)


async def transport_suite(binaries, fixture, *, scope="supported"):
    prefix = Path(fixture) / "proxy"
    await upstream_command(binaries["U"], ["keygen", "-C", str(prefix)], fixture)
    cert = ["-C", str(prefix.with_suffix(".crt")), "-K", str(prefix.with_suffix(".key"))]
    inline_cert = "base64://" + base64.b64encode(prefix.with_suffix(".crt").read_bytes()).decode("ascii")
    inline_key = "base64://" + base64.b64encode(prefix.with_suffix(".key").read_bytes()).decode("ascii")
    password = secrets.token_hex(12)
    profiles = [
        ("tcp", "tcp", [], []),
        ("conncrypt", "tcp", ["-z", password], ["-Z", password]),
        ("snappy", "tcp", ["-m"], ["-M"]),
        ("conncrypt-snappy", "tcp", ["-z", password, "-m"], ["-Z", password, "-M"]),
        ("ws-default", "ws", [], []),
        ("ws-explicit", "ws", ["--local-ws-method", "aes-128-ctr", "--local-ws-password", password],
         ["--parent-ws-method", "aes-128-ctr", "--parent-ws-password", password]),
        ("tcps-default", "tcps", [], []),
        ("tcps-explicit", "tcps", ["--local-tcps-method", "aes-128-ctr", "-w", password],
         ["--parent-tcps-method", "aes-128-ctr", "-W", password]),
        ("tls", "tls", cert, cert),
        ("tls-mixed-pem", "tls", ["-C", inline_cert, "-K", cert[3]], ["-C", cert[1], "-K", inline_key]),
        ("wss", "wss", cert, cert),
        ("kcp", "kcp", [], []),
        ("kcp-mtu1500", "kcp", ["--kcp-mtu", "1500"], ["--kcp-mtu", "1500"]),
    ]
    candidate_profiles = [
        ("h2-auth", "h2", [*cert, "-a", "fixture:" + password], [*cert, "--parent-auth", "fixture:" + password]),
        ("h2c-auth", "h2c", ["-a", "fixture:" + password], ["--parent-auth", "fixture:" + password]),
        ("h2c-snappy", "h2c", ["-m", "-a", "fixture:" + password], ["-M", "--parent-auth", "fixture:" + password]),
        ("quic", "quic", cert, cert),
    ]
    failed = False
    for profile, transport, local_flags, parent_flags in profiles + candidate_profiles:
        baseline = True
        for matrix in (("LL",) if transport in ("h2", "h2c", "quic") else ("UU", "LL", "LU", "UL")):
            stage = f"transport.{profile}.{matrix}"
            if not baseline and matrix != "LL":
                report(stage, "BLOCKED", "upstream-baseline")
                continue
            report(stage, "START", "cli-http-chain")
            try:
                with tempfile.TemporaryDirectory(prefix="goproxy-http-") as work:
                    effective_local_flags = local_flags
                    if profile == "wss" and matrix == "UL":
                        # The free v15.2 client does not present a client
                        # certificate even when -C/-K are supplied. Use the
                        # documented one-way TLS mode on the candidate WSS
                        # listener for this mixed direction. LL still covers
                        # the candidate's default mutual-TLS behavior.
                        effective_local_flags = [*local_flags, "--local-tls-single"]
                    await proxy_chain(binaries, matrix, transport, effective_local_flags, parent_flags, work)
            except (CheckFailed, OSError, EOFError, asyncio.LimitOverrunError) as exc:
                if isinstance(exc, CheckFailed):
                    reason = str(exc)
                elif isinstance(exc, TimeoutError):
                    reason = "exchange-deadline"
                else:
                    reason = "http-chain-io"
                report(stage, "BASELINE_FAIL" if matrix == "UU" else "FAIL", reason)
                if reason in ("child-cleanup-deadline", "child-cleanup-failed"):
                    raise
                failed = True
                if matrix == "UU":
                    baseline = False
            else:
                report(stage, "PASS", "parent-delivered-request-and-entry-returned-reply")

    baseline = True
    for matrix in ("UU", "LL", "LU", "UL"):
        stage = f"transport.http-plain-get.{matrix}"
        if not baseline and matrix != "LL":
            report(stage, "BLOCKED", "upstream-baseline")
            continue
        with tempfile.TemporaryDirectory(prefix="goproxy-plain-http-") as work:
            result = await check_stage(stage, http_plain_get_chain(binaries, matrix, work),
                                       "plain-http-get-via-parent", baseline=matrix == "UU",
                                       timeout=EXCHANGE_TIMEOUT + 6)
        failed |= bool(result)
        if matrix == "UU":
            baseline = not result

    for service, service_profiles, routing in (
        ("socks", [
            ("tcp", "tcp", [], []),
            ("tls", "tls", cert, cert),
            ("kcp", "kcp", [], []),
            ("ws", "ws", [], []),
            ("wss", "wss", cert, cert),
            ("conncrypt", "tcp", ["-z", password], ["-Z", password]),
            ("snappy", "tcp", ["-m"], ["-M"]),
        ], ("--always",)),
        ("tcp", [
            ("tcp", "tcp", [], []),
            ("tls", "tls", cert, cert),
            ("kcp", "kcp", [], []),
            ("ws", "ws", [], []),
            ("wss", "wss", cert, cert),
            ("compress", "tcp", ["--c"], ["--C"]),
        ], ()),
    ):
        for profile, transport, local_flags, parent_flags in service_profiles:
            baseline = True
            for matrix in ("UU", "LL", "LU", "UL"):
                stage = f"transport.{service}-{profile}.{matrix}"
                if not baseline and matrix != "LL":
                    report(stage, "BLOCKED", "upstream-baseline")
                    continue
                effective_local = [*local_flags, "--local-tls-single"] if transport == "wss" and matrix == "UL" else local_flags
                with tempfile.TemporaryDirectory(prefix=f"goproxy-{service}-") as work:
                    case = proxy_chain(binaries, matrix, transport, effective_local, parent_flags, work,
                                       service=service, routing=routing)
                    result = await check_stage(stage, case, f"{service}-origin-round-trip",
                                               baseline=matrix == "UU", timeout=EXCHANGE_TIMEOUT + 8)
                failed |= bool(result)
                if matrix == "UU":
                    baseline = not result

    baseline = True
    for matrix in ("UU", "LL", "LU", "UL"):
        stage = f"transport.udp-tls.{matrix}"
        if not baseline and matrix != "LL":
            report(stage, "BLOCKED", "upstream-baseline")
            continue
        with tempfile.TemporaryDirectory(prefix="goproxy-udp-tls-") as work:
            case = udp_forward_chain(binaries, matrix, work, "udp", transport="tls", cert_args=cert)
            result = await check_stage(stage, case, "udp-over-tls-round-trip",
                                       baseline=matrix == "UU", timeout=EXCHANGE_TIMEOUT + 8)
        failed |= bool(result)
        if matrix == "UU":
            baseline = not result

    for service, local, parent, routing, parent_url in (
        ("tcp", ["-m", "aes-128-ctr", "-z", password], ["-M", "aes-128-ctr", "-Z", password], [], None),
        ("socks", ["-w", password], ["-W", password], ["--always"], None),
        ("sps", ["--local-tcps-method", "aes-128-ctr", "-w", password],
         ["--parent-tcps-method", "aes-128-ctr", "-W", password], ["-S", "http"], "httptcps://{parent}"),
    ):
        baseline = True
        for matrix in ("UU", "LL", "LU", "UL"):
            stage = f"transport.tcps-{service}.{matrix}"
            if not baseline and matrix != "LL":
                report(stage, "BLOCKED", "upstream-baseline")
                continue
            with tempfile.TemporaryDirectory(prefix="goproxy-tcps-") as work:
                case = proxy_chain(binaries, matrix, "tcps", local, parent, work, service=service,
                                   routing=routing, parent_url=parent_url)
                result = await check_stage(stage, case, "tcps-origin-round-trip", baseline=matrix == "UU",
                                           timeout=EXCHANGE_TIMEOUT + 8)
            failed |= bool(result)
            if matrix == "UU":
                baseline = not result

    # Verify L keygen self-signed & CA-signed leaf certs interoperate with U and enforce --ca trust.
    l_self = Path(fixture) / "l-self"
    l_ca = Path(fixture) / "l-ca"
    l_srv = Path(fixture) / "l-srv"
    l_cli = Path(fixture) / "l-cli"
    bad_ca = Path(fixture) / "bad-ca"
    bad_leaf = Path(fixture) / "bad-leaf"
    keygen_ok = True
    for name, cmd_args in (
        ("self", ["keygen", "-C", str(l_self), "-n", LOOPBACK]),
        ("ca", ["keygen", "-C", str(l_ca)]),
        ("srv", ["keygen", "-s", "-C", str(l_ca), "-c", str(l_srv), "-n", LOOPBACK]),
        ("cli", ["keygen", "-s", "-C", str(l_ca), "-c", str(l_cli), "-n", LOOPBACK]),
        ("bad-ca", ["keygen", "-C", str(bad_ca)]),
        ("bad-leaf", ["keygen", "-s", "-C", str(bad_ca), "-c", str(bad_leaf), "-n", LOOPBACK]),
    ):
        res = await check_stage(f"transport.keygen-{name}.L",
                                upstream_command(binaries["L"], cmd_args, fixture, label="L"),
                                "candidate-cert-created")
        if res:
            keygen_ok = False
            failed = True
    if keygen_ok:
        l_self_args = ["-C", str(l_self.with_suffix(".crt")), "-K", str(l_self.with_suffix(".key"))]
        baseline = True
        for matrix in ("UU", "LL", "LU", "UL"):
            stage = f"transport.keygen-self-tls.{matrix}"
            if not baseline and matrix != "LL":
                report(stage, "BLOCKED", "upstream-baseline")
                continue
            with tempfile.TemporaryDirectory(prefix="goproxy-lcert-") as work:
                case = proxy_chain(binaries, matrix, "tls", l_self_args, l_self_args, work)
                result = await check_stage(stage, case, "candidate-keygen-tls-round-trip",
                                           baseline=matrix == "UU", timeout=EXCHANGE_TIMEOUT + 8)
            failed |= bool(result)
            if matrix == "UU":
                baseline = not result

        vendor = scope == "vendor"
        _, u_http_help = await upstream_command(binaries["U"], ["http", "--help"], fixture, capture=True, label="U")
        u_has_ca = b"ca" in help_flags(u_http_help)
        ca_file = str(l_ca.with_suffix(".crt"))
        srv_ca_args = ["-C", str(l_srv.with_suffix(".crt")), "-K", str(l_srv.with_suffix(".key")), "--ca", ca_file]
        cli_ca_args = ["-C", str(l_cli.with_suffix(".crt")), "-K", str(l_cli.with_suffix(".key")), "--ca", ca_file]
        baseline = u_has_ca
        if not u_has_ca:
            report("transport.ca-verify.UU", "LIMIT", "upstream-ca-flag-unavailable")
        for matrix in ("UU", "LL", "LU", "UL"):
            stage = f"transport.ca-verify.{matrix}"
            if matrix == "UU" and not u_has_ca:
                continue
            if not baseline and matrix != "LL":
                report(stage, "BLOCKED", "upstream-baseline")
                continue
            with tempfile.TemporaryDirectory(prefix="goproxy-ca-") as work:
                case = proxy_chain(binaries, matrix, "tls", srv_ca_args, cli_ca_args, work)
                result = await check_stage(stage, case, "custom-ca-mtls-verified",
                                           baseline=matrix == "UU", timeout=EXCHANGE_TIMEOUT + 8)
            if matrix != "UU" or vendor:
                failed |= bool(result)
            if matrix == "UU":
                baseline = not result

        bad_srv_args = ["-C", str(bad_leaf.with_suffix(".crt")), "-K", str(bad_leaf.with_suffix(".key")),
                        "--ca", str(bad_ca.with_suffix(".crt"))]
        bad_cli_args = ["-C", str(bad_leaf.with_suffix(".crt")), "-K", str(bad_leaf.with_suffix(".key")),
                        "--ca", ca_file]
        for name, l_flags, p_flags in (
            ("reject-server", bad_srv_args, cli_ca_args),
            ("reject-client", srv_ca_args, bad_cli_args),
        ):
            with tempfile.TemporaryDirectory(prefix="goproxy-ca-rej-") as work:
                case = proxy_chain_expect_failure(binaries, "LL", "tls", l_flags, p_flags, work)
                failed |= await check_stage(f"transport.ca-{name}.LL", case, "untrusted-cert-rejected",
                                            timeout=EXCHANGE_TIMEOUT + 6)
    return int(failed)


async def jumper_stream_case(candidate, work):
    roles = {}
    secret = secrets.token_hex(12)
    async with contextlib.AsyncExitStack() as stack:
        accepted = asyncio.Queue()

        def incoming(reader, writer):
            stack.callback(writer.close)
            accepted.put_nowait((reader, writer))

        ports = []
        pending = set()
        for _ in range(2):
            first = await stack.enter_async_context(await asyncio.start_server(incoming, LOOPBACK, 0))
            port = first.sockets[0].getsockname()[1]
            await stack.enter_async_context(await asyncio.start_server(incoming, "127.0.0.5", port))
            ports.append(port)
            pending.update([(LOOPBACK, port), ("127.0.0.5", port)])
        listeners = ",".join(f"127.0.0.2:{port}" for port in ports)
        stack.push_async_callback(finish, roles)
        await spawn(roles, "jump", candidate, ["http", "-p", "127.0.0.3:0", "--bind-ip", "127.0.0.3:*",
                    "--ip-allow", "str://127.0.0.2", "-a", f"route:{secret}"], work, capture=True)
        jump = await listener_port(roles["jump"], "127.0.0.3")
        await spawn(roles, "entry", candidate, ["tcp", "-p", listeners, "-P", LOOPBACK + ":0",
                    "-P", "127.0.0.5:0", "--bind-ip", "127.0.0.2:*",
                    "--jumper", f"http://route:{secret}@127.0.0.3:{jump}", "--lb-retrytime", "250"], work, capture=True)
        await listener_port(roles["entry"], "127.0.0.2")
        while pending:
            reader, writer = await accepted.get()
            if writer.get_extra_info("peername")[0] != "127.0.0.3" or await reader.read(1):
                raise CheckFailed("health-check-bypassed-jumper")
            pending.discard(writer.get_extra_info("sockname"))
            writer.close()
        for port in ports:
            reader, writer = await asyncio.open_connection("127.0.0.2", port)
            try:
                request, reply = secrets.token_bytes(97), secrets.token_bytes(149)
                writer.write(request)
                await writer.drain()
                while True:
                    origin_reader, origin_writer = await accepted.get()
                    try:
                        if origin_writer.get_extra_info("peername")[0] != "127.0.0.3":
                            raise CheckFailed("stream-bypassed-jumper")
                        first = await origin_reader.read(1)
                        if not first:  # Another idle health check.
                            continue
                        if origin_writer.get_extra_info("sockname")[1] != port:
                            raise CheckFailed("jumper-mirrored-port")
                        if first + await origin_reader.readexactly(len(request) - 1) != request:
                            raise CheckFailed("jumper-stream-request")
                        origin_writer.write(reply)
                        await origin_writer.drain()
                        if await reader.readexactly(len(reply)) != reply:
                            raise CheckFailed("jumper-stream-response")
                        break
                    finally:
                        origin_writer.close()
            finally:
                writer.close()
                await writer.wait_closed()


async def jumper_udp_case(candidate, work, service, scheme, chained, cert):
    roles = {}
    secret = secrets.token_hex(12)
    loop = asyncio.get_running_loop()
    async with contextlib.AsyncExitStack() as stack:
        stack.push_async_callback(finish, roles)
        if scheme == "ss":
            flags = ["sps", "--ssudp", "-h", "aes-128-gcm", "-j", secret]
            credential = "aes-128-gcm"
        else:
            flags = ["socks", "--udp", "-a", f"route:{secret}"]
            credential = "route"
            if scheme == "socks5s":
                flags += ["-t", "tls", "--local-tls-single", "-C", str(cert), "-K", str(cert.with_suffix(".key"))]
        await spawn(roles, "jump", candidate, [*flags, "-p", "127.0.0.3:0", "--bind-ip", "127.0.0.3:*",
                    "--ip-allow", "str://127.0.0.2"], work, capture=True)
        jump = await listener_port(roles["jump"], "127.0.0.3")
        flags = [service, "-p", "127.0.0.2:0", "--udp", "--bind-ip", "127.0.0.2:*",
                 "--jumper", f"{scheme}://{credential}:{secret}@127.0.0.3:{jump}"]
        if chained:
            await spawn(roles, "parent", candidate, ["socks", "-p", "127.0.0.4:0", "--udp", "--ip-allow", "str://127.0.0.3",
                        "--bind-ip", "127.0.0.4:*", "-a", f"parent:{secret}"], work, capture=True)
            parent = await listener_port(roles["parent"], "127.0.0.4")
            flags += ["-P", f"127.0.0.4:{parent}", "-A", f"parent:{secret}"]
            flags += ["-S", "socks"] if service == "sps" else ["--always"]
        await spawn(roles, "entry", candidate, flags, work, capture=True, ca_file=cert)
        entry = await listener_port(roles["entry"], "127.0.0.2")
        origin = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        origin.bind((LOOPBACK, 0))
        origin.setblocking(False)
        client = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        client.bind((LOOPBACK, 0))
        client.setblocking(False)
        reader, writer = await asyncio.open_connection("127.0.0.2", entry, local_addr=(LOOPBACK, 0))
        stack.callback(writer.close)
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        if await reader.readexactly(2) != b"\x05\x00":
            raise CheckFailed("jumper-client-greeting")
        writer.write(b"\x05\x03\x00\x01" + socket.inet_aton(LOOPBACK) + struct.pack("!H", client.getsockname()[1]))
        await writer.drain()
        if await reader.readexactly(4) != b"\x05\x00\x00\x01":
            raise CheckFailed("jumper-client-associate")
        host = socket.inet_ntoa(await reader.readexactly(4))
        relay = (host if host != "0.0.0.0" else "127.0.0.2", int.from_bytes(await reader.readexactly(2), "big"))
        header = b"\x00\x00\x00\x01" + socket.inet_aton(LOOPBACK) + struct.pack("!H", origin.getsockname()[1])
        for request, reply in [(secrets.token_bytes(93), secrets.token_bytes(205)), (b"", b"")]:
            await loop.sock_sendto(client, header + request, relay)
            received, peer = await loop.sock_recvfrom(origin, 65535)
            if received != request or peer[0] != ("127.0.0.4" if chained else "127.0.0.3"):
                raise CheckFailed("udp-origin-source-or-request")
            await loop.sock_sendto(origin, reply, peer)
            received, sender = await loop.sock_recvfrom(client, 65535)
            if sender[1] != relay[1] or received != header + reply:
                raise CheckFailed("udp-relay-source-or-response")


async def check_stage(stage, operation, criterion, *, baseline=False, timeout=EXCHANGE_TIMEOUT):
    try:
        async with asyncio.timeout(timeout):
            await operation
    except (CheckFailed, OSError, EOFError, asyncio.LimitOverrunError) as exc:
        if isinstance(exc, CheckFailed):
            reason = str(exc)
        elif isinstance(exc, TimeoutError):
            reason = "exchange-deadline"
        else:
            reason = "cli-io"
        report(stage, "BASELINE_FAIL" if baseline else "FAIL", reason)
        if reason in ("child-cleanup-failed", "child-cleanup-deadline"):
            raise
        return 1
    report(stage, "PASS", criterion)
    return 0


async def http_jumper_without_parent(binary, work):
    roles = {}
    async with contextlib.AsyncExitStack() as stack:
        target = stack.enter_context(socket.socket())
        jumper = stack.enter_context(socket.socket())
        for sock in (target, jumper):
            sock.bind((LOOPBACK, 0))
            sock.listen()
            sock.setblocking(False)
        with socket.socket() as guard:
            guard.bind((LOOPBACK, 0))
            port = guard.getsockname()[1]
        stack.push_async_callback(finish, roles)
        await spawn(roles, "entry", binary, ["http", "-p", f"{LOOPBACK}:{port}", "-T", "tcp",
                    "--jumper", f"http://{LOOPBACK}:{jumper.getsockname()[1]}"], work)
        await asyncio.sleep(BRIDGE_HEAD_START)
        await chain_exchange(roles, "http", port, target, "entry", False)
        try:
            conn, _ = jumper.accept()
        except BlockingIOError:
            return
        conn.close()
        raise CheckFailed("direct-request-reached-jumper")


async def jumper_interop_http_case(binaries, matrix, scheme, work):
    roles = {}
    loop = asyncio.get_running_loop()
    secret = secrets.token_hex(12)
    try:
        with contextlib.ExitStack() as stack:
            def reserve():
                sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
                sock.bind((LOOPBACK, 0))
                sock.setblocking(False)
                return sock

            entry_guard, jump_guard, parent_guard, target = reserve(), reserve(), reserve(), reserve()
            entry_port, jump_port, parent_port = (
                s.getsockname()[1] for s in (entry_guard, jump_guard, parent_guard)
            )
            target.listen(4)
            target_port = target.getsockname()[1]
            parent_guard.close()
            await spawn(roles, "parent", binaries["L"], ["http", "-p", f"{LOOPBACK}:{parent_port}", "-t", "tcp"], work)
            jump_guard.close()
            if scheme == "http":
                jump_args = ["http", "-p", f"{LOOPBACK}:{jump_port}"]
                jump_url = f"http://{LOOPBACK}:{jump_port}"
            elif scheme == "socks5":
                jump_args = ["socks", "-p", f"{LOOPBACK}:{jump_port}"]
                jump_url = f"socks5://{LOOPBACK}:{jump_port}"
            else:
                jump_args = ["sps", "-p", f"{LOOPBACK}:{jump_port}", "-h", "aes-256-cfb", "-j", secret]
                jump_url = f"ss://aes-256-cfb:{secret}@{LOOPBACK}:{jump_port}"
            await spawn(roles, "jump", binaries[matrix[1]], jump_args, work)
            entry_guard.close()
            await spawn(roles, "entry", binaries[matrix[0]], [
                "http", "-t", "tcp", "-p", f"{LOOPBACK}:{entry_port}", "--always",
                "-P", f"{LOOPBACK}:{parent_port}", "-T", "tcp", "--jumper", jump_url,
            ], work)
            await wait_for_sockets(
                roles,
                [
                    ("parent", "tcp", lambda f: f.local_port == parent_port and f.state == "0A"),
                    ("jump", "tcp", lambda f: f.local_port == jump_port and f.state == "0A"),
                    ("entry", "tcp", lambda f: f.local_port == entry_port and f.state == "0A"),
                ],
                max_wait=BRIDGE_HEAD_START, settle=0.2,
            )
            reader, writer = await asyncio.open_connection(LOOPBACK, entry_port)
            try:
                await chain_connect(reader, writer, "http", LOOPBACK, target_port)
                message = secrets.token_bytes(REQUEST_SIZE)
                writer.write(message)
                await writer.drain()
                conn, addr = await loop.sock_accept(target)
                with conn:
                    conn.setblocking(False)
                    if await read_exact(conn, len(message)) != message:
                        raise CheckFailed("jumper-target-request-mismatch")
                    if addr[0] != LOOPBACK or Flow(True, addr[1], target_port, "01") not in owned_sockets(roles["parent"].pid, "tcp"):
                        raise CheckFailed("jumper-origin-not-from-parent")
                    entry_tcp = owned_sockets(roles["entry"].pid, "tcp")
                    jump_tcp = owned_sockets(roles["jump"].pid, "tcp")
                    parent_tcp = owned_sockets(roles["parent"].pid, "tcp")
                    if any(f.on_loopback and f.remote_port == parent_port and f.state == "01" for f in entry_tcp):
                        raise CheckFailed("jumper-bypassed-direct-to-parent")
                    parent_in = {f.remote_port for f in parent_tcp if f.on_loopback and f.local_port == parent_port and f.state == "01"}
                    if not any(f.on_loopback and f.remote_port == parent_port and f.local_port in parent_in and f.state == "01" for f in jump_tcp):
                        raise CheckFailed("jumper-did-not-dial-parent")
                    jump_in = {f.remote_port for f in jump_tcp if f.on_loopback and f.local_port == jump_port and f.state == "01"}
                    if not any(f.on_loopback and f.remote_port == jump_port and f.local_port in jump_in and f.state == "01" for f in entry_tcp):
                        raise CheckFailed("entry-did-not-dial-jumper")
                    reply = secrets.token_bytes(REPLY_SIZE)
                    await loop.sock_sendall(conn, reply)
                    if await reader.readexactly(len(reply)) != reply:
                        raise CheckFailed("jumper-entry-reply-mismatch")
            finally:
                writer.close()
                await writer.wait_closed()
    finally:
        await finish(roles)


async def jumper_mux_case(binaries, matrix, work):
    """Exercise server+client --jumper through an http jumper (matrix[0]=endpoints, matrix[1]=jumper)."""
    roles = {}
    loop = asyncio.get_running_loop()
    key = secrets.token_hex(12)
    try:
        with contextlib.ExitStack() as stack:
            def reserve():
                sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
                sock.bind((LOOPBACK, 0))
                sock.setblocking(False)
                return sock

            bridge_guard, jump_guard, entry_guard, target = reserve(), reserve(), reserve(), reserve()
            bridge_port, jump_port, entry_port = (
                s.getsockname()[1] for s in (bridge_guard, jump_guard, entry_guard)
            )
            target.listen(2)
            target_port = target.getsockname()[1]
            bridge_guard.close()
            await spawn(roles, "bridge", binaries["L"], ["bridge", "-t", "tcp", "-p", f"{LOOPBACK}:{bridge_port}"], work)
            jump_guard.close()
            await spawn(roles, "jump", binaries[matrix[1]], ["http", "-p", f"{LOOPBACK}:{jump_port}"], work)
            await wait_for_sockets(
                roles,
                [
                    ("bridge", "tcp", lambda f: f.local_port == bridge_port and f.state == "0A"),
                    ("jump", "tcp", lambda f: f.local_port == jump_port and f.state == "0A"),
                ],
                max_wait=BRIDGE_HEAD_START, settle=0.15,
            )
            jump_url = f"http://{LOOPBACK}:{jump_port}"
            await spawn(roles, "client", binaries[matrix[0]], [
                "client", "-T", "tcp", "-P", f"{LOOPBACK}:{bridge_port}", "--k", key, "--jumper", jump_url,
            ], work)
            entry_guard.close()
            await spawn(roles, "server", binaries[matrix[0]], [
                "server", "-T", "tcp", "-P", f"{LOOPBACK}:{bridge_port}", "--k", key, "--jumper", jump_url,
                "-r", f"tcp://{LOOPBACK}:{entry_port}@{LOOPBACK}:{target_port}",
            ], work)
            await wait_for_sockets(
                roles,
                [
                    ("server", "tcp", lambda f: f.local_port == entry_port and f.state == "0A"),
                    ("client", "tcp", lambda f: f.on_loopback and f.remote_port == jump_port and f.state == "01"),
                ],
                max_wait=ROUTE_HEAD_START, settle=0.8,
            )
            reader, writer = await asyncio.open_connection(LOOPBACK, entry_port)
            try:
                message = secrets.token_bytes(REQUEST_SIZE)
                writer.write(message)
                await writer.drain()
                conn, addr = await loop.sock_accept(target)
                with conn:
                    conn.setblocking(False)
                    if await read_exact(conn, len(message)) != message:
                        raise CheckFailed("jumper-mux-request-mismatch")
                    if addr[0] != LOOPBACK or Flow(True, addr[1], target_port, "01") not in owned_sockets(roles["client"].pid, "tcp"):
                        raise CheckFailed("jumper-mux-target-not-from-client")
                    jump_tcp = owned_sockets(roles["jump"].pid, "tcp")
                    bridge_tcp = owned_sockets(roles["bridge"].pid, "tcp")
                    for role in ("server", "client"):
                        role_tcp = owned_sockets(roles[role].pid, "tcp")
                        if any(f.on_loopback and f.remote_port == bridge_port and f.state == "01" for f in role_tcp):
                            raise CheckFailed(f"jumper-mux-{role}-bypassed-jumper")
                    bridge_in = {f.remote_port for f in bridge_tcp if f.on_loopback and f.local_port == bridge_port and f.state == "01"}
                    jump_to_bridge = [f for f in jump_tcp if f.on_loopback and f.remote_port == bridge_port and f.local_port in bridge_in and f.state == "01"]
                    if len(jump_to_bridge) < 2:
                        raise CheckFailed("jumper-mux-bridge-peers-not-from-jumper")
                    reply = secrets.token_bytes(REPLY_SIZE)
                    await loop.sock_sendall(conn, reply)
                    if await reader.readexactly(len(reply)) != reply:
                        raise CheckFailed("jumper-mux-reply-mismatch")
            finally:
                writer.close()
                await writer.wait_closed()
    finally:
        await finish(roles)


async def jumper_suite(binaries, work, with_udp):
    rejected = [
        ("http", "kcp"), ("http", "ssh"), ("tcp", "udp"), ("socks", "quic"), ("sps", "kcp"),
        ("server", "kcp"), ("client", "kcp"), ("tserver", "kcp"), ("tclient", "kcp"),
    ]
    jump = ["--jumper", "http://127.0.0.1:1"]
    with socket.socket() as guard:
        guard.bind((LOOPBACK, 0))
        local = f"{LOOPBACK}:{guard.getsockname()[1]}"
    async def rejected_command(label, args, reason):
        code, diag = await upstream_command(binaries[label], args, work, capture=True, check=False)
        # The release can log a service startup error and exit with status zero.
        if code < 0 or (label == "L" and code != 1) or reason.lower() not in diag.lower():
            raise CheckFailed("jumper-rejection-diagnostic")

    jumper_types = b"jumper only worked of -T with tls | tcp | ws | wss"
    missing_type = b"parent type unkown,use -T <tls|tcp|ssh|kcp|ws|wss|tcps>"
    reference = rejected_command("U", ["http", "-p", local, "-P", "127.0.0.1:1", "-T", "kcp", *jump], jumper_types)
    failed = await check_stage("jumper.carrier.U", reference, "release-rejected-kcp", baseline=True)
    for label in ("U", "L"):
        for profile, flags, reason in (
            ("missing-parent-type", ["-P", "127.0.0.1:1"], missing_type),
            ("jumper-only", jump, jumper_types),
        ):
            case = rejected_command(label, ["http", "-p", local, *flags], reason)
            failed |= await check_stage(f"jumper.http.{profile}.{label}", case, "startup-rejected", baseline=label == "U")
        failed |= await check_stage(f"jumper.http.explicit-tcp.{label}", http_jumper_without_parent(binaries[label], work),
                                    "direct-origin-round-trip-and-idle-jumper", baseline=label == "U")
    for service, carrier in rejected:
        args = [service, "-T", carrier, "-P", "127.0.0.1:1", *jump]
        if service in ("server", "tserver"):
            args += ["-r", f"{local}@127.0.0.1:1"]
        if service in ("http", "tcp", "socks", "sps"):
            args += ["-p", local]
        reason = jumper_types if service == "http" else f'--jumper does not support parent transport "{carrier}"'.encode()
        case = rejected_command("L", args, reason)
        failed |= await check_stage(f"jumper.{service}.{carrier}.L", case, "unsupported-carrier-rejected")
    for service, extras, reason in (
        ("http", ["-T", "tcp", "-P", "http://127.0.0.1:1?parent-type=kcp"], b'parent transport "kcp"'),
        ("socks", ["--udp"], b"cannot relay udp datagrams"),
        ("sps", ["--ssudp"], b"cannot relay udp datagrams"),
    ):
        case = rejected_command("L", [service, "-p", local, *extras, *jump], reason)
        failed |= await check_stage(f"jumper.{service}.route.L", case, "unsupported-route-rejected")
    failed |= await check_stage("jumper.stream.L", jumper_stream_case(binaries["L"], work),
                                "origin-observed-jumper-for-probe-and-payload")
    for scheme in ("http", "socks5", "ss"):
        baseline = True
        for matrix in ("UU", "LL", "LU", "UL"):
            stage = f"jumper.interop.{scheme}.{matrix}"
            if not baseline and matrix != "LL":
                report(stage, "BLOCKED", "upstream-baseline")
                continue
            with tempfile.TemporaryDirectory(prefix=f"goproxy-jump-{scheme}-") as case_work:
                res = await check_stage(stage, jumper_interop_http_case(binaries, matrix, scheme, case_work),
                                        "entry-jumper-parent-origin-socket-chain", baseline=matrix == "UU",
                                        timeout=EXCHANGE_TIMEOUT + 8)
            failed |= bool(res)
            if matrix == "UU":
                baseline = not res
    for matrix in ("LU", "UL"):
        with tempfile.TemporaryDirectory(prefix="goproxy-jump-mux-") as case_work:
            failed |= await check_stage(f"jumper.mux.{matrix}", jumper_mux_case(binaries, matrix, case_work),
                                        "server-and-client-reached-bridge-via-jumper",
                                        timeout=EXCHANGE_TIMEOUT + 10)
    if with_udp:
        prefix = Path(work) / "udp-jumper"
        keygen = upstream_command(binaries["L"], ["keygen", "-C", str(prefix), "-n", "127.0.0.3"], work)
        cert_failed = await check_stage("jumper.keygen.L", keygen, "tls-fixture-created")
        failed |= cert_failed
        for service, scheme, chained in (("socks", "socks5", False), ("sps", "ss", False),
                                         ("sps", "socks5s", True), ("socks", "ss", True)):
            path = "parent" if chained else "target"
            stage = f"jumper.{service}.{scheme}.{path}.L"
            if scheme == "socks5s" and cert_failed:
                report(stage, "BLOCKED", "tls-fixture-unavailable")
                continue
            case = jumper_udp_case(binaries["L"], work, service, scheme, chained, prefix.with_suffix(".crt"))
            failed |= await check_stage(stage, case, "udp-source-payload-and-empty-reply")
    return failed


async def udp_forward_chain(binaries, matrix, work, profile, *, transport="tcp", cert_args=()):
    roles = {}
    try:
        with contextlib.ExitStack() as stack:
            def reserve(kind):
                sock = stack.enter_context(socket.socket(socket.AF_INET, kind))
                sock.bind((LOOPBACK, 0))
                sock.setblocking(False)
                return sock

            entry_guard, target, parent_guard = reserve(socket.SOCK_DGRAM), reserve(socket.SOCK_DGRAM), reserve(socket.SOCK_STREAM)
            entry, parent, origin = (sock.getsockname() for sock in (entry_guard, parent_guard, target))
            parent_addr = f"{LOOPBACK}:{parent[1]}"
            parent_guard.close()
            await spawn(roles, "parent", binaries[matrix[1]], [
                "tcp", "-t", transport, *cert_args, "-p", parent_addr, "-T", "udp", "-P", f"{LOOPBACK}:{origin[1]}",
            ], work)
            entry_guard.close()
            await spawn(roles, "entry", binaries[matrix[0]], [
                "udp", "-p", f"{LOOPBACK}:{entry[1]}", "-T", transport, *cert_args, "-P", parent_addr,
            ], work)
            await wait_for_sockets(
                roles,
                [
                    ("parent", "tcp", lambda f: f.local_port == parent[1] and f.state == "0A"),
                    ("entry", "udp", lambda f: f.local_port == entry[1] and f.state == "07"),
                ],
                max_wait=BRIDGE_HEAD_START, settle=0.15,
            )
            if any(proc.returncode is not None for proc in roles.values()):
                raise CheckFailed("proxy-exited-before-request")

            def verify_target(peer):
                if peer[0] != LOOPBACK or not any(
                    flow.local_port == peer[1] and flow.remote_port in (origin[1], 0)
                    for flow in owned_sockets(roles["parent"].pid, "udp")
                ):
                    raise CheckFailed("target-datagram-did-not-use-parent")
                if not any(flow.on_loopback and flow.remote_port == parent[1] and flow.state == "01"
                           for flow in owned_sockets(roles["entry"].pid, "tcp")):
                    raise CheckFailed("entry-has-no-tcp-parent")

            await udp_exchange(profile, target, entry, parent, roles, verify_target=verify_target)
    finally:
        await finish(roles)


async def load_balance_case(binary, work, method):
    # Keep the earlier streams open until the last selection. Each origin
    # identifies itself in its reply to a fresh challenge from that stream.
    roles = {}
    sources = ("127.0.0.1", "127.0.0.2", "127.0.0.3") * 2 if method == "hash" else (LOOPBACK,) * 6
    weights = (1, 1, 1, 1) if method == "hash" else (2, 3)
    expected = {
        "roundrobin": (1, 0, 1, 0, 1, 0),
        "hash": (0, 2, 0, 0, 2, 0),
        "weight": (1, 1, 1, 0, 0, 1),
        "leastconn": (1, 0, 1, 0, 1, 0),
    }[method]

    async def origin(index, reader, writer):
        try:
            challenge = await reader.readexactly(32)
            writer.write(bytes([index]) + challenge)
            await writer.drain()
            await reader.read(1)
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()
            with contextlib.suppress(ConnectionError):
                await writer.wait_closed()

    selected = []
    async with asyncio.timeout(18), contextlib.AsyncExitStack() as stack:
        handlers = []

        async def join_origins():
            await asyncio.gather(*handlers)

        stack.push_async_callback(join_origins)
        parents = []
        for index, weight in enumerate(weights):
            def connected(reader, writer, index=index):
                handlers.append(asyncio.create_task(origin(index, reader, writer)))

            backend = await stack.enter_async_context(await asyncio.start_server(connected, LOOPBACK, 0))
            address = f"{LOOPBACK}:{backend.sockets[0].getsockname()[1]}"
            parents += ["-P", address + (f"?w={weight}" if method == "weight" else "")]
        with socket.socket() as guard:
            guard.bind((LOOPBACK, 0))
            port = guard.getsockname()[1]
        stack.push_async_callback(finish, roles)
        await spawn(roles, "entry", binary, [
            "tcp", "-p", f"{LOOPBACK}:{port}", "-t", "tcp", "-T", "tcp",
            "--lb-method", method, "--lb-retrytime", "300", *parents,
        ], work)
        await asyncio.sleep(BRIDGE_HEAD_START)
        if roles["entry"].returncode is not None:
            raise CheckFailed("load-balancer-exited")
        for source in sources:
            reader, writer = await asyncio.open_connection(LOOPBACK, port, local_addr=(source, 0))
            stack.callback(writer.close)
            challenge = secrets.token_bytes(32)
            writer.write(challenge)
            await writer.drain()
            reply = await reader.readexactly(33)
            if reply[1:] != challenge:
                raise CheckFailed("load-balancer-origin-round-trip")
            selected.append(reply[0])
    if tuple(selected) != expected:
        raise CheckFailed("backend-order-" + "-".join(map(str, selected)))
    return "backend-order-" + "-".join(map(str, selected))


async def parent_probe_contract(binary, work):
    loop = asyncio.get_running_loop()
    with contextlib.ExitStack() as sockets:
        def listen():
            sock = sockets.enter_context(socket.socket())
            sock.bind((LOOPBACK, 0))
            sock.listen()
            sock.setblocking(False)
            return sock

        first, second = listen(), listen()
        parents = [f"{LOOPBACK}:{sock.getsockname()[1]}" for sock in (first, second)]
        with socket.socket() as guard:
            guard.bind((LOOPBACK, 0))
            port = guard.getsockname()[1]
        roles = {}
        try:
            await spawn(roles, "entry", binary, ["tcp", "-p", f"{LOOPBACK}:{port}", "-P", parents[0]], work)
            await asyncio.sleep(BRIDGE_HEAD_START)
            reader, writer = await asyncio.open_connection(LOOPBACK, port)
            try:
                challenge = secrets.token_bytes(48)
                writer.write(challenge)
                await writer.drain()
                conn, _ = await loop.sock_accept(first)
                with conn:
                    if await read_exact(conn, len(challenge)) != challenge:
                        raise CheckFailed("single-parent-request")
                    await loop.sock_sendall(conn, challenge[::-1])
                    if await reader.readexactly(len(challenge)) != challenge[::-1]:
                        raise CheckFailed("single-parent-reply")
            finally:
                writer.close()
                await writer.wait_closed()
            # Cover the five-second candidate default without requiring the
            # reference edition to accept commercial load-balancing flags.
            try:
                conn, _ = await asyncio.wait_for(loop.sock_accept(first), 6)
            except TimeoutError:
                pass
            else:
                conn.close()
                raise CheckFailed("unsolicited-single-parent-connection")
            if roles["entry"].returncode is not None:
                raise CheckFailed("single-parent-exited")
        finally:
            await finish(roles)

        roles = {}
        try:
            await spawn(roles, "entry", binary, ["http", "-p", f"{LOOPBACK}:0", "--always", "-T", "kcp",
                        "-P", parents[0], "-P", parents[1]], work)
            for sock in (first, second):
                conn, peer = await loop.sock_accept(sock)
                with conn:
                    if peer[0] != LOOPBACK or await loop.sock_recv(conn, 1):
                        raise CheckFailed("kcp-parent-probe-was-not-empty-tcp")
            if roles["entry"].returncode is not None:
                raise CheckFailed("kcp-parent-entry-exited")
        finally:
            await finish(roles)


async def quic_health_case(candidate, work, service, trusted, other):
    roles = {}
    loop = asyncio.get_running_loop()
    async with contextlib.AsyncExitStack() as stack:
        stack.push_async_callback(finish, roles)
        protocol = "socks" if service == "socks" else "http"
        for role, prefix in (("parent", trusted), ("untrusted", other)):
            await spawn(roles, role, candidate, [protocol, "-p", LOOPBACK + ":0", "-t", "quic",
                        "-C", str(prefix.with_suffix(".crt")), "-K", str(prefix.with_suffix(".key"))], work, capture=True)
        good = await listener_port(roles["parent"])
        bad = await listener_port(roles["untrusted"])

        silent = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        silent.bind((LOOPBACK, 0))
        silent.setblocking(False)
        sink_port = silent.getsockname()[1]
        tcp_seen = asyncio.Event()

        def tcp_decoy(reader, writer):
            tcp_seen.set()
            writer.close()

        await stack.enter_async_context(await asyncio.start_server(tcp_decoy, LOOPBACK, sink_port))
        target = stack.enter_context(socket.socket())
        target.bind((LOOPBACK, 0))
        target.listen()
        target.setblocking(False)
        use_url = service in ("sps", "socks")
        default_cert = other if use_url else trusted
        flags = [service, "-p", LOOPBACK + ":0", "-T", "tcp" if use_url else "quic",
                 "-C", str(default_cert.with_suffix(".crt")), "-K", str(default_cert.with_suffix(".key")),
                 "--lb-method", "roundrobin", "--lb-retrytime", "150", "--lb-timeout", "500",
                 "--timeout", "2000", "--bind-ip", "127.0.0.2:*"]
        if service in ("http", "socks"):
            flags += ["--always"]
        if use_url:
            flags += ["--parent-tls-single"]
            params = urlencode({"parent-type": "quic", "parent-tls-single": "false",
                                "cert": base64.b64encode(trusted.with_suffix(".crt").read_bytes()),
                                "key": base64.b64encode(trusted.with_suffix(".key").read_bytes())})
        for port in (sink_port, bad, good):
            addr = f"{LOOPBACK}:{port}"
            flags += ["-P", f"{protocol}://{addr}?{params}" if use_url else addr]
        await spawn(roles, "entry", candidate, flags, work, capture=True)
        entry_port = await listener_port(roles["entry"])

        # A new QUIC Initial DCID identifies a fresh probe even if the OS
        # reuses its UDP source port. Retransmissions retain their DCID.
        attempts = set()
        try:
            async with asyncio.timeout(7):
                while len(attempts) < 4:
                    packet, peer = await loop.sock_recvfrom(silent, 65535)
                    if peer[0] != "127.0.0.2":
                        raise CheckFailed("quic-health-source-binding")
                    if len(packet) >= 1200 and packet[0] & 0xC0 == 0xC0 and 0 < packet[5] <= 20:
                        attempts.add(packet[6:6 + packet[5]])
        except TimeoutError:
            raise CheckFailed("quic-used-tcp-probe" if tcp_seen.is_set() else "quic-probes-missing") from None
        if tcp_seen.is_set():
            raise CheckFailed("quic-used-tcp-probe")
        for _ in range(4):
            await chain_exchange(roles, protocol, entry_port, target, "parent", False)


async def sticky_parent_case(candidate, work, service):
    roles = {}
    protocol = "socks" if service == "socks" else "http"
    async with contextlib.AsyncExitStack() as stack:
        stack.push_async_callback(finish, roles)
        parents = []
        for name in ("first", "second"):
            await spawn(roles, name, candidate, [protocol, "-p", LOOPBACK + ":0"], work, capture=True)
            parents += ["-P", f"{LOOPBACK}:{await listener_port(roles[name])}"]
        # A failed connection to the parent itself will be observed by Dial.
        # Keep active checks out of the interval between the three requests.
        flags = [service, "-p", LOOPBACK + ":0", "-T", "tcp", "--lb-onlyha", "--lb-retrytime", "1h", *parents]
        if service != "sps":
            flags += ["--always"]
        await spawn(roles, "entry", candidate, flags, work, capture=True)
        port = await listener_port(roles["entry"])
        origin = stack.enter_context(socket.socket())
        origin.bind((LOOPBACK, 0))
        origin.listen()
        origin.setblocking(False)
        chosen = await chain_exchange(roles, protocol, port, origin, ("first", "second"), False)
        refused = stack.enter_context(socket.socket())
        refused.bind((LOOPBACK, 0))  # Reserved but never listening.
        denied_port = refused.getsockname()[1]
        reader, writer = await asyncio.open_connection(LOOPBACK, port)
        try:
            if protocol == "socks":
                writer.write(b"\x05\x01\x00")
                await writer.drain()
                if await reader.readexactly(2) != b"\x05\x00":
                    raise CheckFailed("ha-socks-greeting")
                writer.write(b"\x05\x01\x00\x01" + socket.inet_aton(LOOPBACK) + struct.pack("!H", denied_port))
                await writer.drain()
                version, code, reserved = await reader.readexactly(3)
                if version != 5 or code not in range(1, 9) or reserved != 0:
                    raise CheckFailed("ha-socks-target-refusal")
            else:
                addr = f"{LOOPBACK}:{denied_port}"
                writer.write(f"CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n".encode("ascii"))
                await writer.drain()
                if not (await reader.readuntil(b"\r\n\r\n")).startswith(b"HTTP/1.1 502 "):
                    raise CheckFailed("ha-http-target-refusal")
        finally:
            writer.close()
            await writer.wait_closed()
        await chain_exchange(roles, protocol, port, origin, chosen, False)
        await finish({chosen: roles[chosen]})
        del roles[chosen]
        survivor = "second" if chosen == "first" else "first"
        try:
            await chain_exchange(roles, protocol, port, origin, survivor, False)
        except CheckFailed as exc:
            if str(exc) not in ("entry-connect-status", "entry-socks-connect"):
                raise
            await chain_exchange(roles, protocol, port, origin, survivor, False)


async def forward_suite(binaries, fixture, *, scope):
    vendor = scope == "vendor"
    failed = False
    for label in ("U", "L"):
        result = await check_stage(f"forward.parent-probe.{label}", parent_probe_contract(binaries[label], fixture),
                                   "quiet-single-parent-and-two-kcp-tcp-probes", baseline=label == "U", timeout=24)
        if label == "L" or vendor:
            failed |= result
    trusted, other = (Path(fixture) / name for name in ("quic-trusted", "quic-other"))
    cert_failed = 0
    for name, prefix in (("trusted", trusted), ("other", other)):
        keygen = upstream_command(binaries["L"], ["keygen", "-C", str(prefix)], fixture)
        cert_failed |= await check_stage(f"forward.quic-cert.{name}.L", keygen, "tls-fixture-created")
    failed |= cert_failed
    for service in ("http", "socks", "sps", "tcp"):
        stage = f"forward.quic-health.{service}.L"
        if cert_failed:
            report(stage, "BLOCKED", "tls-fixture-unavailable")
            continue
        case = quic_health_case(binaries["L"], fixture, service, trusted, other)
        failed |= await check_stage(stage, case, "trusted-parent-delivered-four-round-trips", timeout=23)
    for service in ("http", "socks", "sps"):
        failed |= await check_stage(f"forward.sticky-parent.{service}.L", sticky_parent_case(binaries["L"], fixture, service),
                                    "target-refusal-kept-parent-and-parent-loss-failed-over")
    # Some free releases omit commercial parser flags. Verify actual parser
    # rejection before recording a reference limitation for these profiles.
    code, diagnostic = await upstream_command(binaries["U"], [
        "tcp", "--lb-method", "hash", "--lb-retrytime", "300", "--help",
    ], fixture, capture=True, check=False)
    unavailable = code != 0 and re.search(
        rb"(?:unknown|unrecognized|undefined|not defined)[^\r\n]{0,96}--lb-(?:method|retrytime)\b",
        diagnostic, re.IGNORECASE,
    )
    for method in ("roundrobin", "hash", "weight", "leastconn"):
        for label in ("U", "L"):
            stage = f"forward.{method}.{label}"
            if label == "U" and unavailable:
                report(stage, "LIMIT", "free-cli-rejects-load-balancing-flags")
                if vendor:
                    failed = True
                continue
            try:
                with tempfile.TemporaryDirectory(prefix="goproxy-lb-") as work:
                    result = await load_balance_case(binaries[label], work, method)
            except (CheckFailed, OSError, EOFError) as exc:
                reason = str(exc) if isinstance(exc, CheckFailed) else "load-balancer-io"
                report(stage, "BASELINE_FAIL" if label == "U" else "FAIL", reason)
                if reason in ("child-cleanup-deadline", "child-cleanup-failed"):
                    raise
                if label == "L" or vendor:
                    failed = True
            else:
                report(stage, "PASS", result)
    for profile, filename, flags, peer in (
        ("direct-empty-directory", None, ["--intelligent=direct"], "entry"),
        ("packaged-blocked-list", "blocked", ["--intelligent=direct"], "parent"),
        ("legacy-direct-list", "direct.txt", ["--intelligent=parent"], "entry"),
        ("explicit-missing-list", None, ["--intelligent=direct", "-b", "missing.txt"], "parent"),
    ):
        stage = f"forward.{profile}.LL"
        try:
            with tempfile.TemporaryDirectory(prefix="goproxy-routing-") as work:
                if filename:
                    (Path(work) / filename).write_text(LOOPBACK + "\n")
                await proxy_chain(binaries, "LL", "tcp", [], [], work, routing=flags, expected_peer=peer)
        except (CheckFailed, OSError, EOFError) as exc:
            reason = str(exc) if isinstance(exc, CheckFailed) else "http-chain-io"
            report(stage, "FAIL", reason)
            if reason in ("child-cleanup-deadline", "child-cleanup-failed"):
                raise
            failed = True
        else:
            report(stage, "PASS", "selected-route-and-round-trip")
    for service in ("http", "socks"):
        for profile in ("overlap", "learn"):
            for matrix in ("UU", "LL"):
                stage = f"forward.{service}.{profile}.{matrix}"
                try:
                    with tempfile.TemporaryDirectory(prefix="goproxy-routing-") as work:
                        blocked, direct = (Path(work) / name for name in ("blocked", "direct"))
                        for path in (blocked, direct):
                            path.write_text(LOOPBACK + "\n" if profile == "overlap" else "")
                        args = ["--blocked", str(blocked), "--direct", str(direct), "--intelligent",
                                "direct" if profile == "overlap" else "intelligent", "--interval", "1"]
                        await proxy_chain(binaries, matrix, "tcp", [], [], work, service=service, routing=args,
                                          check_probe=profile == "learn")
                except (CheckFailed, OSError, EOFError) as exc:
                    reason = str(exc) if isinstance(exc, CheckFailed) else "route-or-probe-io"
                    report(stage, "BASELINE_FAIL" if matrix == "UU" else "FAIL", reason)
                    if reason in ("child-cleanup-deadline", "child-cleanup-failed"):
                        raise
                    if matrix == "LL" or vendor:
                        failed = True
                else:
                    report(stage, "PASS", "parent-before-direct" if profile == "overlap" else "learned-cross-port-route")
    for profile in ("udp-sources", "udp-empty-request", "udp-empty-reply"):
        baseline = True
        for matrix in ("UU", "LL", "LU", "UL"):
            stage = f"forward.{profile}.{matrix}"
            if not baseline and matrix != "LL":
                report(stage, "BLOCKED", "upstream-baseline")
                continue
            report(stage, "START", "cli-udp-over-tcp")
            try:
                with tempfile.TemporaryDirectory(prefix="goproxy-forward-") as work:
                    await udp_forward_chain(binaries, matrix, work, profile)
            except (CheckFailed, OSError) as exc:
                reason = str(exc) if isinstance(exc, CheckFailed) else "udp-forward-io"
                report(stage, "BASELINE_FAIL" if matrix == "UU" else "FAIL", reason)
                if reason in ("child-cleanup-deadline", "child-cleanup-failed"):
                    raise
                if matrix == "LL" or vendor:
                    failed = True
                if matrix == "UU":
                    baseline = False
            else:
                report(stage, "PASS", "target-request-and-entry-reply-match")
    return int(failed)


DIAL_DNS_SOURCE = 3
DIAL_SYSTEM_ALIAS = "cname-split-system-alias"
DIAL_SPLIT_PROFILES = ("cname-split", DIAL_SYSTEM_ALIAS)
DIAL_PROFILES = ("cache", "cname-inline", "cname-inline-aaaa", *DIAL_SPLIT_PROFILES)
DIAL_TYPES = {1: "a", 5: "cname", 28: "aaaa"}


def dns_name(name):
    return b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split(".")) + b"\0"


def dns_question(name, typ=1):
    return dns_name(name) + struct.pack("!HH", typ, 1)


def dns_record(owner, typ, data, cls=1):
    return owner + struct.pack("!HHIH", typ, cls, 47, len(data)) + data


def dns_wire_name(packet, offset):
    """Return the length-prefixed labels and the offset past the encoded name."""
    labels = bytearray()
    after_pointer = None
    while offset < len(packet):
        size = packet[offset]
        if size & 0xc0 == 0xc0 and offset + 1 < len(packet):
            target = ((size & 63) << 8) | packet[offset + 1]
            if not 12 <= target < offset:
                break
            if after_pointer is None:
                after_pointer = offset + 2
            offset = target
            continue
        end = offset + 1 + size
        if size > 63 or end > len(packet) or len(labels) + 1 + size > 255:
            break
        labels.extend(packet[offset:end])
        if not size:
            return bytes(labels), after_pointer or end
        offset = end
    raise CheckFailed("invalid-dns-wire-name")


@contextlib.contextmanager
def dns_listen_sockets():
    for attempt in range(8):
        with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
            tcp.bind((LOOPBACK, 0))
            try:
                udp.bind(tcp.getsockname())
            except OSError as exc:
                if exc.errno != errno.EADDRINUSE or attempt == 7:
                    raise
                continue
            yield tcp, udp
            return


async def dns_wire_exchange(entry, query, transport):
    loop = asyncio.get_running_loop()
    async with asyncio.timeout(5):
        if transport == "tcp":
            reader, writer = await asyncio.open_connection(*entry)
            try:
                writer.write(struct.pack("!H", len(query)) + query)
                await writer.drain()
                size, = struct.unpack("!H", await reader.readexactly(2))
                return await reader.readexactly(size)
            finally:
                writer.close()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.setblocking(False)
            client.connect(entry)
            await loop.sock_sendall(client, query)
            return await loop.sock_recv(client, 65535)


async def dns_exchange(entry, question, tid, *, rcode=0, flags=0x100, extra=b"", exact_owner=False, transport="udp"):
    query = struct.pack("!6H", tid, flags, 1, 0, 0, bool(extra)) + question + extra
    reply = await dns_wire_exchange(entry, query, transport)
    return read_dns_answer(reply, question, tid, rcode, exact_owner)


def read_dns_answer(reply, question, tid, rcode=0, exact_owner=False):
    if len(reply) < 12:
        raise CheckFailed("short-dns-header")
    ident, bits, qd, an, _, _ = struct.unpack_from("!6H", reply)
    end = 12 + len(question)
    if ident != tid or bits & 0xfa00 != 0x8000:
        raise CheckFailed("dns-header-id-or-question")
    if bits & 15 != rcode:
        if bits & 15 == 1 and not an and (qd == 0 or (qd == 1 and reply[12:end] == question)):
            raise CheckFailed("dns-client-formerr")
        raise CheckFailed(f"dns-client-rcode-{bits & 15}")
    if qd != 1 or reply[12:end] != question or an != int(rcode == 0):
        raise CheckFailed("dns-header-id-or-question")
    if rcode:
        return None, None
    owner, end = dns_wire_name(reply, end)
    if owner.lower() != question[:-4].lower() or (exact_owner and owner != question[:-4]):
        raise CheckFailed("dns-answer-name")
    if end + 10 > len(reply) or reply[end:end + 4] != question[-4:]:
        raise CheckFailed("dns-answer-type-or-class")
    ttl, size = struct.unpack_from("!IH", reply, end + 4)
    data = reply[end + 10:end + 10 + size]
    if len(data) != size:
        raise CheckFailed("short-dns-record")
    return ttl, data


EXACT_EMPTY_SUFFIX = "exact.empty-parent.test"
EXACT_DIRECT_A = socket.inet_aton("192.0.2.222")


class EmptyDNS(NamedTuple):
    client: str
    path: str


SHORT_DNS_OUTCOMES = {None: "no-datagram-in-5s", b"": "zero-byte-datagram", b"\x00": "single-zero-byte-datagram"}


async def receive_dns_observation(entry, question, tid):
    query = struct.pack("!6H", tid, 0x100, 1, 0, 0, 0) + question
    with socket.socket(type=socket.SOCK_DGRAM) as client:
        client.setblocking(False)
        client.connect(entry)
        if client.send(query) != len(query):
            raise CheckFailed("dns-observation-short-send")
        deadline = asyncio.timeout(5)
        try:
            async with deadline:
                return await asyncio.get_running_loop().sock_recv(client, 65535)
        except TimeoutError:
            if not deadline.expired():
                raise
            return None


async def observe_empty_dns(entry, question, *, exact=False):
    tid = secrets.randbits(16)
    response = await receive_dns_observation(entry, question, tid)
    outcome = SHORT_DNS_OUTCOMES.get(response)
    if outcome is None:
        bits, rcode, an, ns, ar = observed_dns_sections(response, question, tid)
        if exact and not rcode and an == 1 and read_dns_answer(response, question, tid)[1] == EXACT_DIRECT_A:
            outcome = "direct-marker-at-client"
        elif (an, ns, ar) == (0, 0, 0):
            outcome = f"dns-flags-{bits:04x}"
        else:
            raise CheckFailed("empty-parent-unexpected-records")
    return outcome, asyncio.get_running_loop().time()


def empty_dns_result(question, observation, events, seen, *, exact=False, returns=()):
    outcome, observed_at = observation
    sent = [q for q in events if q.name == question[:-4]]
    if not sent or any(q.source != 2 or q.sent is None or q.rcode or q.typ != 1 or q.cls != 1 for q in sent):
        raise CheckFailed("empty-parent-upstream-path-or-delivery")
    tcp = [q for q in sent if q.transport == "tcp"]
    udp = [q for q in sent if q.transport == "udp"]
    if (len(tcp) + len(udp) != len(sent) or any(q.records for q in tcp)
            or any(source != 2 for wire, source, _ in seen if wire[:-4] == question[:-4])):
        raise CheckFailed("empty-parent-upstream-path-or-delivery")
    if exact:
        marker = dns_record(b"\xc0\x0c", 1, EXACT_DIRECT_A)
        if any(q.records != (marker,) for q in udp) or (outcome == "direct-marker-at-client"
                and not any(q.sent <= observed_at for q in udp)):
            raise CheckFailed("exact-rule-unattributed-direct-answer")
        if not tcp:
            return EmptyDNS(outcome, "direct-only")
        first_empty = min(q.sent for q in tcp)
        returned = [at for at in returns if first_empty <= at <= observed_at]
        if not returned:
            raise CheckFailed("exact-rule-parent-empty-return-unobserved")
        if udp:
            order = "after-proxy-empty" if min(q.received for q in udp) >= min(returned) else "before-proxy-empty"
            return EmptyDNS(outcome, f"direct-{order}")
    if udp or not any(q.sent <= observed_at for q in tcp):
        raise CheckFailed("empty-parent-upstream-path-or-delivery")
    return EmptyDNS(outcome, "parent-only")


class DNSDenial(NamedTuple):
    client: str
    cli: str
    parent: str
    dns_queries: int
    fixture_ok: bool

    def attributable(self):
        observed = self.client in SHORT_DNS_OUTCOMES.values() or self.client.startswith("dns-rcode-")
        return (observed and self.cli == "owned-listener-live" and self.parent == "request-observed"
                and self.dns_queries == 0 and self.fixture_ok)


async def observe_denied_dns(entry, question):
    tid = secrets.randbits(16)
    reply = await receive_dns_observation(entry, question, tid)
    if reply in SHORT_DNS_OUTCOMES:
        return SHORT_DNS_OUTCOMES[reply]
    _, rcode, an, _, _ = observed_dns_sections(reply, question, tid)
    return f"dns-rcode-{rcode}-answers-{an}"


def observed_dns_sections(reply, question, tid):
    if len(reply) < 12:
        raise CheckFailed("dns-observation-short-header")
    ident, bits, qd, an, ns, ar = struct.unpack_from("!6H", reply)
    pos = 12 + len(question)
    if ident != tid or bits & 0xfa00 != 0x8000 or qd != 1 or reply[12:pos] != question:
        raise CheckFailed("dns-observation-unmatched-response")
    rcode = bits & 15
    have_opt = False
    for i in range(an + ns + ar):
        owner, pos = dns_wire_name(reply, pos)
        if pos + 10 > len(reply):
            raise CheckFailed("dns-observation-incomplete-record")
        typ, _, ttl, size = struct.unpack_from("!HHIH", reply, pos)
        if typ == 41:
            if i < an + ns or owner != b"\0" or have_opt:
                raise CheckFailed("dns-observation-invalid-opt")
            have_opt = True
            rcode |= (ttl >> 24) << 4
        pos += 10 + size
    if pos != len(reply):
        raise CheckFailed("dns-observation-invalid-message-length")
    return bits, rcode, an, ns, ar


async def dns_parent_case(binary, parent_binary, proto, destination, seen, events, parent_checks, hosts, work,
                          fixture_errors):
    roles = {}
    checked = {}
    exact_q = None
    taps = {}
    tap_cleanup = contextlib.AsyncExitStack()
    try:
        credential = "fixture:" + secrets.token_hex(12)
        key = secrets.token_hex(12)
        receive = ["--local-key", key, "--local-compress"] if proto == "socks" else []
        send = ["--parent-key", key, "--parent-compress"] if proto == "socks" else []
        rules = Path(work) / f"empty-{proto}.rules"
        exact = f"{secrets.token_hex(8)}.{EXACT_EMPTY_SUFFIX}"
        exact_control = f"{secrets.token_hex(8)}.exact-control.test"
        rules.write_text(f"*.rule.empty-parent.test proxy\n*.allowed-rule.test proxy\n{exact} proxy\n{exact_control} proxy\n",
                         encoding="ascii")

        async def start_entry(name, auth):
            host, port = entries[name]
            upstream = f"{LOOPBACK}:{taps[name].port}" if name in taps else parent
            mode = {"rule": "direct", "system": "system"}.get(name, "proxy")
            await spawn(roles, name, binary, [
                "dns", "-p", f"{host}:{port}", "--default", mode, "-P", upstream,
                "-S", proto, "-T", "tcp", "-A", auth, "--timeout", "1200", "--hosts", str(hosts),
                "-q", destination[0] if destination[1] == 53 else f"{destination[0]}#{destination[1]}",
                "--forward", str(rules), *send,
            ], work)

        with contextlib.ExitStack() as stack:
            guard = stack.enter_context(socket.socket())
            guard.bind((LOOPBACK, 0))
            parent_addr = guard.getsockname()
            parent = f"{LOOPBACK}:{parent_addr[1]}"
            for name in ("allow", "rule"):
                tap = taps[name] = MappingTap(parent_addr)
                server = await tap_cleanup.enter_async_context(await asyncio.start_server(tap.accept, LOOPBACK, 0))
                tap_cleanup.push_async_callback(tap.close)
                tap.port = server.sockets[0].getsockname()[1]
            guards, entries = {}, {}
            for name in ("allow", "rule", "system"):
                tcp, udp = stack.enter_context(dns_listen_sockets())
                guards[name], entries[name] = (tcp, udp), udp.getsockname()
            guard.close()
            await spawn(roles, "parent", parent_binary, [proto, "-p", parent, "-a", credential, *receive], work)
            for name, (tcp, udp) in guards.items():
                tcp.close()
                udp.close()
                await start_entry(name, credential)
        await asyncio.sleep(BRIDGE_HEAD_START)
        if any(p.returncode is not None for p in roles.values()):
            raise CheckFailed("dns-parent-cli-start")

        async def positive(entry, name, *, source=2, via_parent=True):
            q = dns_question(name)
            proofs = []
            pid = roles["parent"].pid
            parent_checks[q] = {"tcp": pid, "udp": pid}, proofs
            checked[q] = source, via_parent, proofs
            ttl, data = await dns_exchange(entry, q, secrets.randbits(16))
            if None in proofs:
                raise CheckFailed("dns-parent-socket-owner-unavailable")
            if (data != socket.inet_aton(f"192.0.2.{source}") or not proofs or any(p != via_parent for p in proofs)
                    or (via_parent and (ttl != 47 or seen[q, source, "tcp"] != 1))):
                raise CheckFailed("authenticated-dns-upstream-path")

        observations = {}
        # These entries have the same working parent and -q as the proxy default.
        await positive(entries["rule"], secrets.token_hex(8) + ".unmatched-direct.test", via_parent=False)
        await positive(entries["system"], secrets.token_hex(8) + ".unmatched-system.test", source=1, via_parent=False)
        for route, entry, suffix in (("default", entries["allow"], ".allowed.test"),
                                     ("rule", entries["rule"], ".allowed-rule.test")):
            await positive(entry, secrets.token_hex(8) + suffix)
            q = dns_question(f"{secrets.token_hex(8)}.{route}.empty-parent.test")
            proofs = []
            pid = roles["parent"].pid
            parent_checks[q] = {"tcp": pid, "udp": pid}, proofs
            checked[q] = 2, True, proofs
            observations[route] = q, await observe_empty_dns(entry, q)
            await positive(entry, secrets.token_hex(8) + suffix)
        await positive(entries["rule"], exact_control)
        exact_q = dns_question(exact)
        exact_owners, returns = [], []
        parent_checks[exact_q] = {"tcp": roles["parent"].pid, "udp": roles["rule"].pid}, exact_owners
        rule_tap = taps["rule"]
        offsets = {link: len(data) for link, data in rule_tap.links.items()}
        tails = {}
        faults = len(fixture_errors)
        exact_error = exact_observation = None

        def returned(link, data, at):
            if len(rule_tap.links[link]) <= offsets.get(link, 0):
                return
            if proto == "http":
                wire = tails.get(link, b"") + data
                # A two-byte length, the DNS header and the question can span TCP reads.
                tails[link] = wire[-(13 + len(exact_q)):]
                if not any(q.tcp_frame and q.name == exact_q[:-4] and q.tcp_frame in wire for q in events):
                    return
            # On the compressed/encrypted SOCKS hop only the return traffic is visible.
            returns.append(at)

        rule_tap.on_reply = returned
        try:
            exact_observation = await observe_empty_dns(entries["rule"], exact_q, exact=True)
        except (OSError, CheckFailed) as exc:
            exact_error = str(exc) if isinstance(exc, CheckFailed) else "exact-rule-client-io"
        finally:
            rule_tap.on_reply = None
        if (dns_cli_state(roles["rule"], entries["rule"][1], "udp") != "owned-listener-live"
                or dns_cli_state(roles["parent"], parent_addr[1]) != "owned-listener-live"):
            exact_error = exact_error or "exact-rule-cli-or-parent-listener-unavailable"
        await positive(entries["rule"], secrets.token_hex(8) + ".allowed-rule.test")

        # Replay the two proven routes with only -A changed. Retire positive streams before
        # measuring new request bytes on each route's tap, including the encrypted SOCKS path.
        await finish({name: roles[name] for name in taps})
        if len(fixture_errors) != faults:
            exact_error = exact_error or "exact-rule-resolver-fixture-error"
        for name, tap in taps.items():
            del roles[name]
            await tap.close()
            tap.links.clear()
            try:
                await start_entry(name, credential + "x")
            except OSError:
                pass  # No process for this route; retain its controls and the other observation.
        await asyncio.sleep(BRIDGE_HEAD_START)
        faults = len(fixture_errors)
        questions = {"default": dns_question(secrets.token_hex(8) + ".denied.test"),
                     "rule": dns_question("denied-" + secrets.token_hex(8) + ".allowed-rule.test")}

        async def denial(route, name):
            if name not in roles:
                return "query-not-sent", "entry-spawn-failed", "unobserved"
            tap = taps[name]
            before = {link: len(data) for link, data in tap.links.items()}
            try:
                client = await observe_denied_dns(entries[name], questions[route])
            except (CheckFailed, OSError) as exc:
                client = str(exc) if isinstance(exc, CheckFailed) else "dns-denial-client-io"
            parent_state = dns_cli_state(roles["parent"], parent_addr[1])
            if parent_state == "owned-listener-live":
                contacted = any(len(data) > before.get(link, 0) for link, data in tap.links.items())
                parent_state = "request-observed" if contacted else "no-request-observed"
            return client, dns_cli_state(roles[name], entries[name][1], "udp"), parent_state

        default, rule = await asyncio.gather(denial("default", "allow"), denial("rule", "rule"))
    finally:
        try:
            await finish(roles)
        finally:
            for q in checked:
                parent_checks.pop(q)
            parent_checks.pop(exact_q, None)
            await tap_cleanup.aclose()
    for q, (source, via_parent, proofs) in checked.items():
        if any(p != via_parent for p in proofs) or {s for wire, s, _ in seen if wire[:-4] == q[:-4]} != {source}:
            raise CheckFailed("default-or-rule-used-unexpected-resolver-path")
    empty = {route: empty_dns_result(q, observation, events, seen) for route, (q, observation) in observations.items()}
    if exact_error is None:
        try:
            if not exact_owners or not all(owned is True for owned in exact_owners):
                raise CheckFailed("exact-rule-resolver-socket-owner-unconfirmed")
            exact_result = empty_dns_result(exact_q, exact_observation, events, seen, exact=True, returns=returns)
            empty["exact"] = exact_result
            if exact_result.path == "direct-only":
                raise CheckFailed("exact-rule-no-proven-parent-empty")
            if exact_result.path == "direct-before-proxy-empty":
                raise CheckFailed("exact-rule-direct-query-preceded-parent-return")
            if exact_result.path != "parent-only" and exact_result.client != "direct-marker-at-client":
                raise CheckFailed("exact-rule-direct-marker-not-at-client")
        except CheckFailed as exc:
            exact_error = str(exc)
    denied = {}
    for route, states in (("default", default), ("rule", rule)):
        name = questions[route][:-4]
        # Include other RR types, search suffixes and late arrivals at any of the three resolvers.
        hits = sum(n for (q, _, _), n in seen.items() if q[:-4].startswith(name[:-1]))
        denied[route] = DNSDenial(*states, hits, len(fixture_errors) == faults)
    return empty, denied, exact_error


@dataclass
class DialQuery:
    name: bytes
    typ: int
    cls: int
    source: int
    transport: str
    received: float
    records: tuple
    rcode: int
    sent: float | None = None
    tcp_frame: bytes | None = None


class SplitDialFixture:
    """Share the exact cold CONNECT and its possible origins between U and L."""

    def __init__(self, stack, profile):
        self.name = f"{secrets.token_hex(12)}.dial.test"
        self.canonical = dns_name(f"{secrets.token_hex(12)}.end.dial.test")
        self.request = secrets.token_bytes(REQUEST_SIZE)
        self.listeners, self.replies = {}, {}
        hosts = (("configured", "127.0.0.4"),)
        if profile == DIAL_SYSTEM_ALIAS:
            hosts = (("configured", "127.0.0.5"), ("system", "127.0.0.6"))
        port = 0
        for route, host in hosts:
            sock = stack.enter_context(socket.socket())
            try:
                sock.bind((host, port))
            except OSError as exc:
                raise CheckFailed("paired-loopback-origin-bind-failed") from exc
            port = sock.getsockname()[1]
            self.listeners[route] = sock
            self.replies[route] = route[:1].encode("ascii") + secrets.token_bytes(REPLY_SIZE - 1)


class DialOrigin:
    """Listen even when CONNECT fails before the client can write its challenge."""

    def __init__(self, stack, profile, roles, *, host=None, listener=None):
        self.loop = asyncio.get_running_loop()
        self.roles = roles
        self.proofs = {}
        self.handlers = []
        self.connections = self.data_connections = self.matched = self.control_matches = 0
        self.check_empty_owner = profile in DIAL_SPLIT_PROFILES
        self.first_accept = self.error = None
        self.sealed = False
        self.peer_host = LOOPBACK
        self.address_kind = "ipv4"
        if profile == "cname-inline-aaaa":
            try:
                self.sock = stack.enter_context(socket.socket(socket.AF_INET6))
                self.sock.bind(("::1", 0))
            except OSError as exc:
                if exc.errno not in (errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT, errno.EADDRNOTAVAIL, errno.ENODEV):
                    raise
                # A Docker lo-only namespace may lack ::1. The DNS answer is
                # still exclusively AAAA; identify the mapped data path publicly.
                self.address_kind = "aaaa-mapped-ipv4"
            else:
                self.peer_host = "::1"
                self.address_kind = "aaaa-native-ipv6"
        if listener is not None:
            self.sock = stack.enter_context(listener.dup())
            host = self.sock.getsockname()[0]
        elif self.peer_host != "::1":
            self.sock = stack.enter_context(socket.socket())
            self.sock.bind((host, 0))
        if self.address_kind == "ipv4":
            self.address = socket.inet_aton(host)
        else:
            self.address = socket.inet_pton(socket.AF_INET6, "::1" if self.peer_host == "::1" else "::ffff:" + host)
        self.port = self.sock.getsockname()[1]
        self.sock.setblocking(False)
        self.sock.listen(8)
        self.loop.add_reader(self.sock, self.accept_ready)
        stack.push_async_callback(self.seal)

    def accept_ready(self):
        while True:
            try:
                conn, peer = self.sock.accept()
            except BlockingIOError:
                return
            except OSError:
                self.error = "origin-accept-io"
                self.loop.remove_reader(self.sock)
                return
            accepted_at = self.loop.time()
            self.connections += 1
            conn.setblocking(False)
            empty_owner = False
            if self.check_empty_owner and "entry" in self.roles:
                with contextlib.suppress(OSError):
                    flows = owned_sockets(self.roles["entry"].pid, "tcp", local_host=self.peer_host)
                    empty_owner = any(f.on_loopback and (f.local_port, f.remote_port) == (peer[1], self.port)
                                      for f in flows)
            self.handlers.append(asyncio.create_task(self.serve(conn, peer, empty_owner, accepted_at)))

    async def serve(self, conn, peer, empty_owner, accepted_at):
        with conn:
            try:
                if peer[0] != self.peer_host:
                    raise CheckFailed("unexpected-origin-peer")
                first = await self.loop.sock_recv(conn, REQUEST_SIZE)
                if not first:
                    if self.check_empty_owner and not empty_owner:
                        raise CheckFailed("unattributed-empty-origin-connection")
                    return
                self.data_connections += 1
                data = first + await read_exact(conn, REQUEST_SIZE - len(first))
                proof = self.proofs.pop(data, None)
                if proof is None:
                    raise CheckFailed("target-request-mismatch-or-duplicate")
                flow = Flow(True, peer[1], self.port, "01")
                if flow not in owned_sockets(self.roles["entry"].pid, "tcp", local_host=self.peer_host):
                    raise CheckFailed("unexpected-target-connection-owner")
                reply, client_finished, control = proof
                await self.loop.sock_sendall(conn, reply)
                if control:
                    self.control_matches += 1
                else:
                    if self.first_accept is None:
                        self.first_accept = accepted_at
                    self.matched += 1
                await client_finished.wait()
            except (CheckFailed, OSError) as exc:
                self.error = self.error or (str(exc) if isinstance(exc, CheckFailed) else "origin-socket-io")

    async def seal(self):
        # The CLI has been reaped. Include any kernel-queued connections and
        # their bytes/EOF before claiming that this origin received no data.
        self.loop.remove_reader(self.sock)
        self.accept_ready()
        try:
            async with asyncio.timeout(3):
                outcomes = await asyncio.gather(*self.handlers, return_exceptions=True)
            if any(isinstance(outcome, BaseException) for outcome in outcomes):
                self.error = self.error or "origin-handler-failed"
            self.sealed = True
        except TimeoutError:
            self.error = self.error or "origin-observation-deadline"
        finally:
            for task in self.handlers:
                task.cancel()
            await asyncio.gather(*self.handlers, return_exceptions=True)


@dataclass
class DialOperation(ConnectProgress):
    error: str | None = None
    endpoint: str = "none"
    started: float = 0
    ended: float = 0

    def query_window(self, q):
        if self.request_sent is None or q.received < self.request_sent:
            return "before-connect"
        if q.received > self.ended:
            return "late-query"
        if q.sent is None:
            return "unanswered"
        return "late-answer" if q.sent > self.ended else "in-op"

    def explicit_failure(self):
        if self.error == "peer-eof":
            return self.phase in ("connect-reply", "payload-reply")
        if self.error == "peer-reset":
            return self.phase == "payload-reply" and self.status in ("socks-0", "http-200")
        if self.phase != "connect-reply":
            return False
        # A complete server/gateway or SOCKS dial rejection is observable.
        # Auth, malformed requests, explicit protocol timeouts and I/O faults
        # cannot establish a resolver limitation. Compare the exact code later.
        if self.error == "entry-connect-status":
            return self.status in ("http-500", "http-502", "http-503")
        return self.error == "entry-socks-connect" and self.status in ("socks-1", "socks-3", "socks-4", "socks-5")


@dataclass
class DialTrial:
    name: str
    alias: bytes
    canonical: bytes | None
    origin: DialOrigin
    system_origin: DialOrigin | None = None
    operations: list = field(default_factory=list)
    controls: dict = field(default_factory=dict)
    queries: list = field(default_factory=list)
    cli: str = "not-started"
    fault: str | None = None
    fixture_checked: bool = False

    @property
    def origins(self):
        origins = {"configured": self.origin}
        if self.system_origin is not None:
            origins["system"] = self.system_origin
        return origins

    def name_role(self, name):
        for wire, role in ((self.alias, "alias"), (self.canonical, "canonical")):
            if wire and name.startswith(wire[:-1]):
                return role if name == wire else role + "-search"
        return None


async def dns_dial_connect(service, port, trial, *, fixture=None, control=None):
    op = DialOperation(started=asyncio.get_running_loop().time())
    if control:
        target = f"{control}.{trial.name}"
        trial.controls[control] = op
        origins = {control: trial.origins[control]}
    else:
        target = trial.name
        trial.operations.append(op)
        origins = trial.origins
    request = fixture.request if fixture else secrets.token_bytes(REQUEST_SIZE)
    replies = fixture.replies if fixture else {route: secrets.token_bytes(REPLY_SIZE) for route in origins}
    client_finished = asyncio.Event()
    for route, origin in origins.items():
        origin.proofs[request] = replies[route], client_finished, bool(control)
    writer = None
    try:
        async with asyncio.timeout(EXCHANGE_TIMEOUT):
            reader, writer = await asyncio.open_connection(LOOPBACK, port)
            await chain_connect(reader, writer, service, target, trial.origin.port, op)
            op.phase = "payload-write"
            writer.write(request)
            await writer.drain()
            op.phase = "payload-reply"
            received = await reader.readexactly(REPLY_SIZE)
            op.endpoint = next((route for route in origins if received == replies[route]), "unknown")
            if op.endpoint == "unknown":
                raise CheckFailed("entry-reply-mismatch")
            op.phase = "complete"
    except CheckFailed as exc:
        op.error = str(exc)
    except TimeoutError:
        op.error = "deadline"
    except asyncio.IncompleteReadError as exc:
        op.error = "truncated-reply" if exc.partial else "peer-eof"
    except asyncio.LimitOverrunError:
        op.error = "reply-size-limit"
    except ConnectionResetError:
        op.error = "peer-reset"
    except ConnectionRefusedError:
        op.error = "entry-refused"
    except BrokenPipeError:
        op.error = "broken-pipe"
    except OSError:
        op.error = "socket-io"
    finally:
        op.ended = asyncio.get_running_loop().time()
        client_finished.set()
        if writer:
            writer.close()


def dns_cli_state(proc, port, proto="tcp"):
    if proc.returncode is not None:
        return "outbound-cli-exited"
    try:
        state = "07" if proto == "udp" else "0A"
        listening = Flow(True, port, 0, state) in owned_sockets(proc.pid, proto)
    except (FileNotFoundError, ProcessLookupError):
        return "outbound-cli-disappeared"
    except OSError:
        return "cli-ownership-unavailable"
    return "owned-listener-live" if listening else "owned-listener-missing"


async def dns_http_cname_retry(binary, resolver, work, records, promotions, events, *, recover):
    name = f"{secrets.token_hex(12)}.dial.test"
    alias, canonical = dns_name(name), dns_name(f"target.{name}")
    cname = dns_record(b"\xc0\x0c", 5, canonical)
    roles = {}
    start = len(events)
    async with contextlib.AsyncExitStack() as stack:
        origin = DialOrigin(stack, "cname-split", roles, host=LOOPBACK)
        trial = DialTrial(name, alias, canonical, origin)
        records[DIAL_DNS_SOURCE, alias] = {5: (cname,)}
        published = (cname, dns_record(canonical, 1, origin.address))
        if recover:
            promotions[alias] = published
        stack.push_async_callback(finish, roles)
        with socket.socket() as guard:
            guard.bind((LOOPBACK, 0))
            host, port = guard.getsockname()
        await spawn(roles, "entry", binary, ["http", "-p", f"{host}:{port}", "--dns-ttl", "30",
                    "--dns-address", f"{resolver[0]}:{resolver[1]}"], work)
        await asyncio.sleep(BRIDGE_HEAD_START)
        await dns_dial_connect("http", port, trial)
        if dns_cli_state(roles["entry"], port) != "owned-listener-live":
            raise CheckFailed("http-listener-unavailable-after-connect")
    op, = trial.operations
    queries = [q for q in events[start:] if q.name == alias]
    if not origin.sealed or origin.error or not queries or any(op.query_window(q) != "in-op" for q in queries):
        raise CheckFailed("cold-alias-origin-or-query-window-unconfirmed")
    for typ in (1, 28):
        custom = [q for q in queries if q.typ == typ and q.source == DIAL_DNS_SOURCE]
        system = [q for q in queries if q.typ == typ and q.source == 1]
        if (not custom or custom[0].records != (cname,) or not system or system[0].received < custom[0].sent
                or any(q.rcode != 3 or q.records for q in system)):
            raise CheckFailed("cold-alias-first-lookup-unconfirmed")
        if len(custom) == 1 and op.status == "http-502" and not origin.connections:
            raise CheckFailed("cold-alias-only-one-lookup-then-http-502")
        expected = published if recover and typ == 1 else (cname,)
        if (len(custom) != 2 or len(system) != (1 if recover else 2) or custom[1].records != expected
                or custom[1].received < system[0].sent):
            raise CheckFailed("cold-alias-retry-lookup-order-or-answer")
    if recover:
        if op.error or op.status != "http-200" or op.endpoint != "configured" or origin.connections != 1 or origin.matched != 1:
            raise CheckFailed("cold-alias-retry-did-not-deliver-origin-reply")
    elif (op.phase, op.status, op.error, origin.connections) != ("connect-reply", "no-status", "peer-eof", 0):
        raise CheckFailed("cold-alias-retry-did-not-close-unestablished-connect")


async def dns_outbound_case(binary, service, servers, work, dial_records, events, seen, fixture_errors, split_fixtures):
    loop = asyncio.get_running_loop()
    destination = servers[DIAL_DNS_SOURCE - 1]
    roles, trials = {}, {}
    start, faults_before = len(events), len(fixture_errors)
    seen_before = seen.copy()
    owner = b"\xc0\x0c"
    async with contextlib.AsyncExitStack() as stack:
        guard = stack.enter_context(socket.socket())
        guard.bind((LOOPBACK, 0))
        host, port = guard.getsockname()
        for octet, profile in enumerate(DIAL_PROFILES, 1):
            system_origin = None
            if profile in split_fixtures:
                fixture = split_fixtures[profile]
                origin = DialOrigin(stack, profile, roles, listener=fixture.listeners["configured"])
                if "system" in fixture.listeners:
                    system_origin = DialOrigin(stack, profile, roles, listener=fixture.listeners["system"])
                name, canonical = fixture.name, fixture.canonical
            else:
                origin = DialOrigin(stack, profile, roles, host=f"127.0.0.{octet}")
                name = f"{secrets.token_hex(12)}.dial.test"
                canonical = dns_name(f"{secrets.token_hex(12)}.end.dial.test") if profile != "cache" else None
            alias = dns_name(name)
            if canonical is None:
                dial_records[DIAL_DNS_SOURCE, alias] = {1: (dns_record(owner, 1, origin.address),)}
            else:
                cname = dns_record(owner, 5, canonical)
                zone = dial_records[DIAL_DNS_SOURCE, alias] = {5: (cname,)}
                if profile in DIAL_SPLIT_PROFILES:
                    dial_records[DIAL_DNS_SOURCE, canonical] = {1: (dns_record(owner, 1, origin.address),)}
                else:
                    typ = 28 if profile == "cname-inline-aaaa" else 1
                    zone[typ] = (cname, dns_record(canonical, typ, origin.address))
                    dial_records[DIAL_DNS_SOURCE, canonical] = {}  # Only the inline answer discloses the address.
            trial = trials[profile] = DialTrial(name, alias, canonical, origin, system_origin)
            if system_origin is not None:
                dial_records[1, alias] = {1: (dns_record(owner, 1, system_origin.address),)}
                for route, endpoint in trial.origins.items():
                    control = dns_name(f"{route}.{name}")
                    dial_records[DIAL_DNS_SOURCE, control] = {1: (dns_record(owner, 1, endpoint.address),)}
        stack.push_async_callback(finish, roles)
        guard.close()
        await spawn(roles, "entry", binary, [service, "-t", "tcp", "-p", f"{host}:{port}", "--dns-ttl", "30",
                    "--dns-address", f"{destination[0]}:{destination[1]}"], work)
        proc = roles["entry"]
        await asyncio.sleep(BRIDGE_HEAD_START)
        for profile in ("cache", *DIAL_SPLIT_PROFILES, "cname-inline", "cname-inline-aaaa"):
            trial = trials[profile]
            if proc.returncode is not None:
                trial.cli = "outbound-cli-exited-before-trial"
                continue
            if profile == DIAL_SYSTEM_ALIAS:
                # Independent names reach the exact two live sockets through this CLI.
                await dns_dial_connect(service, port, trial, control="configured")
            await dns_dial_connect(service, port, trial, fixture=split_fixtures.get(profile))
            if profile == DIAL_SYSTEM_ALIAS:
                await dns_dial_connect(service, port, trial, control="system")
            if profile == "cache" and not trial.operations[0].error:
                await dns_dial_connect(service, port, trial)
            trial.cli = dns_cli_state(proc, port)
        splits = [trials[p] for p in DIAL_SPLIT_PROFILES]
        # Give successful and refused CONNECTs the same bounded opportunity to produce late queries.
        deadlines = [op.ended + EXCHANGE_TIMEOUT for split in splits for op in split.operations]
        if deadlines and proc.returncode is None:
            await asyncio.sleep(max(0, max(deadlines) - loop.time()))
        for split in splits:
            if split.cli == "owned-listener-live":
                split.cli = dns_cli_state(proc, port)

    # Freeze CLI observations before checking the exact canonical fixture
    # independently. Harness questions can never provide evidence of a CLI lookup.
    for trial in trials.values():
        trial.queries = [q for q in events[start:] if trial.name_role(q.name)]
        if len(fixture_errors) != faults_before:
            trial.fault = trial.fault or fixture_errors[faults_before]
    recovery = trials[DIAL_SYSTEM_ALIAS]
    control_names = {dns_name(f"{route}.{recovery.name}") for route in recovery.origins}
    attributed = Counter((q.name + struct.pack("!HH", q.typ, q.cls), q.source, q.transport) for q in events[start:]
                         if q.name in control_names or any(t.name_role(q.name) for t in trials.values()))
    if seen - seen_before != attributed:
        # Includes a misspelled/shortened query outside dial.test.
        for split in splits:
            split.fault = split.fault or "unattributed-resolver-question-during-cli-run"
    for route, endpoint in recovery.origins.items():
        control = dns_name(f"{route}.{recovery.name}")
        questions = [q for q in events[start:] if q.name.startswith(control[:-1])]
        op = recovery.controls.get(route)
        address = (dns_record(owner, 1, endpoint.address),)
        if (not op or op.endpoint != route or op.error or endpoint.control_matches != 1
                or not any(q.typ == 1 and op.query_window(q) == "in-op" and q.received <= q.sent
                           for q in questions)
                or any(q.name != control or q.source != DIAL_DNS_SOURCE or q.typ not in (1, 28) or q.cls != 1
                       or q.rcode or q.sent is None or q.records != (address if q.typ == 1 else ()) for q in questions)):
            recovery.fault = recovery.fault or f"{route}-endpoint-positive-control-incomplete"
    for split in splits:
        before_check = len(fixture_errors)
        try:
            await check_split_resolvers(split, servers)
            if len(fixture_errors) != before_check:
                raise CheckFailed(fixture_errors[before_check])
            split.fixture_checked = True
        except TimeoutError:
            split.fault = split.fault or "resolver-fixture-self-check-deadline"
        except (CheckFailed, OSError, EOFError) as exc:
            split.fault = split.fault or (str(exc) if isinstance(exc, CheckFailed) else "resolver-fixture-self-check-io")
    return trials


async def check_split_resolvers(trial, servers):
    owner = b"\xc0\x0c"
    cname = dns_record(owner, 5, trial.canonical)
    configured_a = dns_record(owner, 1, trial.origin.address)
    system_a = dns_record(owner, 1, trial.system_origin.address) if trial.system_origin is not None else b""
    # Check both names and both families, even when the CLI never consulted that resolver.
    for source, name, flags, a_reply, aaaa_reply in (
        (DIAL_DNS_SOURCE, trial.alias, 0x8180, cname, cname),
        (DIAL_DNS_SOURCE, trial.canonical, 0x8180, configured_a, b""),
        (1, trial.alias, 0x8180 if system_a else 0x8183, system_a, b""),
        (1, trial.canonical, 0x8183, b"", b""),
    ):
        protocols = {"udp"} | {q.transport for q in trial.queries if q.source == source}
        for protocol in sorted(protocols):
            for typ, rr in ((1, a_reply), (28, aaaa_reply)):
                tid = secrets.randbits(16)
                question = name + struct.pack("!HH", typ, 1)
                query = struct.pack("!6H", tid, 0x100, 1, 0, 0, 0) + question
                expected = struct.pack("!6H", tid, flags, 1, int(bool(rr)), 0, 0) + question + rr
                if await dns_wire_exchange(servers[source - 1], query, protocol) != expected:
                    raise CheckFailed("resolver-fixture-wire-mismatch")


class DialEvidence(NamedTuple):
    termination: tuple
    endpoint: str
    queries_by_type: tuple
    origin_connections: tuple
    unattributed_empty: bool


class DialAbility(NamedTuple):
    verdict: str
    reason: str
    evidence: DialEvidence | None = None


def dns_dial_trace(stage, profile, trial):
    origin = trial.origin
    split = profile in DIAL_SPLIT_PROFILES
    owner = b"\xc0\x0c"
    typ = 28 if profile == "cname-inline-aaaa" else 1
    address_rr = dns_record(owner, typ, origin.address)
    cname = dns_record(owner, 5, trial.canonical) if trial.canonical else None
    inline = (cname, dns_record(trial.canonical, typ, origin.address)) if cname else ()
    cname_times, canonical_queries = [], []
    address_times = {"configured": [], "system": []}
    error = trial.fault
    for i, q in enumerate(trial.queries, 1):
        role = trial.name_role(q.name)
        rrtype = DIAL_TYPES.get(q.typ, f"type-{q.typ}")
        source = {1: "system", 2: "rules", DIAL_DNS_SOURCE: "configured"}[q.source]
        if split and trial.operations:
            when = trial.operations[0].query_window(q)
            if when == "before-connect":
                error = error or "dns-query-before-connect-request"
        else:
            when = next((f"op{n}" for n, op in enumerate(trial.operations, 1)
                         if op.started <= q.received <= op.ended), "outside-op")
        expected = ()
        answer = "nodata"
        if role == "canonical" and q.source == DIAL_DNS_SOURCE:
            canonical_queries.append(q)
        if q.cls != 1:
            error = error or "unexpected-dns-class"
        if q.source == 1 and split:
            if trial.system_origin is not None and role == "alias":
                if q.typ == 1:
                    expected, answer = (dns_record(owner, 1, trial.system_origin.address),), "system-alias-a"
            else:
                answer = "nxdomain"
        elif q.source != DIAL_DNS_SOURCE or role.endswith("-search"):
            answer = "nxdomain"
            error = error or ("default-resolver-queried" if q.source == 1 else "unexpected-query-route-or-name")
        elif role == "alias" and cname:
            if not split and q.typ == typ:
                expected, answer = inline, "cname-with-" + rrtype
            else:
                expected, answer = (cname,), "cname-only"
        elif q.typ == typ and (profile == "cache" or split):
            expected, answer = (address_rr,), rrtype
        if q.sent is None:
            answer = "unsent"
            error = error or "resolver-answer-not-sent"
        elif q.sent < q.received:
            error = error or "resolver-answer-preceded-question"
        elif q.records != expected or q.rcode != (3 if answer == "nxdomain" else 0):
            answer = "wrong-answer"
            error = error or "resolver-returned-wrong-records"
        elif answer == "cname-only" and q.typ in (1, 28) and when == "in-op":
            cname_times.append(q.sent)
        elif answer == "system-alias-a":
            address_times["system"].append(q.sent)
        elif answer in ("a", "aaaa", "cname-with-a", "cname-with-aaaa"):
            address_times["configured"].append(q.sent)
        if trial.operations and q.received < trial.operations[0].started:
            error = error or "dns-query-before-connect-operation"
        if i <= 64:
            report(f"{stage}.q{i}", "INFO", f"{when}.{source}.{q.transport}.{role}.{rrtype}.class-{q.cls}.{answer}")
    if len(trial.queries) > 64:
        error = error or "dns-query-trace-overflow"
    alias_types = Counter(q.typ for q in trial.queries if q.name == trial.alias and q.source == DIAL_DNS_SOURCE)
    canonical_types = Counter(q.typ for q in canonical_queries)
    report(stage + ".dns", "INFO", f"alias-a-{alias_types[1]}.alias-aaaa-{alias_types[28]}."
           f"canonical-a-{canonical_types[1]}.canonical-aaaa-{canonical_types[28]}.system-{sum(q.source == 1 for q in trial.queries)}")
    if split:
        system = Counter((trial.name_role(q.name), q.typ) for q in trial.queries if q.source == 1)
        report(stage + ".system-dns", "INFO", f"alias-a-{system['alias', 1]}.alias-aaaa-{system['alias', 28]}."
               f"canonical-a-{system['canonical', 1]}.canonical-aaaa-{system['canonical', 28]}")
    if error:
        report(stage + ".evidence", "INFO", error)
    return error, cname_times, address_times, canonical_queries


def dns_split_evidence(trial, op):
    # Independent A/AAAA questions may interleave. The shared fixture makes
    # wire names and answer records directly comparable within each family.
    queries = {}
    for q in trial.queries:
        queries.setdefault(q.typ, []).append((q.source, q.name, q.cls, q.transport, q.rcode, q.records,
                                             op.query_window(q)))
    connections = tuple((route, o.connections - o.control_matches, o.matched) for route, o in trial.origins.items())
    return DialEvidence((op.phase, op.status, op.error), op.endpoint,
                        tuple((typ, tuple(queries[typ])) for typ in sorted(queries)), connections,
                        trial.system_origin is not None and any(opened != matched for _, opened, matched in connections))


def dns_outbound_result(stage, profile, trial, controls_ok):
    split = profile in DIAL_SPLIT_PROFILES
    error, cname_times, address_times, canonical_queries = dns_dial_trace(stage, profile, trial)
    for i, op in enumerate(trial.operations, 1):
        elapsed_ms = int((op.ended - op.started) * 1000)
        report(f"{stage}.op{i}", "INFO",
               f"{op.phase}.{op.status}.{op.error or 'full-reply'}.origin-{op.endpoint}.ms-{elapsed_ms}")
    for route, origin in trial.origins.items():
        connections = origin.connections - origin.control_matches
        receipt = "data" if origin.data_connections > origin.control_matches else "empty" if connections else "none"
        suffix = ".origin" if trial.system_origin is None else ".origin-" + route
        report(stage + suffix, "INFO", f"{origin.address_kind}.{receipt}.connections-{connections}.matched-{origin.matched}."
               + (origin.error or ("drained" if origin.sealed else "unobserved")))
    for route, control in trial.controls.items():
        position = "before" if route == "configured" else "after"
        report(f"{stage}.{position}", "INFO", f"{route}.{control.phase}.{control.status}.{control.error or control.endpoint}")
    report(stage + ".cli", "INFO", trial.cli)
    if split:
        contract = "system-alias-a" if trial.system_origin is not None else "system-nxdomain"
        report(stage + ".fixture", "INFO", trial.fault or (f"cname-canonical-a-and-{contract}-confirmed"
               if trial.fixture_checked else "resolver-self-check-unconfirmed"))
    if trial.cli != "owned-listener-live":
        return DialAbility("FAIL", trial.cli)
    if not trial.operations:
        return DialAbility("BLOCKED", "connect-not-observed")
    for origin in trial.origins.values():
        if origin.error or not origin.sealed:
            return DialAbility("FAIL", origin.error or "origin-observation-incomplete")
    op = trial.operations[-1]
    bad_payload = op.phase == "payload-reply" and op.error in ("truncated-reply", "entry-reply-mismatch")
    if op.error and not (split and (op.explicit_failure() or bad_payload)):
        return DialAbility("FAIL", f"{op.phase}.{op.error}")
    if error:
        return DialAbility("FAIL", error)
    evidence = None
    if split:
        # The recovery trial has its own bracketing controls on the actual endpoints.
        # Cache and inline capability verdicts are also reported independently.
        if trial.system_origin is None and not controls_ok:
            return DialAbility("BLOCKED", "same-cli-cache-or-inline-controls-incomplete")
        if not cname_times:
            return DialAbility("BLOCKED", "no-configured-alias-cname-during-connect")
        if not trial.fixture_checked:
            return DialAbility("FAIL", "canonical-a-fixture-unconfirmed")
        cname_at = min(cname_times)
        system_queries = [q for q in trial.queries if q.source == 1]
        if any(q.received < cname_at for q in system_queries):
            return DialAbility("FAIL", "system-queried-before-configured-cname")
        if any(q.received < cname_at for q in canonical_queries):
            return DialAbility("FAIL", "canonical-queried-before-cname-sent")
        evidence = dns_split_evidence(trial, op)
        if op.error:
            if bad_payload:
                return DialAbility("FAIL", op.error, evidence)
            if any(o.data_connections > o.control_matches for o in trial.origins.values()):
                return DialAbility("FAIL", "failed-connect-delivered-origin-data", evidence)
            if evidence.unattributed_empty:
                return DialAbility("BLOCKED", "empty-origin-connection-unattributed-to-challenge-or-controls")
            if address_times["system"]:
                if min(address_times["system"]) <= op.ended:
                    return DialAbility("FAIL", "system-alias-a-without-business-round-trip", evidence)
                return DialAbility("BLOCKED", "system-alias-a-only-after-operation-ended", evidence)
            if any(sent <= op.ended for sent in address_times["configured"]):
                return DialAbility("FAIL", "canonical-a-without-business-round-trip", evidence)
            reason = "cname-only-no-follow-no-origin-data"
            if system_queries:
                # Only a complete, timely answer to the original alias explains a refusal.
                # Other names, late questions and late answers remain in the paired trace.
                alias_answers = [q for q in system_queries if q.name == trial.alias and q.typ in (1, 28)
                                 and q.received >= cname_at and op.query_window(q) == "in-op"]
                if any(q.rcode == 3 and not q.records for q in alias_answers):
                    reason = "system-alias-nxdomain-no-origin-data"
                elif any(q.typ == 28 and not q.rcode and not q.records for q in alias_answers):
                    reason = "system-alias-aaaa-nodata-no-origin-data"
                else:
                    return DialAbility("BLOCKED", "no-timely-system-answer-for-original-alias", evidence)
            elif canonical_queries:
                return DialAbility("BLOCKED", "canonical-lookup-without-timely-address", evidence)
            return DialAbility("LIMIT", reason, evidence)
        if op.endpoint == "configured" and not any(q.typ == 1 for q in canonical_queries):
            return DialAbility("FAIL", "successful-connect-without-canonical-a-query")
    origin = trial.origins[op.endpoint]
    if any(o.matched for o in trial.origins.values() if o is not origin):
        return DialAbility("FAIL", "business-payload-at-multiple-origins")
    answers = address_times[op.endpoint]
    if not answers or origin.first_accept is None or min(answers) > origin.first_accept:
        return DialAbility("FAIL", f"no-{op.endpoint}-address-answer-before-business-connection")
    if split and (op.request_sent is None or not op.request_sent <= origin.first_accept <= op.ended):
        return DialAbility("FAIL", "business-connection-outside-connect-operation")
    if origin.matched != (2 if profile == "cache" else 1):
        return DialAbility("FAIL", "owned-origin-exchange-count")
    if profile == "cache" and any(op.started <= q.received <= op.ended for q in trial.queries):
        return DialAbility("FAIL", "custom-dns-outbound-cache")
    reason = {"cache": "two-proxy-connections-one-resolution", "cname-inline": "inline-cname-and-a-owned-round-trip",
              "cname-inline-aaaa": "inline-cname-and-aaaa-owned-round-trip",
              "cname-split": "cname-then-canonical-a-owned-round-trip",
              DIAL_SYSTEM_ALIAS: "system-alias-a-owned-round-trip" if op.endpoint == "system" else
                                 "cname-then-canonical-a-owned-round-trip"}[profile]
    return DialAbility("PASS", reason, evidence)


def dns_split_parity(stage, profile, upstream, candidate):
    if (not upstream or upstream.verdict not in ("PASS", "LIMIT") or upstream.evidence is None
            or not candidate or candidate.evidence is None):
        report(stage, "BLOCKED", "insufficient-paired-evidence")
    elif upstream.evidence.unattributed_empty or candidate.evidence.unattributed_empty:
        report(stage, "BLOCKED", "empty-origin-connection-unattributed-to-challenge-or-controls")
    elif candidate.verdict == "FAIL":
        report(stage, "FAIL", candidate.reason)
    elif (upstream.evidence.termination != candidate.evidence.termination
          or upstream.evidence.endpoint != candidate.evidence.endpoint):
        report(stage, "FAIL", "connect-termination-or-origin-differs")
    elif upstream.evidence.queries_by_type != candidate.evidence.queries_by_type:
        report(stage, "FAIL", "resolver-query-answer-order-count-or-window-differs")
    elif upstream.evidence.origin_connections != candidate.evidence.origin_connections:
        report(stage, "FAIL", "observed-origin-connections-differ")
    elif candidate.verdict == "BLOCKED":
        report(stage, "BLOCKED", candidate.reason)
    elif (upstream.verdict, upstream.reason) != (candidate.verdict, candidate.reason):
        report(stage, "FAIL", "attributed-resolution-outcome-differs")
    elif profile == DIAL_SYSTEM_ALIAS and upstream.verdict == "LIMIT":
        report(stage, "LIMIT", "matched-observed-refusals-without-system-echo")
        return True
    else:
        report(stage, "PASS", "matched-queries-termination-and-origins." + upstream.reason)
        return True
    return False


async def dns_cache_restart(binaries, destination, seen, work):
    path = Path(work) / "shared-cache.dat"
    roles = {}
    opt = b"\0" + struct.pack("!HHIH", 41, 1232, 0x8000, 0)
    tag = secrets.token_hex(6)
    hosts = Path(work) / "reload.hosts"
    host = f"{tag}.reload.test"
    hosts.write_text(f"192.0.2.21 {host}\n")
    forward = Path(work) / "reload.rules"
    # Both CLIs reach this resolver on an explicit forward rule. The separate
    # default-direct cases exercise -q with a nonstandard port on its own.
    forward.write_text("".join(f"*.{zone}.test {destination[0]}:{destination[1]}\n"
                               for zone in ("saved", "https", "vendor")))
    host_question = dns_question(host)
    probes = [(dns_question(f"{tag}.saved.test"), b"", socket.inet_aton("192.0.2.3")),
              (dns_question(f"{tag}.https.test", 65), opt, b"\x00\x01\x00"),
              (dns_question(f"{tag}.vendor.test"), b"", socket.inet_aton("192.0.2.3"))]

    async def start(role, label):
        with dns_listen_sockets() as (tcp, _):
            host, port = tcp.getsockname()
        await spawn(roles, role, binaries[label], [
            "dns", "--default", "direct", "-p", f"{host}:{port}", "-q", f"{destination[0]}#{destination[1]}",
            "-f", str(path), "-e", "240", "--hosts", str(hosts), "--forward", str(forward),
        ], work, capture=label == "L")
        if label == "L":
            if await listener_port(roles[role]) != port:
                raise CheckFailed("dns-cache-listen-port")
        else:
            await asyncio.sleep(BRIDGE_HEAD_START)
        return host, port

    async def check(entry, probe, tid):
        question, extra, data = probe
        if await dns_exchange(entry, question, tid, extra=extra) != (47, data):
            raise CheckFailed("dns-persisted-wire-answer")
        if sum(n for (q, _, _), n in seen.items() if q == question) != 1:
            raise CheckFailed("dns-cache-restart-upstream-count")

    try:
        first = await start("first", "L")
        second = await start("second", "L")
        await check(first, probes[0], 70)
        await check(second, probes[1], 71)
        await finish(roles)
        roles.clear()
        if not path.is_file() or path.stat().st_mode & 0o077:
            raise CheckFailed("dns-cache-private-file")
        vendor = await start("vendor", "U")
        await check(vendor, probes[0], 72)
        await check(vendor, probes[1], 73)
        await check(vendor, probes[2], 74)
        watcher = await start("watcher", "L")
        for entry in (vendor, watcher):
            if await dns_exchange(entry, host_question, 75) != (3600, socket.inet_aton("192.0.2.21")):
                raise CheckFailed("initial-hosts-record")
        # v15.2 refreshes hosts every 30s and checkpoints cache.dat every 60s.
        hosts.write_text(f"invalid-address {host}\n")
        await asyncio.sleep(31)
        if await dns_exchange(watcher, host_question, 76) != (3600, socket.inet_aton("192.0.2.21")):
            raise CheckFailed("invalid-hosts-replaced-last-valid-rules")
        hosts.write_text(f"192.0.2.22 {host}\n")
        await asyncio.sleep(31)
        for entry in (vendor, watcher):
            if await dns_exchange(entry, host_question, 77) != (3600, socket.inet_aton("192.0.2.22")):
                raise CheckFailed("changed-hosts-record")
        if any(q == host_question for q, _, _ in seen):
            raise CheckFailed("hosts-lookup-reached-upstream")
        await finish(roles)
        roles.clear()
        restored = await start("restored", "L")
        for i, probe in enumerate(probes):
            await check(restored, probe, 80 + i)
    finally:
        await finish(roles)


class DNSResolverRace:
    def __init__(self, winner):
        self.winner = winner
        self.queries = []
        self.answers = {source: socket.inet_aton(f"{prefix}.{1 + secrets.randbelow(254)}")
                        for source, prefix in ((2, "198.51.100"), (3, "203.0.113"))}
        self.gates = {source: asyncio.get_running_loop().create_future() for source in (2, 3)}

    def sources(self):
        return {query.source for query in self.queries}

    def receive(self, query):
        self.queries.append(query)
        gate = self.gates[self.winner]
        if self.gates.keys() <= self.sources() and not gate.done():
            gate.set_result("winner")
        return self.gates.get(query.source)

    def release(self):
        both_received = self.gates.keys() <= self.sources()
        for gate in self.gates.values():
            if not gate.done():
                gate.set_result("late" if both_received else None)


async def dns_race_exchange(entry, question, winner, races):
    race = races[question] = DNSResolverRace(winner)
    try:
        _, data = await dns_exchange(entry, question, secrets.randbits(16))
        if race.sources() != {2, 3}:
            raise CheckFailed("dns-race-wrong-resolver-set")
        sent = [q for q in race.queries if q.sent is not None]
        if {q.source for q in sent} != {winner} or data != race.answers[winner]:
            raise CheckFailed("dns-race-client-did-not-get-released-answer")
        both_at = max(min(q.received for q in race.queries if q.source == src) for src in race.gates)
        if min(q.sent for q in sent) < both_at:
            raise CheckFailed("dns-race-answer-preceded-second-query")
    except TimeoutError:
        if not race.queries:
            raise CheckFailed("dns-race-client-timeout-no-resolver") from None
        if not race.gates.keys() <= race.sources():
            raise CheckFailed("dns-race-client-timeout-before-both-queries") from None
        raise CheckFailed("dns-race-client-timeout-after-both-queries") from None
    finally:
        # Let the slower resolver submit its answer only after the client observation.
        race.release()


async def dns_cache_idle(entry, seen):
    tag = secrets.token_hex(8)
    hot, idle = (dns_question(f"{tag}-{kind}.cache-idle.direct.test") for kind in ("hot", "idle"))
    loop = asyncio.get_running_loop()

    async def check(q, tid, count, reason):
        answer = await dns_exchange(entry, q, tid)
        routes = {(source, transport): n for (question, source, transport), n in seen.items() if question == q}
        if answer != (47, bytes((192, 0, 2, count))) or routes != {(3, "udp"): count}:
            raise CheckFailed(reason)

    await check(hot, 110, 1, "cache-first-query")
    await check(idle, 111, 1, "cache-idle-control-first-query")
    started = loop.time()
    await asyncio.sleep(2)
    await check(hot, 112, 1, "cache-hit-before-original-expiry")
    await asyncio.sleep(max(0, started + 4.4 - loop.time()))
    await check(idle, 113, 2, "untouched-cache-entry-did-not-expire")
    await check(hot, 114, 1, "active-cache-entry-requeried-before-idle-expiry")
    await asyncio.sleep(4.4)
    await check(hot, 115, 2, "previously-active-cache-entry-did-not-expire-when-idle")


DNS_SD_SUFFIX = b"\x04_ipp\x04_tcp\x05dnssd\x04test\0"
DNS_SD_TXT = b"\x0coffice.print" + DNS_SD_SUFFIX + b"\x00\x10\x00\x01"
DNS_SD_TWO_LABELS = b"\x06office\x05print" + DNS_SD_SUFFIX + b"\x00\x10\x00\x01"

# The pinned release lacked these five official positives. Only an observed
# response/endpoint failure on that specific probe can leave parity open.
DNS_REFERENCE_GAPS = {
    "default-direct-hash-port": {"dns-client-reply-timeout", "dns-client-port-refused"},
    "system-txt": {"short-dns-header"},
    "system-opaque": {"short-dns-header"},
    "tcp-listener-txt": {"dns-client-reply-timeout", "dns-client-port-refused", "dns-tcp-eof-before-frame"},
    "sd-txt-literal-dot": {"short-dns-header"},
}


async def dns_sd_case(entry, resolver, answers, events, seen, fixture_errors):
    for question, marker in ((DNS_SD_TWO_LABELS, b"split"), (DNS_SD_TXT, b"literal")):
        txt = b"note=" + marker + b"-" + secrets.token_hex(12).encode("ascii")
        answers[question] = bytes([len(txt)]) + txt

    # Challenge the fixture independently. Its traffic precedes both CLI observation windows.
    try:
        _, fixture_txt = await dns_exchange(resolver, DNS_SD_TXT, secrets.randbits(16), exact_owner=True)
    except (CheckFailed, OSError) as exc:
        raise CheckFailed("dns-sd-fixture-wire-exchange") from exc
    if fixture_txt != answers[DNS_SD_TXT]:
        raise CheckFailed("dns-sd-fixture-wire-txt")
    for question in (DNS_SD_TWO_LABELS, DNS_SD_TXT):
        start, before, faults = len(events), seen.copy(), len(fixture_errors)
        try:
            _, txt = await dns_exchange(entry, question, secrets.randbits(16), exact_owner=True)
        except TimeoutError:
            raise CheckFailed("dns-sd-client-reply-timeout") from None
        except CheckFailed as exc:
            if len(fixture_errors) != faults:
                raise CheckFailed("dns-sd-resolver-fixture-error") from exc
            if question == DNS_SD_TXT and str(exc) == "dns-client-formerr":
                reason = "after-resolver-query" if seen - before else "before-any-resolver-query"
                raise CheckFailed(f"dns-sd-client-formerr-{reason}") from exc
            raise
        received = events[start:]
        if len(fixture_errors) != faults:
            raise CheckFailed("dns-sd-resolver-fixture-error")
        if not received or any(q.name != question[:-4] or (q.typ, q.cls, q.source) != (16, 1, 3)
                               or q.rcode or q.sent is None for q in received):
            raise CheckFailed("dns-sd-upstream-wire-labels-type-class-or-route")
        if txt != answers[question]:
            raise CheckFailed("dns-sd-client-txt-differs-from-origin")


async def start_dns_entries(binary, label, roles, work, hosts, rules, servers):
    entries = {}
    with contextlib.ExitStack() as sockets:
        guards = {}
        for role in ("system", "direct", "direct-port", "q-race"):
            tcp, udp = sockets.enter_context(dns_listen_sockets())
            guards[role], entries[role] = (tcp, udp), tcp.getsockname()
        for role, (tcp, udp) in guards.items():
            cwd = Path(work) / f"dns-{label}-{role}"
            cwd.mkdir()
            destinations = servers[1:3] if role == "q-race" else [servers[3 if role == "direct-port" else 2]]
            remote = ",".join(host if port == 53 else f"{host}#{port}" for host, port in destinations)
            tcp.close()
            udp.close()
            await spawn(roles, role, binary, [
                "dns", "-p", f"{LOOPBACK}:{entries[role][1]}", "--default", "system" if role == "system" else "direct",
                "--hosts", str(hosts), "--forward", str(rules), "-q", remote, "-e", "4",
            ], cwd)
    await asyncio.sleep(BRIDGE_HEAD_START)
    return entries


async def dns_reverse_parent_case(binaries, proto, transport, parent_extra, dns_extra, destination, seen,
                                  parent_checks, work):
    """Exercise L (dns) -> U (http/socks) over tcp/tls/kcp or conncrypt+snappy."""
    roles = {}
    q = dns_question(f"{secrets.token_hex(8)}.reverse-{proto}-{transport}.test")
    proofs = []
    try:
        with contextlib.ExitStack() as stack:
            p_kind = socket.SOCK_DGRAM if transport == "kcp" else socket.SOCK_STREAM
            parent_guard = stack.enter_context(socket.socket(socket.AF_INET, p_kind))
            parent_guard.bind((LOOPBACK, 0))
            parent_addr = parent_guard.getsockname()
            tcp_g, udp_g = stack.enter_context(dns_listen_sockets())
            dns_entry = udp_g.getsockname()
            parent = f"{LOOPBACK}:{parent_addr[1]}"
            parent_guard.close()
            await spawn(roles, "parent", binaries["U"], [proto, "-p", parent, "-t", transport, *parent_extra], work)
            tcp_g.close()
            udp_g.close()
            dest_arg = destination[0] if destination[1] == 53 else f"{destination[0]}#{destination[1]}"
            await spawn(roles, "dns", binaries["L"], [
                "dns", "-p", f"{dns_entry[0]}:{dns_entry[1]}", "--default", "proxy",
                "-P", parent, "-S", proto, "-T", transport, "-q", dest_arg,
                "--timeout", "3000", *dns_extra,
            ], work)
        p_proto = "udp" if transport == "kcp" else "tcp"
        p_state = "07" if p_proto == "udp" else "0A"
        await wait_for_sockets(
            roles,
            [
                ("parent", p_proto, lambda f: f.local_port == parent_addr[1] and f.state == p_state),
                ("dns", "udp", lambda f: f.local_port == dns_entry[1] and f.state == "07"),
            ],
            max_wait=BRIDGE_HEAD_START, settle=0.35 if transport == "kcp" else 0.15,
        )
        pid = roles["parent"].pid
        parent_checks[q] = {"tcp": pid, "udp": pid}, proofs
        before = seen[q, 2, "tcp"]
        _, data = await dns_exchange(dns_entry, q, secrets.randbits(16))
        if None in proofs:
            raise CheckFailed("reverse-dns-parent-socket-owner-unavailable")
        if data != socket.inet_aton("192.0.2.2") or not proofs or not all(proofs) or seen[q, 2, "tcp"] != before + 1:
            raise CheckFailed("reverse-dns-parent-path")
    finally:
        parent_checks.pop(q, None)
        await finish(roles)


async def dns_suite(binaries, work, *, scope="vendor", http_retry_only=False):
    loop = asyncio.get_running_loop()
    seen = Counter()
    secret = secrets.token_bytes(13)
    dial_records = {}
    promotions = {}
    dial_events, fixture_errors, tcp_handlers = [], [], []
    races, parent_checks = {}, {}
    sd_answers, sd_events = {}, []
    dial_suffix = dns_name("dial.test")[:-1]
    cache_idle_suffix = dns_name("cache-idle.direct.test")
    empty_suffix = dns_name("empty-parent.test")
    exact_empty_suffix = dns_name(EXACT_EMPTY_SUFFIX)
    nameservers = [line.split()[1] for line in Path("/etc/resolv.conf").read_text().splitlines()
                   if line.split()[:1] == ["nameserver"]]
    if nameservers != ["127.0.0.7"]:
        raise CheckFailed("system-resolver-fixture")

    def answer(query, source, transport, peer_port, resolver_port):
        if len(query) < 17 or query[4:6] != b"\0\1":
            fixture_errors.append("fixture-invalid-question-count-or-header")
            return None, None, None
        try:
            _, end = dns_wire_name(query, 12)
        except CheckFailed:
            fixture_errors.append("fixture-invalid-question-name")
            return None, None, None
        if end + 4 > len(query):
            fixture_errors.append("fixture-incomplete-question")
            return None, None, None
        question = query[12:end + 4]
        name = question[:-4].lower()
        normalized = name + question[-4:]
        seen[normalized, source, transport] += 1
        typ, cls = struct.unpack_from("!HH", query, end)
        if normalized in parent_checks:
            owners, proofs = parent_checks[normalized]
            # UDP sendto may leave the peer port unset in the parent's socket table.
            remote_ports = (resolver_port, 0) if transport == "udp" else (resolver_port,)
            try:
                owned = any(f.local_port == peer_port and f.remote_port in remote_ports
                            for f in owned_sockets(owners[transport], transport))
            except OSError:
                owned = None
            proofs.append(owned)
        if name.endswith(DNS_SD_SUFFIX):
            txt = sd_answers.get(question) if source == 3 else None
            records = (dns_record(b"\xc0\x0c", 16, txt),) if txt is not None else ()
            flags = 0x8180 if records else 0x8183
            event = DialQuery(question[:-4], typ, cls, source, transport, loop.time(), records, flags & 15)
            sd_events.append(event)
            wire = query[:2] + struct.pack("!HHHHH", flags, 1, len(records), 0, 0) + question + b"".join(records)
            return wire, event, None
        if name.endswith(empty_suffix):
            direct = name.endswith(exact_empty_suffix) and source == 2 and transport == "udp" and (typ, cls) == (1, 1)
            records = (dns_record(b"\xc0\x0c", 1, EXACT_DIRECT_A),) if direct else ()
            event = DialQuery(name, typ, cls, source, transport, loop.time(), records, 0)
            dial_events.append(event)
            reply = query[:2] + struct.pack("!HHHHH", 0x8180, 1, len(records), 0, 0) + question + b"".join(records)
            if name.endswith(exact_empty_suffix) and transport == "tcp":
                event.tcp_frame = struct.pack("!H", len(reply)) + reply
            return reply, event, None
        if dial_suffix in name:
            # Publish the recovered address only after the first system lookup.
            if source == 1 and typ in (1, 28) and cls == 1 and name in promotions:
                dial_records[DIAL_DNS_SOURCE, name][1] = promotions.pop(name)
            # Only the recovery alias has a system A, distinct from the configured canonical A.
            zone = dial_records.get((source, name))
            records = ()
            if zone is not None and cls == 1:
                records = zone.get(typ, zone.get(5, ()))  # A CNAME also answers queries for other types.
            flags = 0x8180 if zone is not None else 0x8183
            wire = query[:2] + struct.pack("!HHHHH", flags, 1, len(records), 0, 0) + question + b"".join(records)
            event = DialQuery(name, typ, cls, source, transport, loop.time(), records, flags & 15)
            dial_events.append(event)
            return wire, event, None
        race = races.get(normalized)
        if race is not None and source in race.answers:
            data = race.answers[source]
        elif name.endswith(cache_idle_suffix) and typ == 1:
            data = bytes((192, 0, 2, seen[normalized, source, transport] % 256))
        elif typ == 1:
            data = socket.inet_aton(f"192.0.2.{source}")
        elif typ == 28:
            data = socket.inet_pton(socket.AF_INET6, f"2001:db8::{source}")
        elif typ == 16:
            data = bytes([len(secret)]) + secret
        elif typ == 65:
            data = b"\x00\x01\x00"
        else:
            data = secret
        header = query[:2] + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
        record = dns_record(b"\xc0\x0c", typ, data, cls)
        wire = header + question + record
        if race is not None:
            event = DialQuery(question[:-4], typ, cls, source, transport, loop.time(), (record,), 0)
            gate = race.receive(event)
            return (wire if gate is not None else None), event, gate
        return wire, None, None

    class Resolver(asyncio.DatagramProtocol):
        def __init__(self, source):
            self.source = source
            self.closed = loop.create_future()

        def connection_made(self, transport):
            self.transport = transport
            self.port = transport.get_extra_info("sockname")[1]

        def connection_lost(self, exc):
            if exc is not None:
                fixture_errors.append("fixture-udp-close-io")
            self.closed.set_result(None)

        async def close(self):
            self.transport.close()
            await self.closed

        def error_received(self, exc):
            fixture_errors.append("fixture-udp-io")

        def datagram_received(self, query, peer):
            try:
                reply, receipt, gate = answer(query, self.source, "udp", peer[1], self.port)
            except Exception:
                # asyncio does not propagate protocol callback exceptions to dns_suite.
                fixture_errors.append("fixture-udp-answer-failed")
                return

            def send(_=None):
                try:
                    if reply is not None and (gate is None or gate.result()):
                        self.transport.sendto(reply, peer)
                        if receipt is not None:
                            receipt.sent = loop.time()
                except Exception:
                    fixture_errors.append("fixture-udp-reply-failed")

            if gate is None or gate.done():
                send()
            else:
                gate.add_done_callback(send)

    async def resolver_tcp(reader, writer, source):
        late = False
        try:
            async with asyncio.timeout(4):
                size = int.from_bytes(await reader.readexactly(2), "big")
                query = await reader.readexactly(size)
            reply, receipt, gate = answer(query, source, "tcp", writer.get_extra_info("peername")[1],
                                          writer.get_extra_info("sockname")[1])
            if gate is not None:
                async with asyncio.timeout(EXCHANGE_TIMEOUT):
                    permit = await asyncio.shield(gate)
                if permit is None:
                    return
                late = permit == "late"
            if reply is not None:
                writer.write(len(reply).to_bytes(2, "big") + reply)
                submitted = loop.time()
                async with asyncio.timeout(4):
                    await writer.drain()
                if receipt is not None:
                    receipt.sent = submitted
        except (OSError, TimeoutError, asyncio.IncompleteReadError):
            # The CLI may close the slow resolver's socket after receiving its winner.
            if not late:
                fixture_errors.append("fixture-tcp-query-or-reply-io")
        finally:
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()

    def start_resolver_tcp(reader, writer, source):
        tcp_handlers.append(asyncio.create_task(resolver_tcp(reader, writer, source)))

    async def finish_resolvers():
        # Listener closure alone does not await accepted TCP handlers on Python 3.11.
        try:
            async with asyncio.timeout(EXCHANGE_TIMEOUT):
                outcomes = await asyncio.gather(*tcp_handlers, return_exceptions=True)
        except TimeoutError:
            raise CheckFailed("dns-resolver-cleanup-deadline") from None
        if any(isinstance(outcome, BaseException) for outcome in outcomes):
            raise CheckFailed("fixture-tcp-handler-failed")
        if fixture_errors:
            raise CheckFailed(fixture_errors[0])

    async with contextlib.AsyncExitStack() as cleanup:
        cleanup.push_async_callback(finish_resolvers)
        servers = []
        # Reserve separate IPs for -q host and -q host#port. Nothing serves
        # port 53 on the high-port resolver's IP.
        for source, addr in ((1, ("127.0.0.7", 53)), (2, ("127.0.0.9", 53)),
                             (3, ("127.0.0.8", 53)), (3, ("127.0.0.10", 0))):
            udp, protocol = await loop.create_datagram_endpoint(lambda s=source: Resolver(s), local_addr=addr)
            cleanup.push_async_callback(protocol.close)
            host, port = udp.get_extra_info("sockname")
            tcp = await asyncio.start_server(lambda r, w, s=source: start_resolver_tcp(r, w, s), host, port)
            await cleanup.enter_async_context(tcp)
            servers.append((host, port))
        failed = False
        for label, binary in binaries.items():
            for profile, recover in (("recovered", True), ("missing", False)):
                status = await check_stage(f"dns.http-cname-retry.{profile}.{label}",
                    dns_http_cname_retry(binary, servers[3], work, dial_records,
                                         promotions, dial_events, recover=recover),
                    "second-lookup-and-origin-reply" if recover else "second-lookup-then-eof-without-origin",
                    baseline=label == "U", timeout=BRIDGE_HEAD_START + EXCHANGE_TIMEOUT + 3)
                failed |= bool(status)
        if http_retry_only:
            return int(failed)
        rule_server = f"{servers[1][0]}:{servers[1][1]}"
        rule_pair = ",".join(f"{host}:{port}" for host, port in servers[1:3])
        tag = secrets.token_hex(8)
        overlap, forward_only = (f"{tag}-{name}.policy.test" for name in ("both", "forward"))
        rules = Path(work) / "policy-forward.rules"
        rules.write_text(f"first.test {rule_server}\n*.inherited.test\n**.route.test\n"
                         "exact.route.test direct\n*.direct.test direct\n*.cache-idle.direct.test direct\n"
                         "shadow.test direct\nisolated.policy.test proxy\n"
                         f"{overlap} {rule_server}\n{forward_only} {rule_server}\n*.race-rule.test {rule_pair}\n",
                         encoding="ascii")
        hosts = Path(work) / "policy-hosts.txt"
        hosts.write_text(f"192.0.2.40 **.shadow.test\n192.0.2.41 exact.shadow.test\n192.0.2.42 {overlap}\n",
                         encoding="ascii")
        split_results = {}
        split_fixtures = {service: {profile: SplitDialFixture(cleanup, profile) for profile in DIAL_SPLIT_PROFILES}
                          for service in ("http", "socks", "sps")}
        system_echoes = {"U": {}, "L": {}}
        empty_results = {}
        exact_results = {}
        denial_results = {}
        positive_results = {}
        for label, binary in binaries.items():
            reference_gaps = DNS_REFERENCE_GAPS if scope == "supported" and label == "U" else {}
            roles = {}
            before_role = seen.copy()
            route_results = []
            sd_start = len(sd_events)
            try:
                entries = await start_dns_entries(binary, label, roles, work, hosts, rules, servers)
                entry = entries["system"]
                token = secrets.token_hex(6)
                for profile, name, typ, source in (
                    ("hosts-before-forward", overlap, 1, 42), ("forward-only", forward_only, 1, 2),
                    ("default-system", f"{token}.default-system.test", 1, 1),
                    ("default-direct", f"{token}.default-direct.test", 1, 3),
                    ("default-direct-hash-port", f"{token}.high-port.test", 1, 3),
                    ("inherited", f"{token}.inherited.test", 1, 2), ("direct", f"{token}.direct.test", 1, 3),
                    ("system-txt", f"{token}.system.test", 16, 1), ("system-opaque", f"{token}.system.test", 65280, 1),
                    ("tcp-listener-txt", f"{token}-tcp.direct.test", 16, 3),
                    ("hosts-exact", "exact.shadow.test", 1, 41), ("hosts-glob", f"{token}.deep.shadow.test", 1, 40),
                    ("hosts-apex", "shadow.test", 1, 3), ("forward-exact", "exact.route.test", 1, 3),
                    ("forward-glob", f"{token}.deep.route.test", 1, 2),
                ):
                    question = dns_question(name, typ)
                    before = seen.copy()
                    expected_sources = set() if source >= 40 else {source}
                    expected = socket.inet_aton(f"192.0.2.{source}") if typ == 1 else (
                        bytes([len(secret)]) + secret if typ == 16 else secret
                    )
                    error = None
                    try:
                        addr = {"default-direct": entries["direct"], "default-direct-hash-port": entries["direct-port"]}.get(profile, entry)
                        ingress = "tcp" if profile == "tcp-listener-txt" else "udp"
                        _, data = await dns_exchange(addr, question, secrets.randbits(16), transport=ingress)
                        routes = {s for q, s, _ in seen - before if q == question}
                        if routes != expected_sources or data != expected:
                            error = "missing-or-different-route-or-answer"
                    except (OSError, EOFError, CheckFailed) as exc:
                        error = str(exc) if isinstance(exc, CheckFailed) else "dns-client-io"
                        if profile in reference_gaps:
                            if isinstance(exc, TimeoutError):
                                error = "dns-client-reply-timeout"
                            elif isinstance(exc, ConnectionRefusedError):
                                error = "dns-client-port-refused"
                            elif (ingress == "tcp" and isinstance(exc, asyncio.IncompleteReadError)
                                  and exc.expected == 2 and not exc.partial):
                                error = "dns-tcp-eof-before-frame"
                    route_results.append((profile, question, expected_sources, "resolver-route-and-record", error))
                for option, listener, suffix in (("forward", entry, "race-rule.test"),
                                                 ("q", entries["q-race"], "race-default.test")):
                    for position, winner in (("first", 2), ("last", 3)):
                        profile = f"{option}-race-{position}"
                        question = dns_question(f"{token}-{position}.{suffix}")
                        error = None
                        try:
                            await dns_race_exchange(listener, question, winner, races)
                        except (OSError, CheckFailed) as exc:
                            error = str(exc) if isinstance(exc, CheckFailed) else "dns-race-client-io"
                        route_results.append((profile, question, {2, 3}, "both-received-then-winner-at-client", error))
                try:
                    await dns_sd_case(entries["direct"], servers[2], sd_answers, sd_events, seen, fixture_errors)
                except (CheckFailed, OSError) as exc:
                    sd_error = str(exc) if isinstance(exc, CheckFailed) else "dns-sd-client-io"
                else:
                    sd_error = None
                stage = f"dns.cache.{label}"
                try:
                    await dns_cache_idle(entry, seen)
                except (OSError, CheckFailed) as exc:
                    report(stage, "BASELINE_FAIL" if label == "U" else "FAIL",
                           str(exc) if isinstance(exc, CheckFailed) else "dns-cache-io")
                    failed = True
                else:
                    report(stage, "PASS", "hit-renewal-idle-expiry-and-new-upstream-answer")
                if label == "L":
                    question = dns_question("isolated.policy.test")
                    try:
                        await dns_exchange(entry, question, 120, rcode=2)
                        if any(q == question for q, _, _ in seen):
                            raise CheckFailed("proxy-rule-sent-direct-query")
                    except (OSError, CheckFailed):
                        report("dns.proxy-rule.L", "FAIL", "missing-parent-query-routing")
                        failed = True
                    else:
                        report("dns.proxy-rule.L", "PASS", "missing-parent-servfail-without-upstream")
            finally:
                await finish(roles)
            # A speculative query to a lower-priority resolver can arrive after the client's reply.
            role_queries = seen - before_role
            bad_verdict = "BASELINE_FAIL" if label == "U" else "FAIL"
            for profile, question, expected_sources, criterion, error in route_results:
                observed = {s for q, s, _ in role_queries if q[:-4] == question[:-4]}
                if observed != expected_sources:
                    error = error or "unexpected-resolver-set-at-cli-shutdown"
                report(f"dns.{profile}.{label}", bad_verdict if error else "PASS", error or criterion)
                positive_results[profile, label] = error is None
                if error:
                    if error not in reference_gaps.get(profile, ()):
                        failed = True
                    elif observed - expected_sources:
                        report(f"dns.{profile}.{label}.route", "FAIL", "unexpected-resolver-set-at-cli-shutdown")
                        failed = True
            if any(q.source != 3 or q.name + struct.pack("!HH", q.typ, q.cls) not in sd_answers
                   for q in sd_events[sd_start:]):
                report(f"dns.sd-txt-literal-dot.{label}.route", "FAIL", "dns-sd-unexpected-query-at-cli-shutdown")
                sd_error = sd_error or "dns-sd-unexpected-query-at-cli-shutdown"
                failed = True
            positive_results["sd-txt-literal-dot", label] = sd_error is None
            if sd_error and sd_error not in reference_gaps.get("sd-txt-literal-dot", ()):
                failed = True
            report(f"dns.sd-txt-literal-dot.{label}", bad_verdict if sd_error else "PASS",
                   sd_error or "distinct-wire-labels-and-origin-txt-at-client")
            for proto in ("http", "socks"):
                stage = f"dns.auth-{proto}.{label}"
                try:
                    empty, denied, exact_error = await dns_parent_case(
                        binary, binaries["L"], proto, servers[1], seen, dial_events, parent_checks, hosts, work,
                        fixture_errors)
                except (OSError, CheckFailed) as exc:
                    if str(exc).startswith("child-cleanup-"):
                        raise
                    report(stage, "BASELINE_FAIL" if label == "U" else "FAIL",
                           str(exc) if isinstance(exc, CheckFailed) else "dns-parent-io")
                    for route in ("default", "rule"):
                        report(f"dns.denial-{proto}-{route}.{label}", "BLOCKED", "authenticated-route-controls-unavailable")
                    failed = True
                else:
                    report(stage, "PASS", "authenticated-tcp-resolution")
                    empty_results[proto, label] = {route: empty[route] for route in ("default", "rule")}
                    for route, outcome in empty.items():
                        report(f"dns.empty-{proto}-{route}.{label}", "INFO", f"{outcome.client}.{outcome.path}")
                    exact = empty.get("exact")
                    if exact_error:
                        report(f"dns.empty-{proto}-exact.{label}.evidence", "BLOCKED", exact_error)
                        failed = True
                    else:
                        exact_results[proto, label] = exact
                        report(f"dns.empty-{proto}-exact.{label}.evidence", "INFO",
                               "parent-empty-frame-returned" if proto == "http" else "parent-empty-and-opaque-return")
                    if label == "L":
                        where = f"dns.exact-rule-fallback-{proto}.L"
                        if exact is None:
                            report(where, "BLOCKED", exact_error)
                        else:
                            fallback = exact == EmptyDNS("direct-marker-at-client", "direct-after-proxy-empty")
                            report(where, "PASS" if fallback else "FAIL", f"{exact.client}.{exact.path}")
                            failed |= not fallback
                    for route, observation in denied.items():
                        denial_results[proto, route, label] = observation
                        silent = observation.attributable() and observation.client == "no-datagram-in-5s"
                        where = f"dns.denial-{proto}-{route}.{label}"
                        report(where + ".path", "INFO", f"cli-{observation.cli}.parent-{observation.parent}."
                               f"dns-queries-{observation.dns_queries}.fixture-{'ok' if observation.fixture_ok else 'error'}")
                        report(where, "PASS" if silent else bad_verdict, observation.client)
                        failed |= not silent
            for service in ("http", "socks", "sps"):
                prefix = f"dns.outbound-{service}"
                try:
                    trials = await dns_outbound_case(binary, service, servers, work, dial_records, dial_events, seen,
                                                     fixture_errors, split_fixtures[service])
                except (OSError, EOFError, CheckFailed) as exc:
                    if str(exc).startswith("child-cleanup-"):
                        raise
                    report(f"{prefix}.{label}", "BASELINE_FAIL" if label == "U" else "FAIL",
                           str(exc) if isinstance(exc, CheckFailed) else "outbound-dns-io")
                    for profile in DIAL_PROFILES[1:]:
                        stage = f"{prefix}.{profile}.{label}"
                        report(stage + (".ability" if profile in DIAL_SPLIT_PROFILES else ""), "BLOCKED",
                               "outbound-fixture-or-cli-unavailable")
                    failed = True
                    continue
                controls_ok = True
                for profile in DIAL_PROFILES:
                    stage = f"{prefix}.{label}" if profile == "cache" else f"{prefix}.{profile}.{label}"
                    observed = dns_outbound_result(stage, profile, trials[profile], controls_ok)
                    if profile in DIAL_SPLIT_PROFILES:
                        split_results[service, profile, label] = observed
                        stage += ".ability"
                        if (profile == DIAL_SYSTEM_ALIAS and observed.evidence is not None
                                and not observed.evidence.unattributed_empty and observed.verdict != "BLOCKED"):
                            system_echoes[label][service] = (
                                observed.verdict == "PASS" and observed.evidence.endpoint == "system")
                    else:
                        controls_ok &= observed.verdict == "PASS"
                    verdict = "BASELINE_FAIL" if label == "U" and observed.verdict == "FAIL" else observed.verdict
                    report(stage, verdict, observed.reason)
                    failed |= observed.verdict not in ("PASS", "LIMIT")
        parity_profiles = DNS_REFERENCE_GAPS if scope == "supported" else ("sd-txt-literal-dot",)
        for profile in parity_profiles:
            stage = f"dns.{profile}.parity"
            if not positive_results.get((profile, "U")):
                report(stage, "BLOCKED", "official-positive-observation-missing")
            elif not positive_results.get((profile, "L")):
                report(stage, "FAIL", "candidate-did-not-deliver-official-wire-contract")
            else:
                report(stage, "PASS", "both-delivered-distinct-origin-txt" if profile == "sd-txt-literal-dot"
                       else "both-delivered-expected-route-and-record")
            if not positive_results.get((profile, "L")):
                failed = True
        for service in ("http", "socks", "sps"):
            for profile in DIAL_SPLIT_PROFILES:
                failed |= not dns_split_parity(f"dns.outbound-{service}.{profile}.parity", profile,
                                               split_results.get((service, profile, "U")),
                                               split_results.get((service, profile, "L")))
        # A service can genuinely lack fallback. Only actual round trips on the same
        # service demonstrate system recovery, and every demonstrated U path needs L.
        reference, candidate = system_echoes["U"], system_echoes["L"]
        common = reference.keys() & candidate.keys()
        witnesses = sum(reference[s] and candidate[s] for s in common)
        reference_count, candidate_count = sum(reference.values()), sum(candidate.values())
        if any(reference[s] != candidate[s] for s in common):
            verdict, reason = "FAIL", "observed-system-echo-differs"
        elif not reference_count:
            verdict, reason = "BLOCKED", "official-system-echo-unproven"
        elif witnesses != reference_count or witnesses != candidate_count:
            verdict, reason = "BLOCKED", "missing-paired-system-echo"
        else:
            verdict, reason = "PASS", "paired-system-origin-round-trips"
        report("dns.outbound-system-alias.echo", verdict,
               f"{reason}.official-{reference_count}.candidate-{candidate_count}.same-service-{witnesses}")
        failed |= verdict != "PASS"
        for proto in ("http", "socks"):
            stage = f"dns.empty-{proto}.parity"
            if (proto, "U") not in empty_results or (proto, "L") not in empty_results:
                report(stage, "BLOCKED", "paired-observation-missing")
                failed = True
            elif empty_results[proto, "U"] != empty_results[proto, "L"]:
                report(stage, "FAIL", "default-or-forward-rule-outcome-differs")
                failed = True
            else:
                report(stage, "PASS", "default-and-forward-rule-outcomes-match")
            stage = f"dns.empty-{proto}-exact.parity"
            upstream, candidate = (exact_results.get((proto, label)) for label in ("U", "L"))
            if upstream is None or candidate is None:
                report(stage, "BLOCKED", "paired-exact-rule-path-evidence-incomplete")
                failed = True
            else:
                report(stage, "PASS" if upstream == candidate else "FAIL",
                       "exact-rule-outcomes-match" if upstream == candidate else "exact-rule-outcomes-differ")
                failed |= upstream != candidate
            for route in ("default", "rule"):
                stage = f"dns.denial-{proto}-{route}.parity"
                upstream, candidate = (denial_results.get((proto, route, label)) for label in ("U", "L"))
                if not (upstream and candidate and upstream.attributable() and candidate.attributable()):
                    report(stage, "BLOCKED", "paired-denial-evidence-incomplete")
                elif upstream.client != candidate.client:
                    report(stage, "FAIL", f"upstream-{upstream.client}.candidate-{candidate.client}")
                elif upstream.client != "no-datagram-in-5s":
                    report(stage, "FAIL", f"both-{upstream.client}.expected-silence")
                else:
                    report(stage, "PASS", "both-silent-with-live-cli-parent-request-and-no-resolver-query")
                    continue
                failed = True
        try:
            await dns_cache_restart(binaries, servers[3], seen, work)
        except (OSError, CheckFailed) as exc:
            if str(exc).startswith("child-cleanup-"):
                raise
            report("dns.cache-restart", "FAIL", str(exc) if isinstance(exc, CheckFailed) else "dns-cache-restart-io")
            failed = True
        else:
            report("dns.cache-restart", "PASS", "two-writers-and-bidirectional-release-file-interop")
        rev_prefix = Path(work) / "dns-rev-tls"
        rev_cert_err = await check_stage(
            "dns.reverse-tls-cert.U",
            upstream_command(binaries["U"], ["keygen", "-C", str(rev_prefix)], work),
            "tls-fixture-created", baseline=True,
        )
        failed |= bool(rev_cert_err)
        rev_cert = ["-C", str(rev_prefix.with_suffix(".crt")), "-K", str(rev_prefix.with_suffix(".key"))]
        rev_key = secrets.token_hex(12)
        for name, proto, transport, p_extra, d_extra in (
            ("http-tcp", "http", "tcp", [], []),
            ("http-tls", "http", "tls", rev_cert, rev_cert),
            ("http-kcp", "http", "kcp", [], []),
            ("socks-tcp", "socks", "tcp", [], []),
            ("socks-crypt-comp", "socks", "tcp", ["-z", rev_key, "-m"], ["-Z", rev_key, "-M"]),
        ):
            stage = f"dns.reverse-{name}.LU"
            if transport == "tls" and rev_cert_err:
                report(stage, "BLOCKED", "tls-fixture-unavailable")
                continue
            with tempfile.TemporaryDirectory(prefix=f"goproxy-dns-rev-{name}-") as rev_work:
                res = await check_stage(
                    stage,
                    dns_reverse_parent_case(binaries, proto, transport, p_extra, d_extra, servers[1],
                                            seen, parent_checks, rev_work),
                    "candidate-dns-resolved-via-upstream-parent",
                    timeout=EXCHANGE_TIMEOUT + 6,
                )
            failed |= bool(res)
    # With the fixture gone the candidate now owns that address itself.
    roles = {}
    try:
        await spawn(roles, "dns", binaries["L"], ["dns", "-p", "127.0.0.7:53", "--default", "system"],
                    work, capture=True)
        await listener_port(roles["dns"], "127.0.0.7")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setblocking(False)
            sock.connect(("127.0.0.7", 53))
            for typ in (1, 28, 16):
                tid = secrets.token_bytes(2)
                question = b"\x09selfcheck\x04test\0" + struct.pack("!HH", typ, 1)
                query = tid + struct.pack("!HHHHH", 0x100, 1, 0, 0, 0) + question
                async with asyncio.timeout(2):
                    await loop.sock_sendall(sock, query)
                    reply = await loop.sock_recv(sock, 65535)
                if len(reply) < 12 or reply[:2] != tid or not reply[2] & 0x80 or reply[3] & 15 != 2:
                    raise CheckFailed("dns-self-reference-servfail")
        report("dns.self-reference.L", "PASS", "prompt-servfail-for-system-loop")
    finally:
        await finish(roles)
    return int(failed)


async def listener_port(proc, host=LOOPBACK, timeout=5):
    async with asyncio.timeout(timeout):
        while line := await proc.stdout.readline():
            match = re.search(rb"listening on " + re.escape(host.encode()) + rb":(\d+)", line)
            if match:
                return int(match[1])
    raise CheckFailed("candidate-listener-start")


def sps_cfb(data, iv, decrypt=False):
    # The published v15.2 factory credential is used only on isolated loopback.
    factory = b"sspassword"
    first = hashlib.md5(factory).digest()
    key = first + hashlib.md5(first + factory).digest()
    result = subprocess.run(
        ["openssl", "enc", "-aes-256-cfb", "-d" if decrypt else "-e", "-nosalt",
         "-K", key.hex(), "-iv", iv.hex()], input=data, capture_output=True, timeout=3,
    )
    if result.returncode:
        raise CheckFailed("openssl-cfb-unavailable")
    return result.stdout


async def sps_defaults(binary, work):
    roles = {}
    loop = asyncio.get_running_loop()
    request, reply = secrets.token_bytes(37), secrets.token_bytes(53)

    async def origin(reader, writer):
        try:
            if await reader.readexactly(len(request)) == request:
                writer.write(reply)
                await writer.drain()
        finally:
            writer.close()

    async with contextlib.AsyncExitStack() as stack:
        tcp = await stack.enter_async_context(await asyncio.start_server(origin, LOOPBACK, 0))
        udp = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        udp.bind((LOOPBACK, 0))
        udp.setblocking(False)
        stack.push_async_callback(finish, roles)
        with socket.socket() as guard:
            guard.bind((LOOPBACK, 0))
            entry = guard.getsockname()
        await spawn(roles, "sps", binary, [
            "sps", "-p", f"{entry[0]}:{entry[1]}", "--ssudp", "--udp", "--udp-port", "0",
        ], work)
        await asyncio.sleep(BRIDGE_HEAD_START)
        if roles["sps"].returncode is not None:
            raise CheckFailed("sps-chapter-6-14-start")

        tcp_port = tcp.sockets[0].getsockname()[1]
        address = b"\x01" + socket.inet_aton(LOOPBACK) + struct.pack("!H", tcp_port)
        reader, writer = await asyncio.open_connection(*entry)
        stack.callback(writer.close)
        writer.write(f"CONNECT {LOOPBACK}:{tcp_port} HTTP/1.1\r\nHost: {LOOPBACK}:{tcp_port}\r\n\r\n".encode())
        await writer.drain()
        if (await reader.readuntil(b"\r\n\r\n")).split()[1:2] != [b"200"]:
            raise CheckFailed("sps-default-http-connect")
        writer.write(request)
        await writer.drain()
        if await reader.readexactly(len(reply)) != reply:
            raise CheckFailed("sps-default-http-payload")
        writer.close()

        reader, writer = await asyncio.open_connection(*entry)
        stack.callback(writer.close)
        # The first IV byte can resemble TLS. These bytes are still SS input.
        iv = b"\x16\x91" + secrets.token_bytes(14)
        writer.write(iv + sps_cfb(address + request, iv))
        await writer.drain()
        server_iv = await reader.readexactly(16)
        if sps_cfb(await reader.readexactly(len(reply)), server_iv, True) != reply:
            raise CheckFailed("sps-default-ss-tcp-payload")
        writer.close()

        udp_client = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        udp_client.bind((LOOPBACK, 0))
        udp_client.setblocking(False)
        reader, writer = await asyncio.open_connection(*entry)
        stack.callback(writer.close)
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        if await reader.readexactly(2) != b"\x05\x00":
            raise CheckFailed("sps-default-socks-greeting")
        client_addr = socket.inet_aton(LOOPBACK) + struct.pack("!H", udp_client.getsockname()[1])
        writer.write(b"\x05\x03\x00\x01" + client_addr)
        await writer.drain()
        header = await reader.readexactly(4)
        if header not in (b"\x05\x00\x00\x01", b"\x05\x00\x00\x04"):
            raise CheckFailed("sps-default-udp-associate")
        relay_ip = await reader.readexactly(4 if header[3] == 1 else 16)
        if any(relay_ip) and relay_ip not in (socket.inet_aton(LOOPBACK), b"\x00"*10 + b"\xff\xff" + socket.inet_aton(LOOPBACK)):
            raise CheckFailed("sps-default-relay-address")
        relay = (LOOPBACK, int.from_bytes(await reader.readexactly(2), "big"))
        address = b"\x01" + socket.inet_aton(LOOPBACK) + struct.pack("!H", udp.getsockname()[1])
        for scheme, server in (("socks", relay), ("ss", entry)):
            iv = secrets.token_bytes(16)
            message = b"\0\0\0" + address + request if scheme == "socks" else iv + sps_cfb(address + request, iv)
            await loop.sock_sendto(udp_client, message, server)
            body, peer = await loop.sock_recvfrom(udp, 65535)
            if body != request:
                raise CheckFailed(f"sps-default-{scheme}-udp-origin")
            await loop.sock_sendto(udp, reply, peer)
            data, sender = await loop.sock_recvfrom(udp_client, 65535)
            plain = data if scheme == "socks" else sps_cfb(data[16:], data[:16], True)
            expected = (b"\0\0\0" if scheme == "socks" else b"") + address + reply
            if sender != server or plain != expected:
                raise CheckFailed(f"sps-default-{scheme}-udp-reply")


async def checked_cli_callbacks(exercise):
    """Surface a handler failure during client I/O and include callbacks accepted during shutdown."""
    problem = asyncio.get_running_loop().create_future()
    handlers = []

    def observe(handler):
        def accept(reader, writer):
            async def serve():
                try:
                    await handler(reader, writer)
                except Exception as exc:
                    if not problem.done():
                        problem.set_result(exc)

            handlers.append(asyncio.create_task(serve()))

        return accept

    async def join_handlers():
        await asyncio.gather(*handlers)

    async with contextlib.AsyncExitStack() as stack:
        stack.push_async_callback(join_handlers)
        task = asyncio.create_task(exercise(stack, observe))
        try:
            await asyncio.wait((task, problem), return_when=asyncio.FIRST_COMPLETED)
            if problem.done():
                raise problem.result()
            await task
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
    if problem.done():
        raise problem.result()


def stream_endpoint(writer, name):
    host, port = writer.get_extra_info(name)
    return f"{host}:{port}"


async def callback_observation(operation, criterion):
    try:
        async with asyncio.timeout(6):
            return await operation
    except TimeoutError:
        raise CheckFailed(criterion) from None


async def sps_sni(candidate, work):
    roles = {}
    site = "origin.example.test"
    prefix = Path(work) / "site"
    await upstream_command(candidate, ["keygen", "-C", str(prefix), "-n", site], work)
    cert = prefix.with_suffix(".crt")
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, prefix.with_suffix(".key"))
    client_tls = ssl.create_default_context(cafile=str(cert))
    server_names = []
    tls.set_servername_callback(lambda sock, name, ctx: server_names.append(name))
    receipts = asyncio.Queue()
    released = {}
    challenges = {mode: secrets.token_bytes(64) for mode in ("raw", "connect")}
    replies = {challenge: secrets.token_bytes(83) for challenge in challenges.values()}
    origin_peers = {}

    async def origin(reader, writer):
        try:
            challenge = await reader.readexactly(64)
            if challenge not in replies or challenge in origin_peers:
                raise CheckFailed("sps-sni-origin-request")
            origin_peers[challenge] = stream_endpoint(writer, "peername")
            writer.write(replies[challenge])
            await writer.drain()
            # Keep both ends open until this client initiates TLS shutdown.
            if await reader.read(1):
                raise CheckFailed("sps-sni-extra-origin-data")
        except (EOFError, OSError):
            raise CheckFailed("sps-sni-origin-io") from None
        finally:
            writer.close()

    async def account(reader, writer):
        try:
            async with asyncio.timeout(5):
                line = (await reader.readuntil(b"\r\n\r\n")).split(b"\r\n", 1)[0]
                method, raw, _ = line.decode("ascii").split()
                url = urlsplit(raw)
                if method != "GET" or url.path != "/traffic":
                    raise CheckFailed("sps-sni-normal-get")
                record = parse_qs(url.query, keep_blank_values=True, max_num_fields=32)
                clients = record.get("client_addr", [])
                if len(clients) != 1 or clients[0] not in released:
                    raise CheckFailed("sps-sni-early-duplicate-or-unknown-report")
                expected, payload_bytes = released.pop(clients[0])
                if any(record.get(key) != [value] for key, value in expected.items()):
                    raise CheckFailed("sps-sni-accounting-endpoints")
                amounts = record.get("bytes", [])
                if len(amounts) != 1 or not re.fullmatch(r"[0-9]+", amounts[0]) or int(amounts[0]) < payload_bytes:
                    raise CheckFailed("sps-sni-wire-byte-count")
                writer.write(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                await writer.drain()
                receipts.put_nowait(clients[0])
        except TimeoutError:
            raise CheckFailed("sps-sni-report-request-deadline") from None
        except (ValueError, OSError, EOFError, asyncio.LimitOverrunError):
            raise CheckFailed("sps-sni-invalid-report") from None
        finally:
            writer.close()

    async def exercise(stack, observe):
        backend = await stack.enter_async_context(await asyncio.start_server(observe(origin), LOOPBACK, 0, ssl=tls))
        callback = await stack.enter_async_context(await asyncio.start_server(observe(account), LOOPBACK, 0))
        destination = f"{LOOPBACK}:{backend.sockets[0].getsockname()[1]}"
        stack.push_async_callback(finish, roles)
        await spawn(roles, "sps", candidate, [
            "sps", "-p", LOOPBACK + ":0", "--only", f"str://{site},{LOOPBACK}",
            "--rewrite", "unused.rules", "--rewriter-rules", f"str://{site}:443 {destination}", "--sniff-domain",
            "--traffic-url", f"http://{LOOPBACK}:{callback.sockets[0].getsockname()[1]}/traffic",
        ], work, capture=True)
        entry = await listener_port(roles["sps"])
        for mode, challenge in challenges.items():
            tls_args = {"ssl": client_tls, "server_hostname": site} if mode == "raw" else {}
            reader, writer = await asyncio.open_connection(LOOPBACK, entry, **tls_args)
            try:
                if mode == "connect":
                    writer.write(f"CONNECT {destination} HTTP/1.1\r\nHost: {destination}\r\n\r\n".encode())
                    await writer.drain()
                    if (await reader.readuntil(b"\r\n\r\n")).split()[1:2] != [b"200"]:
                        raise CheckFailed("sps-sni-connect-refused")
                    await writer.start_tls(client_tls, server_hostname=site)
                writer.write(challenge)
                await writer.drain()
                reply = replies[challenge]
                if await reader.readexactly(len(reply)) != reply:
                    raise CheckFailed("sps-sni-origin-reply")
                client = stream_endpoint(writer, "sockname")
                fields = {"id": "sps", "sniff_domain": site, "target_addr": destination,
                          "server_addr": stream_endpoint(writer, "peername"), "out_remote_addr": destination,
                          "out_local_addr": origin_peers[challenge], "username": "", "upstream": ""}
                released[client] = fields, len(challenge) + len(reply)
            finally:
                writer.close()
                await callback_observation(writer.wait_closed(), "sps-sni-tls-close-deadline")
            if await callback_observation(receipts.get(), "sps-sni-close-report-deadline") != client:
                raise CheckFailed("sps-sni-wrong-connection-report")
        if server_names != [site, site]:
            raise CheckFailed("sps-sni-origin-handshake")
        roles["sps"].terminate()
        if await roles["sps"].wait() != 0:
            raise CheckFailed("sps-sni-cli-shutdown")

    await checked_cli_callbacks(exercise)


async def sps_socks_udp_roundtrip(entry_port, origin, expected_owner_pid):
    loop = asyncio.get_running_loop()
    origin_port = origin.getsockname()[1]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_client:
        udp_client.bind((LOOPBACK, 0))
        udp_client.setblocking(False)
        reader, writer = await asyncio.open_connection(LOOPBACK, entry_port)
        try:
            writer.write(b"\x05\x01\x00")
            await writer.drain()
            try:
                async with asyncio.timeout(5):
                    greet = await reader.readexactly(2)
            except TimeoutError as exc:
                raise CheckFailed("sps-udp-socks-greeting-timeout") from exc
            if greet != b"\x05\x00":
                raise CheckFailed("sps-udp-socks-greeting")
            caddr = socket.inet_aton(LOOPBACK) + struct.pack("!H", udp_client.getsockname()[1])
            writer.write(b"\x05\x03\x00\x01" + caddr)
            await writer.drain()
            try:
                async with asyncio.timeout(5):
                    head = await reader.readexactly(4)
                    if head not in (b"\x05\x00\x00\x01", b"\x05\x00\x00\x04"):
                        raise CheckFailed("sps-udp-associate-reply")
                    relay_ip = await reader.readexactly(4 if head[3] == 1 else 16)
                    relay_port = int.from_bytes(await reader.readexactly(2), "big")
            except TimeoutError as exc:
                raise CheckFailed("sps-udp-associate-timeout") from exc
            if any(relay_ip) and relay_ip not in (socket.inet_aton(LOOPBACK), b"\x00" * 10 + b"\xff\xff" + socket.inet_aton(LOOPBACK)):
                raise CheckFailed("sps-udp-relay-address")
            relay = (LOOPBACK, relay_port)
            addr = b"\x01" + socket.inet_aton(LOOPBACK) + struct.pack("!H", origin_port)
            request, reply = secrets.token_bytes(89), secrets.token_bytes(131)
            await loop.sock_sendto(udp_client, b"\x00\x00\x00" + addr + request, relay)
            try:
                async with asyncio.timeout(6):
                    body, peer = await loop.sock_recvfrom(origin, 65535)
            except TimeoutError as exc:
                raise CheckFailed("sps-udp-origin-timeout") from exc
            if body != request:
                raise CheckFailed("sps-udp-origin-payload")
            if peer[0] != LOOPBACK or not any(
                f.local_port == peer[1] and f.remote_port in (origin_port, 0)
                for f in owned_sockets(expected_owner_pid, "udp")
            ):
                raise CheckFailed("sps-udp-origin-owner")
            await loop.sock_sendto(origin, reply, peer)
            try:
                async with asyncio.timeout(6):
                    resp, sender = await loop.sock_recvfrom(udp_client, 65535)
            except TimeoutError as exc:
                raise CheckFailed("sps-udp-client-reply-timeout") from exc
            if sender != relay or resp != b"\x00\x00\x00" + addr + reply:
                raise CheckFailed("sps-udp-client-reply")
        finally:
            writer.close()
            await writer.wait_closed()


async def sps_ss_tcp_case(binaries, matrix, method, work):
    roles = {}
    key = secrets.token_hex(12)
    try:
        with contextlib.ExitStack() as stack:
            def reserve():
                s = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
                s.bind((LOOPBACK, 0))
                s.setblocking(False)
                return s

            parent_g, entry_g, target = reserve(), reserve(), reserve()
            parent_port, entry_port = parent_g.getsockname()[1], entry_g.getsockname()[1]
            target.listen(4)
            parent = f"{LOOPBACK}:{parent_port}"
            parent_g.close()
            await spawn(roles, "parent", binaries[matrix[1]], [
                "sps", "-p", parent, "-t", "tcp", "-h", method, "-j", key,
            ], work)
            entry_g.close()
            await spawn(roles, "entry", binaries[matrix[0]], [
                "sps", "-p", f"{LOOPBACK}:{entry_port}", "-t", "tcp", "-T", "tcp",
                "-S", "ss", "-P", parent, "-H", method, "-J", key,
            ], work)
            await wait_for_sockets(
                roles,
                [
                    ("parent", "tcp", lambda f: f.local_port == parent_port and f.state == "0A"),
                    ("entry", "tcp", lambda f: f.local_port == entry_port and f.state == "0A"),
                ],
                max_wait=BRIDGE_HEAD_START, settle=0.15,
            )
            await chain_exchange(roles, "http", entry_port, target, "parent", False)
            await chain_exchange(roles, "socks", entry_port, target, "parent", False)
    finally:
        await finish(roles)


async def sps_ss_udp_case(binaries, matrix, method, work):
    """Exercise L SS UDP client (--jumper ss://) -> L/U SPS --ssudp listener."""
    roles = {}
    key = secrets.token_hex(12)
    try:
        with contextlib.ExitStack() as stack:
            parent_tcp_g, parent_udp_g = stack.enter_context(dns_listen_sockets())
            parent_port = parent_udp_g.getsockname()[1]
            entry_g = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            entry_g.bind((LOOPBACK, 0))
            entry_port = entry_g.getsockname()[1]
            origin = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            origin.bind((LOOPBACK, 0))
            origin.setblocking(False)
            parent = f"{LOOPBACK}:{parent_port}"
            parent_tcp_g.close()
            parent_udp_g.close()
            await spawn(roles, "parent", binaries[matrix[1]], [
                "sps", "-p", parent, "-t", "tcp", "--ssudp", "-h", method, "-j", key,
            ], work)
            entry_g.close()
            await spawn(roles, "entry", binaries[matrix[0]], [
                "sps", "-p", f"{LOOPBACK}:{entry_port}", "--udp", "--udp-port", "0",
                "--jumper", f"ss://{method}:{key}@{parent}",
            ], work)
            await wait_for_sockets(
                roles,
                [
                    ("parent", "udp", lambda f: f.local_port == parent_port and f.state == "07"),
                    ("entry", "tcp", lambda f: f.local_port == entry_port and f.state == "0A"),
                ],
                max_wait=BRIDGE_HEAD_START, settle=0.2,
            )
            await sps_socks_udp_roundtrip(entry_port, origin, roles["parent"].pid)
    finally:
        await finish(roles)


async def sps_socks_chain_case(binaries, matrix, parent_service, work):
    roles = {}
    try:
        with contextlib.ExitStack() as stack:
            parent_g = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            parent_g.bind((LOOPBACK, 0))
            parent_port = parent_g.getsockname()[1]
            entry_g = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            entry_g.bind((LOOPBACK, 0))
            entry_port = entry_g.getsockname()[1]
            tcp_target = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            tcp_target.bind((LOOPBACK, 0))
            tcp_target.listen(4)
            tcp_target.setblocking(False)
            udp_target = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            udp_target.bind((LOOPBACK, 0))
            udp_target.setblocking(False)
            parent = f"{LOOPBACK}:{parent_port}"
            parent_g.close()
            parent_args = [parent_service, "-p", parent, "--udp"]
            if parent_service == "sps":
                parent_args.extend(["--udp-port", "0"])
            await spawn(roles, "parent", binaries[matrix[1]], parent_args, work)
            entry_g.close()
            await spawn(roles, "entry", binaries[matrix[0]], [
                "sps", "-p", f"{LOOPBACK}:{entry_port}", "-S", "socks", "-P", parent,
                "--udp", "--udp-port", "0",
            ], work)
            await wait_for_sockets(
                roles,
                [
                    ("parent", "tcp", lambda f: f.local_port == parent_port and f.state == "0A"),
                    ("entry", "tcp", lambda f: f.local_port == entry_port and f.state == "0A"),
                ],
                max_wait=BRIDGE_HEAD_START, settle=0.2,
            )
            try:
                async with asyncio.timeout(8):
                    await chain_exchange(roles, "http", entry_port, tcp_target, "parent", False)
            except TimeoutError as exc:
                raise CheckFailed("sps-socks-chain-tcp-timeout") from exc
            await sps_socks_udp_roundtrip(entry_port, udp_target, roles["parent"].pid)
    finally:
        await finish(roles)


async def sps_http_chain_case(binaries, matrix, parent_service, work):
    roles = {}
    try:
        with contextlib.ExitStack() as stack:
            parent_g = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            parent_g.bind((LOOPBACK, 0))
            parent_port = parent_g.getsockname()[1]
            entry_g = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            entry_g.bind((LOOPBACK, 0))
            entry_port = entry_g.getsockname()[1]
            target = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            target.bind((LOOPBACK, 0))
            target.listen(4)
            target.setblocking(False)
            parent = f"{LOOPBACK}:{parent_port}"
            parent_g.close()
            await spawn(roles, "parent", binaries[matrix[1]], [parent_service, "-p", parent], work)
            entry_g.close()
            await spawn(roles, "entry", binaries[matrix[0]], [
                "sps", "-p", f"{LOOPBACK}:{entry_port}", "-S", "http", "-P", parent,
            ], work)
            await wait_for_sockets(
                roles,
                [
                    ("parent", "tcp", lambda f: f.local_port == parent_port and f.state == "0A"),
                    ("entry", "tcp", lambda f: f.local_port == entry_port and f.state == "0A"),
                ],
                max_wait=BRIDGE_HEAD_START, settle=0.15,
            )
            await chain_exchange(roles, "socks", entry_port, target, "parent", False)
            await chain_exchange(roles, "http", entry_port, target, "parent", False)
    finally:
        await finish(roles)


async def sps_cascade_auth_case(binaries, entry_label, parent_service, work):
    """Verify U/L (sps) -A user:pass -> L (http/socks/sps) -a user:pass accepts valid and rejects wrong pass."""
    roles = {}
    secret = secrets.token_hex(10)
    cred = f"cascade:{secret}"
    parent_type = "socks" if parent_service == "socks" else "http"
    try:
        with contextlib.ExitStack() as stack:
            def reserve():
                s = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
                s.bind((LOOPBACK, 0))
                s.setblocking(False)
                return s

            parent_g, ok_g, bad_g, target = reserve(), reserve(), reserve(), reserve()
            parent_port, ok_port, bad_port = (
                s.getsockname()[1] for s in (parent_g, ok_g, bad_g)
            )
            target.listen(4)
            parent = f"{LOOPBACK}:{parent_port}"
            parent_g.close()
            await spawn(roles, "parent", binaries["L"], [parent_service, "-p", parent, "-a", cred], work)
            ok_g.close()
            await spawn(roles, "entry-ok", binaries[entry_label], [
                "sps", "-p", f"{LOOPBACK}:{ok_port}", "-S", parent_type, "-P", parent, "-A", cred,
            ], work)
            bad_g.close()
            await spawn(roles, "entry-bad", binaries[entry_label], [
                "sps", "-p", f"{LOOPBACK}:{bad_port}", "-S", parent_type, "-P", parent, "-A", cred + "x",
            ], work)
            await wait_for_sockets(
                roles,
                [
                    ("parent", "tcp", lambda f: f.local_port == parent_port and f.state == "0A"),
                    ("entry-ok", "tcp", lambda f: f.local_port == ok_port and f.state == "0A"),
                    ("entry-bad", "tcp", lambda f: f.local_port == bad_port and f.state == "0A"),
                ],
                max_wait=BRIDGE_HEAD_START, settle=0.15,
            )
            await chain_exchange(roles, "http", ok_port, target, "parent", False)
            try:
                async with asyncio.timeout(4):
                    await chain_exchange(roles, "http", bad_port, target, "parent", False)
            except (CheckFailed, OSError, EOFError, TimeoutError, asyncio.LimitOverrunError):
                return
            raise CheckFailed("wrong-cascade-auth-accepted")
    finally:
        await finish(roles)


async def sps_geosite_hosts_case(candidate, work):
    """Verify standalone --geosite (without --geo-country) and --hosts routing on L sps."""
    roles = {}
    geosite_file = Path(work) / "geosite.txt"
    geosite_file.write_text("domain:proxied.geo.invalid\n", encoding="ascii")
    hosts_spec = f"{LOOPBACK}@proxied.geo.invalid,{LOOPBACK}@direct.geo.invalid"
    try:
        with contextlib.ExitStack() as stack:
            def reserve():
                s = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
                s.bind((LOOPBACK, 0))
                s.setblocking(False)
                return s

            parent_g, entry_g, target = reserve(), reserve(), reserve()
            parent_port, entry_port = parent_g.getsockname()[1], entry_g.getsockname()[1]
            target.listen(4)
            parent = f"{LOOPBACK}:{parent_port}"
            parent_g.close()
            await spawn(roles, "parent", candidate, [
                "http", "-p", parent, "--hosts", hosts_spec,
            ], work)
            entry_g.close()
            await spawn(roles, "entry", candidate, [
                "sps", "-p", f"{LOOPBACK}:{entry_port}", "-S", "http", "-P", parent,
                "--geosite", str(geosite_file), "--hosts", hosts_spec,
            ], work)
            await wait_for_sockets(
                roles,
                [
                    ("parent", "tcp", lambda f: f.local_port == parent_port and f.state == "0A"),
                    ("entry", "tcp", lambda f: f.local_port == entry_port and f.state == "0A"),
                ],
                max_wait=BRIDGE_HEAD_START, settle=0.15,
            )
            await chain_exchange(roles, "http", entry_port, target, "parent", False,
                                 target_host="proxied.geo.invalid")
            await chain_exchange(roles, "http", entry_port, target, "entry", False,
                                 target_host="direct.geo.invalid")
    finally:
        await finish(roles)


async def sps_access_filter_case(candidate, work):
    """Verify --only, --stop exact vs wildcard bare-domain matching, and --stop-port on L sps."""
    roles = {}
    hosts_spec = (
        f"{LOOPBACK}@exact.access.invalid,"
        f"{LOOPBACK}@sub.exact.access.invalid,"
        f"{LOOPBACK}@sub.wild.access.invalid"
    )
    try:
        with contextlib.ExitStack() as stack:
            def reserve():
                s = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
                s.bind((LOOPBACK, 0))
                s.setblocking(False)
                return s

            only_g, stop_g, ok_target, blocked_target = reserve(), reserve(), reserve(), reserve()
            only_port, stop_port = only_g.getsockname()[1], stop_g.getsockname()[1]
            ok_target.listen(8)
            blocked_target.listen(4)
            blocked_port = blocked_target.getsockname()[1]
            only_g.close()
            await spawn(roles, "only", candidate, [
                "sps", "-p", f"{LOOPBACK}:{only_port}", "--hosts", hosts_spec,
                "--only", "str://exact.access.invalid,*.wild.access.invalid",
            ], work)
            stop_g.close()
            await spawn(roles, "stop", candidate, [
                "sps", "-p", f"{LOOPBACK}:{stop_port}", "--hosts", hosts_spec,
                "--stop", "str://exact.access.invalid,*.wild.access.invalid",
                "--stop-port", f"str://{blocked_port}",
            ], work)
            await wait_for_sockets(
                roles,
                [
                    ("only", "tcp", lambda f: f.local_port == only_port and f.state == "0A"),
                    ("stop", "tcp", lambda f: f.local_port == stop_port and f.state == "0A"),
                ],
                max_wait=BRIDGE_HEAD_START, settle=0.15,
            )

            async def expect_denied(port, host, target, criterion):
                loop = asyncio.get_running_loop()
                origin_reached = asyncio.Event()

                async def watch_target():
                    try:
                        conn, _ = await loop.sock_accept(target)
                        origin_reached.set()
                        conn.close()
                    except asyncio.CancelledError:
                        return

                watcher = asyncio.create_task(watch_target())
                try:
                    addr = f"{host}:{target.getsockname()[1]}"
                    reader, writer = await asyncio.open_connection(LOOPBACK, port)
                    try:
                        writer.write(f"CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n".encode("ascii"))
                        await writer.drain()
                        async with asyncio.timeout(4):
                            line = await reader.readline()
                        if line.startswith(b"HTTP/1.1 200") or line.startswith(b"HTTP/1.0 200"):
                            raise CheckFailed(criterion)
                        if line and not (line.startswith(b"HTTP/1.1 ") or line.startswith(b"HTTP/1.0 ")):
                            raise CheckFailed("unexpected-access-filter-response")
                    finally:
                        writer.close()
                        with contextlib.suppress(OSError):
                            await writer.wait_closed()
                    if origin_reached.is_set():
                        raise CheckFailed(criterion)
                    for role, proc in roles.items():
                        if proc.returncode is not None:
                            raise CheckFailed(f"{role}-exited-during-access-denial")
                finally:
                    watcher.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await watcher

            await chain_exchange(roles, "http", only_port, ok_target, "only", False, target_host="exact.access.invalid")
            await chain_exchange(roles, "http", only_port, ok_target, "only", False, target_host="sub.wild.access.invalid")
            # Control check: prove blocked_target itself is reachable when port is not in --stop-port.
            await chain_exchange(roles, "http", only_port, blocked_target, "only", False, target_host="exact.access.invalid")
            await expect_denied(only_port, "sub.exact.access.invalid", ok_target, "only-bare-domain-matched-subdomain")

            await chain_exchange(roles, "http", stop_port, ok_target, "stop", False, target_host="sub.exact.access.invalid")
            await expect_denied(stop_port, "exact.access.invalid", ok_target, "stop-exact-domain-allowed")
            await expect_denied(stop_port, "sub.wild.access.invalid", ok_target, "stop-wildcard-domain-allowed")
            await expect_denied(stop_port, "sub.exact.access.invalid", blocked_target, "stop-port-allowed")
    finally:
        await finish(roles)


async def sps_auth_combined_case(candidate, work):
    """Verify -F (auth-file) and -a (static auth) work together on L sps."""
    roles = {}
    file_secret = secrets.token_hex(8)
    static_secret = secrets.token_hex(8)
    auth_file = Path(work) / "users.auth"
    auth_file.write_text(f"fileuser:{file_secret}:0:0:\n", encoding="ascii")
    try:
        with contextlib.ExitStack() as stack:
            entry_g = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            entry_g.bind((LOOPBACK, 0))
            entry_port = entry_g.getsockname()[1]
            target = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            target.bind((LOOPBACK, 0))
            target.listen(8)
            target.setblocking(False)
            target_port = target.getsockname()[1]
            entry_g.close()
            await spawn(roles, "sps", candidate, [
                "sps", "-p", f"{LOOPBACK}:{entry_port}", "-F", str(auth_file), "-a", f"staticuser:{static_secret}",
            ], work)
            await wait_for_sockets(
                roles,
                [("sps", "tcp", lambda f: f.local_port == entry_port and f.state == "0A")],
                max_wait=BRIDGE_HEAD_START, settle=0.15,
            )

            async def attempt(user, pw, expect_ok):
                loop = asyncio.get_running_loop()
                reader, writer = await asyncio.open_connection(LOOPBACK, entry_port)
                try:
                    token = base64.b64encode(f"{user}:{pw}".encode("ascii")).decode("ascii")
                    req = (
                        f"CONNECT {LOOPBACK}:{target_port} HTTP/1.1\r\n"
                        f"Host: {LOOPBACK}:{target_port}\r\n"
                        f"Proxy-Authorization: Basic {token}\r\n\r\n"
                    ).encode("ascii")
                    writer.write(req)
                    await writer.drain()
                    head = await reader.readuntil(b"\r\n\r\n")
                    ok = bool(re.match(rb"HTTP/1\.[01] 200\b", head))
                    if ok != expect_ok:
                        raise CheckFailed("combined-auth-unexpected-status")
                    if expect_ok:
                        payload = secrets.token_bytes(64)
                        reply = secrets.token_bytes(64)
                        writer.write(payload)
                        await writer.drain()
                        conn, _ = await loop.sock_accept(target)
                        with conn:
                            conn.setblocking(False)
                            if await read_exact(conn, len(payload)) != payload:
                                raise CheckFailed("combined-auth-payload")
                            await loop.sock_sendall(conn, reply)
                        if await reader.readexactly(len(reply)) != reply:
                            raise CheckFailed("combined-auth-reply")
                finally:
                    writer.close()
                    await writer.wait_closed()

            await attempt("fileuser", file_secret, True)
            await attempt("staticuser", static_secret, True)
            await attempt("fileuser", file_secret + "x", False)
            await attempt("staticuser", static_secret + "x", False)
    finally:
        await finish(roles)


async def sps_luminati_rejection_case(candidate, work):
    """Verify luminati=true / --luminati returns an explicit unsupported error on http, socks, and sps."""
    with socket.socket() as guard:
        guard.bind((LOOPBACK, 0))
        local = f"{LOOPBACK}:{guard.getsockname()[1]}"
    for args in (
        ["http", "-p", local, "-T", "tcp", "-P", "http://127.0.0.1:1?luminati=true"],
        ["socks", "-p", local, "-T", "tcp", "-P", "http://127.0.0.1:1?luminati=true"],
        ["sps", "-p", local, "-T", "tcp", "-P", "http://127.0.0.1:1?luminati=true"],
        ["sps", "-p", local, "--luminati"],
    ):
        code, diag = await upstream_command(candidate, args, work, capture=True, check=False, label="L")
        lower = diag.lower()
        if code != 1 or b"luminati" not in lower or b"unsupported" not in lower:
            raise CheckFailed(f"luminati-not-rejected-{args[0]}")


async def sps_proxy_host_header_case(binary, work):
    """Verify sps -S http sends Proxy-Host by default and omits it with --disable-proxy-host."""
    observed = []
    token = secrets.token_bytes(48)

    async def mock_parent(reader, writer):
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            headers = {}
            for line in head.split(b"\r\n")[1:]:
                if b":" in line:
                    k, _, v = line.partition(b":")
                    headers[k.strip().lower()] = v.strip()
            observed.append(headers)
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Length: "
                + str(len(token)).encode("ascii")
                + b"\r\nConnection: close\r\n\r\n"
                + token
            )
            await writer.drain()
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, OSError):
            pass
        finally:
            writer.close()

    async with await asyncio.start_server(mock_parent, LOOPBACK, 0) as parent_srv:
        parent_port = parent_srv.sockets[0].getsockname()[1]
        for extra, expect_header in (([], True), (["--disable-proxy-host"], False)):
            roles = {}
            try:
                with socket.socket() as guard:
                    guard.bind((LOOPBACK, 0))
                    entry_port = guard.getsockname()[1]
                await spawn(roles, "sps", binary, [
                    "sps", "-p", f"{LOOPBACK}:{entry_port}", "-S", "http",
                    "-P", f"{LOOPBACK}:{parent_port}", *extra,
                ], work)
                await wait_for_sockets(
                    roles,
                    [("sps", "tcp", lambda f, p=entry_port: f.local_port == p and f.state == "0A")],
                    max_wait=BRIDGE_HEAD_START, settle=0.15,
                )
                before_len = len(observed)
                reader, writer = await asyncio.open_connection(LOOPBACK, entry_port)
                try:
                    writer.write(
                        b"GET http://example.test/check HTTP/1.1\r\n"
                        b"Host: example.test\r\nConnection: close\r\n\r\n"
                    )
                    await writer.drain()
                    head = await reader.readuntil(b"\r\n\r\n")
                    if not re.match(rb"HTTP/1\.[01] 200\b", head):
                        raise CheckFailed("proxy-host-status")
                    if await reader.readexactly(len(token)) != token:
                        raise CheckFailed("proxy-host-body")
                finally:
                    writer.close()
                    await writer.wait_closed()
                if len(observed) != before_len + 1:
                    raise CheckFailed("proxy-host-parent-not-hit")
                hdrs = observed[-1]
                if expect_header:
                    if hdrs.get(b"proxy-host") != b"example.test":
                        raise CheckFailed("proxy-host-missing-by-default")
                elif b"proxy-host" in hdrs:
                    raise CheckFailed("proxy-host-sent-when-disabled")
            finally:
                await finish(roles)


async def sps_udp_port_cache_and_rules_case(binaries, work):
    """Verify --udp-port-cache, --udp-key-rule validation, and --ssudp-addr separation."""
    roles = {}
    try:
        with contextlib.ExitStack() as stack:
            origin = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            origin.bind((LOOPBACK, 0))
            origin.setblocking(False)

            with socket.socket() as pg:
                pg.bind((LOOPBACK, 0))
                parent_port = pg.getsockname()[1]
            with socket.socket() as e1g:
                e1g.bind((LOOPBACK, 0))
                s5_entry_port = e1g.getsockname()[1]
            with socket.socket() as e2g:
                e2g.bind((LOOPBACK, 0))
                sps_entry_port = e2g.getsockname()[1]

            await spawn(roles, "parent", binaries["U"], [
                "socks", "-p", f"{LOOPBACK}:{parent_port}", "--udp",
            ], work)
            await spawn(roles, "s5_entry", binaries["L"], [
                "socks", "-p", f"{LOOPBACK}:{s5_entry_port}", "-P", f"{LOOPBACK}:{parent_port}",
                "--always", "--udp", "--udp-port-cache", "--udp-key-rule", "src-local",
            ], work)
            await spawn(roles, "sps_entry", binaries["L"], [
                "sps", "-p", f"{LOOPBACK}:{sps_entry_port}", "-S", "socks",
                "-P", f"{LOOPBACK}:{parent_port}", "--udp", "--udp-port", "0",
                "--udp-port-cache", "--udp-key-rule", "src",
            ], work)
            await wait_for_sockets(
                roles,
                [
                    ("parent", "tcp", lambda f: f.local_port == parent_port and f.state == "0A"),
                    ("s5_entry", "tcp", lambda f: f.local_port == s5_entry_port and f.state == "0A"),
                    ("sps_entry", "tcp", lambda f: f.local_port == sps_entry_port and f.state == "0A"),
                ],
                max_wait=BRIDGE_HEAD_START + 2, settle=0.2,
            )
            for _ in range(2):
                await sps_socks_udp_roundtrip(s5_entry_port, origin, roles["parent"].pid)
            for _ in range(2):
                await sps_socks_udp_roundtrip(sps_entry_port, origin, roles["parent"].pid)

            for svc in ("socks", "sps"):
                code, _ = await upstream_command(
                    binaries["L"],
                    [svc, "-p", f"{LOOPBACK}:0", "--udp", "--udp-key-rule", "bogus"],
                    work, capture=True, check=False, label="L",
                )
                if code == 0:
                    raise CheckFailed(f"invalid-udp-key-rule-accepted-{svc}")

            # Verify --ssudp --ssudp-addr binds SS UDP on a separate custom UDP port.
            with socket.socket() as tg:
                tg.bind((LOOPBACK, 0))
                ss_tcp_port = tg.getsockname()[1]
            ss_udp_port = ss_tcp_port
            for _ in range(16):
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as ug:
                    ug.bind((LOOPBACK, 0))
                    cand = ug.getsockname()[1]
                if cand != ss_tcp_port:
                    ss_udp_port = cand
                    break
            if ss_udp_port == ss_tcp_port:
                raise CheckFailed("ssudp-distinct-port-unavailable")
            with socket.socket() as dg:
                dg.bind((LOOPBACK, 0))
                drv_port = dg.getsockname()[1]
            ss_key = secrets.token_hex(10)
            await spawn(roles, "ssudp_srv", binaries["L"], [
                "sps", "-p", f"{LOOPBACK}:{ss_tcp_port}", "-t", "tcp",
                "--ssudp", "--ssudp-addr", f"{LOOPBACK}:{ss_udp_port}",
                "-h", "aes-256-gcm", "-j", ss_key,
            ], work)
            await spawn(roles, "ssudp_drv", binaries["L"], [
                "sps", "-p", f"{LOOPBACK}:{drv_port}", "--udp", "--udp-port", "0",
                "--jumper", f"ss://aes-256-gcm:{ss_key}@{LOOPBACK}:{ss_udp_port}",
            ], work)
            await wait_for_sockets(
                roles,
                [
                    ("ssudp_srv", "tcp", lambda f: f.local_port == ss_tcp_port and f.state == "0A"),
                    ("ssudp_srv", "udp", lambda f: f.local_port == ss_udp_port and f.state == "07"),
                    ("ssudp_drv", "tcp", lambda f: f.local_port == drv_port and f.state == "0A"),
                ],
                max_wait=BRIDGE_HEAD_START + 2, settle=0.2,
            )
            if Flow(True, ss_tcp_port, 0, "07") in owned_sockets(roles["ssudp_srv"].pid, "udp"):
                raise CheckFailed("ssudp-bound-tcp-port-instead-of-ssudp-addr")
            await sps_socks_udp_roundtrip(drv_port, origin, roles["ssudp_srv"].pid)
    finally:
        await finish(roles)


async def sps_ipv6_fixed_udp_port_case(candidate, work):
    """Test L socks -p [::1]:<p> --udp-port <up> exchanging UDP over ::1 (skip if ::1 unavailable)."""
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s6, \
             socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as u6:
            s6.bind(("::1", 0))
            tcp_port = s6.getsockname()[1]
            u6.bind(("::1", 0))
            udp_port = u6.getsockname()[1]
    except OSError:
        return False

    loop = asyncio.get_running_loop()
    roles = {}
    try:
        with contextlib.ExitStack() as stack:
            origin = stack.enter_context(socket.socket(socket.AF_INET6, socket.SOCK_DGRAM))
            origin.bind(("::1", 0))
            origin.setblocking(False)
            origin_port = origin.getsockname()[1]

            udp_client = stack.enter_context(socket.socket(socket.AF_INET6, socket.SOCK_DGRAM))
            udp_client.bind(("::1", 0))
            udp_client.setblocking(False)
            client_port = udp_client.getsockname()[1]

            await spawn(roles, "socks6", candidate, [
                "socks", "-p", f"[::1]:{tcp_port}", "--udp-port", str(udp_port),
            ], work)
            deadline = loop.time() + BRIDGE_HEAD_START + 2
            while True:
                if roles["socks6"].returncode is not None:
                    raise CheckFailed("ipv6-socks-exited-before-ready")
                pid = roles["socks6"].pid
                tcp_ready = any(
                    f.local_port == tcp_port and f.state == "0A"
                    for f in owned_sockets(pid, "tcp", local_host="::1")
                )
                udp_ready = any(
                    f.local_port == udp_port and f.state == "07"
                    for f in owned_sockets(pid, "udp", local_host="::1")
                )
                if tcp_ready and udp_ready:
                    await asyncio.sleep(0.15)
                    break
                if loop.time() >= deadline:
                    raise CheckFailed("ipv6-socks-readiness-timeout")
                await asyncio.sleep(0.05)

            reader, writer = await asyncio.open_connection("::1", tcp_port)
            try:
                writer.write(b"\x05\x01\x00")
                await writer.drain()
                if await reader.readexactly(2) != b"\x05\x00":
                    raise CheckFailed("ipv6-socks-greeting")
                caddr = socket.inet_pton(socket.AF_INET6, "::1") + struct.pack("!H", client_port)
                writer.write(b"\x05\x03\x00\x04" + caddr)
                await writer.drain()
                head = await reader.readexactly(4)
                if head != b"\x05\x00\x00\x04":
                    raise CheckFailed("ipv6-socks-udp-associate-reply")
                relay_ip = await reader.readexactly(16)
                relay_port = int.from_bytes(await reader.readexactly(2), "big")
                if relay_port != udp_port:
                    raise CheckFailed("ipv6-socks-fixed-udp-port-mismatch")
                if relay_ip not in (socket.inet_pton(socket.AF_INET6, "::1"), b"\x00" * 16):
                    raise CheckFailed("ipv6-socks-relay-address")

                hdr = b"\x00\x00\x00\x04" + socket.inet_pton(socket.AF_INET6, "::1") + struct.pack("!H", origin_port)
                request, reply = secrets.token_bytes(73), secrets.token_bytes(89)
                await loop.sock_sendto(udp_client, hdr + request, ("::1", udp_port))
                async with asyncio.timeout(6):
                    body, peer = await loop.sock_recvfrom(origin, 65535)
                if body != request or peer[0] != "::1":
                    raise CheckFailed("ipv6-socks-origin-payload")
                await loop.sock_sendto(origin, reply, peer)
                async with asyncio.timeout(6):
                    resp, sender = await loop.sock_recvfrom(udp_client, 65535)
                if sender[0] != "::1" or sender[1] != udp_port or resp != hdr + reply:
                    raise CheckFailed("ipv6-socks-client-reply")
            finally:
                writer.close()
                await writer.wait_closed()
        return True
    finally:
        await finish(roles)


async def sps_suite(binaries, work):
    failed = False
    for variant, binary in binaries.items():
        try:
            async with asyncio.timeout(16):
                await sps_defaults(binary, work)
        except (CheckFailed, OSError, EOFError, TimeoutError) as exc:
            reason = str(exc) if isinstance(exc, CheckFailed) else "exchange-incomplete"
            report(f"sps.defaults.{variant}", "BASELINE_FAIL" if variant == "U" else "FAIL", reason)
            failed = True
        else:
            report(f"sps.defaults.{variant}", "PASS", "http-ss-tcp-socks-and-ss-udp")
    async with asyncio.timeout(15):
        await sps_sni(binaries["L"], work)
    report("sps.sni.L", "PASS", "verified-origin-certificate-and-traffic-fields")

    for method in ("aes-256-cfb", "aes-256-gcm", "chacha20-ietf-poly1305"):
        baseline = True
        for matrix in ("UU", "LL", "LU", "UL"):
            stage = f"sps.ss-tcp-{method}.{matrix}"
            if not baseline and matrix != "LL":
                report(stage, "BLOCKED", "upstream-baseline")
                continue
            with tempfile.TemporaryDirectory(prefix=f"goproxy-ss-tcp-{method}-") as case_work:
                res = await check_stage(stage, sps_ss_tcp_case(binaries, matrix, method, case_work),
                                        "ss-tcp-http-and-socks-round-trip", baseline=matrix == "UU",
                                        timeout=EXCHANGE_TIMEOUT + 6)
            failed |= bool(res)
            if matrix == "UU":
                baseline = not res
        for matrix in ("LL", "LU"):
            stage = f"sps.ss-udp-{method}.{matrix}"
            with tempfile.TemporaryDirectory(prefix=f"goproxy-ss-udp-{method}-") as case_work:
                failed |= await check_stage(stage, sps_ss_udp_case(binaries, matrix, method, case_work),
                                            "ss-udp-origin-owner-and-reply", timeout=EXCHANGE_TIMEOUT + 6)

    for parent_service in ("socks", "sps"):
        baseline = True
        for matrix in ("UU", "LL", "LU", "UL"):
            stage = f"sps.to-{parent_service}-socks.{matrix}"
            if not baseline and matrix != "LL":
                report(stage, "BLOCKED", "upstream-baseline")
                continue
            with tempfile.TemporaryDirectory(prefix=f"goproxy-sps-s5-{parent_service}-") as case_work:
                res = await check_stage(stage, sps_socks_chain_case(binaries, matrix, parent_service, case_work),
                                        "sps-socks-tcp-and-udp-round-trip", baseline=matrix == "UU",
                                        timeout=EXCHANGE_TIMEOUT + 6)
            failed |= bool(res)
            if matrix == "UU":
                baseline = not res

    for parent_service in ("http", "sps"):
        baseline = True
        for matrix in ("UU", "LL", "LU", "UL"):
            stage = f"sps.to-{parent_service}-http.{matrix}"
            if not baseline and matrix != "LL":
                report(stage, "BLOCKED", "upstream-baseline")
                continue
            with tempfile.TemporaryDirectory(prefix=f"goproxy-sps-http-{parent_service}-") as case_work:
                res = await check_stage(stage, sps_http_chain_case(binaries, matrix, parent_service, case_work),
                                        "sps-http-and-socks-conversion-round-trip", baseline=matrix == "UU",
                                        timeout=EXCHANGE_TIMEOUT + 6)
            failed |= bool(res)
            if matrix == "UU":
                baseline = not res

    for parent_service in ("http", "socks", "sps"):
        for entry_label in ("U", "L"):
            stage = f"sps.cascade-auth-{parent_service}.{entry_label}L"
            with tempfile.TemporaryDirectory(prefix=f"goproxy-sps-auth-{parent_service}-") as case_work:
                failed |= await check_stage(
                    stage, sps_cascade_auth_case(binaries, entry_label, parent_service, case_work),
                    "valid-parent-auth-accepted-and-wrong-rejected", timeout=EXCHANGE_TIMEOUT + 6,
                )

    for name, fn, criterion in (
        ("geosite-hosts", sps_geosite_hosts_case, "standalone-geosite-and-hosts-routing"),
        ("access-filter", sps_access_filter_case, "exact-vs-wildcard-only-stop-and-stop-port"),
        ("auth-combined", sps_auth_combined_case, "auth-file-and-static-auth-combined"),
        ("luminati-reject", sps_luminati_rejection_case, "luminati-explicitly-rejected-on-http-socks-sps"),
    ):
        with tempfile.TemporaryDirectory(prefix=f"goproxy-sps-{name}-") as case_work:
            failed |= await check_stage(f"sps.{name}.L", fn(binaries["L"], case_work),
                                        criterion, timeout=EXCHANGE_TIMEOUT + 6)

    for variant in ("U", "L"):
        with tempfile.TemporaryDirectory(prefix=f"goproxy-sps-phost-{variant}-") as case_work:
            failed |= await check_stage(
                f"sps.proxy-host-header.{variant}",
                sps_proxy_host_header_case(binaries[variant], case_work),
                "proxy-host-default-sent-and-disabled-omitted",
                baseline=variant == "U",
                timeout=EXCHANGE_TIMEOUT + 8,
            )

    with tempfile.TemporaryDirectory(prefix="goproxy-sps-udpcache-") as case_work:
        failed |= await check_stage(
            "sps.udp-port-cache-and-rules.L",
            sps_udp_port_cache_and_rules_case(binaries, case_work),
            "udp-port-cache-key-rules-and-ssudp-addr",
            timeout=EXCHANGE_TIMEOUT + 12,
        )

    with tempfile.TemporaryDirectory(prefix="goproxy-sps-ipv6udp-") as case_work:
        try:
            async with asyncio.timeout(EXCHANGE_TIMEOUT + 6):
                ran_v6 = await sps_ipv6_fixed_udp_port_case(binaries["L"], case_work)
        except (CheckFailed, OSError, EOFError, TimeoutError, asyncio.IncompleteReadError) as exc:
            reason = str(exc) if isinstance(exc, CheckFailed) else "ipv6-udp-exchange-incomplete"
            report("sps.ipv6-fixed-udp-port.L", "FAIL", reason)
            failed = True
        else:
            if ran_v6:
                report("sps.ipv6-fixed-udp-port.L", "PASS", "ipv6-fixed-udp-port-round-trip")
            else:
                report("sps.ipv6-fixed-udp-port.L", "INFO", "ipv6-loopback-unavailable-skipped")
    return int(failed)


def supervisor_child(proc, binary):
    # A Go process may fork on any OS thread. Check ownership before signaling.
    tasks = Path(f"/proc/{proc.pid}/task")
    children = set()
    for entry in tasks.glob("*/children"):
        with contextlib.suppress(FileNotFoundError):
            children.update(map(int, entry.read_text().split()))
    if len(children) != 1:
        raise CheckFailed("supervisor-single-child")
    pid = children.pop()
    if os.getpgid(pid) != proc.pid or not os.path.samefile(f"/proc/{pid}/exe", binary):
        raise CheckFailed("supervisor-child-ownership")
    return pid


async def tcp_logging_case(candidate, work, name, flags):
    logfile = Path(work) / (name + ".log")
    challenge, reply = secrets.token_bytes(61), secrets.token_bytes(47)

    async def origin(reader, writer):
        try:
            if await reader.read() == challenge:
                writer.write(reply)
                await writer.drain()
        finally:
            writer.close()

    async with contextlib.AsyncExitStack() as stack:
        backend = await stack.enter_async_context(await asyncio.start_server(origin, LOOPBACK, 0))
        target = f"{LOOPBACK}:{backend.sockets[0].getsockname()[1]}"
        roles = {}
        stack.push_async_callback(finish, roles)
        with socket.socket() as guard:
            guard.bind((LOOPBACK, 0))
            entry = guard.getsockname()
        await spawn(roles, "entry", candidate, ["tcp", "-p", f"{entry[0]}:{entry[1]}", "-P", target,
                    "--log", str(logfile), *flags], work, capture=True)
        proc = roles["entry"]
        await asyncio.sleep(BRIDGE_HEAD_START)
        reader, writer = await asyncio.open_connection(*entry)
        try:
            pid = supervisor_child(proc, candidate) if "--forever" in flags else proc.pid
            if Flow(True, entry[1], 0, "0A") not in owned_sockets(pid, "tcp"):
                raise CheckFailed("logging-listener-ownership")
            writer.write(challenge)
            await writer.drain()
            writer.write_eof()
            if await reader.read() != reply:
                raise CheckFailed("logging-forwarded-reply")
        finally:
            writer.close()
            await writer.wait_closed()
        backend.close()
        await backend.wait_closed()
        reader, writer = await asyncio.open_connection(*entry)
        try:
            if await reader.read(1):
                raise CheckFailed("logging-offline-origin")
        finally:
            writer.close()
            await writer.wait_closed()
        proc.terminate()
        console, _ = await proc.communicate()
        if proc.returncode:
            raise CheckFailed("logging-shutdown")
        del roles["entry"]

    if "--nolog" in flags:
        if console or logfile.exists():
            raise CheckFailed("nolog-emitted-output")
        return
    lines = logfile.read_bytes().splitlines()
    expected = {b"[WARN] tcp: dial ": 1, b"[INFO] tcp proxy listening": int("--warn" not in flags),
                b"[DEBUG] tcp relay": int("--debug" in flags and "--warn" not in flags)}
    for marker, count in expected.items():
        records = [line for line in lines if marker in line]
        if len(records) != count:
            raise CheckFailed("log-level-or-duplicate")
        for line in records:
            stamp = rb"^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d"
            suffix = rb"\.\d{3} service\.go:[1-9]\d*: " if "--debug" in flags else rb" "
            if not re.match(stamp + suffix + re.escape(marker), line):
                raise CheckFailed("log-timestamp-or-caller")


async def lifecycle_suite(binaries, work):
    candidate = binaries["L"]
    challenge = secrets.token_bytes(91)
    reply = secrets.token_bytes(73)
    failed = False

    async def origin(reader, writer):
        try:
            if await reader.readexactly(len(challenge)) == challenge and not await reader.read(1):
                writer.write(reply)
                await writer.drain()
        except asyncio.IncompleteReadError:
            pass  # The idle connection is deliberately closed during shutdown.
        finally:
            writer.close()

    async def exchange(port):
        reader, writer = await asyncio.open_connection(LOOPBACK, port)
        try:
            writer.write(challenge)
            await writer.drain()
            writer.write_eof()
            if await reader.readexactly(len(reply)) != reply:
                raise CheckFailed("lifecycle-forwarding")
        finally:
            writer.close()
            await writer.wait_closed()

    for name, flags in (("default", []), ("debug", ["--debug", "--forever"]),
                        ("warn", ["--debug", "--warn"]), ("silent", ["--debug", "--warn", "--nolog"]),
                        ("silent-supervised", ["--forever", "--nolog"])):
        async with asyncio.timeout(8):
            await tcp_logging_case(candidate, work, name, flags)
        report("lifecycle.logging." + name, "PASS", "forwarded-data-and-log-contract")

    async with contextlib.AsyncExitStack() as stack:
        backend = await stack.enter_async_context(await asyncio.start_server(origin, LOOPBACK, 0))
        target = f"{LOOPBACK}:{backend.sockets[0].getsockname()[1]}"
        roles = {}
        stack.push_async_callback(finish, roles)
        for stop_leader in (False, True):
            with socket.socket() as port_guard:
                port_guard.bind((LOOPBACK, 0))
                entry = port_guard.getsockname()[1]
            name = "parent-stop" if stop_leader else "child-stop"
            await spawn(roles, name, candidate, ["tcp", "-t", "tcp", "-T", "tcp", "-P", target,
                        "-p", f"{LOOPBACK}:{entry}", "--forever"], work, capture=True)
            proc = roles[name]
            if await listener_port(proc) != entry:
                raise CheckFailed("supervisor-listen-port")
            child = supervisor_child(proc, candidate)
            await exchange(entry)
            if not stop_leader:
                os.kill(child, signal.SIGKILL)
                if await listener_port(proc, timeout=12) != entry:
                    raise CheckFailed("supervisor-restart-port")
                replacement = supervisor_child(proc, candidate)
                if replacement == child:
                    raise CheckFailed("supervisor-restart-identity")
                child = replacement
                await exchange(entry)
            os.kill(proc.pid if stop_leader else child, signal.SIGTERM)
            async with asyncio.timeout(4):
                if await proc.wait() != 0 or Path(f"/proc/{child}").exists():
                    raise CheckFailed("supervisor-stop-and-reap")
            with socket.socket() as reuse:
                reuse.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                reuse.bind((LOOPBACK, entry))
            del roles[name]
            report("lifecycle." + name, "PASS", "forwarding-clean-exit-and-port-release")

        udp = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        udp.bind((LOOPBACK, 0))
        udp.setblocking(False)
        stun_address = f"{LOOPBACK}:{udp.getsockname()[1]}"
        loop = asyncio.get_running_loop()
        await spawn(roles, "discover", candidate, ["p2p", "--discover", "--stun", stun_address,
                                                  "--timeout", "1m"], work)
        request, first = await loop.sock_recvfrom(udp, 512)
        if request[:2] != b"\x00\x01" or request[4:8] != b"\x21\x12\xa4\x42":
            raise CheckFailed("p2p-stun-request")
        roles["discover"].terminate()
        async with asyncio.timeout(3):
            if await roles["discover"].wait() != 0:
                raise CheckFailed("p2p-stop-during-discovery")
        del roles["discover"]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reuse:
            reuse.bind(first)

        async def stun_responder():
            while True:
                request, peer = await loop.sock_recvfrom(udp, 512)
                if len(request) < 20 or request[:2] != b"\0\1" or request[4:8] != b"\x21\x12\xa4\x42":
                    continue
                cookie = 0x2112A442
                mapped = struct.pack("!HHBBHI", 0x20, 8, 0, 1, peer[1] ^ (cookie >> 16),
                                     int.from_bytes(socket.inet_aton(peer[0]), "big") ^ cookie)
                await loop.sock_sendto(udp, b"\x01\x01\x00\x0c" + request[4:20] + mapped, peer)

        responder = asyncio.create_task(stun_responder())
        try:
            with socket.socket(type=socket.SOCK_DGRAM) as sa, socket.socket(type=socket.SOCK_DGRAM) as sb:
                sa.bind((LOOPBACK, 0))
                sb.bind((LOOPBACK, 0))
                a, b = sa.getsockname()[1], sb.getsockname()[1]
            key = secrets.token_hex(12)
            for name, port, other in (("sender", a, b), ("receiver", b, a)):
                await spawn(roles, name, candidate, [
                    "p2p", "--stun", stun_address, "-p", str(port), "--peer", f"{LOOPBACK}:{other}",
                    "--kcp-key", key, "-l", LOOPBACK + ":0", "-T", target, "--timeout", "4s",
                ], work, capture=True)
            sender = await listener_port(roles["sender"])
            await listener_port(roles["receiver"])
            await exchange(sender)
            idle, writer = await asyncio.open_connection(LOOPBACK, sender)
            stack.callback(writer.close)
            roles["sender"].terminate()
            async with asyncio.timeout(4):
                if await roles["sender"].wait() != 0 or await idle.read(1):
                    raise CheckFailed("p2p-stop-with-open-stream")
            del roles["sender"]
            await finish({"receiver": roles.pop("receiver")})
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reuse:
                reuse.bind((LOOPBACK, a))
            report("lifecycle.p2p", "PASS", "stun-data-shutdown-and-udp-release")
        finally:
            responder.cancel()
            await asyncio.gather(responder, return_exceptions=True)

        # @configfile with nested include
        with socket.socket() as cfg_guard:
            cfg_guard.bind((LOOPBACK, 0))
            cfg_port = cfg_guard.getsockname()[1]
        cfg_dir = Path(work) / "cfg"
        cfg_dir.mkdir()
        (cfg_dir / "inner.conf").write_text("# nested include\n-T tcp\n", encoding="ascii")
        outer_conf = cfg_dir / "outer.conf"
        outer_conf.write_text(f"tcp\n-p {LOOPBACK}:{cfg_port}\n@inner.conf\n-P {target}\n", encoding="ascii")
        await spawn(roles, "cfg", candidate, [f"@{outer_conf}"], work, capture=True)
        if await listener_port(roles["cfg"]) != cfg_port:
            raise CheckFailed("configfile-listen-port")
        await exchange(cfg_port)
        roles["cfg"].terminate()
        async with asyncio.timeout(4):
            if await roles["cfg"].wait() != 0:
                raise CheckFailed("configfile-shutdown")
        del roles["cfg"]
        report("lifecycle.configfile.L", "PASS", "nested-config-include-forward-and-clean-exit")

        # Multi-port range -p host:base-(base+2)
        range_ports = None
        for _ in range(32):
            base = 20000 + secrets.randbelow(30000)
            guards = []
            try:
                for p in range(base, base + 3):
                    g = socket.socket()
                    g.bind((LOOPBACK, p))
                    guards.append(g)
                range_ports = [base, base + 1, base + 2]
                break
            except OSError:
                continue
            finally:
                for g in guards:
                    g.close()
        if range_ports is None:
            raise CheckFailed("port-range-unavailable")
        await spawn(roles, "prange", candidate, [
            "tcp", "-p", f"{LOOPBACK}:{range_ports[0]}-{range_ports[-1]}", "-P", target, "--lock-port",
        ], work, capture=True)
        await wait_for_sockets(
            roles,
            [("prange", "tcp", lambda f, p=p: f.local_port == p and f.state == "0A") for p in range_ports],
            max_wait=BRIDGE_HEAD_START + 2, settle=0.15,
        )
        for p in range_ports:
            await exchange(p)
        roles["prange"].terminate()
        async with asyncio.timeout(4):
            if await roles["prange"].wait() != 0:
                raise CheckFailed("port-range-shutdown")
        del roles["prange"]
        report("lifecycle.port-range.L", "PASS", "three-range-ports-forwarded-and-clean-exit")

        # proxy tools (port open/closed + legacy -a port + ip)
        open_port = backend.sockets[0].getsockname()[1]
        with socket.socket() as closed_g:
            closed_g.bind((LOOPBACK, 0))
            closed_port = closed_g.getsockname()[1]
        _, open_out = await upstream_command(candidate, [
            "tools", "port", "-H", LOOPBACK, "-p", str(open_port), "-t", "2s",
        ], work, capture=True, label="L")
        if b"OPEN" not in open_out or f"{LOOPBACK}:{open_port}".encode("ascii") not in open_out:
            raise CheckFailed("tools-port-open-output")
        _, closed_out = await upstream_command(candidate, [
            "tools", "-a", "port", "-H", LOOPBACK, "-p", str(closed_port), "-t", "1s",
        ], work, capture=True, label="L")
        if b"CLOSED" not in closed_out or f"{LOOPBACK}:{closed_port}".encode("ascii") not in closed_out:
            raise CheckFailed("tools-port-closed-output")
        ip_code, ip_out = await upstream_command(candidate, ["tools", "ip"], work, capture=True, check=False, label="L")
        if ip_code == 0:
            ip_text = ip_out.decode("ascii", errors="replace").strip().splitlines()[0]
            try:
                socket.inet_aton(ip_text)
            except OSError:
                try:
                    socket.inet_pton(socket.AF_INET6, ip_text)
                except OSError:
                    raise CheckFailed("tools-ip-invalid-output") from None
        elif b"unreachable" not in ip_out.lower() and b"8.8.8.8" not in ip_out:
            raise CheckFailed("tools-ip-unexpected-error")
        report("lifecycle.tools.L", "PASS", "tools-port-open-closed-and-ip-checked")

        # keygen --cn ... -d 365 (and reject -d 0)
        kg_prefix = Path(work) / "life-cn"
        await upstream_command(candidate, [
            "keygen", "-C", str(kg_prefix), "--cn", "lifecycle.example.test", "-d", "365",
        ], work, label="L")
        crt_path = kg_prefix.with_suffix(".crt")
        x509 = subprocess.run(
            ["openssl", "x509", "-in", str(crt_path), "-noout", "-subject", "-dates", "-ext", "subjectAltName"],
            capture_output=True, text=True, timeout=5, check=True,
        ).stdout
        if "lifecycle.example.test" not in x509 or "DNS:lifecycle.example.test" not in x509:
            raise CheckFailed("keygen-cn-san-mismatch")
        nb_match = re.search(r"notBefore=(.+)", x509)
        na_match = re.search(r"notAfter=(.+)", x509)
        if not nb_match or not na_match:
            raise CheckFailed("keygen-dates-unparsed")
        nb = datetime.strptime(" ".join(nb_match[1].split()), "%b %d %H:%M:%S %Y %Z")
        na = datetime.strptime(" ".join(na_match[1].split()), "%b %d %H:%M:%S %Y %Z")
        days = (na - nb).total_seconds() / 86400
        if not (360 <= days <= 370):
            raise CheckFailed("keygen-days-validity-mismatch")
        bad_kg_code, _ = await upstream_command(candidate, [
            "keygen", "-C", str(Path(work) / "bad-days"), "-d", "0",
        ], work, capture=True, check=False, label="L")
        if bad_kg_code == 0:
            raise CheckFailed("keygen-zero-days-accepted")
        report("lifecycle.keygen-cn-days.L", "PASS", "cn-san-365d-validity-and-zero-days-rejected")

        # rhttp --conf
        rhttp_token = secrets.token_bytes(64)

        async def rhttp_backend(reader, writer):
            try:
                await reader.readuntil(b"\r\n\r\n")
                hdr = f"HTTP/1.1 200 OK\r\nContent-Length: {len(rhttp_token)}\r\nConnection: close\r\n\r\n".encode("ascii")
                writer.write(hdr + rhttp_token)
                await writer.drain()
            finally:
                writer.close()

        rh_srv = await stack.enter_async_context(await asyncio.start_server(rhttp_backend, LOOPBACK, 0))
        rh_back_port = rh_srv.sockets[0].getsockname()[1]
        with socket.socket() as rh_guard:
            rh_guard.bind((LOOPBACK, 0))
            rh_port = rh_guard.getsockname()[1]
        rh_toml = Path(work) / "rhttp.toml"
        rh_toml.write_text(
            f'[[host]]\nbind = "http://{LOOPBACK}:{rh_port}"\n'
            f'target = "http://{LOOPBACK}:{rh_back_port}"\n'
            f'upstream = "{LOOPBACK}:{rh_back_port}"\ntimeout = 3000\n',
            encoding="ascii",
        )
        await spawn(roles, "rhttp", candidate, ["rhttp", "--conf", str(rh_toml)], work, capture=True)
        await wait_for_sockets(
            roles,
            [("rhttp", "tcp", lambda f: f.local_port == rh_port and f.state == "0A")],
            max_wait=BRIDGE_HEAD_START + 2, settle=0.15,
        )
        rh_reader, rh_writer = await asyncio.open_connection(LOOPBACK, rh_port)
        try:
            rh_writer.write(f"GET /check HTTP/1.1\r\nHost: {LOOPBACK}:{rh_port}\r\nConnection: close\r\n\r\n".encode("ascii"))
            await rh_writer.drain()
            rh_head = await rh_reader.readuntil(b"\r\n\r\n")
            if not re.match(rb"HTTP/1\.[01] 200\b", rh_head) or await rh_reader.readexactly(len(rhttp_token)) != rhttp_token:
                raise CheckFailed("rhttp-conf-response")
        finally:
            rh_writer.close()
            await rh_writer.wait_closed()
        roles["rhttp"].terminate()
        async with asyncio.timeout(4):
            if await roles["rhttp"].wait() != 0:
                raise CheckFailed("rhttp-conf-shutdown")
        del roles["rhttp"]
        report("lifecycle.rhttp-conf.L", "PASS", "rhttp-conf-flag-proxied-and-clean-exit")

        # lifecycle.tools-s5udp.LU & .UL: cross-interop tools -a s5udp against UDP DNS on loopback
        dns_sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        dns_sock.bind((LOOPBACK, 0))
        dns_sock.setblocking(False)
        dns_port = dns_sock.getsockname()[1]
        dns_seen = []
        active_socks_pid = [None]
        s5_domain = "s5udp.example.test"
        s5_ip = "203.0.113.42"

        async def s5udp_dns_responder():
            while True:
                packet, peer = await loop.sock_recvfrom(dns_sock, 4096)
                if len(packet) < 12:
                    continue
                try:
                    owner, qend = dns_wire_name(packet, 12)
                except CheckFailed:
                    continue
                if qend + 4 > len(packet):
                    continue
                # Verify socket ownership before replying while the SOCKS5 proxy
                # is actively waiting on this outbound UDP socket (L closes its
                # per-association UDP socket immediately once tools exits).
                socks_pid = active_socks_pid[0]
                owned_by_socks = (
                    socks_pid is not None
                    and peer[0] == LOOPBACK
                    and any(
                        f.local_port == peer[1] and f.remote_port in (dns_port, 0)
                        for f in owned_sockets(socks_pid, "udp")
                    )
                )
                dns_seen.append((owner, peer, owned_by_socks))
                header = packet[:2] + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
                question = packet[12 : qend + 4]
                answer = dns_record(b"\xc0\x0c", 1, socket.inet_aton(s5_ip))
                await loop.sock_sendto(dns_sock, header + question + answer, peer)

        dns_task = asyncio.create_task(s5udp_dns_responder())
        try:
            for stage, tools_label, socks_label in (
                ("lifecycle.tools-s5udp.LU", "L", "U"),
                ("lifecycle.tools-s5udp.UL", "U", "L"),
            ):
                s5_roles = {}
                try:
                    async with asyncio.timeout(EXCHANGE_TIMEOUT):
                        with socket.socket() as s5g:
                            s5g.bind((LOOPBACK, 0))
                            s5_port = s5g.getsockname()[1]
                        await spawn(s5_roles, "socks", binaries[socks_label], [
                            "socks", "-p", f"{LOOPBACK}:{s5_port}", "--udp",
                        ], work)
                        await wait_for_sockets(
                            s5_roles,
                            [("socks", "tcp", lambda f, p=s5_port: f.local_port == p and f.state == "0A")],
                            max_wait=BRIDGE_HEAD_START + 2, settle=0.15,
                        )
                        active_socks_pid[0] = s5_roles["socks"].pid
                        before_seen = len(dns_seen)
                        code, out = await upstream_command(
                            binaries[tools_label],
                            [
                                "tools", "-a", "s5udp",
                                "--s5addr", f"{LOOPBACK}:{s5_port}",
                                "--s5dns", f"{LOOPBACK}:{dns_port}",
                                "--s5domain", s5_domain,
                            ],
                            work, capture=True, check=False, label=tools_label,
                        )
                        if code != 0:
                            raise CheckFailed("tools-s5udp-exit")
                        if s5_ip.encode("ascii") not in out or b"\tA\t" not in out:
                            if s5_ip.encode("ascii") not in out or b" A " not in out:
                                raise CheckFailed("tools-s5udp-missing-a-record")
                        if len(dns_seen) <= before_seen:
                            raise CheckFailed("tools-s5udp-dns-not-queried")
                        _, _, owned_by_socks = dns_seen[-1]
                        if not owned_by_socks:
                            raise CheckFailed("tools-s5udp-dns-owner-mismatch")
                except (CheckFailed, OSError, TimeoutError) as exc:
                    reason = str(exc) if isinstance(exc, CheckFailed) else "tools-s5udp-exchange"
                    report(stage, "FAIL", reason)
                    failed = True
                else:
                    report(stage, "PASS", "s5udp-dns-a-record-resolved")
                finally:
                    active_socks_pid[0] = None
                    await finish(s5_roles)
        finally:
            dns_task.cancel()
            await asyncio.gather(dns_task, return_exceptions=True)

        # lifecycle.pprof-debugger.L: --trace --pprof --debug-dir --debugger -> HTTP 200 & 5 .prof files
        pprof_roles = {}
        try:
            async with asyncio.timeout(EXCHANGE_TIMEOUT):
                dbg_dir = Path(work) / "pprof-artifacts"
                with socket.socket() as pg, socket.socket() as dg:
                    pg.bind((LOOPBACK, 0))
                    dg.bind((LOOPBACK, 0))
                    p_port, dbg_port = pg.getsockname()[1], dg.getsockname()[1]
                await spawn(pprof_roles, "http", candidate, [
                    "http", "--trace", "--pprof", "--debug-dir", str(dbg_dir),
                    "--debugger", f"{LOOPBACK}:{dbg_port}", "-p", f"{LOOPBACK}:{p_port}",
                ], work)
                await wait_for_sockets(
                    pprof_roles,
                    [
                        ("http", "tcp", lambda f, p=p_port: f.local_port == p and f.state == "0A"),
                        ("http", "tcp", lambda f, p=dbg_port: f.local_port == p and f.state == "0A"),
                    ],
                    max_wait=BRIDGE_HEAD_START + 2, settle=0.2,
                )
                pr, pw = await asyncio.open_connection(LOOPBACK, dbg_port)
                try:
                    pw.write(
                        f"GET /proxy/.pprof/ HTTP/1.1\r\nHost: {LOOPBACK}:{dbg_port}\r\n"
                        f"Connection: close\r\n\r\n".encode("ascii")
                    )
                    await pw.drain()
                    head = await pr.readuntil(b"\r\n\r\n")
                    if not head.startswith(b"HTTP/1.1 200"):
                        raise CheckFailed("pprof-http-status")
                    await pr.read()
                finally:
                    pw.close()
                    await pw.wait_closed()
                pprof_roles["http"].terminate()
                if await pprof_roles["http"].wait() != 0:
                    raise CheckFailed("pprof-clean-exit")
                del pprof_roles["http"]
                for prof_name in ("cpu.prof", "memory.prof", "block.prof", "goroutine.prof", "threadcreate.prof"):
                    prof_path = dbg_dir / prof_name
                    if not prof_path.is_file() or prof_path.stat().st_size == 0:
                        raise CheckFailed(f"pprof-missing-{prof_name.replace('.', '-')}")
        except (CheckFailed, OSError, EOFError, TimeoutError, asyncio.IncompleteReadError) as exc:
            reason = str(exc) if isinstance(exc, CheckFailed) else "pprof-debugger-error"
            report("lifecycle.pprof-debugger.L", "FAIL", reason)
            failed = True
        else:
            report("lifecycle.pprof-debugger.L", "PASS", "pprof-http-200-and-five-profile-files")
        finally:
            await finish(pprof_roles)

        # lifecycle.global-flags-version.L: leading --nolog before subcommand & subcommand --version
        gf_roles = {}
        try:
            async with asyncio.timeout(EXCHANGE_TIMEOUT):
                with socket.socket() as gg:
                    gg.bind((LOOPBACK, 0))
                    gf_port = gg.getsockname()[1]
                await spawn(gf_roles, "http", candidate, [
                    "--nolog", "http", "-p", f"{LOOPBACK}:{gf_port}",
                ], work, capture=True)
                await wait_for_sockets(
                    gf_roles,
                    [("http", "tcp", lambda f, p=gf_port: f.local_port == p and f.state == "0A")],
                    max_wait=BRIDGE_HEAD_START + 2, settle=0.15,
                )
                gr, gw = await asyncio.open_connection(LOOPBACK, gf_port)
                try:
                    gw.write(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode("ascii"))
                    await gw.drain()
                    head = await gr.readuntil(b"\r\n\r\n")
                    if not re.match(rb"HTTP/1\.[01] 200\b", head):
                        raise CheckFailed("global-nolog-connect-status")
                    gw.write(challenge)
                    await gw.drain()
                    gw.write_eof()
                    if await gr.readexactly(len(reply)) != reply:
                        raise CheckFailed("global-nolog-connect-reply")
                finally:
                    gw.close()
                    await gw.wait_closed()
                gf_roles["http"].terminate()
                console, _ = await gf_roles["http"].communicate()
                if gf_roles["http"].returncode != 0:
                    raise CheckFailed("global-nolog-shutdown")
                del gf_roles["http"]
                if console:
                    raise CheckFailed("global-nolog-emitted-output")

                v_code, v_out = await upstream_command(
                    candidate, ["http", "--version"], work, capture=True, check=False, label="L",
                )
                if v_code != 0 or b"version" not in v_out.lower():
                    raise CheckFailed("subcommand-version-failed")
        except (CheckFailed, OSError, EOFError, TimeoutError, asyncio.IncompleteReadError) as exc:
            reason = str(exc) if isinstance(exc, CheckFailed) else "global-flags-version-error"
            report("lifecycle.global-flags-version.L", "FAIL", reason)
            failed = True
        else:
            report("lifecycle.global-flags-version.L", "PASS", "leading-nolog-proxied-and-subcmd-version-ok")
        finally:
            await finish(gf_roles)

        # lifecycle.daemon-preflight.L: invalid daemon exits non-zero; valid daemon proxies and stops cleanly
        daemon_pid = None
        try:
            async with asyncio.timeout(EXCHANGE_TIMEOUT + 6):
                bad_code, bad_out = await upstream_command(
                    candidate, ["http", "--daemon", "-p", "invalid_listen_addr"],
                    work, capture=True, check=False, label="L",
                )
                if bad_code == 0 or b"daemon started" in bad_out.lower() or not bad_out.strip():
                    raise CheckFailed("invalid-daemon-not-rejected")

                with socket.socket() as dg:
                    dg.bind((LOOPBACK, 0))
                    d_port = dg.getsockname()[1]
                env = {"HOME": work, "TMPDIR": work, "PATH": os.defpath, "LC_ALL": "C"}
                starter = await asyncio.create_subprocess_exec(
                    str(candidate), "http", "--daemon", "-p", f"{LOOPBACK}:{d_port}",
                    cwd=work, env=env,
                    stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    start_new_session=True, close_fds=True,
                )
                try:
                    d_out, _ = await starter.communicate()
                except BaseException:
                    with contextlib.suppress(ProcessLookupError):
                        os.killpg(starter.pid, signal.SIGKILL)
                    raise
                if starter.returncode != 0:
                    raise CheckFailed("valid-daemon-exit-nonzero")
                pid_match = re.search(rb"daemon started, pid:\s*(\d+)", d_out)
                if not pid_match:
                    raise CheckFailed("valid-daemon-missing-pid")
                daemon_pid = int(pid_match.group(1))
                if not Path(f"/proc/{daemon_pid}").exists() or not os.path.samefile(f"/proc/{daemon_pid}/exe", candidate):
                    raise CheckFailed("valid-daemon-pid-mismatch")
                if Flow(True, d_port, 0, "0A") not in owned_sockets(daemon_pid, "tcp"):
                    raise CheckFailed("valid-daemon-not-listening")

                dr, dw = await asyncio.open_connection(LOOPBACK, d_port)
                try:
                    dw.write(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode("ascii"))
                    await dw.drain()
                    head = await dr.readuntil(b"\r\n\r\n")
                    if not re.match(rb"HTTP/1\.[01] 200\b", head):
                        raise CheckFailed("valid-daemon-connect-status")
                    dw.write(challenge)
                    await dw.drain()
                    dw.write_eof()
                    if await dr.readexactly(len(reply)) != reply:
                        raise CheckFailed("valid-daemon-connect-reply")
                finally:
                    dw.close()
                    await dw.wait_closed()
        except (CheckFailed, OSError, EOFError, TimeoutError, asyncio.IncompleteReadError) as exc:
            reason = str(exc) if isinstance(exc, CheckFailed) else "daemon-preflight-error"
            report("lifecycle.daemon-preflight.L", "FAIL", reason)
            failed = True
        else:
            report("lifecycle.daemon-preflight.L", "PASS", "invalid-daemon-rejected-and-valid-daemon-proxied")
        finally:
            if daemon_pid is not None:
                with contextlib.suppress(ProcessLookupError):
                    os.kill(daemon_pid, signal.SIGTERM)
                stop_deadline = loop.time() + 4.0
                while Path(f"/proc/{daemon_pid}").exists() and loop.time() < stop_deadline:
                    await asyncio.sleep(0.05)
                if Path(f"/proc/{daemon_pid}").exists():
                    with contextlib.suppress(ProcessLookupError):
                        os.kill(daemon_pid, signal.SIGKILL)
    return int(failed)


async def tunnel_p2p_suite(binaries, work, udp, *, scope="vendor"):
    names = FAMILIES["mux"]
    vendor = scope == "vendor"
    label = "U" if vendor else "L"
    udp = udp or not vendor
    has_p2p = has_port = True
    help_failed = False
    for command in names:
        try:
            _, output = await upstream_command(binaries[label], [command, "--help"], work, capture=True, label=label)
            flags = help_flags(output)
            if not flags:
                raise CheckFailed("no-readable-option-declarations")
        except (OSError, CheckFailed) as exc:
            side = "upstream" if vendor else "candidate"
            reason = str(exc) if isinstance(exc, CheckFailed) else f"{side}-help-exec-or-io"
            if reason.startswith("child-cleanup-"):
                raise
            report(f"p2p.{command}.{label}.help", "BASELINE_FAIL" if vendor else "FAIL", reason)
            has_p2p = has_port = False
            help_failed = True
            break
        has_p2p &= b"p2p" in flags
        has_port &= b"p2p-port" in flags
    if vendor and help_failed:
        report("p2p.upstream", "BLOCKED", "upstream-command-help-unavailable")
    elif vendor and not has_p2p:
        report("p2p.upstream", "LIMIT", "free-cli-p2p-not-advertised")
    elif not vendor and not help_failed and not (has_p2p and has_port):
        report("p2p.help.L", "FAIL", "candidate-required-p2p-options-unlisted")
    failed = not has_p2p or (not vendor and not has_port)
    for carrier in ("kcp", "quic"):
        cert_args = []
        if carrier == "quic":
            prefix = Path(work) / "shared-udp"
            keygen = upstream_command(binaries["L"], ["keygen", "-C", str(prefix), "-n", LOOPBACK], work, label="L")
            if await check_stage("p2p.shared-quic-cert.L", keygen, "tls-fixture-created"):
                failed = True
                continue
            cert_args = ["-C", str(prefix.with_suffix(".crt")), "-K", str(prefix.with_suffix(".key"))]
        case = one_case(binaries, names, "LLL", "tcp-p2p", carrier, cert_args, work)
        failed |= await check_stage(f"p2p.shared-{carrier}.LLL", case,
                                    "short-parent-filter-rebind-and-direct-data-after-stop", timeout=35)
    profiles = ["tcp-p2p", "tcp-port-p2p", "tcp-reuse-p2p", "tcp-targets-p2p", "tcp-fallback", "tcp-drop-fallback", "tcp-retry-p2p", "tcp-key-fallback", "tcp-loss-p2p"]
    if udp:
        profiles.append("udp-p2p")
    for profile in profiles:
        dual_targets = profile in ("tcp-reuse-p2p", "tcp-targets-p2p")
        mixed = vendor and has_p2p and profile not in ("tcp-fallback", "tcp-retry-p2p", "tcp-key-fallback", "tcp-loss-p2p")
        if vendor and not help_failed and not has_port and profile in (
            "tcp-port-p2p", "tcp-drop-fallback"
        ):
            report("p2p." + profile + ".upstream", "LIMIT", "free-cli-p2p-port-not-advertised")
            mixed, failed = False, True
        baseline = True
        matrices = CASES if mixed else ("LLL",)
        if not vendor and has_p2p and profile in ("tcp-p2p", "tcp-reuse-p2p", "udp-p2p"):
            matrices = ("LLL", "LUL", "ULU")
        if mixed and profile == "tcp-port-p2p":
            matrices = ("UUU", "LLL", "ULU")
        if mixed and profile == "tcp-targets-p2p":
            matrices = ("UUU", "LLL", "LUU")
        if vendor and has_p2p and profile in ("tcp-p2p", "tcp-reuse-p2p", "udp-p2p"):
            matrices += ("LUL",)
        for matrix in matrices:
            stage = f"p2p.{profile}.{matrix}"
            if not baseline and matrix not in ("LLL", "LUL") and not dual_targets:
                report(stage, "BLOCKED", "upstream-baseline")
                continue
            try:
                await one_case(binaries, names, matrix, profile, "plain", [], work, reuse_udp=udp)
            except (CheckFailed, OSError, EOFError, TimeoutError) as exc:
                reason = str(exc) if isinstance(exc, CheckFailed) else "p2p-transport-io"
                if isinstance(exc, PermissionError):
                    reason = "p2p-fixture-permission-denied"
                status = "BASELINE_FAIL" if matrix == "UUU" else "FAIL"
                if dual_targets and reason in (
                    "reuse-discovery-observer-unconfirmed", "reuse-discovery-peer-ownership-unconfirmed",
                    "reuse-bridge-listener-unavailable", "reuse-control-close-deadline",
                    "p2p-fixture-permission-denied", "socket-ownership-unavailable",
                ):
                    status = "BLOCKED"
                report(stage, status, reason)
                if reason in ("child-cleanup-deadline", "child-cleanup-failed"):
                    raise
                if matrix == "UUU":
                    baseline = False
                failed = True
            else:
                criterion = {
                    "tcp-retry-p2p": "failed-first-punch-and-direct-retry",
                    "tcp-loss-p2p": "direct-reply-after-directional-punch-loss",
                    "tcp-reuse-p2p": "one-discovery-tcp-and-udp" if udp else "one-discovery-two-targets-and-surviving-stream",
                    "tcp-targets-p2p": "silent-first-origin-and-independent-direct-replies",
                    "tcp-key-fallback": "incompatible-direct-keys-and-tcp-relayed",
                    "tcp-drop-fallback": "two-peer-punches-dropped-and-tcp-relayed",
                    "tcp-fallback": "tcp-relay-with-direct-path-disabled",
                }.get(profile, "reply-while-bridge-stopped")
                report(stage, "PASS", criterion)
    return int(failed)


async def optional_auth_interop(binaries, work, scope):
    # Isolated-mode Python omits the script directory. The workflow mounts this directory read-only.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    try:
        from package_cli_e2e import Failure, socks_auth_case
    finally:
        sys.path.pop(0)

    controls = {}
    labels_by_binary = {path: label for label, path in binaries.items()}

    async def plain_control(binary, cwd, base, port):
        async with callback_cli_listener(binary, base, cwd, port) as (proc, _):
            with socket.socket() as origin:
                origin.bind((LOOPBACK, 0))
                origin.listen()
                origin.setblocking(False)
                await chain_exchange({"socks": proc}, "socks", port, origin, "socks", False)

    @contextlib.asynccontextmanager
    async def launch(binary, cwd, env, args):
        label = labels_by_binary[binary]
        with socket.socket() as guard:
            guard.bind((LOOPBACK, 0))
            port = guard.getsockname()[1]
        base = ["socks", "-p", f"{LOOPBACK}:{port}"]
        if label not in controls:
            controls[label] = not await check_stage(
                f"callbacks.socks.plain.{label}", plain_control(binary, cwd, base, port),
                "socks-connect-owned-origin-and-random-round-trip", baseline=label == "U")
        flags = ("--auth-url", "--auth-nouser")
        async with callback_cli_listener(binary, base + args, cwd, port, flags) as (proc, rejected):
            if rejected is None:
                yield proc, port
                return
        if label == "U" and controls[label]:
            # Keep the package collector alive and the entry port identical.
            # Attribute the limitation only to the flag independently rejected.
            option = [rejected]
            if rejected == "--auth-url":
                option.append(args[args.index(rejected) + 1])
            async with callback_cli_listener(binary, base + option, cwd, port, (rejected,)) as (_, single):
                if single != rejected:
                    raise CheckFailed("socks-combined-rejection-not-confirmed-alone")
        raise CheckFailed("parser-rejects-" + rejected[2:] + "-port-unbound")

    login = ("interop+user", secrets.token_hex(16))
    trials = (
        ("credentials", b"\x02", login, True),
        ("both", b"\x00\x02", login, True),
        ("anonymous", b"\x00", ("", ""), True),
        ("wrong-password", b"\x00\x02", (login[0], "wrong-" + login[1]), False),
    )
    complete = set()
    unsupported = False
    for label in ("U", "L"):
        passed = True
        for index, (name, methods, identity, allowed) in enumerate(trials):
            stage = f"callbacks.socks.{name}.{label}"
            try:
                async with asyncio.timeout(25 + (EXCHANGE_TIMEOUT if index == 0 else 0)):
                    await socks_auth_case(binaries[label], work, {}, methods, identity, login, allowed, None, 0,
                                          launch=launch)
            except (CheckFailed, Failure, EOFError, OSError) as exc:
                reason = str(exc) if isinstance(exc, (CheckFailed, Failure)) else (
                    "socks-auth-cli-deadline" if isinstance(exc, TimeoutError) else "socks-auth-cli-io")
                passed = False
                if label == "U" and index == 0 and isinstance(exc, CheckFailed) and reason in (
                    "parser-rejects-auth-url-port-unbound", "parser-rejects-auth-nouser-port-unbound",
                ):
                    unsupported = controls.get("U", False)
                    report("callbacks.socks.U", "LIMIT" if unsupported else "BLOCKED",
                           reason if unsupported else "plain-socks-origin-control-missing")
                    break
                report(stage, "BASELINE_FAIL" if label == "U" else "FAIL", reason)
                if reason.startswith("child-cleanup-"):
                    raise
            else:
                report(stage, "PASS", "identity-and-origin-exchange" if allowed else "credential-refusal-and-quiet-origin")
        if passed and controls.get(label):
            complete.add(label)
    if "L" in complete:
        report("callbacks.socks.L.policy", "PASS", "both-credential-offers-anonymous-and-bad-password-checked")
    elif controls.get("L"):
        report("callbacks.socks.L.policy", "FAIL", "candidate-account-contract-incomplete")
    else:
        report("callbacks.socks.L.policy", "BLOCKED", "plain-socks-origin-control-missing")
    if complete == {"U", "L"}:
        report("callbacks.socks.parity", "PASS", "both-clis-match-all-four-method-contracts")
        return 0
    if unsupported:
        report("callbacks.socks.parity", "LIMIT", "free-cli-option-unavailable-no-runtime-pair")
        if scope == "supported":
            return 0
    else:
        report("callbacks.socks.parity", "BLOCKED", "socks-control-or-account-contract-incomplete")
    return 1


async def callback_case(candidate, work, scheme, prefix):
    roles = {}
    auth_users = []
    received = []
    fields = {}
    billed = Counter()
    expected = Counter()
    quota = 300
    periodic = scheme == "socks5s"
    control_below_quota = asyncio.Event()
    first_batch = asyncio.Event()
    resume_batch = asyncio.Event()
    shared_batch = asyncio.Event()
    manual_stop = False
    stopping = False
    revoked = False
    polled = asyncio.Event()
    secret = secrets.token_hex(8)
    cert = prefix.with_suffix(".crt")
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, prefix.with_suffix(".key"))

    async def callback(reader, writer):
        nonlocal revoked
        try:
            async with asyncio.timeout(5):
                head = (await reader.readuntil(b"\r\n\r\n")).decode("ascii").split("\r\n")
                method, raw, _ = head[0].split()
                headers = {k.lower(): v.strip() for k, v in (field.split(":", 1) for field in head[1:] if field)}
                body = await reader.readexactly(int(headers.get("content-length", 0)))
                peer = writer.get_extra_info("peername")[1]
                port = writer.get_extra_info("sockname")[1]
                if Flow(True, peer, port, "01") not in owned_sockets(roles["jumper"].pid, "tcp"):
                    raise CheckFailed("callback-did-not-traverse-jumper")
                u = urlsplit(raw)
                response, status = b"", b"204 No Content"
                over_quota = periodic and billed["first"] >= quota
                if method == "GET" and u.path == "/auth":
                    params = parse_qs(u.query)
                    if params["pass"] != [secret] or params["service"] != ["http"]:
                        raise CheckFailed("callback-auth-contract")
                    auth_users.extend(params["user"])
                    if params["user"] == ["first"] and (over_quota or revoked):
                        status = b"403 Forbidden"
                elif method == "POST" and u.path == "/control":
                    if headers.get("content-encoding") != "gzip":
                        raise CheckFailed("callback-control-encoding")
                    form = parse_qs(gzip.decompress(body).decode())
                    conns = json.loads(form["conns"][0])
                    first = fields.get("first")
                    matching = [c["id"] for c in conns if first and c["user"] == "first"
                                and c["client"] == first["client_addr"] and c["server"] == first["server_addr"]]
                    stop = matching if over_quota or manual_stop else []
                    if periodic and matching and not over_quota:
                        control_below_quota.set()
                    if stop:
                        revoked = True
                    decision = {"conns": stop}
                    if stop:
                        decision.update(user="second", ip=LOOPBACK)
                    response, status = json.dumps(decision).encode(), b"200 OK"
                elif method == "POST" and u.path == "/traffic":
                    if headers.get("content-type") != "application/json":
                        raise CheckFailed("callback-batch-encoding")
                    batch = json.loads(body)
                    if not isinstance(batch, list) or not batch or any(
                        not isinstance(row, dict) or type(row.get("bytes")) is not int or row["bytes"] <= 0
                        for row in batch
                    ):
                        raise CheckFailed("callback-batch-deltas")
                    if not periodic and not stopping:
                        raise CheckFailed("callback-shutdown-batch-before-stop")
                    increments = Counter()
                    for row in batch:
                        user = row.get("username")
                        if user not in fields or any(row.get(key) != value for key, value in fields[user].items()):
                            raise CheckFailed("callback-batch-connection-fields")
                        increments[user] += row["bytes"]
                    billed.update(increments)
                    received.append(batch)
                    if periodic and len(received) == 1:
                        first_batch.set()
                        await resume_batch.wait()
                    elif periodic and set(increments) == {"first", "second"}:
                        shared_batch.set()
                elif method == "POST" and u.path in ("/agent/register", "/agent/poll"):
                    if headers.get("x-proxy-agent-key") != secret or json.loads(body)["id"] != "test-node":
                        raise CheckFailed("http-agent-identity")
                    if u.path == "/agent/poll":
                        response, status = b"[]", b"200 OK"
                else:
                    raise CheckFailed("callback-unexpected-request")
                writer.write(b"HTTP/1.1 " + status + b"\r\nConnection: close\r\nContent-Length: "
                             + str(len(response)).encode() + b"\r\n\r\n" + response)
                await writer.drain()
                if u.path == "/agent/poll":
                    polled.set()
        except TimeoutError:
            raise CheckFailed("callback-request-deadline") from None
        except (ValueError, KeyError, TypeError, IndexError, OSError, EOFError, asyncio.LimitOverrunError):
            raise CheckFailed("invalid-callback-request") from None
        finally:
            writer.close()

    async def exercise(stack, observe):
        nonlocal manual_stop, stopping
        loop = asyncio.get_running_loop()
        api = await stack.enter_async_context(await asyncio.start_server(observe(callback), LOOPBACK, 0, ssl=tls))
        backend = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        backend.bind((LOOPBACK, 0))
        backend.listen()
        backend.setblocking(False)
        stack.push_async_callback(finish, roles)
        stack.callback(resume_batch.set)
        url = f"https://{LOOPBACK}:{api.sockets[0].getsockname()[1]}"
        target = f"{LOOPBACK}:{backend.getsockname()[1]}"
        if scheme == "ss":
            args = ["sps", "-t", "tcp", "-h", "aes-128-gcm", "-j", secret, "--disable-http", "--disable-socks"]
            proxy = f"ss://aes-128-gcm:{secret}@"
        else:
            args = ["socks", "-t", "tls", "--local-tls-single", "-C", str(cert), "-K", str(prefix.with_suffix(".key"))]
            proxy = "socks5s://"
        await spawn(roles, "jumper", candidate, [*args, "-p", LOOPBACK + ":0"], work, capture=True)
        proxy += f"{LOOPBACK}:{await listener_port(roles['jumper'])}"
        await spawn(roles, "entry", candidate, [
            "http", "-t", "tcp", "-p", LOOPBACK + ":0", "--auth-proxy", proxy, "--auth-url", url + "/auth",
            "--auth-cache", "3600",
            "--control-url", url + "/control", "--control-gzip", "--control-sleep", "1",
            "--traffic-url", url + "/traffic", "--traffic-mode", "fast", "--fast-global",
            "--traffic-interval", "1" if periodic else "3600",
        ], work, capture=True, ca_file=cert)
        entry = await listener_port(roles["entry"])

        async def connect(user):
            reader, writer = await asyncio.open_connection(LOOPBACK, entry)
            stack.callback(writer.close)
            token = base64.b64encode(f"{user}:{secret}".encode()).decode()
            writer.write(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {token}\r\n\r\n".encode())
            await writer.drain()
            head = await reader.readuntil(b"\r\n\r\n")
            return reader, writer, head.split(b"\r\n", 1)[0].split()[:2]

        tunnels = {}
        for user in ("first", "second"):
            reader, writer, status = await connect(user)
            if status != [b"HTTP/1.1", b"200"]:
                raise CheckFailed("callback-proxy-authentication")
            peer, (host, port) = await callback_observation(loop.sock_accept(backend), "callback-origin-accept-deadline")
            tunnels[user] = reader, writer, stack.enter_context(peer)
            fields[user] = {"id": "http", "username": user, "client_addr": stream_endpoint(writer, "sockname"),
                            "server_addr": stream_endpoint(writer, "peername"), "target_addr": target,
                            "out_local_addr": f"{host}:{port}", "out_remote_addr": target, "upstream": ""}

        async def exchange(user, upload_size, download_size):
            reader, writer, peer = tunnels[user]
            request, reply = secrets.token_bytes(upload_size), secrets.token_bytes(download_size)
            writer.write(request)
            await writer.drain()
            if await read_exact(peer, len(request)) != request:
                raise CheckFailed("callback-origin-request")
            await loop.sock_sendall(peer, reply)
            if await reader.readexactly(len(reply)) != reply:
                raise CheckFailed("callback-origin-reply")
            expected[user] += len(request) + len(reply)

        async def cached_connect(user, calls, criterion):
            _, writer, status = await connect(user)
            if status != [b"HTTP/1.1", b"200"] or auth_users != calls:
                raise CheckFailed(criterion)
            peer, _ = await callback_observation(loop.sock_accept(backend), "callback-cached-origin-deadline")
            peer.close()
            writer.close()
            await writer.wait_closed()

        await cached_connect("first", ["first", "second"], "callback-approval-not-cached-before-control")
        if periodic:
            await callback_observation(control_below_quota.wait(), "callback-before-quota-control-deadline")
            await exchange("first", 31, 43)
            await callback_observation(first_batch.wait(), "callback-first-live-batch-deadline")
            if not 0 < billed["first"] <= expected["first"] < quota or billed["second"] or revoked:
                raise CheckFailed("callback-usage-before-quota")
        # The first periodic POST already holds its snapshot. Both tunnels stay open for the next one.
        try:
            await exchange("first", 113, 157)
            await exchange("second", 173, 67)
        finally:
            resume_batch.set()
        if periodic:
            await callback_observation(shared_batch.wait(), "callback-shared-live-batch-deadline")
        else:
            manual_stop = True
        if await callback_observation(tunnels["first"][0].read(1), "callback-control-eof-deadline") != b"" or not revoked:
            raise CheckFailed("control-connection-not-closed")
        if periodic and not quota <= billed["first"] <= expected["first"]:
            raise CheckFailed("callback-revocation-without-billed-quota")
        _, denied, status = await connect("first")
        if status != [b"HTTP/1.1", b"407"] or auth_users != ["first", "second", "first"]:
            raise CheckFailed("control-did-not-refresh-revoked-approval")
        denied.close()
        await denied.wait_closed()
        await cached_connect("second", ["first", "second", "first"], "control-evicted-another-users-cached-approval")
        await exchange("second", 17, 29)
        stopping = True
        roles["entry"].terminate()
        if await roles["entry"].wait() != 0:
            raise CheckFailed("shutdown-batched-callback")
        try:
            extra, _ = backend.accept()
        except BlockingIOError:
            pass
        else:
            extra.close()
            raise CheckFailed("callback-unexpected-origin-connection")
        await spawn(roles, "agent", candidate, [
            "agent", "-c", url, "-k", secret, "-i", "test-node", "-u", proxy,
        ], work, ca_file=cert)
        await callback_observation(polled.wait(), "callback-agent-poll-deadline")

    await checked_cli_callbacks(exercise)
    if not periodic and (len(received) != 1 or len(received[0]) != 2):
        raise CheckFailed("shutdown-batched-callback")
    if billed != expected:
        raise CheckFailed("shutdown-batch-byte-count")
    criterion = "billed-quota-revocation-live-shared-batch-and-total" if periodic else "auth-revocation-shutdown-batch-and-total"
    report(f"callbacks.{scheme}.L", "PASS", criterion)


async def quota_parser_diagnostic(proc, flags, matched):
    tail = b""
    parser_error = re.compile(
        rb"\b(?i:unknown (?:long |short )?(?:flag|option)|unrecognized option|flag provided but not defined)"
        rb"[: \t]+['\"`]?--?(auth-file|auth-nouser|auth-url|ip-limit|max-conns)(?=[\s'\"`=]|[.,:]\s)"
    )
    while True:
        block = await proc.stdout.read(4096)
        text = tail + (block or b"\n")
        if not matched.done():
            for match in parser_error.finditer(text):
                flag = "--" + match[1].decode("ascii")
                if flag in flags:
                    matched.set_result(flag)
                    break
        if not block:
            return
        tail = text[-160:]


async def quota_connect_reply(client, request):
    loop = asyncio.get_running_loop()
    head = bytearray()
    try:
        await loop.sock_sendall(client, request)
    except (BrokenPipeError, ConnectionResetError):
        raise CheckFailed("connect-request-not-submitted") from None
    try:
        while b"\r\n\r\n" not in head:
            block = await loop.sock_recv(client, 4096)
            if not block:
                break
            head.extend(block)
            if len(head) > 16384:
                raise CheckFailed("connect-header-size")
    except ConnectionResetError:
        if head:
            raise CheckFailed("incomplete-or-invalid-http-header") from None
        return "reset"
    if not head:
        return "eof"
    status = re.fullmatch(rb"HTTP/(1\.[01]) ([1-5][0-9]{2})(?: [^\r\n]*)?", head.partition(b"\r\n")[0])
    if not status or b"\r\n\r\n" not in head:
        raise CheckFailed("incomplete-or-invalid-http-header")
    if status[2].startswith(b"2") and head.partition(b"\r\n\r\n")[2]:
        raise CheckFailed("unexpected-tunnel-data-before-origin-challenge")
    return f"http-{status[2].decode('ascii')}-v{status[1].decode('ascii')}"


@contextlib.asynccontextmanager
async def callback_cli_listener(binary, args, work, port, flags=()):
    roles = {}
    matched = asyncio.get_running_loop().create_future()
    diagnostic = None
    try:
        await spawn(roles, "entry", binary, args, work, capture=bool(flags))
        proc = roles["entry"]
        if flags:
            diagnostic = asyncio.create_task(quota_parser_diagnostic(proc, flags, matched))
            await asyncio.wait((matched, diagnostic), timeout=3, return_when=asyncio.FIRST_COMPLETED)
            if diagnostic.done():
                diagnostic.result()
        else:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(proc.wait(), 3)
        if matched.done():
            # Some free commands print the parser error and then wait for a signal.
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(proc.wait(), BRIDGE_HEAD_START)
            if proc.returncode is None:
                try:
                    listening = any(flow.state == "0A" for flow in owned_sockets(proc.pid, "tcp"))
                except (FileNotFoundError, ProcessLookupError):
                    await asyncio.wait_for(proc.wait(), BRIDGE_HEAD_START)
                else:
                    if listening:
                        raise CheckFailed("rejected-option-cli-still-listening")
            if proc.returncode is not None and proc.returncode < 0:
                raise CheckFailed("cli-signalled-after-option-diagnostic")
            with socket.socket() as witness:
                witness.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    witness.bind((LOOPBACK, port))
                    witness.listen(1)
                except OSError as exc:
                    if exc.errno == errno.EADDRINUSE:
                        raise CheckFailed("rejected-option-port-still-in-use") from None
                    raise
            yield proc, matched.result()
            return
        state = dns_cli_state(proc, port)
        if state != "owned-listener-live":
            raise CheckFailed("startup-" + state)
        yield proc, None
        if dns_cli_state(proc, port) != "owned-listener-live":
            raise CheckFailed("cli-listener-lost-during-trial")
    finally:
        try:
            await finish(roles)
        finally:
            if diagnostic is not None:
                diagnostic.cancel()
                await asyncio.gather(diagnostic, return_exceptions=True)
            matched.cancel()


def quota_unclaimed_origins(origins):
    count = 0
    for origin in origins:
        while True:
            try:
                peer, _ = origin.accept()
            except BlockingIOError:
                break
            peer.close()
            count += 1
    return count


async def callback_quota_case(binary, work, args, port, api_port, origins, secret, stage, mode, probe=None):
    loop = asyncio.get_running_loop()
    clients, calls, observations = {}, Counter(), []
    api = "--auth-url" in args
    credentials = api or "--auth-file" in args
    override = mode in ("file-user", "file-ip", "api-user", "api-ip")
    ip_group = mode in ("file-ip", "api-ip")
    proc = rejected = None

    async def authorize(reader, writer):
        try:
            async with asyncio.timeout(3):
                head = await reader.readuntil(b"\r\n\r\n")
                method, raw, _ = head.partition(b"\r\n")[0].decode("ascii").split()
                url = urlsplit(raw)
                params = parse_qs(url.query, keep_blank_values=True)
                sources, targets = params.get("client_addr", []), params.get("target", [])
                binding = clients.get(sources[0]) if len(sources) == 1 else None
                if not api or method != "GET" or url.path != "/auth" or binding is None or len(targets) != 1:
                    raise CheckFailed("unattributed-auth-callback")
                step, user, host, target = binding
                request_ips = params.get("ip", [])
                if request_ips != [host]:
                    raise CheckFailed("auth-callback-ip-does-not-match-client")
                fields = {"user": user, "pass": secret, "local_addr": f"{LOOPBACK}:{port}", "service": "http", "sps": "0"}
                if any(params.get(k) != [v] for k, v in fields.items()) or targets[0].removesuffix("/") not in (
                    target, "//" + target, "http://" + target, "https://" + target
                ):
                    raise CheckFailed("auth-callback-identity-or-target")
                remote, source_port = writer.get_extra_info("peername")[:2]
                flow = Flow(True, source_port, api_port, "01")
                if remote != LOOPBACK or flow not in owned_sockets(proc.pid, "tcp"):
                    raise CheckFailed("auth-callback-owner")
                calls[step] += 1
                if calls[step] != 1:
                    raise CheckFailed("duplicate-auth-callback")
                header = b""
                if mode == "api-user" and user == "member":
                    header = b"userconns: 3\r\n"
                elif mode == "api-ip" and request_ips[0] == LOOPBACK:
                    header = b"ipconns: 3\r\n"
                writer.write(b"HTTP/1.1 204 No Content\r\n" + header + b"Connection: close\r\n\r\n")
                await writer.drain()
        except (ValueError, EOFError, asyncio.LimitOverrunError):
            raise CheckFailed("invalid-auth-callback") from None
        finally:
            writer.close()

    async def exercise(stack, observe):
        nonlocal proc, rejected
        await stack.enter_async_context(await asyncio.start_server(observe(authorize), LOOPBACK, api_port))
        proc, rejected = await stack.enter_async_context(
            callback_cli_listener(binary, args, work, port, (probe,) if probe else ()))
        if rejected is not None:
            return

        async def exchange(client, peer=None, *, origin=None):
            challenge, reply = secrets.token_bytes(32), secrets.token_bytes(32)
            await loop.sock_sendall(client, challenge)
            if peer is None:
                peer, address = await loop.sock_accept(origin)
                stack.enter_context(peer)
                peer.setblocking(False)
                flow = Flow(True, address[1], origin.getsockname()[1], "01")
                if address[0] != LOOPBACK or flow not in owned_sockets(proc.pid, "tcp"):
                    raise CheckFailed("unexpected-target-connection-owner")
            if await read_exact(peer, len(challenge)) != challenge:
                raise CheckFailed("origin-challenge-mismatch")
            await loop.sock_sendall(peer, reply)
            if await read_exact(client, len(reply)) != reply:
                raise CheckFailed("origin-reply-mismatch")
            return peer

        async def connect(step, origin, *, user="member", host=LOOPBACK, expect="tunnel"):
            client = stack.enter_context(socket.socket())
            client.bind((host, 0))
            client.setblocking(False)
            bound_host, bound_port = client.getsockname()
            source = f"{bound_host}:{bound_port}"
            target = f"{LOOPBACK}:{origin.getsockname()[1]}"
            clients[source] = step, user, bound_host, target
            request = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n"
            if credentials and user is not None:
                token = base64.b64encode(f"{user}:{secret}".encode()).decode("ascii")
                request += f"Proxy-Authorization: Basic {token}\r\n"
            async with asyncio.timeout(EXCHANGE_TIMEOUT):
                await loop.sock_connect(client, (LOOPBACK, port))
                wire = await quota_connect_reply(client, (request + "\r\n").encode("ascii"))
                report(stage + "." + step, "INFO", f"{wire}.auth-{calls[step]}")
                if calls[step] != int(api):
                    raise CheckFailed(step + "-auth-callback-count")
                if expect != "tunnel":
                    without_status = wire in ("eof", "reset")
                    if expect == "full" and not (without_status or wire.startswith("http-429-")):
                        raise CheckFailed(step + "-capacity-refusal-unconfirmed")
                    if expect == "challenge" and not wire.startswith("http-407-"):
                        raise CheckFailed(step + "-expected-proxy-auth-challenge")
                    if quota_unclaimed_origins(origins):
                        raise CheckFailed(step + "-denied-request-reached-origin")
                    observations.append((step, "no-http" if without_status else wire, calls[step]))
                    return
                if wire not in ("http-200-v1.1", "http-200-v1.0"):
                    raise CheckFailed(step + "-connect-not-admitted")
                peer = await exchange(client, origin=origin)
                observations.append((step, wire, calls[step]))
                return client, peer

        if mode == "credentials" or probe == "--auth-file":
            await connect("no-credentials", origins[1], user=None, expect="challenge")
        first = await connect("first", origins[0])

        async def release_and_check_survivor(stream, criterion):
            await close_checked_stream(*stream, criterion, finish_both=True)
            # FIN can precede the CLI's deferred accounting. Make one real
            # reopen attempt after a fixed grace, with the first tunnel still live.
            await asyncio.sleep(0.5)
            await exchange(*first)

        if mode == "plain":
            other = await connect("second-origin", origins[1])
            await exchange(*first)
            await close_checked_stream(*other, "quota-control-second", finish_both=True)
        elif probe is None:
            second = await connect("second", origins[0])
            fallback_user = "member" if ip_group else "plain"
            fallback_host = LOOPBACK if override and not ip_group else "127.0.0.2"
            # At exactly the service cap, both held tunnels can be identity-funded.
            fallback = {"user": fallback_user, "host": fallback_host}
            await connect("global-full", origins[1], **fallback, expect="full")
            if override:
                # Change only the other identity dimension on the third tunnel.
                funded_peer = {"user": "plain"} if ip_group else {"host": "127.0.0.2"}
                third = await connect("above-global", origins[0], **funded_peer)
                await connect("identity-full", origins[1], **funded_peer, expect="full")
            await exchange(*first)
            await exchange(*second)
            if override:
                await exchange(*third)
                await release_and_check_survivor(third, "identity-release")
                reopened = await connect("identity-reopened", origins[1], **funded_peer)
                await close_checked_stream(*reopened, "identity-reopened", finish_both=True)
            await release_and_check_survivor(second, "global-release")
            recovered = await connect("global-reopened", origins[1], **fallback)
            await close_checked_stream(*recovered, "global-reopened", finish_both=True)
        await close_checked_stream(*first, "quota-first", finish_both=True)

    try:
        await checked_cli_callbacks(exercise)
    finally:
        # Include late connects after the denial and clean the shared origins even on failure.
        unclaimed = quota_unclaimed_origins(origins)
    if unclaimed:
        raise CheckFailed("origin-connections-without-matching-exchange")
    return None if rejected is not None else tuple(observations)


async def callback_quotas(binaries, work, scope):
    secret = secrets.token_hex(16)
    for name, contents in (
        ("quota-funded", f"member:{secret}:3:0:\nplain:{secret}:0:0:\n"),
        ("quota-credentials", f"member:{secret}\nplain:{secret}\n"),
        ("quota-ips", f"{LOOPBACK}:3:0:\n"),
    ):
        with os.fdopen(os.open(Path(work) / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as fixture:
            fixture.write(contents)

    with contextlib.ExitStack() as stack:
        origins = [stack.enter_context(socket.socket()) for _ in range(2)]
        for origin in origins:
            origin.bind((LOOPBACK, 0))
            origin.listen()
            origin.setblocking(False)
        with socket.socket() as entry, socket.socket() as api:
            entry.bind((LOOPBACK, 0))
            api.bind((LOOPBACK, 0))
            port, api_port = entry.getsockname()[1], api.getsockname()[1]
        base = ["http", "-t", "tcp", "-p", f"{LOOPBACK}:{port}"]
        api_url = f"http://{LOOPBACK}:{api_port}/auth"
        cap = ("--max-conns", "2")
        funded = ("--auth-file", "quota-funded")
        ordinary = ("--auth-file", "quota-credentials")
        ip_rule = ("--ip-limit", "quota-ips")
        auth_url = ("--auth-url", api_url)

        async def observe(label, mode, options=(), *, probe=None, control_ok=True):
            stage = f"callbacks.quota.{mode}.{label}"
            verdict_stage = stage + ".policy" if probe is None and mode != "plain" else stage
            args = base + [part for option in options for part in option]
            try:
                async with asyncio.timeout(45):
                    result = await callback_quota_case(binaries[label], work, args, port, api_port,
                                                       origins, secret, stage, mode, probe)
            except (CheckFailed, OSError, EOFError) as exc:
                reason = str(exc) if isinstance(exc, CheckFailed) else (
                    "exchange-deadline" if isinstance(exc, TimeoutError) else "fixture-or-socket-io")
                verdict = "BASELINE_FAIL" if label == "U" else "FAIL"
                if isinstance(exc, PermissionError):
                    verdict, reason = "BLOCKED", "quota-fixture-permission-denied"
                report(verdict_stage, verdict, reason)
                if reason.startswith("child-cleanup-"):
                    raise
                return "failed", None
            if result is None:
                report(stage, "LIMIT", "parser-rejects-" + probe[2:] + "-port-unbound")
                return "limit", None
            if probe is not None:
                report(stage, "INFO", "single-option-accepted-and-origin-exchange")
                return "ok", result
            if mode == "plain":
                report(stage, "PASS", "owned-listener-and-two-live-origin-replies")
                return "ok", result
            if not control_ok:
                report(verdict_stage, "BLOCKED", "plain-connect-control-missing")
                return "failed", None
            override = mode in ("file-user", "file-ip", "api-user", "api-ip")
            report(verdict_stage, "PASS", "identity-override-service-total-and-reopened-tunnels" if override
                   else "service-cap-auth-no-origin-and-reopened-tunnel")
            return "ok", result

        upstream_control, upstream_plain = await observe("U", "plain")
        capability = {}
        for option in (cap, ordinary, auth_url, ip_rule):
            flag = option[0]
            if upstream_control == "ok":
                capability[flag], _ = await observe("U", "option." + flag[2:], [option], probe=flag)
            else:
                capability[flag] = "failed"
                report("callbacks.quota.option." + flag[2:] + ".U", "BLOCKED", "plain-connect-control-missing")
        local_control, local_plain = await observe("L", "plain")
        failed = upstream_control != "ok" or local_control != "ok" or "failed" in capability.values()
        common = "callbacks.quota.plain.parity"
        if upstream_plain is None or local_plain is None:
            report(common, "BLOCKED", "two-plain-controls-required")
        else:
            same = upstream_plain == local_plain
            report(common, "PASS" if same else "FAIL", "paired-origin-replies-and-http-match" if same
                   else "plain-connect-wire-differs")
            failed |= not same

        for mode, options in (
            ("global", (cap,)),
            ("file-user", (cap, funded)),
            ("credentials", (cap, ordinary)),
            ("api204", (cap, auth_url)),
            ("matched-api204", (cap, ordinary, auth_url)),
            ("file-ip", (cap, ordinary, ip_rule)),
            ("api-user", (cap, auth_url)),
            ("api-ip", (cap, auth_url)),
        ):
            reference_flags = {capability[flag] for flag, _ in options}
            upstream = None
            if reference_flags == {"ok"}:
                _, upstream = await observe("U", mode, options)
            local_status, local = await observe("L", mode, options, control_ok=local_control == "ok")
            stage = f"callbacks.quota.{mode}.parity"
            if "limit" in reference_flags:
                for step, wire, _ in local or ():
                    if step in ("global-full", "identity-full") and wire.startswith("http-429-"):
                        report(f"callbacks.quota.{mode}.L.{step}.wire", "INFO",
                               "http-429-observed-native-close-static-only")
                report(stage, "LIMIT", "free-cli-option-unavailable-no-runtime-pair")
                if scope != "supported":
                    failed = True
                continue
            elif "failed" in reference_flags or local_status != "ok":
                report(stage, "BLOCKED", "reference-or-candidate-control-incomplete")
            elif upstream is None:
                report(stage, "BLOCKED", "reference-policy-not-established")
            elif upstream == local:
                report(stage, "PASS", "paired-wire-auth-and-origin-contracts-match")
                continue
            else:
                report(stage, "FAIL", "paired-wire-auth-or-origin-differs")
            # The strict interop gate requires two measured, matching contracts.
            failed = True
    return int(failed)


async def callback_suite(binaries, work, scope):
    async def observe(stage, case, timeout=None):
        try:
            async with asyncio.timeout(timeout):
                return int(await case or 0)
        except (CheckFailed, OSError, EOFError, asyncio.LimitOverrunError) as exc:
            reason = str(exc) if isinstance(exc, CheckFailed) else (
                "exchange-deadline" if isinstance(exc, TimeoutError) else "callback-exchange-io")
            report(stage, "FAIL", reason)
            if reason.startswith("child-cleanup-"):
                raise
        except Exception:
            report(stage, "FAIL", "callback-case-internal-error")
        return 1

    failed = 0
    failed |= await observe("callbacks.quota", callback_quotas(binaries, work, scope))
    failed |= await observe("callbacks.optional-auth", optional_auth_interop(binaries, work, scope))
    candidate = binaries["L"]
    prefix = Path(work) / "callback"
    keygen = upstream_command(candidate, ["keygen", "-C", str(prefix), "-n", LOOPBACK], work)
    cert_failed = await check_stage("callbacks.keygen.L", keygen, "tls-fixture-created")
    failed |= cert_failed
    for scheme in ("ss", "socks5s"):
        stage = f"callbacks.{scheme}.L"
        if cert_failed:
            report(stage, "BLOCKED", "tls-fixture-unavailable")
            continue
        failed |= await observe(stage, callback_case(candidate, work, scheme, prefix), 20)
    return failed


async def cluster_case(binary, label, work, path="local"):
    # Independent implementation of the controller side using OpenSSL's
    # original ChaCha20 layout (64-bit counter followed by a 64-bit nonce).
    roles = {}
    secret = secrets.token_hex(16)
    first = hashlib.md5(secret.encode()).digest()
    key = first + hashlib.md5(first + secret.encode()).digest()
    pad = subprocess.run(["openssl", "enc", "-chacha20", "-nosalt", "-K", key.hex(),
                          "-iv", (b"\0" * 8 + key[:8]).hex()], input=bytes(65536),
                         capture_output=True, timeout=3, check=True).stdout
    if len(pad) != 65536:
        raise CheckFailed("cluster-cipher-fixture")

    def crypt(data, offset=0):
        if len(data) + offset > len(pad):
            raise CheckFailed("cluster-message-size")
        return bytes(a ^ b for a, b in zip(data, pad[offset:]))

    node = "node +1" if label == "L" else "node-1"
    enrolled = False
    pings = sequence = 0
    expect_exit = False
    lists, statuses = asyncio.Queue(), asyncio.Queue()
    loop = asyncio.get_running_loop()
    problems = loop.create_future()
    host = LOOPBACK
    ca_file = None
    tls = None
    valid_tls = None
    handshakes = 0
    jumper_args = []

    if path == "tls":
        host = "cluster-controller.test"
        ca = Path(work) / "cluster-ca"
        ca_file = ca.with_suffix(".crt")
        await upstream_command(binary, ["keygen", "-C", str(ca)], work, label=label)
        contexts = []
        for name, identity, signed in (("wrong-name", "other-controller.test", True),
                                       ("untrusted", host, False), ("valid", host, True)):
            prefix = Path(work) / ("controller-" + name)
            args = ["--sign", "-C", str(ca), "-c", str(prefix)] if signed else ["-C", str(prefix)]
            await upstream_command(binary, ["keygen", *args, "-n", identity], work, label=label)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(prefix.with_suffix(".crt"), prefix.with_suffix(".key"))
            contexts.append(context)
        valid_tls = contexts[-1]
        tls = valid_tls

        def choose_cert(sock, name, context):
            nonlocal handshakes
            if name != host:
                if not problems.done():
                    problems.set_result("cluster-tls-controller-name")
                return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
            sock.context = contexts[min(handshakes, len(contexts) - 1)]
            handshakes += 1

        tls.sni_callback = choose_cert

    async def panel(reader, writer):
        nonlocal enrolled, pings, sequence
        try:
            async with asyncio.timeout(10):
                if path == "tls":
                    connection = writer.get_extra_info("ssl_object")
                    if connection is None or connection.context is not valid_tls:
                        raise CheckFailed("cluster-tls-accepted-invalid-certificate")
                if path == "jumper":
                    peer_port = writer.get_extra_info("peername")[1]
                    local_port = writer.get_extra_info("sockname")[1]
                    if Flow(True, peer_port, local_port, "01") not in owned_sockets(roles["jumper"].pid, "tcp"):
                        raise CheckFailed("cluster-controller-did-not-receive-jumper-connection")
                data = bytearray()
                while b"\r\n\r\n" not in data:
                    chunk = await reader.read(2048)
                    if not chunk:
                        if not data:
                            return
                        raise CheckFailed("cluster-short-header")
                    data.extend(crypt(chunk, len(data)))
                head, body = bytes(data).split(b"\r\n\r\n", 1)
                request, *fields = head.decode("ascii").split("\r\n")
                method, raw, _ = request.split()
                headers = {k.lower(): v.strip() for k, v in (field.split(":", 1) for field in fields)}
                size = int(headers.get("content-length", 0))
                if len(body) > size or size > len(pad) - len(head) - 4 or "transfer-encoding" in headers:
                    raise CheckFailed("cluster-body-size")
                body += crypt(await reader.readexactly(size - len(body)), len(data))
                u = urlsplit(raw)
                if (parse_qs(u.query) != {"id": [node]} or "x-proxy-agent-key" in headers
                        or secret.encode() in data):
                    raise CheckFailed("cluster-identity-or-key-on-wire")
                sequence += 1
                if (method, u.path) == ("GET", "/ping"):
                    pings += 1
                    enrolled = label == "U" or pings > 1
                    reply = {"status": "ok" if enrolled else "unregistered"}
                elif not enrolled:
                    raise CheckFailed("cluster-request-before-enrollment")
                elif (method, u.path) == ("GET", "/service/list"):
                    pending = loop.create_future() if label == "L" else None
                    lists.put_nowait((sequence, pending))
                    reply = await pending if pending is not None else initial
                elif (method, u.path) == ("POST", "/node/status"):
                    status = json.loads(body)
                    if not isinstance(status, dict) or not all(isinstance(v, str) for v in status.values()):
                        raise CheckFailed("cluster-status-map")
                    if label == "L" and status.get("7") == "service exited" and not expect_exit:
                        raise CheckFailed("cluster-reported-planned-stop-as-crash")
                    statuses.put_nowait((sequence, status))
                    reply = {"status": "ok"}
                else:
                    raise CheckFailed("cluster-unknown-request")
                body = json.dumps(reply).encode()
                writer.write(crypt(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: "
                                   + str(len(body)).encode() + b"\r\n\r\n" + body))
                await writer.drain()
        except (CheckFailed, OSError, ValueError, EOFError) as exc:
            if not problems.done():
                problems.set_result(str(exc) if isinstance(exc, CheckFailed) else "cluster-fixture-io")
        finally:
            writer.close()
            with contextlib.suppress(ConnectionError):
                await writer.wait_closed()

    async def next_event(queue):
        event = asyncio.create_task(queue.get())
        try:
            await asyncio.wait((event, problems), return_when=asyncio.FIRST_COMPLETED)
            if problems.done():
                raise CheckFailed(problems.result())
            return event.result()
        finally:
            event.cancel()
            await asyncio.gather(event, return_exceptions=True)

    async def heartbeat(after, state):
        while True:
            seq, body = await next_event(statuses)
            if seq <= after:
                continue
            if state == "healthy" and body == {}:
                return seq
            if state == "crash" and body == {"7": "service exited"}:
                return seq
            if state == "update-error" and set(body) == {"7"} and body["7"] and body["7"] != "service exited":
                return seq

    async def origin(reader, writer):
        try:
            marker = await reader.readexactly(32)
            writer.write(marker[::-1])
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    async def exchange(port):
        marker = secrets.token_bytes(32)
        reader, writer = await asyncio.open_connection(LOOPBACK, port)
        try:
            writer.write(b"\x05\x01\x00")
            await writer.drain()
            if await reader.readexactly(2) != b"\x05\x00":
                raise CheckFailed("cluster-managed-socks-method")
            writer.write(b"\x05\x01\x00\x01" + socket.inet_aton(LOOPBACK) + struct.pack("!H", target))
            await writer.drain()
            header = await reader.readexactly(4)
            if header[:3] != b"\x05\x00\x00" or header[3] not in (1, 4):
                raise CheckFailed("cluster-managed-socks-connect")
            await reader.readexactly(6 if header[3] == 1 else 18)
            writer.write(marker)
            await writer.drain()
            if await reader.readexactly(32) != marker[::-1]:
                raise CheckFailed("cluster-managed-origin-reply")
        finally:
            writer.close()
            await writer.wait_closed()

    async def released(port):
        try:
            _, writer = await asyncio.open_connection(LOOPBACK, port)
        except ConnectionRefusedError:
            return
        writer.close()
        await writer.wait_closed()
        raise CheckFailed("cluster-removed-listener-still-open")

    async with contextlib.AsyncExitStack() as stack:
        controller = await stack.enter_async_context(await asyncio.start_server(panel, LOOPBACK, 0, ssl=tls))
        backend = await stack.enter_async_context(await asyncio.start_server(origin, LOOPBACK, 0))
        stack.push_async_callback(finish, roles)
        if path == "jumper":
            host = "localhost."
            prefix = Path(work) / "cluster-jumper"
            await upstream_command(binary, ["keygen", "-C", str(prefix), "-n", LOOPBACK], work, label=label)
            ca_file = prefix.with_suffix(".crt")
            await spawn(roles, "jumper", binary, ["socks", "-t", "tls", "--local-tls-single", "-C", str(ca_file),
                        "-K", str(prefix.with_suffix(".key")), "-p", LOOPBACK + ":0"], work, capture=True)
            jumper_port = await listener_port(roles["jumper"])
            jumper_args = ["-u", f"socks5s://{LOOPBACK}:{jumper_port}"]
        target = backend.sockets[0].getsockname()[1]
        control = controller.sockets[0].getsockname()[1]
        with socket.socket() as a, socket.socket() as b:
            a.bind((LOOPBACK, 0))
            b.bind((LOOPBACK, 0))
            ports = a.getsockname()[1], b.getsockname()[1]

        def service(port, revision):
            return {"services": [{"service_id": "7", "args": f'./proxy socks -p "{LOOPBACK}:{port}"',
                                  "update_time": str(revision)}]}

        initial = service(ports[0], 1)
        await spawn(roles, "agent", binary, ["agent", "-c", f"{host}:{control}", "-k", secret, "-i", node,
                    *jumper_args, *(["--interval", "450ms"] if label == "L" else [])], work, ca_file=ca_file)
        seq, pending = await next_event(lists)
        if label == "U":
            await next_event(lists)
            await heartbeat(0, "healthy")
            await exchange(ports[0])
            return

        if path != "local":
            if path == "tls" and handshakes < 3:
                raise CheckFailed("cluster-controller-certificate-rotation")
            pending.set_result(initial)
            seq, pending = await next_event(lists)
            await heartbeat(seq, "healthy")
            await exchange(ports[0])
            pending.set_result({"services": []})
            seq, pending = await next_event(lists)
            await released(ports[0])
            pending.set_result({"services": []})
            return

        # Keep the first list unanswered for two heartbeats. At most one
        # status request could have been in flight before the list arrived.
        seq = await heartbeat(seq, "healthy")
        await heartbeat(seq, "healthy")
        pending.set_result(initial)
        seq, pending = await next_event(lists)
        await heartbeat(seq, "healthy")
        await exchange(ports[0])

        # Every subsequent list request is a barrier for applying the previous
        # response. Hold it while checking the actual sockets and child.
        pending.set_result({"services": None})
        seq, pending = await next_event(lists)
        await exchange(ports[0])
        expect_exit = True
        os.kill(supervisor_child(roles["agent"], binary), signal.SIGTERM)
        await heartbeat(seq, "crash")
        await released(ports[0])
        pending.set_result(initial)
        seq, pending = await next_event(lists)
        await heartbeat(seq, "healthy")
        expect_exit = False
        await exchange(ports[0])

        pending.set_result(service(target, 2))  # backend already owns this port
        seq, pending = await next_event(lists)
        await heartbeat(seq, "update-error")
        await exchange(ports[0])
        pending.set_result(service(ports[1], 3))
        seq, pending = await next_event(lists)
        await heartbeat(seq, "healthy")
        await exchange(ports[1])
        await released(ports[0])
        pending.set_result({"services": []})
        seq, pending = await next_event(lists)
        await heartbeat(seq, "healthy")
        await released(ports[1])
        pending.set_result({"services": []})


async def redirect_case(candidate, work, mode, listen_port, target_port):
    origin = "127.0.0.3"
    target = f"{origin}:{target_port}"
    request, reply = secrets.token_bytes(REQUEST_SIZE), secrets.token_bytes(REPLY_SIZE)
    server_tls = client_tls = None
    roles = {}
    authorities = []
    perf_phase = False
    perf_size = 8 * 1024 * 1024
    async with contextlib.AsyncExitStack() as stack:
        if mode == "http":
            prefix = Path(work) / "origin"
            await upstream_command(candidate, ["keygen", "-C", str(prefix), "-n", origin], work)
            server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_tls.load_cert_chain(prefix.with_suffix(".crt"), prefix.with_suffix(".key"))
            client_tls = ssl.create_default_context(cafile=str(prefix.with_suffix(".crt")))

        async def exchange(reader, writer):
            try:
                if perf_phase:
                    hasher = hashlib.sha256()
                    remaining = perf_size
                    while remaining > 0:
                        chunk = await reader.read(min(65536, remaining))
                        if not chunk:
                            return
                        hasher.update(chunk)
                        remaining -= len(chunk)
                    writer.write(hasher.digest())
                    await writer.drain()
                elif await reader.readexactly(len(request)) == request:
                    writer.write(reply)
                    await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        await stack.enter_async_context(await asyncio.start_server(exchange, origin, target_port, ssl=server_tls))

        async def parent(reader, writer):
            outbound = None
            try:
                line = await reader.readline()
                if not line:  # An upstream health check does not make a CONNECT request.
                    return
                authorities.append(line.split()[:2])
                await reader.readuntil(b"\r\n\r\n")
                if authorities[-1] != [b"CONNECT", target.encode("ascii")]:
                    writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                    await writer.drain()
                    return
                remote_port = writer.get_extra_info("peername")[1]
                parent_port = writer.get_extra_info("sockname")[1]
                if Flow(True, remote_port, parent_port, "01") not in owned_sockets(roles["entry"].pid, "tcp"):
                    return
                upstream, outbound = await asyncio.open_connection(origin, target_port)
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()

                async def copy_stream(src, dst):
                    while data := await src.read(65536):
                        dst.write(data)
                        await dst.drain()
                    dst.write_eof()

                async with asyncio.TaskGroup() as relay:
                    relay.create_task(copy_stream(reader, outbound))
                    relay.create_task(copy_stream(upstream, writer))
            finally:
                if outbound is not None:
                    outbound.close()
                writer.close()
                await writer.wait_closed()

        parent_server = await stack.enter_async_context(await asyncio.start_server(parent, LOOPBACK, 0))
        parent_port = parent_server.sockets[0].getsockname()[1]
        args = [mode, "-p", f"{LOOPBACK}:{listen_port}", "-P", f"{LOOPBACK}:{parent_port}", "-T", "tcp"]
        args += ["--redir", "-S", "http"] if mode == "sps" else ["--always"]
        try:
            await spawn(roles, "entry", candidate, args, work)
            await asyncio.sleep(BRIDGE_HEAD_START)
            async with asyncio.timeout(EXCHANGE_TIMEOUT):
                # Numeric TLS server names validate the origin IP certificate
                # without sending SNI, so the kernel must supply the destination.
                r, w = await asyncio.open_connection(origin, target_port, local_addr=("127.0.0.2", 0),
                                                     ssl=client_tls, server_hostname=origin if client_tls else None)
                try:
                    w.write(request)
                    await w.drain()
                    if await r.readexactly(len(reply)) != reply:
                        raise CheckFailed("redirect-origin-reply")
                finally:
                    w.close()
                    await w.wait_closed()
                if mode == "sps":
                    r, w = await asyncio.open_connection(LOOPBACK, listen_port)
                    try:
                        if await r.read(1):
                            raise CheckFailed("direct-listener-returned-data")
                    finally:
                        w.close()
                        await w.wait_closed()
                if authorities != [[b"CONNECT", target.encode("ascii")]]:
                    raise CheckFailed("unexpected-original-destination-or-self-connect")
            perf_phase = True
            perf_block = secrets.token_bytes(1024 * 1024)
            perf_view = memoryview(perf_block)
            async with asyncio.timeout(30):
                r, w = await asyncio.open_connection(origin, target_port, local_addr=("127.0.0.2", 0),
                                                     ssl=client_tls, server_hostname=origin if client_tls else None)
                try:
                    hasher = hashlib.sha256()
                    sent = 0
                    t0 = time.perf_counter()
                    while sent < perf_size:
                        off = sent % len(perf_block)
                        step = min(65536, len(perf_block) - off, perf_size - sent)
                        chunk = perf_view[off : off + step]
                        hasher.update(chunk)
                        w.write(chunk)
                        await w.drain()
                        sent += step
                    if await r.readexactly(32) != hasher.digest():
                        raise CheckFailed("redirect-perf-sha256-mismatch")
                    elapsed = max(time.perf_counter() - t0, 1e-6)
                finally:
                    w.close()
                    await w.wait_closed()
            if len(authorities) != 2 or authorities[-1] != [b"CONNECT", target.encode("ascii")]:
                raise CheckFailed("redirect-perf-unexpected-destination")
            mbps = (perf_size / (1024.0 * 1024.0)) / elapsed
            report(f"redir.{mode}-throughput.L", "INFO", f"l-{mbps:.2f}mbps-8mib-{elapsed:.2f}s")
        finally:
            await finish(roles)


async def redirect_suite(candidate, work):
    try:
        listen_port = int(os.environ["REDIRECT_LISTEN_PORT"])
        target_port = int(os.environ["REDIRECT_TARGET_PORT"])
    except (KeyError, ValueError):
        raise CheckFailed("missing-redirect-namespace-fixture") from None
    failed = False
    for mode in ("sps", "http"):
        stage = f"redir.{mode}.candidate"
        try:
            await redirect_case(candidate, work, mode, listen_port, target_port)
        except (CheckFailed, OSError, EOFError) as exc:
            reason = str(exc) if isinstance(exc, CheckFailed) else "redirect-stream-exchange"
            report(stage, "FAIL", reason)
            if reason in ("child-cleanup-deadline", "child-cleanup-failed"):
                raise
            failed = True
        else:
            report(stage, "PASS", "kernel-destination-and-origin-reply")
    return int(failed)


RHTTP_TIMEOUT_MS = 1000
RHTTP_ORIGIN_DELAY = 3
RHTTP_BODY_LIMIT = 4096
RHTTP_BODIES = {
    b"": "empty",
    b"<h1>Bad Request</h1>": "bad-request-html",
    b"<h1>Forbidden</h1>": "forbidden-html",
}


class RHTTPCase(NamedTuple):
    name: str
    address: str
    host: str
    uri: str
    rule: str = "forward"
    port: int | None = None


@dataclass
class RHTTPVisit:
    host: bytes
    uri: bytes
    received_at: float
    headers_at: float | None = None
    body_at: float | None = None


class RHTTPReply(NamedTuple):
    status: int = 0
    body: bytes | None = None
    content_type_present: bool | None = None
    started_at: float = 0
    headers_at: float | None = None
    error: str | None = None


def rhttp_listener_ports(proc):
    try:
        return {flow.local_port for flow in owned_sockets(proc.pid, "tcp") if flow.state == "0A"}
    except (FileNotFoundError, ProcessLookupError):
        return set()


async def rhttp_console(proc, ports, ready):
    # Treat only explicit parser/support diagnostics as evidence of unsupported
    # input. Drain the pipe for the child's lifetime without reporting its text.
    reason = "cli-exited-before-listen"
    tail = b""
    while block := await proc.stdout.read(4096):
        if ready.done():
            continue
        text = (tail + block).lower()
        tail = text[-256:]
        if re.search(rb"(?:unknown|unrecognized|unsupported|no such) (?:subcommand|command)[^\r\n]{0,32}\brhttp\b"
                     rb"|expected command but got [\"']?rhttp\b"
                     rb"|(?:unknown|unrecognized) (?:short |long )?(?:flag|option)[^\r\n]{0,32}(?:-c\b|--config\b)"
                     rb"|\brhttp\b[^\r\n]{0,64}(?:not supported in|requires the commercial)", text):
            reason = "cli-rhttp-or-config-unsupported"
        elif reason == "cli-exited-before-listen" and re.search(rb"(?:parse|decode|load) (?:toml|config).*error"
                                                                rb"|rhttp toml:", text):
            reason = "cli-config-rejected"
        try:
            if ports <= rhttp_listener_ports(proc):
                ready.set_result(None)
        except OSError:
            ready.set_result("cli-listener-ownership-unavailable")
    if not ready.done():
        ready.set_result(reason)


def rhttp_get(port, case):
    conn = http.client.HTTPConnection(case.address, case.port or port, timeout=7)
    started_at = time.monotonic()
    status = 0
    headers_at = None
    body = None
    content_type_present = None
    error = None
    try:
        conn.request("GET", case.uri, headers={"Host": case.host, "Connection": "close", "X-Rhttp-Case": case.name})
        with conn.getresponse() as reply:
            headers_at = time.monotonic()
            status = reply.status
            content_type_present = "Content-Type" in reply.headers
            data = reply.read(RHTTP_BODY_LIMIT + 1)
            if len(data) > RHTTP_BODY_LIMIT:
                error = "response-body-limit"
            elif reply.length:
                error = "incomplete-response-body"
            else:
                body = data
    except TimeoutError:
        error = "client-deadline"
    except http.client.RemoteDisconnected:
        error = "peer-closed-without-response"
    except http.client.HTTPException:
        error = "invalid-http-response"
    except OSError:
        error = "client-socket-error"
    finally:
        conn.close()
    return RHTTPReply(status, body, content_type_present, started_at, headers_at, error)


async def rhttp_process(binary, label, work, port, cases, responses):
    roles = {}
    console = None
    stage = f"rhttp.cli.{label}"
    failure = "BASELINE_FAIL" if label == "U" else "FAIL"
    ports = {case.port or port for case in cases}
    listening = ports
    try:
        try:
            await spawn(roles, "entry", binary, ["rhttp", "-c", "rhttp.toml"], work, capture=True)
        except OSError:
            raise CheckFailed("cli-spawn-failed") from None
        proc = roles["entry"]
        ready = asyncio.get_running_loop().create_future()
        console = asyncio.create_task(rhttp_console(proc, ports, ready))
        try:
            reason = await asyncio.wait_for(ready, 8)
        except TimeoutError:
            # A quiet CLI may have opened its listener after its last log line.
            if proc.returncode is not None:
                raise CheckFailed("cli-exited-before-listen") from None
            listening = ports & rhttp_listener_ports(proc)
            reason = None if listening else "cli-listener-deadline"
        if reason:
            raise CheckFailed(reason)
        if listening == ports:
            report(stage, "INFO", "owned-configured-listeners")
        else:
            report(stage, failure, "default-port-listener-unavailable" if 80 not in listening
                   else "mirror-listener-unavailable")
        for case in cases:
            if proc.returncode is not None:
                raise CheckFailed("cli-exited-during-requests")
            if (case.port or port) not in listening:
                continue
            try:
                async with asyncio.timeout(EXCHANGE_TIMEOUT):
                    responses[case.name] = await asyncio.to_thread(rhttp_get, port, case)
            except TimeoutError:
                responses[case.name] = RHTTPReply(error="client-exchange-deadline")
                raise CheckFailed("requests-interrupted-by-deadline") from None
        if proc.returncode is not None:
            raise CheckFailed("cli-exited-during-requests")
        return int(listening != ports)
    except (CheckFailed, OSError) as exc:
        reason = str(exc) if isinstance(exc, CheckFailed) else "cli-listener-ownership-unavailable"
        report(stage, "LIMIT" if label == "U" and reason == "cli-rhttp-or-config-unsupported" else failure, reason)
        return 1
    finally:
        try:
            await finish(roles)
        finally:
            if console is not None:
                console.cancel()
                await asyncio.gather(console, return_exceptions=True)


def rhttp_compare(case, responses, visits, host_names, proof):
    stage = f"rhttp.{case.name}"
    expectation = {
        "forward": "static-route-with-target-host",
        "last-binding": "static-last-host-declaration-keeps-request-uri",
        "implicit-bind": "static-distinct-bind-without-explicit-default-port",
        "alias-spelling": "measure-bind-url-spelling-with-explicit-alias-port",
        "wire-uri": "decoded-path-route-measure-wire-uri",
        "bad-request": "static-400-bad-request-html-without-origin",
        "forbid": "static-403-forbidden-html-without-origin",
        "slow-headers": "static-header-timeout-502-empty-without-content-type",
        "slow-body": "static-response-body-outlives-header-timeout",
    }
    report(f"{stage}.expect", "INFO", expectation[case.rule])
    expected = case.uri.encode("ascii")
    required_host = "last-target" if case.rule == "last-binding" else "target"
    timeout = RHTTP_TIMEOUT_MS / 1000
    observations = {}
    failed = False
    for label in ("U", "L"):
        if case.name not in responses[label]:
            report(f"{stage}.{label}", "BLOCKED", "cli-request-not-run")
            continue
        reply = responses[label][case.name]
        status, error = reply.status, reply.error
        arrivals = visits[label].get(case.name, [])
        hosts = tuple(v.host for v in arrivals)
        uris = tuple(v.uri for v in arrivals)
        observations[label] = (reply, hosts, uris)
        receipt = "none" if not arrivals else "one" if len(arrivals) == 1 else "multiple"
        if not arrivals and "unattributed" in visits[label]:
            receipt = "unconfirmed"
        visit = arrivals[0] if len(arrivals) == 1 else None
        host_kind = host_names.get(visit.host, "other") if visit else "unobserved"
        uri_kind = "unobserved"
        uri_ok = False
        if visit:
            path, sep, query = visit.uri.partition(b"?")
            want_path, want_sep, want_query = expected.partition(b"?")
            changes = []
            if path != want_path:
                changes.append("path")
            if (sep, query) != (want_sep, want_query):
                changes.append("query")
            uri_kind = "-".join(changes) + "-changed" if changes else "exact"
            uri_ok = uri_kind == "exact"
            if case.rule == "wire-uri":
                # Check the input's meaning here. Compare the actual wire
                # spelling, including escapes and query order, between CLIs below.
                uri_ok = (unquote_to_bytes(path) == unquote_to_bytes(want_path) and sep == want_sep
                          and parse_qs(query.decode("latin-1"), keep_blank_values=True)
                          == parse_qs(want_query.decode("ascii"), keep_blank_values=True))
        code = str(status) if 100 <= status <= 999 else "unobserved"
        report(f"{stage}.{label}", "INFO", f"status-{code}.origin-{receipt}.host-{host_kind}.uri-{uri_kind}")
        if reply.body is None:
            body_kind = "unobserved"
        else:
            body_kind = "origin-proof" if reply.body == proof else RHTTP_BODIES.get(reply.body, "other")
        type_kind = {None: "unobserved", False: "absent", True: "present"}[reply.content_type_present]
        report(f"{stage}.{label}.response", "INFO", f"body-{body_kind}.content-type-{type_kind}")
        denied = status == 400 and receipt == "none"
        if receipt == "unconfirmed":
            error = error or "origin-absence-unconfirmed"
        elif case.rule in ("bad-request", "forbid") or (case.rule == "alias-spelling" and denied):
            required = 403 if case.rule == "forbid" else 400
            required_body = "forbidden-html" if required == 403 else "bad-request-html"
            if arrivals or status != required:
                error = error or f"expected-{required}-without-origin"
            elif body_kind != required_body:
                error = error or f"expected-{required_body}"
            elif case.rule == "alias-spelling" and label == "U":
                report(f"{stage}.U", "LIMIT", "reference-did-not-forward-this-bind-url-spelling")
        elif not visit or host_kind != required_host or not uri_ok:
            error = error or ("origin-request-count" if not visit else
                              "origin-host-not-selected-target" if host_kind != required_host else "unexpected-origin-uri")
        elif case.rule == "slow-headers":
            # The transport starts its timer at request write completion. Allow
            # 200 ms for the origin to be scheduled and timestamp that same GET.
            if reply.headers_at is None:
                error = error or "backend-http-status-unobserved"
            elif (reply.headers_at < reply.started_at + timeout
                  or reply.headers_at - visit.received_at < timeout - 0.2
                  or reply.headers_at >= visit.received_at + RHTTP_ORIGIN_DELAY
                  or (visit.headers_at is not None and reply.headers_at >= visit.headers_at)):
                error = error or "response-outside-header-timeout-window"
            else:
                report(f"{stage}.{label}.timing", "INFO", "http-status-while-origin-withheld-headers")
                if status != 502:
                    error = error or "unexpected-backend-timeout-status"
                elif body_kind != "empty" or reply.content_type_present is not False:
                    error = error or "expected-empty-timeout-without-content-type"
        elif status != 200 or body_kind != "origin-proof":
            error = error or "expected-complete-origin-reply"
        elif case.rule == "slow-body":
            if visit.body_at is None or visit.headers_at is None or visit.body_at - visit.headers_at < timeout:
                error = "origin-body-delay-unobserved"
            else:
                report(f"{stage}.{label}.timing", "INFO", "complete-body-after-header-timeout")
        if error:
            report(f"{stage}.{label}", "BASELINE_FAIL" if label == "U" else "FAIL", error)
            failed = True
    if len(observations) != 2:
        report(stage, "BLOCKED", "paired-observation-missing")
        return 1
    official, u_hosts, u_uris = observations["U"]
    candidate, l_hosts, l_uris = observations["L"]
    differences = []
    if not official.status or not candidate.status:
        report(f"{stage}.status", "BLOCKED", "http-response-unavailable")
    elif official.status != candidate.status:
        differences.append("status-differs")
    if len(u_hosts) != len(l_hosts):
        differences.append("origin-receipt-differs")
    if len(u_hosts) == len(l_hosts) == 1:
        if u_hosts != l_hosts:
            differences.append("host-differs")
        if u_uris != l_uris:
            differences.append("request-uri-differs")
    elif u_hosts or l_hosts or case.rule not in ("forbid", "bad-request"):
        report(f"{stage}.origin", "BLOCKED", "paired-origin-host-and-uri-unavailable")
    if official.body is None or candidate.body is None:
        report(f"{stage}.body", "BLOCKED", "response-body-unavailable")
    elif official.body != candidate.body:
        differences.append("response-body-differs")
    if case.rule == "slow-headers":
        if official.content_type_present is None or candidate.content_type_present is None:
            report(f"{stage}.content-type", "BLOCKED", "response-header-unavailable")
        elif official.content_type_present != candidate.content_type_present:
            differences.append("content-type-presence-differs")
    for reason in differences:
        report(stage, "FAIL", reason)
    if differences:
        return 1
    if failed:
        report(stage, "BLOCKED", "no-valid-behavior-pair")
        return 1
    if case.rule == "slow-headers":
        report(stage, "PASS", "matching-observed-backend-timeout-response")
    elif case.rule == "alias-spelling" and not u_hosts:
        report(stage, "INFO", "matching-route-rejection")
    else:
        report(stage, "PASS", "matching-request-and-origin-reply" if u_hosts else "matching-policy-denial")
    return 0


async def rhttp_suite(binaries, work):
    visits = {"U": {}, "L": {}}
    responses = {"U": {}, "L": {}}
    report("rhttp.alias-config-without-port", "INFO", "not-exercised-fixture-uses-explicit-alias-ports")

    async def origin(reader, writer, seen):
        try:
            async with asyncio.timeout(7):
                head = (await reader.readuntil(b"\r\n\r\n")).split(b"\r\n")
                method, uri, _ = head[0].split()
                headers = [line.partition(b":") for line in head[1:] if line]
                ids = [v.strip().decode("ascii") for k, _, v in headers if k.lower() == b"x-rhttp-case"]
                hosts = [v.strip() for k, _, v in headers if k.lower() == b"host"]
                if len(ids) != 1 or ids[0] not in proofs or len(hosts) != 1 or method != b"GET":
                    seen["unattributed"] = True
                    return
                name = ids[0]
                visit = RHTTPVisit(hosts[0], uri, time.monotonic())
                seen.setdefault(name, []).append(visit)
                if name == "delayed-origin":
                    await asyncio.sleep(RHTTP_ORIGIN_DELAY)
                proof = proofs[name]
                visit.headers_at = time.monotonic()
                writer.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: "
                             + str(len(proof)).encode() + b"\r\n\r\n")
                if name == "delayed-body":
                    await writer.drain()
                    await asyncio.sleep(RHTTP_ORIGIN_DELAY)
                visit.body_at = time.monotonic()
                writer.write(proof)
                await writer.drain()
        except asyncio.IncompleteReadError as exc:
            if exc.partial:  # Ignore an empty TCP health probe.
                seen["unattributed"] = True
        except (ValueError, asyncio.LimitOverrunError):
            seen["unattributed"] = True
        except OSError:
            pass  # The proxy may close an already observed delayed request.
        finally:
            writer.close()

    label = "U"
    failed = 0
    cleanup_error = None
    async with await asyncio.start_server(lambda r, w: origin(r, w, visits[label]), LOOPBACK, 0) as backend:
        backend_port = backend.sockets[0].getsockname()[1]
        with socket.socket() as guard:
            guard.bind((LOOPBACK, 0))
            port = guard.getsockname()[1]
            second = "127.0.0.2"
            primary, secondary = f"{LOOPBACK}:{port}", f"{second}:{port}"
            exact_alias, bare_alias = f"slash.test:{port}", f"bare.test:{port}"
            # Only the configured upstream has a listener. Dialing target
            # directly must not accidentally produce the same origin proof.
            target_ip = "127.0.0.3"
            target, upstream = f"{target_ip}:{backend_port}", f"{LOOPBACK}:{backend_port}"
            plain_bind = "Rhttp-Bind.test"
            explicit_bind = f"{plain_bind}:80"
            inherited_alias = "inherited.test:80"
            first_target, last_target = f"127.0.0.4:{backend_port}", f"127.0.0.5:{backend_port}"
            host_names = {value.encode(): name for value, name in (
                (primary, "primary-bind"), (secondary, "second-bind"), (target, "target"), (upstream, "upstream"),
                (first_target, "first-target"), (last_target, "last-target"),
                (plain_bind, "implicit-bind"), (explicit_bind, "explicit-bind"), (inherited_alias, "inherited-alias"),
                (exact_alias, "slash-alias"), (bare_alias, "bare-alias"), (target_ip, "target-no-port"),
                (LOOPBACK, "loopback-no-port"), (second, "second-no-port"), ("slash.test", "slash-alias-no-port"),
                ("bare.test", "bare-alias-no-port"))}
            # Distinct bind elements avoid one normalized alias key overwriting
            # the other. On port 80 the two explicit binds deliberately repeat
            # the same authority. Their target Hosts identify which one won.
            (Path(work) / "rhttp.toml").write_text(
                f'[[host]]\nbind="http://{primary}/ http://{secondary}/"\ntarget="http://{target}/"\n'
                f'upstream="{upstream}"\ntimeout={RHTTP_TIMEOUT_MS}\n'
                f'bind-alias=["http://{primary}/ {exact_alias}", "http://{secondary} {bare_alias}"]\n'
                'bind-path=["/snail007/", "/plain", "/slash/"]\n403=["^/snail007/forbidden$"]\n'
                f'[[host]]\nbind="http://{plain_bind}/"\ntarget="http://{target}/"\nupstream="{upstream}"\n'
                f'[[host]]\nbind="http://{explicit_bind}/first/"\ntarget="http://{first_target}/"\nupstream="{upstream}"\n'
                f'bind-alias=["http://{explicit_bind}/first/ {inherited_alias}"]\n'
                f'[[host]]\nbind="http://{explicit_bind}/last/"\ntarget="http://{last_target}/"\nupstream="{upstream}"\n'
                'bind-path=["/first/", "/last/", "/other/"]\n403=["^/last/private$"]\n',
                encoding="ascii")
        cases = [
            RHTTPCase("mirror", LOOPBACK, primary, "/snail007/"),
            RHTTPCase("second-bind", second, secondary, "/snail007/"),
            RHTTPCase("alias-with-slash", LOOPBACK, exact_alias, "/snail007/"),
            RHTTPCase("alias-without-slash", second, bare_alias, "/snail007/", "alias-spelling"),
            RHTTPCase("alias-host-without-port", LOOPBACK, "slash.test", "/snail007/", "bad-request"),
            RHTTPCase("unknown-host", LOOPBACK, f"unknown.test:{port}", "/snail007/", "bad-request"),
            RHTTPCase("bind-first-url-path", LOOPBACK, explicit_bind, "/first/item?x=1", "last-binding", 80),
            RHTTPCase("bind-last-url-path", LOOPBACK, explicit_bind, "/last/item?x=1", "last-binding", 80),
            RHTTPCase("bind-unrelated-url-path", LOOPBACK, explicit_bind, "/other/item", "last-binding", 80),
            RHTTPCase("inherited-alias-target", LOOPBACK, inherited_alias, "/first/item", "last-binding", 80),
            RHTTPCase("inherited-alias-allowlist", LOOPBACK, inherited_alias, "/outside", "bad-request", 80),
            RHTTPCase("inherited-alias-forbidden", LOOPBACK, inherited_alias, "/last/private", "forbid", 80),
            RHTTPCase("bind-implicit-default-port", LOOPBACK, plain_bind, "/other/item", "implicit-bind", 80),
            RHTTPCase("bind-host-case", LOOPBACK, explicit_bind.lower(), "/last/item?x=1", "bad-request", 80),
            RHTTPCase("prefix-bare-child", LOOPBACK, primary, "/plain/child"),
            RHTTPCase("prefix-bare-stem", LOOPBACK, primary, "/plain"),
            RHTTPCase("prefix-bare-text", LOOPBACK, primary, "/plainmore"),
            RHTTPCase("prefix-slash-child", LOOPBACK, primary, "/slash/child"),
            RHTTPCase("prefix-slash-stem", LOOPBACK, primary, "/slash", "bad-request"),
            RHTTPCase("prefix-slash-text", LOOPBACK, primary, "/slashmore", "bad-request"),
            RHTTPCase("prefix-decoded", LOOPBACK, primary, "/sl%61sh%2Fchild", "wire-uri"),
            RHTTPCase("outside-prefixes", LOOPBACK, primary, "/unlisted", "bad-request"),
            RHTTPCase("escaped-query", LOOPBACK, primary, "/snail007/a%2Fb/%25?q=a%2Bb&q=x+y&slash=%2F", "wire-uri"),
            RHTTPCase("forbidden", LOOPBACK, primary, "/snail007/forbidden", "forbid"),
            RHTTPCase("delayed-body", LOOPBACK, primary, "/snail007/slow-body", "slow-body"),
            # A timeout may mark the upstream unhealthy. Keep it after every successful control.
            RHTTPCase("delayed-origin", LOOPBACK, primary, "/snail007/slow", "slow-headers"),
        ]
        proofs = {case.name: secrets.token_bytes(32) for case in cases}
        for label in ("U", "L"):
            try:
                failed |= await rhttp_process(binaries[label], label, work, port, cases, responses[label])
            except CheckFailed as exc:
                # finish() could not reap this group. Publish the observations
                # already made and never give another process the same listener.
                cleanup_error = exc
                report(f"rhttp.cli.{label}", "FAIL", str(exc))
                if label == "U":
                    report("rhttp.cli.L", "BLOCKED", "official-cli-cleanup-incomplete")
                break
    for label, seen in visits.items():
        if "unattributed" in seen:
            report(f"rhttp.origin.{label}", "FAIL", "unattributed-origin-request")
            failed = 1
    for case in cases:
        failed |= rhttp_compare(case, responses, visits, host_names, proofs[case.name])
    if cleanup_error is not None:
        raise cleanup_error

    # rhttp.lb-batch.L: verify --lb-method batch routes around a dead/refused backend
    async def rhttp_lb_batch_case():
        token = secrets.token_bytes(48)

        async def healthy_backend(reader, writer):
            try:
                await reader.readuntil(b"\r\n\r\n")
                writer.write(
                    b"HTTP/1.1 200 OK\r\nContent-Length: "
                    + str(len(token)).encode("ascii")
                    + b"\r\nConnection: close\r\n\r\n"
                    + token
                )
                await writer.drain()
            except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, OSError):
                pass
            finally:
                writer.close()

        roles = {}
        try:
            async with await asyncio.start_server(healthy_backend, LOOPBACK, 0) as good_srv:
                good_port = good_srv.sockets[0].getsockname()[1]
                with socket.socket() as dead_guard:
                    dead_guard.bind((LOOPBACK, 0))
                    dead_port = dead_guard.getsockname()[1]
                with socket.socket() as entry_guard:
                    entry_guard.bind((LOOPBACK, 0))
                    entry_port = entry_guard.getsockname()[1]
                batch_toml = Path(work) / "rhttp-batch.toml"
                batch_toml.write_text(
                    f'[[host]]\n'
                    f'bind = "http://{LOOPBACK}:{entry_port}/"\n'
                    f'target = "http://{LOOPBACK}:{good_port}/"\n'
                    f'upstream = "{LOOPBACK}:{dead_port} {LOOPBACK}:{good_port}"\n'
                    f'timeout = 3000\n',
                    encoding="ascii",
                )
                await spawn(roles, "rhttp", binaries["L"], [
                    "rhttp", "-c", str(batch_toml), "--lb-method", "batch",
                ], work)
                await wait_for_sockets(
                    roles,
                    [("rhttp", "tcp", lambda f: f.local_port == entry_port and f.state == "0A")],
                    max_wait=BRIDGE_HEAD_START + 2, settle=0.15,
                )
                for _ in range(5):
                    reader, writer = await asyncio.open_connection(LOOPBACK, entry_port)
                    try:
                        writer.write(
                            f"GET /batch HTTP/1.1\r\nHost: {LOOPBACK}:{entry_port}\r\n"
                            f"Connection: close\r\n\r\n".encode("ascii")
                        )
                        await writer.drain()
                        head = await reader.readuntil(b"\r\n\r\n")
                        if not re.match(rb"HTTP/1\.[01] 200\b", head):
                            raise CheckFailed("rhttp-batch-status")
                        if await reader.readexactly(len(token)) != token:
                            raise CheckFailed("rhttp-batch-body")
                    finally:
                        writer.close()
                        await writer.wait_closed()
        finally:
            await finish(roles)

    failed |= await check_stage(
        "rhttp.lb-batch.L", rhttp_lb_batch_case(),
        "batch-lb-routed-around-dead-backend", timeout=EXCHANGE_TIMEOUT + 6,
    )
    return failed


async def run_family(args, binaries, family, names, fixture):
    if family == "rhttp":
        return await rhttp_suite(binaries, fixture)
    if family == "jumper":
        return await jumper_suite(binaries, fixture, args.udp)
    if family == "p2p":
        return await tunnel_p2p_suite(binaries, fixture, args.udp, scope=args.scope)
    if family == "lifecycle":
        async with asyncio.timeout(150):
            return await lifecycle_suite(binaries, fixture)
    if family == "sps":
        return await sps_suite(binaries, fixture)
    if family == "callbacks":
        return await callback_suite(binaries, fixture, args.scope)
    if family == "cluster":
        failed = False
        report("cluster.controller", "INFO", "synthetic-loopback-controller")
        paths = [("L", "local"), ("L", "tls"), ("L", "jumper")]
        if args.scope == "vendor":
            paths.insert(0, ("U", "local"))
        for label, path in paths:
            stage = f"cluster.{label}" if path == "local" else f"cluster.{path}.{label}"
            try:
                async with asyncio.timeout(125 if label == "U" else 28):
                    await cluster_case(binaries[label], label, fixture, path)
            except (OSError, EOFError, CheckFailed) as exc:
                reason = str(exc) if isinstance(exc, CheckFailed) else "cluster-exchange-or-deadline"
                report(stage, "BASELINE_FAIL" if label == "U" else "FAIL", reason)
                if reason.startswith("child-cleanup-"):
                    raise
                failed = True
            else:
                criterion = {"tls": "validated-controller-identity-managed-origin-and-removal",
                             "jumper": "authenticated-jump-host-loopback-managed-origin-and-removal"}.get(path)
                report(stage, "PASS", criterion or ("service-list-and-origin" if label == "U"
                       else "heartbeat-crash-recovery-rollback-update-and-removal"))
        return int(failed)
    if family == "dns":
        return await dns_suite(binaries, fixture, scope=args.scope)
    if family == "redir":
        return await redirect_suite(binaries["L"], fixture)
    if family == "forward":
        return await forward_suite(binaries, fixture, scope=args.scope)
    if family == "transport":
        return await transport_suite(binaries, fixture, scope=args.scope)
    vendor = args.scope == "vendor"
    label = "U" if vendor else "L"
    side = "upstream" if vendor else "candidate"
    help_stage = f"{family}.help" if vendor else f"{family}.help.L"
    options = {}
    for role in names:
        _, output = await upstream_command(binaries[label], [role, "--help"], fixture, capture=True, label=label)
        options[role] = help_flags(output)
    server, bridge, client = names
    if not (b"route" in options[server] and b"local" in options[bridge] and b"k" in options[client]):
        raise CheckFailed(f"{side}-role-help-unrecognized")
    udp_flag = b"udp" in options[server]
    report(help_stage, "INFO", "server-udp-flag-listed" if udp_flag else "server-udp-flag-unlisted")
    udp_rejected = False
    if args.udp:
        probe_label = "U" if (vendor or family == "mux") else label
        code, diagnostic = await upstream_command(
            binaries[probe_label], [server, "--udp", "--help"], fixture, capture=True, check=False, label=probe_label
        )
        udp_rejected = bool(code and re.search(
            rb"(?:unknown|unrecognized|undefined|not defined)[^\r\n]{0,96}--?udp\b",
            diagnostic, re.IGNORECASE,
        ))
        if udp_rejected:
            report(help_stage, "LIMIT" if (vendor or family == "mux") else "FAIL", "server-parser-rejects-udp-flag")
        elif code == 0:
            report(help_stage, "INFO", "server-udp-help-command-accepted")
        else:
            report(help_stage, "INFO", "server-udp-help-command-inconclusive")
    plain = (b"local-type" in options[bridge] and
             all(b"parent-type" in options[role] for role in (server, client)))
    if not plain:
        report(f"{family}.plain", "LIMIT" if vendor else "FAIL", f"{side}-transport-selectors-unlisted")
        if args.plain_only:
            report(f"{family}.plain", "BLOCKED", "requested-plaintext-transport")
            return 1
    links = ["plain"] if plain else ["tls"]
    if family == "mux" and plain and not args.plain_only:
        links.extend(["tls", "kcp"])
    elif not vendor and family == "multi" and plain and not args.plain_only:
        # The candidate adds plaintext selectors. Keep the manual's default TLS path as well.
        links.append("tls")
    cert_args = []
    if "tls" in links:
        if not all({b"cert", b"key"} <= options[role] for role in names):
            raise CheckFailed(f"{side}-default-tls-options-unlisted")
        cert_label = "U" if (vendor or family == "mux") else label
        await upstream_command(binaries[cert_label], ["keygen", "-C", str(Path(fixture) / "proxy")], fixture, label=cert_label)
        cert = Path(fixture) / "proxy.crt"
        key = Path(fixture) / "proxy.key"
        if not all(p.is_file() and not p.is_symlink() and p.stat().st_size > 0 for p in (cert, key)):
            raise CheckFailed(f"{side}-keygen-fixture")
        cert_args = ["-C", str(cert), "-K", str(key)]

    failed = not vendor and (not plain or (udp_rejected and family != "mux"))
    for link in links:
        failed |= await tunnel_matrix(binaries, names, family, link, cert_args if link == "tls" else [],
                                      udp=args.udp, udp_rejected=udp_rejected, vendor=vendor)
    return int(failed)


async def tunnel_matrix(binaries, names, family, link, cert_args, *, udp, udp_rejected, vendor):
    success = True
    mixed = vendor or family == "mux"
    profiles = ["tcp"]
    if family == "mux":
        if link in ("plain", "tls"):
            profiles.append("tcp-compressed")
        if link == "plain":
            profiles.append("tcp-mapping")
    if udp:
        if family == "mux" and link != "plain":
            profiles.append("udp")
        else:
            profiles.extend(UDP_CASES)
            if family == "mux" and link == "plain":
                profiles.append("udp-compressed")
    for profile in profiles:
        candidate_only_profile = profile == "udp-compressed"
        baseline_ok = True if candidate_only_profile else not (mixed and profile == "udp-default-flag" and udp_rejected)
        if not baseline_ok:
            report(f"{family}.{link}.{profile}.UUU", "LIMIT", "upstream-server-rejects-udp-flag")
            success = False
        matrices = ("LLL",) if candidate_only_profile else (CASES if mixed else ("LLL",))
        for matrix in matrices:
            stage = f"{family}.{link}.{profile}.{matrix}"
            if not baseline_ok and matrix != "LLL":
                if matrix != "UUU":
                    report(stage, "BLOCKED", "upstream-baseline")
                continue
            report(stage, "START", "cli-route")
            try:
                with tempfile.TemporaryDirectory(prefix="goproxy-e2e-") as work:
                    await one_case(binaries, names, matrix, profile, link, cert_args, work)
            except (CheckFailed, OSError) as exc:
                reason = str(exc) if isinstance(exc, CheckFailed) else "process-or-socket-io"
                status = "BASELINE_FAIL" if matrix == "UUU" else "FAIL"
                report(stage, status, reason)
                if reason in ("child-cleanup-deadline", "child-cleanup-failed"):
                    raise
                if matrix != "UUU" or vendor:
                    success = False
                if matrix == "UUU":
                    baseline_ok = False
            else:
                report(stage, "PASS", "mapping-id-in-registration-and-business-stream" if profile == "tcp-mapping"
                       else "target-request-and-entry-reply-match")
    return 0 if success else 1


async def main(args):
    loop = asyncio.get_running_loop()
    running = asyncio.current_task()

    def cancel_once():
        if not running.cancelling():
            running.cancel()

    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, cancel_once)
    try:
        candidate_only = args.scope == "supported" and args.family in ("multi", "cluster")
        binaries = preflight(args, candidate_only=candidate_only)
        report("setup", "PASS", "distinct-candidate-isolated-loopback" if candidate_only
               else "pinned-upstream-distinct-candidate-isolated-loopback")
        result = 0
        for family, names in {"transport": (), "jumper": (), "forward": (), "dns": (), "rhttp": (), "sps": (), "lifecycle": (), "callbacks": (), "cluster": (), "redir": (), "p2p": (), **FAMILIES}.items():
            if args.family in ("all", family) or args.family == "both" and family in FAMILIES:
                try:
                    with tempfile.TemporaryDirectory(prefix="goproxy-fixture-") as fixture:
                        async with asyncio.timeout(RUN_TIMEOUT):
                            result |= await run_family(args, binaries, family, names, fixture)
                except TimeoutError:
                    report(family, "FAIL", "family-deadline")
                    result = 1
                except (CheckFailed, OSError) as exc:
                    reason = str(exc) if isinstance(exc, CheckFailed) else "fixture-resource-unavailable"
                    report(family, "FAIL", reason)
                    if reason in ("child-cleanup-deadline", "child-cleanup-failed"):
                        return 1
                    result = 1
        return result
    finally:
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.remove_signal_handler(sig)


if __name__ == "__main__":
    parser = Arguments(prog="tunnel_cli_e2e", allow_abbrev=False)
    parser.add_argument("--scope", choices=("supported", "vendor"), default="supported",
                        help="candidate functionality or strict vendor interoperability")
    parser.add_argument("--upstream", help="free v15.2 executable, required for families using the reference")
    parser.add_argument("--candidate", "--local", required=True, help="candidate executable")
    parser.add_argument("--family", choices=("mux", "multi", "both", "transport", "jumper", "forward", "dns", "rhttp", "sps", "lifecycle", "callbacks", "cluster", "redir", "p2p", "all"), default="both")
    parser.add_argument("--plain-only", action="store_true", help="require public plaintext transport selectors")
    parser.add_argument("--udp", action="store_true", help="also exercise UDP routes (always included in supported P2P)")
    args = parser.parse_args()
    report("scope", "INFO", "supported-functional" if args.scope == "supported" else "vendor-interop")
    result = 1
    try:
        result = asyncio.run(main(args))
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
    report("run", "FAIL" if result else "PASS", f"{args.scope}-matrix")
    sys.exit(result)
