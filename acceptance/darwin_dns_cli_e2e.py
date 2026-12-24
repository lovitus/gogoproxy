"""Hosted macOS DNS CLI acceptance. Usage: darwin_dns_cli_e2e.py CANDIDATE [VENDOR]."""

import asyncio
import argparse
import contextlib
import errno
import hashlib
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import struct
import subprocess
import sys
import tempfile


LOOPBACK = "127.0.0.1"
TIMEOUT_MS = 3000
OBSERVE = TIMEOUT_MS / 1000 + 3  # Includes the proxy collection window (+1 second).


def make_query(labels, kind):
    name = b"".join(bytes([len(part)]) + part for part in labels) + b"\0"
    return secrets.token_bytes(2) + struct.pack("!5H", 0x100, 1, 0, 0, 0) + name + struct.pack("!HH", kind, 1)


def fixture_question(query):
    if len(query) < 17 or query[2] & 0x80 or query[4:6] != b"\0\1":
        raise ValueError("fixture-dns-question")
    end = 12
    labels = []
    while end < len(query) and 0 < query[end] <= 63:
        size = query[end]
        labels.append(query[end + 1:end + 1 + size].lower())
        end += 1 + size
    if end + 5 > len(query) or query[end] != 0:
        raise ValueError("fixture-dns-question")
    kind, cls = struct.unpack_from("!HH", query, end + 1)
    if cls != 1:
        raise ValueError("fixture-dns-class")
    return tuple(labels), kind, query[12:end + 5]


def fixture_answer(query, question, kind, record):
    reply = query[:2] + struct.pack("!5H", 0x8180, 1, int(record is not None), 0, 0) + question
    if record is not None:
        reply += b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 1, len(record)) + record
    return reply


def loopback_policy(tcp_peer, *, bind_port, wildcard=False, udp_peer=None):
    # Seatbelt checks listen/bind against the local endpoint. Only the wildcard
    # listener needs ANY on bind; restrict network-inbound to loopback peers
    # because the pinned free v15.2 DNS binary does not accept --ip-allow.
    host = "*" if wildcard else "localhost"
    policy = f"""(version 1)
(allow default)
(deny network*)
(allow network-bind (local ip "{host}:{bind_port}"))
(allow network-inbound (local ip "{host}:{bind_port}") (remote ip "localhost:*"))
(allow network-outbound (remote tcp "localhost:{tcp_peer}"))
"""
    if udp_peer is not None:
        policy += f'(allow network-outbound (remote udp "localhost:{udp_peer}"))'
    return policy


@contextlib.asynccontextmanager
async def cli(binary, args, work, ready, *, policy=None, vendor=False):
    command = [str(binary), *args]
    if policy is not None:
        command = ["/usr/bin/sandbox-exec", "-p", policy, *command]
    proc = await asyncio.create_subprocess_exec(
        *command, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT, cwd=work,
        env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": work, "TMPDIR": work, "LC_ALL": "C"},
    )
    try:
        try:
            async with asyncio.timeout(12):
                while line := await proc.stdout.readline():
                    if ready.search(line):
                        break
                else:
                    raise ValueError("cli-exited-before-listen")
        except TimeoutError as exc:
            raise ValueError("cli-listen-timeout") from exc
        yield proc
        if proc.returncode is not None:
            raise ValueError("cli-exited-during-exchange")
    finally:
        if proc.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                proc.terminate()
            try:
                await asyncio.wait_for(proc.wait(), 5)
            except TimeoutError:
                proc.kill()
                await proc.wait()
                raise
    if proc.returncode != 0 and not (vendor and proc.returncode == -signal.SIGTERM):
        raise ValueError("cli-shutdown")


class Resolver(asyncio.DatagramProtocol):
    def __init__(self, number):
        self.records = {
            1: socket.inet_aton(f"192.0.2.{number}"),
            28: socket.inet_pton(socket.AF_INET6, f"2001:db8::{number}"),
            16: b"\x0c" + secrets.token_bytes(12),
        }
        self.queries = set()

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, query, peer):
        try:
            labels, kind, question = fixture_question(query)
        except ValueError:
            return
        self.queries.add((labels, kind))
        self.transport.sendto(fixture_answer(query, question, kind, self.records.get(kind)), peer)


@contextlib.contextmanager
def resolver_file(domain, port):
    path = Path("/etc/resolver") / domain
    content = f"nameserver 127.0.0.1\nport {port}\n".encode()
    # Use noclobber. Remove only the file created for this unique test suffix.
    subprocess.run(["sudo", "-n", "/bin/sh", "-ceu",
                    'umask 022; mkdir -p /etc/resolver; set -C; cat > "$1"', "_", str(path)],
                   input=content, check=True, timeout=6, capture_output=True)
    identity = path.stat()
    try:
        yield
    finally:
        if not os.path.samestat(identity, path.lstat()) or path.read_bytes() != content:
            raise ValueError("resolver-fixture-ownership")
        subprocess.run(["sudo", "-n", "/bin/rm", str(path)], check=True, timeout=6, capture_output=True)


async def question(port, labels, kind, expected, rcode):
    loop = asyncio.get_running_loop()
    query = make_query(labels, kind)
    with socket.socket(type=socket.SOCK_DGRAM) as client:
        client.connect((LOOPBACK, port))
        client.setblocking(False)
        await loop.sock_sendall(client, query)
        async with asyncio.timeout(5):
            reply = await loop.sock_recv(client, 65535)
    if (len(reply) < 12 or reply[:2] != query[:2] or not reply[2] & 0x80 or reply[3] & 15 != rcode
            or reply[12:len(query)] != query[12:]):
        raise ValueError("dns-response-header")
    if expected is not None and (reply[6:8] != b"\0\1" or not reply.endswith(expected)):
        raise ValueError("dns-response-record")
    if expected is None and reply[6:8] != b"\0\0":
        raise ValueError("unexpected-dns-answer")


async def wait_for_resolvers(expected):
    # configd publishes /etc/resolver changes asynchronously. Check the same
    # unscoped snapshot the proxy will read, including each fixture's UDP port.
    for delay in (0, 30, 60):
        if delay:
            await asyncio.sleep(delay)
        output = subprocess.check_output(["/usr/sbin/scutil", "--dns"], text=True, timeout=5)
        unscoped = output.split("\nDNS configuration (", 1)[0]
        active = set()
        for resolver in re.split(r"(?m)^resolver #\d+\s*$", unscoped)[1:]:
            domain = re.search(r"(?m)^\s*domain\s*:\s*(\S+)\s*$", resolver)
            port = re.search(r"(?m)^\s*port\s*:\s*(\d+)\s*$", resolver)
            servers = re.findall(r"(?m)^\s*nameserver\[\d+\]\s*:\s*(\S+)\s*$", resolver)
            if domain and port and servers == ["127.0.0.1"]:
                active.add((domain[1].lower().rstrip("."), int(port[1])))
        if expected <= active:
            return
    raise ValueError("macos-resolver-fixture-unavailable")


async def split_dns(binary):
    loop = asyncio.get_running_loop()
    suffix = f"goproxy-{secrets.token_hex(8)}.test"
    with contextlib.ExitStack() as stack, tempfile.TemporaryDirectory() as work:
        routes = {}
        expected = set()
        for number, domain in enumerate((suffix, "nested." + suffix), 1):
            transport, server = await loop.create_datagram_endpoint(lambda: Resolver(number), local_addr=("127.0.0.1", 0))
            stack.callback(transport.close)
            port = transport.get_extra_info("sockname")[1]
            stack.enter_context(resolver_file(domain, port))
            routes[domain] = server
            expected.add((domain, port))
        with socket.socket(type=socket.SOCK_DGRAM) as guard:
            guard.bind(("127.0.0.1", 0))
            port = guard.getsockname()[1]
        self_domain = "self." + suffix
        stack.enter_context(resolver_file(self_domain, port))
        expected.add((self_domain, port))
        await wait_for_resolvers(expected)
        args = ["dns", "-p", f"{LOOPBACK}:{port}", "--default", "system", "--timeout", "3000",
                "-f", str(Path(work) / "split.cache")]
        async with cli(binary, args, work, re.compile(fr"listening on 127\.0\.0\.1:{port}\b".encode())):
            cases = [(tuple(("host." + domain).encode().split(b".")), server) for domain, server in routes.items()]
            cases.append(((b"host.nested", *suffix.encode().split(b".")), routes[suffix]))
            for labels, server in cases:
                for kind, record in server.records.items():
                    await question(port, labels, kind, record, 0)
                    if (labels, kind) not in server.queries or any(
                        (labels, kind) in other.queries for other in routes.values() if other is not server
                    ):
                        raise ValueError("split-dns-upstream-selection")
            for kind in (1, 28, 16):
                await question(port, ("host." + self_domain).encode().split(b"."), kind, None, 2)


class TCPResolver:
    def __init__(self):
        self.pending = {}
        self.parent_pid = None
        self.error = None

    async def accept(self, reader, writer):
        try:
            async with asyncio.timeout(OBSERVE):
                size, = struct.unpack("!H", await reader.readexactly(2))
                query = await reader.readexactly(size)
                _, kind, question = fixture_question(query)
                record, delivered = self.pending.pop(question)
                peer = writer.get_extra_info("peername")
                local = writer.get_extra_info("sockname")
                flow = f"n{LOOPBACK}:{peer[1]}->{LOOPBACK}:{local[1]}"
                # Check the established connection while the proxy is waiting for
                # this reply. A direct connection from the DNS CLI cannot satisfy it.
                sockets = subprocess.check_output(
                    ["/usr/sbin/lsof", "-nP", "-a", "-p", str(self.parent_pid), f"-iTCP:{local[1]}", "-T", "-Fpn"],
                    text=True, stderr=subprocess.PIPE, timeout=2,
                ).splitlines()
                if peer[0] != LOOPBACK or f"p{self.parent_pid}" not in sockets or flow not in sockets:
                    raise ValueError("tcp-dns-bypassed-http-parent")
                response = fixture_answer(query, question, kind, record)
                writer.write(struct.pack("!H", len(response)) + response)
                await writer.drain()
                delivered.set()
        except (KeyError, ValueError, OSError, EOFError, subprocess.SubprocessError) as exc:
            self.error = exc if isinstance(exc, ValueError) else ValueError("tcp-dns-fixture-io")
        finally:
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()


def check_positive(reply, query, record):
    question = query[12:]
    if len(reply) < 12 or reply[:2] != query[:2] or reply[12:len(query)] != question:
        raise ValueError("normal-answer-id-or-question")
    flags, qd, an, ns, ar = struct.unpack_from("!5H", reply, 2)
    if flags & 0xfa0f != 0x8000 or (qd, an, ns, ar) != (1, 1, 0, 0):
        raise ValueError("normal-answer-flags-or-count")
    # The one fixture owner is the whole QNAME, compressed or expanded.
    tail = reply[len(query):]
    for owner in (b"\xc0\x0c", question[:-4]):
        if tail.startswith(owner):
            rr = tail[len(owner):]
            if len(rr) == 14 and rr[:4] == question[-4:] and rr[8:] == b"\x00\x04" + record:
                return
    raise ValueError("normal-answer-owner-or-data")


async def wire_case(binary, role, bind, parent_port, origin_port, origin, work):
    loop = asyncio.get_running_loop()
    suffix = secrets.token_hex(8).encode()
    wildcard = bind == "0.0.0.0"
    mode = "wildcard" if wildcard else "concrete"
    rules = Path(work) / f"{role}-{mode}.rules"
    rules.write_text(f"*.rule.{suffix.decode()}.test proxy\n", encoding="ascii")
    with socket.socket(type=socket.SOCK_DGRAM) as client:
        client.bind((LOOPBACK, 0))
        client.setblocking(False)
        # The reference starts both TCP and UDP on -p. Pick a port available in
        # both namespaces. No readiness query precedes the first measured packet.
        for _ in range(8):
            with socket.socket(type=socket.SOCK_DGRAM) as udp, socket.socket() as tcp:
                tcp.bind((bind, 0))
                port = tcp.getsockname()[1]
                try:
                    udp.bind((bind, port))
                except OSError as exc:
                    if exc.errno != errno.EADDRINUSE:
                        raise
                    continue
                break
        else:
            raise ValueError("dns-fixture-port-unavailable")
        entry = (LOOPBACK, port)
        args = ["dns", "-p", f"{bind}:{port}", "-S", "http", "-T", "tcp", "-P", f"{LOOPBACK}:{parent_port}",
                "-q", f"{LOOPBACK}#{origin_port}", "--default", "proxy", "--timeout", str(TIMEOUT_MS),
                "--forward", str(rules), "-f", str(rules.with_suffix(".cache"))]
        if role == "candidate":
            args.extend(["--ip-allow", str(Path(work) / "client.allow")])
        address = rb"(?:0\.0\.0\.0|\[::\])?" if wildcard else rb"127\.0\.0\.1"
        ready = re.compile(rb"(?:dns proxy listening on |dns server on udp )" + address + fr":{port}\b".encode(), re.I)
        policy = loopback_policy(parent_port, bind_port=port, wildcard=wildcard, udp_peer=client.getsockname()[1])
        trace = []
        mismatch = None
        async with cli(binary, args, work, ready, policy=policy, vendor=role == "vendor"):
            for stage in ("first", "default-empty", "after-empty", "rule-empty", "after-rule"):
                rule = stage == "rule-empty"
                labels = (stage.encode(), b"rule", suffix, b"test") if rule else (stage.encode(), suffix, b"test")
                query = make_query(labels, 1)
                normal = stage not in ("default-empty", "rule-empty")
                record = socket.inet_aton("192.0.2." + str(1 + secrets.randbelow(254))) if normal else None
                delivered = asyncio.Event()
                origin.pending[query[12:]] = record, delivered
                await loop.sock_sendto(client, query, entry)
                try:
                    await asyncio.wait_for(delivered.wait(), OBSERVE)
                except TimeoutError as exc:
                    raise origin.error or ValueError("tcp-dns-frame-not-delivered") from exc
                try:
                    packet, sender = await asyncio.wait_for(loop.sock_recvfrom(client, 65535), OBSERVE)
                except TimeoutError as exc:
                    if rule:
                        trace.append("rule-silence")
                        continue
                    raise ValueError(stage + "-no-datagram") from exc
                if sender != entry:
                    raise ValueError(stage + "-wrong-source")
                if rule:
                    raise ValueError("rule-empty-unexpected-datagram")
                if normal:
                    check_positive(packet, query, record)
                    trace.append(stage + "-ok")
                elif packet == b"":
                    mismatch = "default-empty-zero-length"
                    trace.append("zero-length")
                elif packet != b"\0":
                    mismatch = "default-empty-not-single-nul"
                    trace.append(f"unexpected-{len(packet)}-bytes")
                else:
                    trace.append("single-nul")
            if origin.error or origin.pending:
                raise origin.error or ValueError("tcp-dns-exchanges-incomplete")
        print(f"stage=dns.darwin.{role}.{mode}.wire source=listener events={','.join(trace)}", flush=True)
        if mismatch:
            raise ValueError(mismatch)


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


async def suite(candidate, vendor=None, scope="vendor"):
    if sys.platform != "darwin" or os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_OS") != "macOS":
        raise ValueError("hosted-macos-required")
    binaries = {"candidate": candidate}
    if vendor is not None:
        binaries["vendor"] = vendor
    digests = {role: sha256(binary) for role, binary in binaries.items()}
    if digests.get("vendor") == digests["candidate"]:
        raise ValueError("distinct-vendor-required")
    print(f"stage=dns.darwin.inputs script_sha256={sha256(Path(__file__))}", flush=True)
    for role, digest in digests.items():
        print(f"stage=dns.darwin.{role}.input sha256={digest}", flush=True)
    failures = []
    baseline_failures = []
    with tempfile.TemporaryDirectory() as work:
        (Path(work) / "client.allow").write_text(LOOPBACK + "\n", encoding="ascii")
        origin = TCPResolver()
        async with await asyncio.start_server(origin.accept, LOOPBACK, 0) as server:
            port = server.sockets[0].getsockname()[1]
            with socket.socket() as guard:
                guard.bind((LOOPBACK, 0))
                parent_port = guard.getsockname()[1]
            args = ["http", "-p", f"{LOOPBACK}:{parent_port}"]
            ready = re.compile(fr"http proxy listening on 127\.0\.0\.1:{parent_port}\b".encode())
            async with cli(candidate, args, work, ready, policy=loopback_policy(port, bind_port=parent_port)) as parent:
                origin.parent_pid = parent.pid
                for role, binary in binaries.items():
                    for bind in (LOOPBACK, "0.0.0.0"):
                        mode = "concrete" if bind == LOOPBACK else "wildcard"
                        try:
                            await wire_case(binary, role, bind, parent_port, port, origin, work)
                        except (ValueError, OSError, subprocess.SubprocessError) as exc:
                            reason = failure_reason(exc)
                            if role == "vendor" and scope == "supported":
                                baseline_failures.append(reason)
                                result = "BASELINE_FAIL"
                            else:
                                failures.append(reason)
                                result = "FAIL"
                        else:
                            result, reason = "PASS", "normal-single-nul-normal-rule-silence-normal-from-listener"
                        print(f"stage=dns.darwin.{role}.{mode} result={result} criterion={reason}", flush=True)
                        # Continue after a wire mismatch; a broken shared fixture invalidates later comparisons.
                        if origin.error or origin.pending:
                            raise origin.error or ValueError("tcp-dns-exchanges-incomplete")
    await split_dns(candidate)
    print("stage=dns.darwin.candidate.split result=PASS criterion=split-domains-system-records-and-self-reference")
    if failures:
        raise ValueError(failures[0])
    if baseline_failures and scope == "supported":
        print("stage=dns.darwin result=BLOCKED criterion=supported-matrix-vendor-baseline-failed-candidate-passed")
        return
    print("stage=dns.darwin result=PASS criterion=all-requested-cases")


def failure_reason(exc):
    return str(exc) if isinstance(exc, ValueError) and re.fullmatch("[a-z-]+", str(exc)) else "native-fixture-or-io"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(prog="darwin_dns_cli_e2e", allow_abbrev=False)
    parser.add_argument("candidate")
    parser.add_argument("vendor", nargs="?")
    parser.add_argument("--scope", choices=("supported", "vendor"), default="vendor")
    try:
        args = parser.parse_args()
        binaries = [Path(args.candidate).resolve(strict=True)]
        if args.vendor is not None:
            binaries.append(Path(args.vendor).resolve(strict=True))
        asyncio.run(suite(*binaries, scope=args.scope))
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        print(f"stage=dns.darwin result=FAIL criterion={failure_reason(exc)}")
        sys.exit(1)
