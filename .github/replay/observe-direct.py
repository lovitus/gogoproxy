"""Classify the first direct TCP exchange using only disposable loopback endpoints."""

import asyncio
from collections import Counter, defaultdict
import contextlib
import os
from pathlib import Path
import re
import runpy
import secrets
import socket
import struct
import tempfile


suite = runpy.run_path("/suite/tunnel_cli_e2e.py")
host = suite["LOOPBACK"]
binaries = {label: Path("/suite") / name for label, name in (("L", "candidate"), ("U", "upstream"))}


class MappedPort(asyncio.DatagramProtocol):
    def __init__(self):
        self.peer = None
        self.other = None
        self.counts = Counter()

    def connection_made(self, transport):
        self.transport = transport
        self.address = transport.get_extra_info("sockname")

    def datagram_received(self, data, sender):
        if data == b"hello":
            self.peer = sender
            self.counts["hello"] += 1
            self.transport.sendto(f"{host}:{self.address[1]}".encode(), sender)
        elif self.peer and self.other.peer == sender:
            kind = "punch" if data == b"punching" else "data"
            self.other.counts[kind] += 1
            self.other.transport.sendto(data, self.peer)


def field(data, offset):
    if offset + 8 <= len(data):
        size, = struct.unpack_from("<Q", data, offset)
        end = offset + 8 + size
        if 0 < size <= 8192 and end <= len(data):
            return bytes(data[offset + 8:end]), end
    return b"", len(data)


def mux_payloads(data, offset):
    streams = defaultdict(bytearray)
    while offset + 8 <= len(data):
        version, command, size, sid = struct.unpack_from("<BBHI", data, offset)
        offset += 8
        if version != 1 or offset + size > len(data):
            break
        if command == 2:
            streams[sid].extend(data[offset:offset + size])
        offset += size
    return streams


def control_stages(tap, replies):
    stages = set()
    for conn, wire in tap.links.items():
        if wire[:1] != b"\x04":
            continue
        _, offset = field(wire, 1)
        mapping, offset = field(wire, offset)
        if not mapping:
            continue
        stages.add("registered")
        back = mux_payloads(replies[conn], 0)
        for sid, data in mux_payloads(wire, offset).items():
            _, pos = field(data, 0)
            route, pos = field(data, pos)
            if route.startswith(b"tcp:"):
                stages.add("relay")
            if not route.startswith(b"p2t:"):
                continue
            stages.add("direct-header")
            _, pos = field(data, pos)
            for name, packet, start in (("server", data, pos), ("client", back[sid], 0)):
                value, _ = field(packet, start)
                if re.fullmatch(rb"(smux/)?127\.0\.0\.1:[0-9]+", value):
                    stages.add(name + "-address")
                elif packet[start:]:
                    stages.add(name + "-other-framing")
    return ",".join(sorted(stages)) or "none"


async def endpoint_log(proc, tags):
    # Classify ephemeral child output in memory. Only these labels leave the process.
    patterns = {
        "kcp-accept": b"direct kcp session",
        "smux-open": b"direct smux stream",
        "first-stream": b"direct stream handshake",
        "udp-punch": b"udp punch:",
        "discovery": b"bridge address discovery:",
        "client-direct-error": b"tunnel client direct connection:",
        "server-direct-error": b"tunnel p2p tcp ",
        "deadline": b"timeout",
        "refused": b"connection refused",
        "closed": b"closed",
    }
    async for line in proc.stdout:
        line = line.lower()
        tags.update(tag for tag, token in patterns.items() if token in line)


async def case(matrix, mode, work):
    loop = asyncio.get_running_loop()
    roles, logs, tags = {}, [], defaultdict(set)
    replies = defaultdict(bytearray)
    criterion = "children-start"
    async with contextlib.AsyncExitStack() as stack:
        def tcp_socket():
            sock = stack.enter_context(socket.socket())
            sock.bind((host, 0))
            sock.setblocking(False)
            return sock

        guard, origin, entry = tcp_socket(), tcp_socket(), tcp_socket()
        origin.listen()
        bridge = guard.getsockname()
        addr = f"{host}:{bridge[1]}"
        listen = entry.getsockname()
        route = f"ptcp://{host}:{listen[1]}@{host}:{origin.getsockname()[1]}"
        tap = suite["MappingTap"](bridge)
        def observe(conn, data, _):
            prefix = replies[conn]
            prefix.extend(data[:max(0, 65536 - len(prefix))])
        tap.on_reply = observe
        front = await stack.enter_async_context(await asyncio.start_server(tap.accept, host, 0))
        tap.port = front.sockets[0].getsockname()[1]
        stack.push_async_callback(tap.close)
        ports = {}
        for role in ("server", "client"):
            sock, ports[role] = await loop.create_datagram_endpoint(MappedPort, local_addr=(host, 0))
            stack.callback(sock.close)
        ports["server"].other, ports["client"].other = ports["client"], ports["server"]
        registration = secrets.token_hex(12)
        passphrase = secrets.token_hex(12)
        keyfile = Path(work) / "operator.key"
        if mode == "file":
            keyfile.write_bytes(secrets.token_bytes(16))
        try:
            guard.close()
            await suite["spawn"](roles, "bridge", binaries[matrix[1]], ["bridge", "-t", "tcp", "-p", addr, "--p2p"], work)
            await asyncio.sleep(suite["BRIDGE_HEAD_START"])
            for role, label, parent in (("client", matrix[2], addr), ("server", matrix[0], f"{host}:{tap.port}")):
                args = [role, "-T", "tcp", "-P", parent, "--k", registration, "--p2p",
                        "--p2p-port", str(ports[role].address[1])]
                if mode in ("equal", "different"):
                    args += ["--kcp-key", secrets.token_hex(12) if mode == "different" and role == "client" else passphrase]
                if mode == "file":
                    args += ["--p2p-key-file", str(keyfile)]
                if role == "server":
                    args += ["-r", route]
                    entry.close()
                await suite["spawn"](roles, role, binaries[label], args, work, capture=True)
                logs.append(asyncio.create_task(endpoint_log(roles[role], tags[role])))
            await asyncio.sleep(suite["ROUTE_HEAD_START"])
            if any(proc.returncode is not None for proc in roles.values()):
                criterion = "role-exited"
            else:
                await suite["tcp_exchange"](origin, listen, bridge, roles, mapping_tap=tap, direct=True, timeout=17)
                criterion = "independent-reply-while-bridge-paused"
        except suite["CheckFailed"] as exc:
            criterion = str(exc)
        finally:
            await suite["finish"](roles)
            await asyncio.gather(*logs)
        summary = [matrix, mode, criterion, "control=" + control_stages(tap, replies)]
        for role in ("server", "client"):
            counts = ports[role].counts
            summary.extend([role + "-udp=" + ",".join(f"{k}:{counts[k]}" for k in ("hello", "punch", "data")),
                            role + "-log=" + (",".join(sorted(tags[role])) or "none")])
        print(" ".join(summary), flush=True)
        return criterion


async def main():
    if os.getuid() == 0 or os.listdir("/sys/class/net") != ["lo"]:
        raise RuntimeError("isolated non-root loopback required")
    caps = {}
    with tempfile.TemporaryDirectory() as work:
        for label, binary in binaries.items():
            for role in ("server", "client"):
                _, text = await suite["upstream_command"](binary, [role, "--help"], work, capture=True)
                flags = suite["help_flags"](text)
                if not {b"p2p", b"p2p-port", b"kcp-key"} <= flags:
                    raise RuntimeError("missing required advertised options")
                caps[label, role] = b"p2p-key-file" in flags
                print(label, role, "operator-file=" + str(caps[label, role]).lower(), flush=True)
    controls = []
    for matrix in ("UUU", "LLL", "LUU", "UUL"):
        modes = ["default", "equal"]
        if matrix in ("UUU", "LLL"):
            modes.append("different")
        if caps[matrix[0], "server"] and caps[matrix[2], "client"]:
            modes.append("file")
        for mode in modes:
            with tempfile.TemporaryDirectory() as work:
                observed = await case(matrix, mode, work)
                if matrix in ("UUU", "LLL") and mode in ("default", "equal"):
                    controls.append(observed)
    return int(any(x != "independent-reply-while-bridge-paused" for x in controls))


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
