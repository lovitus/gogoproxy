"""Passively observe the unchanged single-destination CLI case on its isolated loopback."""

import asyncio
from collections import Counter, defaultdict
import os
from pathlib import Path
import runpy
import secrets
import socket
import struct
import tempfile
from types import SimpleNamespace


observer = runpy.run_path("/suite/observe-direct.py")
suite = observer["suite"]
binaries = observer["binaries"]
field, payloads = observer["field"], observer["mux_payloads"]


class Trace:
    def __init__(self, reader):
        self.reader = reader
        self.ports = {}
        self.roles = {}
        self.udp = Counter()
        self.owners = {}
        self.streams = defaultdict(bytearray)
        self.next_seq = {}
        self.gap = False

    def read(self):
        for _ in range(128):
            try:
                packet, link = self.reader.recvfrom(65535)
            except BlockingIOError:
                return
            if link[2] == socket.PACKET_OUTGOING or len(packet) < 28 or packet[0] >> 4 != 4:
                continue
            if packet[12:20] != socket.inet_aton("127.0.0.1") * 2:
                continue
            p = (packet[0] & 15) * 4
            src, dst = struct.unpack_from("!HH", packet, p)
            bridge = self.ports.get("bridge")
            if packet[9] == socket.IPPROTO_UDP:
                data = packet[p + 8:]
                if dst == bridge and data == b"hello" and src not in self.owners:
                    for role in ("server", "client"):
                        proc = self.roles.get(role)
                        if proc and any(f.local_port == src for f in suite["owned_sockets"](proc.pid, "udp")):
                            self.owners[src] = role
                if dst == bridge and data == b"hello":
                    self.udp[src, "hello"] += 1
                elif bridge not in (src, dst):
                    self.udp[src, "punch" if data == b"punching" else "data"] += 1
            elif packet[9] == socket.IPPROTO_TCP and bridge in (src, dst):
                data = packet[p + ((packet[p + 12] >> 4) * 4):]
                stream = src, dst
                if not data or len(self.streams[stream]) >= 65536:
                    continue
                seq, = struct.unpack_from("!I", packet, p + 4)
                expected = self.next_seq.get(stream, seq)
                overlap = (expected - seq) & 0xffffffff
                if overlap > 0x7fffffff:
                    self.gap = True
                    continue
                if overlap < len(data):
                    self.streams[stream].extend(data[overlap:overlap + 65536 - len(self.streams[stream])])
                    self.next_seq[stream] = (seq + len(data)) & 0xffffffff

    def summary(self):
        phases = {"server": {}, "client": {}}
        for (source, dest), sent in list(self.streams.items()):
            if dest != self.ports.get("bridge") or not sent:
                continue
            received = self.streams.get((dest, source), b"")
            if sent[0] == 4:
                _, pos = field(sent, 1)
                _, pos = field(sent, pos)
                phases["server"][source] = payloads(sent, pos), payloads(received, 0)
            elif sent[0] == 5:
                _, pos = field(sent, 1)
                phases["client"][source] = payloads(received, 0), payloads(sent, pos)
        result = ["tcp-gaps=" + str(int(self.gap))]
        for role, links in phases.items():
            stages = set()
            for outbound, inbound in links.values():
                stages.add("registered")
                for sid, wire in outbound.items():
                    _, p = field(wire, 0)
                    target, p = field(wire, p)
                    if target.startswith(b"tcp:"):
                        stages.add("relay")
                    if not target.startswith(b"p2t:"):
                        continue
                    stages.add("direct-header")
                    _, p = field(wire, p)
                    for tag, data, start in (("server", wire, p), ("client", inbound[sid], 0)):
                        value, _ = field(data, start)
                        if value.removeprefix(b"smux/").startswith(b"127.0.0.1:"):
                            stages.add(tag + "-address")
                        elif len(data) > start:
                            stages.add(tag + "-other-framing")
            result.append(role + "-registration=" + (",".join(sorted(stages)) or "none"))
            result.append(role + "-udp=" + ",".join(f"{k}:{sum(self.udp[p, k] for p, owner in self.owners.items() if owner == role)}"
                                                    for k in ("hello", "punch", "data")))
        return result


async def case(reader, matrix, mode, work):
    trace = Trace(reader)
    logs, tags = [], defaultdict(set)
    loop = asyncio.get_running_loop()
    loop.add_reader(reader, trace.read)
    one_case = suite["one_case"]
    env = one_case.__globals__
    spawn = env["spawn"]
    exchange = env["tcp_exchange"]
    password = secrets.token_hex(12)

    async def launch(roles, role, binary, args, directory):
        trace.roles = roles
        if role == "bridge":
            trace.ports["bridge"] = int(args[args.index("-p") + 1].split(":")[-1])
        elif mode in ("equal", "different"):
            args = [*args, "--kcp-key", secrets.token_hex(12) if mode == "different" and role == "client" else password]
        await spawn(roles, role, binary, args, directory, capture=True)
        logs.append(asyncio.create_task(observer["endpoint_log"](roles[role], tags[role])))

    async def exchange_with_bridge(*args, **kwargs):
        return await exchange(*args, **dict(kwargs, direct=False, timeout=35))

    env["spawn"] = launch
    if mode == "fallback":
        env["tcp_exchange"] = exchange_with_bridge
    try:
        try:
            await one_case(binaries, suite["FAMILIES"]["mux"], matrix, "tcp-p2p", "plain", [], work)
            result = "reply-with-bridge-live" if mode == "fallback" else "independent-reply-while-bridge-paused"
        except suite["CheckFailed"] as exc:
            result = str(exc)
        await asyncio.gather(*logs)
        trace.read()
        print(matrix, mode, result, *trace.summary(),
              *(role + "-log=" + (",".join(sorted(tags[role])) or "none") for role in ("server", "client")), flush=True)
        return result
    finally:
        loop.remove_reader(reader)
        env["spawn"], env["tcp_exchange"] = spawn, exchange


async def main():
    if {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise RuntimeError("isolated loopback required")
    with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800)) as reader:
        reader.bind(("lo", 0x0800))
        reader.setblocking(False)
        reader.set_inheritable(False)
        os.setgroups([])
        os.setgid(65534)
        os.setuid(65534)
        for line in Path("/proc/self/status").read_text().splitlines():
            if line.startswith(("CapPrm:", "CapEff:", "CapAmb:", "CapInh:")) and int(line.split()[1], 16):
                raise RuntimeError("unexpected process capability")
        suite["preflight"](SimpleNamespace(upstream=binaries["U"], candidate=binaries["L"]))
        controls = []
        for matrix in ("UUU", "LLL", "LUU", "UUL"):
            modes = ["default", "equal"]
            modes.append("different" if matrix in ("UUU", "LLL") else "fallback")
            for mode in modes:
                with tempfile.TemporaryDirectory() as work:
                    result = await case(reader, matrix, mode, work)
                    if matrix in ("UUU", "LLL") and mode == "default":
                        controls.append(result)
        return int(controls != ["independent-reply-while-bridge-paused"] * 2)


raise SystemExit(asyncio.run(main()))
