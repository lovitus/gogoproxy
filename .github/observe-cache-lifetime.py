"""Measure when a real resolver sees the next query, using both fresh and repeatedly read names."""

import asyncio
from collections import Counter
import contextlib
from pathlib import Path
import runpy
import secrets
import struct
import tempfile
from types import SimpleNamespace


s = runpy.run_path("/suite/tunnel_cli_e2e.py")


async def main():
    binaries = s["preflight"](SimpleNamespace(upstream="/suite/upstream", candidate="/suite/new"))
    binaries["old"] = s["preflight"](SimpleNamespace(upstream="/suite/upstream", candidate="/suite/old"))["L"]
    loop = asyncio.get_running_loop()
    lifetimes = {}
    counts = Counter()
    mismatches = []
    host = "127.0.0.8"
    default = "127.0.0.9"
    default_queries = Counter()

    def answer(query, direct):
        _, offset = s["dns_wire_name"](query, 12)
        question = query[12:offset + 4]
        if direct:
            default_queries[question] += 1
        if direct or question not in lifetimes:
            return query[:2] + struct.pack("!5H", 0x8183, 1, 0, 0, 0) + question
        counts[question] += 1
        mark = bytes((192, 0, 2, counts[question]))
        rr = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, lifetimes[question], len(mark)) + mark
        return query[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + question + rr

    class Resolver(asyncio.DatagramProtocol):
        def __init__(self, direct):
            self.direct = direct

        def connection_made(self, endpoint):
            self.endpoint = endpoint

        def datagram_received(self, query, address):
            self.endpoint.sendto(answer(query, self.direct), address)

    async def stream(reader, writer, direct):
        try:
            n, = struct.unpack("!H", await reader.readexactly(2))
            data = answer(await reader.readexactly(n), direct)
            writer.write(struct.pack("!H", len(data)) + data)
            await writer.drain()
        finally:
            writer.close()

    async def observe(label, binary, expiry):
        roles = {}
        stages = (1.1, 2.7, 5.3, 14, 50)
        questions = {}
        last = {}
        with tempfile.TemporaryDirectory() as work:
            rule = Path(work, "forward.rules")
            rule.write_text(f"*.rule.life.test direct\n*.explicit.life.test {host}:53\n", encoding="ascii")
            with s["dns_listen_sockets"]() as (guard, _):
                entry = guard.getsockname()
            try:
                await s["spawn"](roles, "dns", binary, ["dns", "--default", "direct", "-p", f"{entry[0]}:{entry[1]}",
                                  "-q", default, "-e", str(expiry), "-f", str(Path(work, "cache.dat")),
                                  "--forward", str(rule)], work)
                await asyncio.sleep(s["BRIDGE_HEAD_START"])
                nonce = secrets.token_hex(5)
                for route in ("explicit",):
                    for ttl in (2, 12, 47):
                        for cohort in range(len(stages) + 1):
                            q = s["dns_question"](f"{nonce}-{ttl}-{cohort}.{route}.life.test")
                            questions[route, ttl, cohort] = q
                            lifetimes[q] = ttl
                            received, data = await s["dns_exchange"](entry, q, secrets.randbits(16))
                            if data != bytes((192, 0, 2, 1)) or counts[q] != 1:
                                raise RuntimeError("uncached reply or upstream ownership mismatch")
                            last[q] = loop.time()
                started = loop.time()
                for i, elapsed in enumerate(stages):
                    await asyncio.sleep(max(0, started + elapsed - loop.time()))
                    for route in ("explicit",):
                        values = []
                        for ttl in (2, 12, 47):
                            for cohort in (i, len(stages)):
                                q = questions[route, ttl, cohort]
                                before = counts[q]
                                at = loop.time()
                                try:
                                    received, data = await s["dns_exchange"](entry, q, secrets.randbits(16))
                                except TimeoutError:
                                    print("client-timeout", label, elapsed, ttl, cohort, "resolver-queries",
                                          counts[q] - before, "default-queries", default_queries.get(q, 0), flush=True)
                                    raise
                                after = counts[q]
                                if len(data) != 4 or data[:3] != bytes((192, 0, 2)) or not 1 <= data[3] <= after:
                                    raise RuntimeError("resolver reply, marker or exchange count mismatch")
                                result = "lookup" if after > before else "hit"
                                if data[3] != after:
                                    result += "-older-marker"
                                if received != ttl:
                                    result += f"-wirettl{received}"
                                expected = "lookup" if at - last[q] >= (expiry or ttl) else "hit"
                                if result != expected or after - before != int(expected == "lookup"):
                                    mismatches.append((label, expiry, route, ttl, cohort, elapsed, expected, result))
                                if label != "old" or expected == "lookup":
                                    last[q] = at
                                values.append(result)
                        print(label, "option", expiry, route, f"after={elapsed:g}s", *values, flush=True)
            finally:
                await s["finish"](roles)

    async with contextlib.AsyncExitStack() as stack:
        for address in (host, default):
            direct = address == default
            udp, _ = await loop.create_datagram_endpoint(lambda d=direct: Resolver(d), local_addr=(address, 53))
            stack.callback(udp.close)
            await stack.enter_async_context(await asyncio.start_server(lambda r, w, d=direct: stream(r, w, d), address, 53))
        with tempfile.TemporaryDirectory() as work:
            _, help_text = await s["upstream_command"](binaries["U"], ["dns", "--help"], work, capture=True)
            for line in help_text.decode(errors="replace").splitlines():
                if line.strip().startswith("-e,"):
                    print("official help", line.strip(), flush=True)
        async with asyncio.TaskGroup() as tasks:
            for label, binary in binaries.items():
                tasks.create_task(observe(label, binary, 0))
    print("cache probes complete; columns are fresh/rolling per RR TTL 2, 12, 47", flush=True)
    for mismatch in mismatches:
        print("mismatch", *mismatch, flush=True)
    print("default-resolver-queries", sum(default_queries.values()), flush=True)
    return bool(mismatches or default_queries)


raise SystemExit(asyncio.run(main()))
