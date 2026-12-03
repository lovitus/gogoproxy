import asyncio
from collections import Counter
from pathlib import Path
import runpy
import struct
import tempfile
from types import SimpleNamespace


suite = runpy.run_path("/suite/tunnel_cli_e2e.py")


async def main():
    paths = suite["preflight"](SimpleNamespace(upstream="/suite/upstream", candidate="/suite/new"))
    previous = suite["preflight"](SimpleNamespace(upstream="/suite/upstream", candidate="/suite/old"))["L"]
    seen = Counter()

    class Resolver(asyncio.DatagramProtocol):
        def connection_made(self, endpoint):
            self.endpoint = endpoint

        def datagram_received(self, query, peer):
            _, offset = suite["dns_wire_name"](query, 12)
            q = query[12:offset + 4]
            seen[q, 3, "udp"] += 1
            data = bytes((192, 0, 2, seen[q, 3, "udp"]))
            record = suite["dns_record"](b"\xc0\x0c", 1, data)
            wire = query[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + q + record
            self.endpoint.sendto(wire, peer)

    async def compare(label, binary):
        with tempfile.TemporaryDirectory() as work:
            roles = {}
            with suite["dns_listen_sockets"]() as (guard, _):
                entry = guard.getsockname()
            try:
                await suite["spawn"](roles, "entry", binary, ["dns", "--default", "direct", "-q", "127.0.0.8",
                                     "-e", "4", "-p", f"{entry[0]}:{entry[1]}", "-f", str(Path(work, "cache.dat"))], work)
                await asyncio.sleep(suite["BRIDGE_HEAD_START"])
                await suite["dns_cache_idle"](entry, seen)
                reason = "hit-renewal-idle-expiry-and-new-upstream-answer"
            except suite["CheckFailed"] as exc:
                reason = str(exc)
            finally:
                await suite["finish"](roles)
            print(label, reason, flush=True)
            return reason

    endpoint, _ = await asyncio.get_running_loop().create_datagram_endpoint(Resolver, local_addr=("127.0.0.8", 53))
    try:
        results = [await compare(label, binary) for label, binary in (("U", paths["U"]), ("old", previous), ("L", paths["L"]))]
    finally:
        endpoint.close()
    success = "hit-renewal-idle-expiry-and-new-upstream-answer"
    return results != [success, "active-cache-entry-requeried-before-idle-expiry", success]


raise SystemExit(asyncio.run(main()))
