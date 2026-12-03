"""Compare identical on-disk cache operations with explicit and implicit resolver ports."""

import asyncio
from collections import Counter
import contextlib
from pathlib import Path
import runpy
import socket
import struct
import tempfile
from types import SimpleNamespace


s = runpy.run_path("/suite/tunnel_cli_e2e.py")
restart = s["dns_cache_restart"]
env = restart.__globals__
spawn = env["spawn"]
exchange = env["dns_exchange"]


async def compare(binaries, mode, work):
    seen = Counter()
    names = {}
    requested = []
    host, port = "127.0.0.3", 53 if mode == "bare" else 0

    def answer(query, transport):
        _, offset = s["dns_wire_name"](query, 12)
        question = query[12:offset + 4]
        typ, cls = struct.unpack_from("!HH", query, offset)
        seen[question, 3, transport] += 1
        data = socket.inet_aton("192.0.2.3") if typ == 1 else b"\x00\x01\x00"
        return query[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + question + s["dns_record"](b"\xc0\x0c", typ, data, cls)

    class UDP(asyncio.DatagramProtocol):
        def connection_made(self, endpoint):
            self.endpoint = endpoint

        def datagram_received(self, query, address):
            self.endpoint.sendto(answer(query, "udp"), address)

    async def tcp(reader, writer):
        try:
            n, = struct.unpack("!H", await reader.readexactly(2))
            reply = answer(await reader.readexactly(n), "tcp")
            writer.write(struct.pack("!H", len(reply)) + reply)
            await writer.drain()
        finally:
            writer.close()

    async with contextlib.AsyncExitStack() as stack:
        listener = await stack.enter_async_context(await asyncio.start_server(tcp, host, port))
        dest = listener.sockets[0].getsockname()
        datagrams, _ = await asyncio.get_running_loop().create_datagram_endpoint(UDP, local_addr=dest)
        stack.callback(datagrams.close)
        rules = Path(work) / "test.rules"
        rules.write_text("".join(f"*.{z}.test {host}:{dest[1]}\n" for z in ("saved", "https", "vendor")))

        async def launch(roles, role, binary, args, directory, **kw):
            args = list(args)
            if mode == "bare":
                args[args.index("-q") + 1] = host
            if mode == "forward":
                args += ["--forward", str(rules)]
            names[args[args.index("-p") + 1]] = role
            await spawn(roles, role, binary, args, directory, **kw)

        async def query(entry, question, tid, **kw):
            role = names[f"{entry[0]}:{entry[1]}"]
            typ, = struct.unpack("!H", question[-4:-2])
            requested.append(role)
            rc = "reply"
            try:
                return await exchange(entry, question, tid, **kw)
            except (OSError, s["CheckFailed"]) as exc:
                rc = str(exc) if isinstance(exc, s["CheckFailed"]) else type(exc).__name__
                raise
            finally:
                print(mode, role, f"type={typ}", rc, "resolver-exchanges=" +
                      str(sum(v for (q, _, _), v in seen.items() if q == question)), flush=True)

        env["spawn"], env["dns_exchange"] = launch, query
        try:
            await restart(binaries, dest, seen, work)
            print(mode, "pass", flush=True)
            return True
        except (OSError, s["CheckFailed"]) as exc:
            print(mode, "failure", requested[-1] if requested else "startup",
                  str(exc) if isinstance(exc, s["CheckFailed"]) else type(exc).__name__, flush=True)
            return False
        finally:
            env["spawn"], env["dns_exchange"] = spawn, exchange


async def main():
    binaries = s["preflight"](SimpleNamespace(upstream="/suite/upstream", candidate="/suite/candidate"))
    results = {}
    for mode in ("hash", "forward", "bare"):
        with tempfile.TemporaryDirectory() as work:
            results[mode] = await compare(binaries, mode, work)
    return int(not any(results.values()))


raise SystemExit(asyncio.run(main()))
