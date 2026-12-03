"""Verify exact-rule fallback without copying the vendor's authentication bypass."""

import asyncio
from collections import Counter
import contextlib
from pathlib import Path
import runpy
import secrets
import socket
import struct
import tempfile
from types import SimpleNamespace


s = runpy.run_path("/suite/tunnel_cli_e2e.py")


async def main():
    binaries = s["preflight"](SimpleNamespace(upstream="/suite/upstream", candidate="/suite/new"))
    seen, events, replies = Counter(), {}, {}
    loop = asyncio.get_running_loop()
    failed = []

    def answer(query, source, transport):
        _, end = s["dns_wire_name"](query, 12)
        question = query[12:end + 4]
        name, typ = question[:-4], struct.unpack_from("!H", question, len(question) - 4)[0]
        seen[name, source, transport, typ] += 1
        events.setdefault(name, []).append((source, transport, loop.time()))
        data = socket.inet_aton("192.0.2." + str(source))
        records = s["dns_record"](b"\xc0\x0c", 1, data) if typ == 1 and (transport == "udp" or source == 7) else b""
        return query[:2] + struct.pack("!5H", 0x8180, 1, int(bool(records)), 0, 0) + question + records

    class Resolver(asyncio.DatagramProtocol):
        def __init__(self, source):
            self.source = source

        def connection_made(self, endpoint):
            self.endpoint = endpoint

        def datagram_received(self, query, peer):
            self.endpoint.sendto(answer(query, self.source, "udp"), peer)

    async def tcp(reader, writer, source):
        try:
            n, = struct.unpack("!H", await reader.readexactly(2))
            packet = answer(await reader.readexactly(n), source, "tcp")
            writer.write(struct.pack("!H", len(packet)) + packet)
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    async def scenario(binary, label, proto, mode, policy, parent, credential):
        roles = {}
        with tempfile.TemporaryDirectory() as work:
            qname = secrets.token_hex(8) + ".fallback.test"
            question = s["dns_question"](qname)
            rule = Path(work, "forward.rules")
            rule.write_text(("*.fallback.test" if policy == "wildcard" else qname) + " proxy\n", encoding="ascii")
            with s["dns_listen_sockets"]() as (guard, _):
                entry = guard.getsockname()
            try:
                await s["spawn"](roles, "dns", binary, ["dns", "-p", f"{entry[0]}:{entry[1]}", "-S", proto,
                    "-T", "tcp", "-P", parent, "-A", credential + ("x" if policy == "denied" else ""),
                    "--default", mode, "-q", "127.0.0.8", "--timeout", "500", "--forward", str(rule),
                    "-f", str(Path(work, "cache.dat"))], work)
                await asyncio.sleep(s["BRIDGE_HEAD_START"])
                tid = secrets.randbits(16)
                result = await s["receive_dns_observation"](entry, question, tid)
                if result in s["SHORT_DNS_OUTCOMES"]:
                    outcome = s["SHORT_DNS_OUTCOMES"][result]
                else:
                    _, rcode, count, _, _ = s["observed_dns_sections"](result, question, tid)
                    outcome = f"rcode-{rcode}-answers-{count}"
                    if rcode == 0 and count == 1:
                        _, data = s["read_dns_answer"](result, question, tid)
                        outcome = "answer-" + socket.inet_ntoa(data)
                traffic = {(src, transport, typ): n for (name, src, transport, typ), n in seen.items() if name == question[:-4]}
                order = events.get(question[:-4], [])
                first_parent = next((at for src, transport, at in order if src == 8 and transport == "tcp"), None)
                bypass_before = any(transport == "udp" and (first_parent is None or at < first_parent)
                                    for _, transport, at in order)
                healthy = s["dns_cli_state"](roles["dns"], entry[1], "udp")
                print(label, proto, mode, policy, outcome, "live=" + healthy, "early-direct=" + str(bypass_before),
                      *(f"{src}-{transport}-{typ}:{n}" for (src, transport, typ), n in sorted(traffic.items())), flush=True)
                replies[label, proto, mode, policy] = outcome, traffic
                vendor_bypass = label == "U" and policy == "denied" and mode != "proxy"
                expected = "no-datagram-in-5s"
                expected_traffic = {}
                if policy != "denied":
                    expected_traffic[8, "tcp", 1] = 1
                if policy == "empty" or vendor_bypass:
                    if mode == "direct":
                        expected = "answer-192.0.2.8"
                        expected_traffic[8, "udp", 1] = 1
                    elif mode == "system":
                        expected = "answer-192.0.2.7"
                        expected_traffic.update({(7, "udp", 1): 1, (7, "udp", 28): 1})
                    else:
                        expected = "zero-byte-datagram"
                        expected_traffic[8, "tcp", 1] = 2
                if vendor_bypass:
                    print("KNOWN-VENDOR-SECURITY-DEVIATION", proto, mode, "denied-exact-rule-fallback", flush=True)
                if (healthy != "owned-listener-live" or bypass_before != vendor_bypass
                        or outcome != expected or traffic != expected_traffic):
                    failed.append((label, proto, mode, policy))
                    print("FAIL", label, proto, mode, policy, "expected", expected, expected_traffic, flush=True)
            finally:
                await s["finish"](roles)

    async with contextlib.AsyncExitStack() as cleanup:
        for source in (7, 8):
            endpoint, _ = await loop.create_datagram_endpoint(lambda src=source: Resolver(src), local_addr=(f"127.0.0.{source}", 53))
            cleanup.callback(endpoint.close)
            await cleanup.enter_async_context(await asyncio.start_server(lambda r, w, src=source: tcp(r, w, src), f"127.0.0.{source}", 53))
        with tempfile.TemporaryDirectory() as work:
            parents = {}
            credential = "fixture:" + secrets.token_hex(16)
            try:
                for proto in ("http", "socks"):
                    with socket.socket() as guard:
                        guard.bind((s["LOOPBACK"], 0))
                        parent = f"127.0.0.1:{guard.getsockname()[1]}"
                    await s["spawn"](parents, proto, binaries["L"], [proto, "-p", parent, "-a", credential], work)
                    for policy in ("empty", "wildcard", "denied"):
                        async with asyncio.TaskGroup() as tasks:
                            for label, binary in binaries.items():
                                for mode in ("direct", "system", "proxy"):
                                    tasks.create_task(scenario(binary, label, proto, mode, policy, parent, credential))
            finally:
                await s["finish"](parents)
    print("observations", len(replies), "contract-failures", len(failed), flush=True)
    return bool(failed or len(replies) != 36)


raise SystemExit(asyncio.run(main()))
