"""Observe SPS HTTP/1 CONNECT ordering on an isolated installed Linux pair."""

import asyncio
from collections import Counter
import contextlib
import json
from pathlib import Path
import runpy
import socket
import struct
import sys
import tempfile
from types import SimpleNamespace


s = runpy.run_path("/suite/tunnel_cli_e2e.py")
Fail = s["CheckFailed"]
SERVERS = {"configured": "127.0.0.8", "system": "127.0.0.7"}
SERVICE = sys.argv[2] if len(sys.argv) == 3 else "sps"
SUCCESS = "socks-0" if SERVICE == "socks" else "http-200"


class DNS:
    def __init__(self, fixture, held, mixed):
        self.loop = asyncio.get_running_loop()
        self.names = {s["dns_name"](fixture.name): "alias", fixture.canonical: "canonical"}
        self.cname = s["dns_record"](b"\xc0\x0c", 5, fixture.canonical)
        address = fixture.listeners["configured"].getsockname()[0]
        self.address = s["dns_record"](b"\xc0\x0c", 1, socket.inet_aton(address))
        self.held = held
        self.mixed = mixed
        self.pending = []
        self.timer = None
        self.released_by = None
        self.events = {}
        self.queries = Counter()
        self.replies = Counter()
        self.fault = None

    def release(self, reason):
        if not self.held or self.released_by is not None:
            return
        self.released_by = reason
        self.events["release"] = self.loop.time()
        if self.timer is not None:
            self.timer.cancel()
        for packet in self.pending:
            self.send(*packet)
        self.pending.clear()

    def send(self, sock, peer, wire, key, system_alias):
        if sock.sendto(wire, peer) != len(wire):
            raise Fail("short-udp-send")
        self.replies[key] += 1
        if system_alias:
            now = self.loop.time()
            self.events.setdefault("first_nxdomain_sent", now)
            self.events["last_nxdomain_sent"] = now

    def receive(self, sock, source):
        while True:
            try:
                query, peer = sock.recvfrom(65535)
            except BlockingIOError:
                return
            try:
                tid, flags, questions = struct.unpack_from("!3H", query)
                if flags & 0xf800 or questions != 1:
                    raise Fail("invalid-dns-query")
                name, end = s["dns_wire_name"](query, 12)
                typ, cls = struct.unpack_from("!HH", query, end)
                role = self.names.get(name.lower(), "other")
                key = f"{source}.{role}.{ {1: 'A', 28: 'AAAA'}.get(typ, typ)}.class{cls}"
                self.queries[key] += 1
                record, rcode = b"", 3
                if source == "configured" and cls == 1:
                    if role == "alias":
                        record, rcode = (b"", 2) if self.mixed and typ == 28 else (self.cname, 0)
                    elif role == "canonical":
                        record, rcode = self.address if typ == 1 else b"", 0
                wire = struct.pack("!6H", tid, 0x8180 | rcode, 1, bool(record), 0, 0)
                wire += name + struct.pack("!HH", typ, cls) + record
                system_alias = source == "system" and role == "alias" and cls == 1 and typ in (1, 28)
                packet = sock, peer, wire, key, system_alias
                if system_alias:
                    first = self.events.setdefault("first_system_query", self.loop.time())
                    if self.held and self.released_by is None:
                        self.pending.append(packet)
                        if self.timer is None:
                            self.timer = self.loop.call_at(first + 1, self.release, "one-second-window")
                        continue
                self.send(*packet)
            except (OSError, struct.error, Fail):
                self.fault = "dns-packet-or-io-error"

    def listen(self, stack):
        for source, host in SERVERS.items():
            sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            sock.bind((host, 53))
            sock.setblocking(False)
            self.loop.add_reader(sock, self.receive, sock, source)
            # Reap the CLI first, then count any datagrams still in the kernel.
            stack.callback(self.receive, sock, source)
            stack.callback(self.loop.remove_reader, sock)


async def client(entry, fixture, origin, dns, held, progress, times):
    loop = asyncio.get_running_loop()
    reader, writer = await asyncio.open_connection(*entry)
    try:
        await s["chain_connect"](reader, writer, SERVICE, fixture.name, origin.port, progress)
        if progress.status != SUCCESS:
            raise Fail("expected-connect-200")
        times["status_200"] = loop.time()
        dns.release("complete-200")
        if held:
            progress.phase = "payload-write"
            writer.write(fixture.request)
            await writer.drain()
            times["payload_drained"] = loop.time()
        progress.phase = "payload-reply" if held else "no-payload-read"
        return "peer-data" if await reader.read(1) else "peer-eof"
    finally:
        # Never generate a client FIN to obtain the no-payload observation.
        writer.close()


async def observe(label, binary, mode, fixture):
    held = mode != "no-payload"
    dns = DNS(fixture, held, mode == "held-mixed-failure")
    progress = s["ConnectProgress"]()
    roles, times = {}, {}
    loop = asyncio.get_running_loop()
    async with contextlib.AsyncExitStack() as stack:
        dns.listen(stack)
        origin = s["DialOrigin"](stack, "cname-split", roles, listener=fixture.listeners["configured"])
        work = stack.enter_context(tempfile.TemporaryDirectory())
        stack.push_async_callback(s["finish"], roles)
        with s["dns_listen_sockets"]() as (guard, _):
            entry = guard.getsockname()
        await s["spawn"](roles, "entry", binary, [
            SERVICE, "-t", "tcp", "-p", f"{entry[0]}:{entry[1]}", "--dns-ttl", "30",
            "--dns-address", "127.0.0.8:53",
        ], work)
        await asyncio.sleep(s["BRIDGE_HEAD_START"])
        proc = roles["entry"]
        if s["dns_cli_state"](proc, entry[1]) != "owned-listener-live":
            raise Fail("sps-listener-not-owned")
        try:
            async with asyncio.timeout(s["EXCHANGE_TIMEOUT"]):
                end = await client(entry, fixture, origin, dns, held, progress, times)
        except asyncio.IncompleteReadError as exc:
            end = "truncated-header" if exc.partial else "peer-eof"
        except ConnectionResetError:
            end = "peer-reset"
        except BrokenPipeError:
            end = "broken-pipe"
        except TimeoutError:
            end = "deadline"
        except Fail as exc:
            end = str(exc)
        times["client_end"] = loop.time()
        live = s["dns_cli_state"](proc, entry[1]) == "owned-listener-live"
    if dns.timer is not None:
        dns.timer.cancel()

    status = times.get("status_200")
    first = dns.events.get("first_nxdomain_sent")
    last = dns.events.get("last_nxdomain_sent")
    order = "unobserved"
    if status is not None and first is not None:
        order = "before-first" if status < first else "after-last" if status >= last else "between-replies"
    start = progress.request_sent
    timeline = {key: round((at - start) * 1000, 3) for key, at in (times | dns.events).items()
                if start is not None}
    for source in SERVERS:
        for role in ("alias", "canonical"):
            for typ in ("A", "AAAA"):
                key = f"{source}.{role}.{typ}.class1"
                dns.queries.setdefault(key, 0)
                dns.replies.setdefault(key, 0)
    valid = (live and origin.sealed and not origin.error and origin.connections == 0 and not dns.fault
             and dns.queries == dns.replies and status is not None and
             (not held or (first is not None and any(dns.replies[f"configured.alias.{typ}.class1"]
                                                     for typ in ("A", "AAAA")))))
    print(json.dumps(dict(binary=label, service=SERVICE, case=mode, status=progress.status, phase=progress.phase,
                          termination=end, release=dns.released_by, status_vs_nxdomain_send=order,
                          ms_since_connect=timeline, udp_queries=dns.queries, udp_replies=dns.replies,
                          origin_accepts=origin.connections, origin_sealed=origin.sealed, origin_error=origin.error,
                          cli_live=live, dns_fault=dns.fault, fixture_complete=bool(valid)), sort_keys=True), flush=True)
    return valid


async def main():
    candidate = sys.argv[1] if len(sys.argv) >= 2 else "/suite/new"
    if SERVICE not in ("sps", "socks"):
        raise Fail("unsupported-observation-service")
    binaries = s["preflight"](SimpleNamespace(upstream="/suite/upstream", candidate=candidate))
    lines = (line.split("#", 1)[0].split() for line in Path("/etc/resolv.conf").read_text().splitlines())
    if [fields[1:] for fields in lines if fields[:1] == ["nameserver"]] != [["127.0.0.7"]]:
        raise Fail("isolated-system-resolver-required")
    complete = True
    for mode in ("held-system-payload", "no-payload", "held-mixed-failure"):
        with contextlib.ExitStack() as common:
            fixture = s["SplitDialFixture"](common, "cname-split")
            for label, binary in binaries.items():
                try:
                    observed = await observe(label, binary, mode, fixture)
                except (Fail, OSError) as exc:
                    print(json.dumps(dict(binary=label, case=mode, fixture_complete=False,
                                          error=str(exc) if isinstance(exc, Fail) else type(exc).__name__)), flush=True)
                    observed = False
                complete = complete and observed
    return int(not complete)


if __name__ == "__main__":
    try:
        raise SystemExit(asyncio.run(main()))
    except (Fail, OSError) as exc:
        raise SystemExit(str(exc) if isinstance(exc, Fail) else type(exc).__name__) from None
