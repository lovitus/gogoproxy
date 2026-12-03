"""Exercise the installed tserver/tbridge/tclient commands from manual sections 4.2 and 4.7."""

import asyncio
import contextlib
from pathlib import Path
import runpy
import secrets
import shutil
import socket
import tempfile
from types import SimpleNamespace


s = runpy.run_path("/suite/tunnel_cli_e2e.py")
messages = {
    "cert-name": (b"certificate is valid for", b"cannot validate certificate", b"legacy common name"),
    "cert-trust": (b"unknown authority", b"bad certificate", b"certificate required", b"certificate signed"),
    "cert-time": (b"certificate has expired", b"not yet valid"),
    "cert-file": (b"failed to find any pem", b"no such file", b"failed to parse private key"),
    "tls-handshake": (b"tls handshake", b"tls: handshake", b"protocol version"),
    "unknown-client": (b"no client", b"client not found", b"can't find client", b"not connected"),
    "control": (b"control connection", b"signal received", b"signal revecived"),
    "io-timeout": (b"i/o timeout", b"deadline exceeded"),
    "refused": (b"connection refused",),
    "closed": (b"closed network connection", b"broken pipe", b"eof"),
    "route-parse": (b"invalid route", b"missing port", b"too many colons", b"no such host"),
    "license": (b"commercial", b"need license"),
    "panic": (b"panic:", b"fatal error:"),
}


async def classify(reader):
    found, tail = set(), b""
    while chunk := await reader.read(8192):
        block = tail + chunk.lower()
        found.update(category for category, patterns in messages.items() if any(p in block for p in patterns))
        tail = block[-100:]
    return ",".join(sorted(found)) or "none"


async def http_exchange(target, entry, bridge, roles, *, gated):
    loop = asyncio.get_running_loop()
    nonce = secrets.token_hex(24).encode("ascii")
    request = b"GET /" + nonce + b" HTTP/1.1\r\nHost: tunnel.test\r\nConnection: close\r\n\r\n"
    response_headers = b"HTTP/1.1 200 OK\r\nContent-Length: 48\r\nConnection: close\r\n\r\n"
    ready_nonce = secrets.token_bytes(32) if gated else b""
    phase = "origin-not-connected"
    entry_phase = "entry-connect"

    async def origin():
        nonlocal phase
        conn, peer = await loop.sock_accept(target)
        with conn:
            conn.setblocking(False)
            # A stalled GET never reaches the full path check below.
            try:
                flows = s["owned_sockets"](roles["client"].pid, "tcp")
            except OSError:
                raise s["CheckFailed"]("origin-peer-ownership-unavailable") from None
            expected = s["Flow"](True, peer[1], conn.getsockname()[1], "01")
            if peer[0] != s["LOOPBACK"] or expected not in flows:
                raise s["CheckFailed"]("origin-peer-ownership-unconfirmed")
            if gated:
                phase = "origin-ready-nonce-write"
                try:
                    await loop.sock_sendall(conn, ready_nonce)
                except OSError:
                    raise s["CheckFailed"]("origin-ready-nonce-write-io") from None
            phase = "origin-connected"
            received = bytearray()
            while b"\r\n\r\n" not in received:
                chunk = await loop.sock_recv(conn, 4096)
                if not chunk:
                    raise s["CheckFailed"]("origin-eof-before-headers")
                received.extend(chunk)
                phase = "origin-partial-headers"
                if len(received) > 8192:
                    raise s["CheckFailed"]("origin-oversized-request")
            if received != request:
                raise s["CheckFailed"]("origin-http-request-differs")
            s["verify_path"](roles, "tcp", entry[1], bridge[1], target.getsockname()[1], peer)
            reply = response_headers + secrets.token_hex(24).encode("ascii")
            await loop.sock_sendall(conn, reply)
            phase = "origin-replied"
            return reply

    async def client():
        nonlocal entry_phase
        with socket.socket() as conn:
            conn.setblocking(False)
            await loop.sock_connect(conn, entry)
            if gated:
                entry_phase = "entry-ready-nonce"
                try:
                    seen = await s["read_exact"](conn, len(ready_nonce))
                except s["CheckFailed"]:
                    raise s["CheckFailed"]("entry-ready-nonce-eof") from None
                except OSError:
                    raise s["CheckFailed"]("entry-ready-nonce-io") from None
                if seen != ready_nonce:
                    raise s["CheckFailed"]("entry-ready-nonce-mismatch")
            entry_phase = "entry-request-write"
            await loop.sock_sendall(conn, request)
            entry_phase = "entry-reply"
            return await s["read_exact"](conn, len(response_headers) + 48)

    tasks = [asyncio.create_task(fn()) for fn in (origin, client)]
    try:
        async with asyncio.timeout(s["EXCHANGE_TIMEOUT"]):
            sent, received = await asyncio.gather(*tasks)
        if sent != received:
            raise s["CheckFailed"]("entry-http-response-differs")
    except TimeoutError:
        if phase == "origin-connected" and entry_phase != "entry-reply":
            phase = entry_phase
        raise s["CheckFailed"]("timeout-" + phase) from None
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def run_case(binaries, prefix, matrix, *, gated=False):
    host = s["LOOPBACK"]
    roles, logs = {}, {}
    async def start(role, executable, argv, cwd):
        await s["spawn"](roles, role, executable, argv, cwd, capture=True)
        logs[role] = asyncio.create_task(classify(roles[role].stdout))

    with tempfile.TemporaryDirectory() as cwd, contextlib.ExitStack() as sockets:
        def reserve():
            sock = sockets.enter_context(socket.socket())
            sock.bind((host, 0))
            sock.setblocking(False)
            return sock

        bridge_guard, entry_guard, target = reserve(), reserve(), reserve()
        bridge, entry = bridge_guard.getsockname(), entry_guard.getsockname()
        target.listen(1)
        route = f"{host}:{entry[1]}@:{target.getsockname()[1]}"
        for ext in (".crt", ".key"):
            shutil.copyfile(prefix.with_suffix(ext), Path(cwd, "proxy" + ext))
        cert = ["-C", "proxy.crt", "-K", "proxy.key"]
        parent = ["-P", f"{host}:{bridge[1]}"]

        def snapshot():
            if any(p.returncode is not None for p in roles.values()):
                return "child-exited"
            flows = {role: s["owned_sockets"](p.pid, "tcp") for role, p in roles.items()}
            listen = any(f.local_port == bridge[1] and f.state == "0A" for f in flows["bridge"])
            entry_open = any(f.local_port == entry[1] and f.state == "0A" for f in flows["server"])
            peers = {f.remote_port for f in flows["bridge"] if f.local_port == bridge[1] and f.state == "01"}
            links = [sum(f.remote_port == bridge[1] and f.local_port in peers and f.state == "01"
                         for f in flows[role]) for role in ("client", "server")]
            return f"listeners-{int(listen)}-{int(entry_open)}.bridge-links-{links[0]}-{links[1]}"

        before = after = "not-started"
        outcome = "origin-request-and-entry-reply"
        try:
            bridge_guard.close()
            await start("bridge", binaries[matrix[1]], ["tbridge", *cert, "-p", f"{host}:{bridge[1]}"], cwd)
            await asyncio.sleep(s["BRIDGE_HEAD_START"])
            await start("client", binaries[matrix[2]], ["tclient", *cert, *parent], cwd)
            entry_guard.close()
            await start("server", binaries[matrix[0]], ["tserver", *cert, *parent, "-r", route], cwd)
            await asyncio.sleep(s["ROUTE_HEAD_START"])
            before = snapshot()
            try:
                await http_exchange(target, entry, bridge, roles, gated=gated)
            except (s["CheckFailed"], OSError):
                after = "socket-snapshot-unavailable"
                with contextlib.suppress(OSError):
                    after = snapshot()
                raise
            after = snapshot()
        except s["CheckFailed"] as exc:
            outcome = str(exc)
        except OSError:
            outcome = "entry-or-procfs-io"
        finally:
            await s["finish"](roles)
            events = await asyncio.gather(*logs.values())
        profile = "manual-http-gated" if gated else "manual-http"
        print(profile, matrix, outcome, before, after,
              *(f"{role}={event}" for role, event in zip(logs, events)), flush=True)
        return outcome == "origin-request-and-entry-reply"


async def main():
    binaries = s["preflight"](SimpleNamespace(upstream="/suite/upstream", candidate="/suite/new"))
    with tempfile.TemporaryDirectory() as work:
        prefix = Path(work, "proxy")
        await s["upstream_command"](binaries["U"], ["keygen", "-C", str(prefix)], work)
        controls = ("UUU", "LLL")
        eager = await asyncio.gather(*(run_case(binaries, prefix, matrix) for matrix in controls))
        results = await asyncio.gather(*(run_case(binaries, prefix, matrix) for matrix in ("LUU", "ULU", "UUL")))
        gated = await asyncio.gather(*(run_case(binaries, prefix, matrix, gated=True) for matrix in controls))
        for matrix, eager_ok, gated_ok in zip(controls, eager, gated):
            first = "pass" if eager_ok else "fail"
            second = "pass" if gated_ok else "fail"
            print("manual-http-order", matrix, f"eager-{first}-gated-{second}", flush=True)
        return not all(eager + results + gated)


raise SystemExit(asyncio.run(main()))
