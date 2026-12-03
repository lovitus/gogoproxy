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


async def run_case(binaries, prefix, profile, matrix):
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
        cert = ["-C", str(prefix.with_suffix(".crt")), "-K", str(prefix.with_suffix(".key"))]
        parent = ["-P", f"{host}:{bridge[1]}"]
        if profile == "manual":
            for ext in (".crt", ".key"):
                shutil.copyfile(prefix.with_suffix(ext), Path(cwd, "proxy" + ext))
            cert = ["-C", "proxy.crt", "-K", "proxy.key"]
        else:
            key = secrets.token_hex(12)
            parent += ["--k", key]
            if profile == "named":
                route = "tcp://" + route
            else:
                route = f"tcp://{host}:{entry[1]}@[{key}]{host}:{target.getsockname()[1]}"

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
                await s["tcp_exchange"](target, entry, bridge, roles)
            finally:
                after = snapshot()
        except s["CheckFailed"] as exc:
            outcome = str(exc)
        except OSError:
            outcome = "entry-or-procfs-io"
        finally:
            await s["finish"](roles)
            events = await asyncio.gather(*logs.values())
        print(profile, matrix, outcome, before, after,
              *(f"{role}={event}" for role, event in zip(logs, events)), flush=True)
        return outcome == "origin-request-and-entry-reply"


async def main():
    binaries = s["preflight"](SimpleNamespace(upstream="/suite/upstream", candidate="/suite/new"))
    with tempfile.TemporaryDirectory() as work:
        prefix = Path(work, "proxy")
        await s["upstream_command"](binaries["U"], ["keygen", "-C", str(prefix)], work)
        working = []
        for profile in ("manual", "named", "inline-key"):
            pair = await asyncio.gather(*(run_case(binaries, prefix, profile, matrix) for matrix in ("UUU", "LLL")))
            if all(pair):
                working.append(profile)
        if not working:
            print("mixed-role exchanges lack a passing all-original and all-candidate control", flush=True)
            return 1
        results = await asyncio.gather(*(run_case(binaries, prefix, working[0], matrix)
                                         for matrix in ("LUU", "ULU", "UUL")))
        return not all(results)


raise SystemExit(asyncio.run(main()))
