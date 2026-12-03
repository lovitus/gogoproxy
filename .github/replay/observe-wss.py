"""Compare the installed v15.2 WSS endpoints on the isolated fixture network."""

import asyncio
import contextlib
from pathlib import Path
import runpy
import socket
import tempfile
from types import SimpleNamespace


suite = runpy.run_path("/suite/tunnel_cli_e2e.py")
markers = {
    b"client didn't provide a certificate": "client-certificate-absent",
    b"certificate required": "certificate-required",
    b"certificate signed by unknown authority": "untrusted-issuer",
    b"certificate is not valid for": "certificate-name-mismatch",
    b"first record does not look like a tls handshake": "plaintext-at-tls-listener",
    b"tls: handshake failure": "tls-handshake-failure",
    b"bad certificate": "certificate-rejected",
    b"bad handshake": "websocket-upgrade-rejected",
    b"unexpected http response": "unexpected-upgrade-response",
    b"connection reset by peer": "connection-reset",
}


async def read_diagnostics(role, stream, found):
    while line := await stream.readline():
        for needle, reason in markers.items():
            if needle in line.lower():
                found.add((role, reason))


async def exchange(binaries, entry, single, cert, work):
    name = f"{entry}-{'server-only' if single else 'mutual'}"
    roles, diagnostics, readers = {}, set(), []
    status = "failed"
    try:
        with contextlib.ExitStack() as stack:
            def reserve():
                sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
                sock.bind(("127.0.0.1", 0))
                sock.setblocking(False)
                return sock

            origin, parent_guard, entry_guard = reserve(), reserve(), reserve()
            origin.listen(4)
            parent_addr = "127.0.0.1:" + str(parent_guard.getsockname()[1])
            entry_port = entry_guard.getsockname()[1]
            parent_guard.close()
            await suite["spawn"](roles, "parent", binaries["L"], [
                "http", "-p", parent_addr, "-t", "wss", *cert,
                *(["--local-tls-single"] if single else []),
            ], work, capture=True)
            entry_guard.close()
            await suite["spawn"](roles, "entry", binaries[entry], [
                "http", "-p", f"127.0.0.1:{entry_port}", "-t", "tcp", "--always",
                "-P", parent_addr, "-T", "wss", *cert,
            ], work, capture=True)
            readers = [asyncio.create_task(read_diagnostics(role, proc.stdout, diagnostics))
                       for role, proc in roles.items()]
            await asyncio.sleep(suite["BRIDGE_HEAD_START"])
            async with asyncio.timeout(suite["EXCHANGE_TIMEOUT"]):
                await suite["chain_exchange"](roles, "http", entry_port, origin, "parent", False)
            status = "origin-and-entry-echo"
    except (suite["CheckFailed"], OSError, EOFError, asyncio.LimitOverrunError):
        pass
    finally:
        await suite["finish"](roles)
        await asyncio.gather(*readers)
    print(f"{name} {status}", flush=True)
    for role, reason in sorted(diagnostics):
        print(f"{name} {role} {reason}", flush=True)
    return status


async def main():
    binaries = suite["preflight"](SimpleNamespace(upstream="/suite/upstream", candidate="/suite/candidate"))
    with tempfile.TemporaryDirectory() as root:
        prefix = Path(root) / "fixture"
        await suite["upstream_command"](binaries["U"], ["keygen", "-C", str(prefix)], root)
        cert = ["-C", str(prefix.with_suffix(".crt")), "-K", str(prefix.with_suffix(".key"))]
        results = []
        for entry, single in (("L", False), ("U", False), ("U", True)):
            with tempfile.TemporaryDirectory() as work:
                results.append(await exchange(binaries, entry, single, cert, work))
        return int(results[0] != "origin-and-entry-echo")


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
