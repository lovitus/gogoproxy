"""Exercise the packaged HTTP and SOCKS commands against a loopback OpenSSH server."""

import asyncio
from contextlib import AsyncExitStack, asynccontextmanager
import hashlib
import os
from pathlib import Path
import pwd
import re
import secrets
import socket
import struct
import subprocess
import sys
import tempfile
import time
from urllib.parse import parse_qs, urlsplit


class Failure(Exception):
    pass


@asynccontextmanager
async def process(argv, work):
    env = {"HOME": str(work), "TMPDIR": str(work), "PATH": os.defpath, "LC_ALL": "C"}
    proc = await asyncio.create_subprocess_exec(
        *argv, cwd=work, env=env, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
    try:
        yield proc
    finally:
        if proc.returncode is None:
            proc.terminate()
            try:
                await asyncio.wait_for(proc.wait(), 5)
            except TimeoutError:
                proc.kill()
                await proc.wait()
                raise Failure("process-shutdown")


async def log_match(proc, pattern, failure):
    async with asyncio.timeout(8):
        while line := await proc.stdout.readline():
            if match := re.search(pattern, line):
                return match
    raise Failure(failure)


async def exercise(binary, work):
    loopback = "127.0.0.1"
    user = pwd.getpwuid(os.getuid()).pw_name
    passphrase = secrets.token_hex(18)
    for name, phrase in (("host", ""), ("client", passphrase)):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", phrase, "-C", "fixture", "-f", work / name],
                       check=True, capture_output=True, timeout=8)
    requests, reports = asyncio.Queue(), asyncio.Queue()
    perf_size = 8 * 1024 * 1024
    perf_block = secrets.token_bytes(1024 * 1024)
    perf_mode = False

    async def origin(reader, writer):
        try:
            async with asyncio.timeout(25):
                if perf_mode:
                    hasher = hashlib.sha256()
                    while chunk := await reader.read(65536):
                        hasher.update(chunk)
                    writer.write(hasher.digest())
                    await writer.drain()
                else:
                    data = await reader.read()
                    requests.put_nowait(data)
                    writer.write(hashlib.sha256(data).digest())
                    await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    async def callback(reader, writer):
        try:
            async with asyncio.timeout(5):
                headers = await reader.readuntil(b"\r\n\r\n")
                method, path, _ = headers.split(b"\r\n", 1)[0].decode("ascii").split()
                url = urlsplit(path)
                if method == "GET" and url.path == "/traffic":
                    reports.put_nowait(parse_qs(url.query))
                    writer.write(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                    await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    async with AsyncExitStack() as stack:
        server = await stack.enter_async_context(await asyncio.start_server(origin, loopback, 0))
        api = await stack.enter_async_context(await asyncio.start_server(callback, loopback, 0))
        port = server.sockets[0].getsockname()[1]
        target = f"{loopback}:{port}"
        with socket.socket() as guard:
            guard.bind((loopback, 0))
            ssh_port = guard.getsockname()[1]
        gateway = f"{loopback}:{ssh_port}"
        config = work / "sshd_config"
        config.write_text(
            f"ListenAddress {gateway}\nHostKey {work}/host\nPidFile {work}/sshd.pid\n"
            f"AuthorizedKeysFile {work}/client.pub\nAllowUsers {user}\n"
            f"AuthenticationMethods publickey\nAllowTcpForwarding local\nPermitOpen {target}\n"
            "MaxSessions 0\nX11Forwarding no\nAllowAgentForwarding no\nUsePAM no\n"
        )
        (work / ".ssh").mkdir(mode=0o700)
        known_hosts = work / ".ssh" / "known_hosts"
        sshd = await stack.enter_async_context(process(["/usr/sbin/sshd", "-D", "-e", "-f", config], work))
        await log_match(sshd, rb"Server listening on 127\.0\.0\.1 port ", "openssh-start")
        for service, trusted in (("http", True), ("socks", True), ("http", False)):
            pub = (work / ("host.pub" if trusted else "client.pub")).read_text()
            known_hosts.write_text(f"[{loopback}]:{ssh_port} {pub}")
            args = [binary, service, "-p", f"{loopback}:0", "-T", "ssh", "-P", gateway, "-u", user,
                    "-S", work / "client", "-s" if service == "http" else "--ssh-keysalt", passphrase,
                    "--always", "--traffic-url",
                    f"http://{loopback}:{api.sockets[0].getsockname()[1]}/traffic"]
            async with process(args, work) as proxy, asyncio.timeout(30):
                match = await log_match(proxy, rb"proxy listening on 127\.0\.0\.1:(\d+)", "proxy-start")
                proxy_port = int(match[1])
                reader, writer = await asyncio.open_connection(loopback, proxy_port)
                try:
                    if service == "http":
                        writer.write(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode("ascii"))
                        await writer.drain()
                        response = await reader.readuntil(b"\r\n\r\n")
                        code = response.split(b" ", 2)[1]
                        if code != (b"200" if trusted else b"502"):
                            raise Failure("connect-status")
                    else:
                        writer.write(b"\x05\x01\x00")
                        await writer.drain()
                        if await reader.readexactly(2) != b"\x05\x00":
                            raise Failure("socks-greeting")
                        writer.write(b"\x05\x01\x00\x01" + socket.inet_aton(loopback) + struct.pack("!H", port))
                        await writer.drain()
                        if (await reader.readexactly(10))[:4] != b"\x05\x00\x00\x01":
                            raise Failure("socks-connect")
                    if trusted:
                        payload = secrets.token_bytes(65539)
                        writer.write(payload)
                        await writer.drain()
                        writer.write_eof()
                        if await reader.read() != hashlib.sha256(payload).digest() or await requests.get() != payload:
                            raise Failure("reply-after-eof")
                        report = await reports.get()
                        peer = await log_match(sshd, rb"Accepted publickey for \S+ from 127\.0\.0\.1 port (\d+)",
                                               "openssh-authenticated-peer")
                        expected = {"id": service, "target_addr": target, "upstream": gateway,
                                    "out_local_addr": f"{loopback}:{int(peer[1])}", "out_remote_addr": gateway,
                                    "bytes": str(len(payload) + hashlib.sha256().digest_size)}
                        if any(report.get(k) != [v] for k, v in expected.items()):
                            raise Failure("traffic-endpoints-or-bytes")
                finally:
                    writer.close()
                    await writer.wait_closed()
                if trusted:
                    perf_mode = True
                    try:
                        pr, pw = await asyncio.open_connection(loopback, proxy_port)
                        try:
                            if service == "http":
                                pw.write(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode("ascii"))
                                await pw.drain()
                                resp = await pr.readuntil(b"\r\n\r\n")
                                if resp.split(b" ", 2)[1] != b"200":
                                    raise Failure("perf-connect-status")
                            else:
                                pw.write(b"\x05\x01\x00")
                                await pw.drain()
                                if await pr.readexactly(2) != b"\x05\x00":
                                    raise Failure("perf-socks-greeting")
                                pw.write(b"\x05\x01\x00\x01" + socket.inet_aton(loopback) + struct.pack("!H", port))
                                await pw.drain()
                                if (await pr.readexactly(10))[:4] != b"\x05\x00\x00\x01":
                                    raise Failure("perf-socks-connect")
                            hasher = hashlib.sha256()
                            view = memoryview(perf_block)
                            sent = 0
                            t0 = time.perf_counter()
                            while sent < perf_size:
                                off = sent % len(perf_block)
                                step = min(65536, len(perf_block) - off, perf_size - sent)
                                chunk = view[off : off + step]
                                hasher.update(chunk)
                                pw.write(chunk)
                                await pw.drain()
                                sent += step
                            pw.write_eof()
                            if await pr.read() != hasher.digest():
                                raise Failure("perf-sha256-mismatch")
                            elapsed = max(time.perf_counter() - t0, 1e-6)
                        finally:
                            pw.close()
                            await pw.wait_closed()
                        perf_report = await asyncio.wait_for(reports.get(), 8)
                        perf_peer = await log_match(
                            sshd,
                            rb"Accepted publickey for \S+ from 127\.0\.0\.1 port (\d+)",
                            "openssh-perf-authenticated-peer",
                        )
                        expected_bytes = str(perf_size + hashlib.sha256().digest_size)
                        if (
                            perf_report.get("bytes") != [expected_bytes]
                            or perf_report.get("out_local_addr") != [f"{loopback}:{int(perf_peer[1])}"]
                        ):
                            raise Failure("perf-traffic-endpoints-or-bytes")
                        mbps = (perf_size / (1024.0 * 1024.0)) / elapsed
                        print(
                            f"stage=ssh.{service}-throughput.L result=INFO criterion=l-{mbps:.2f}mbps-8mib-{elapsed:.2f}s",
                            flush=True,
                        )
                    finally:
                        perf_mode = False
            if not trusted and (not requests.empty() or not reports.empty()):
                raise Failure("untrusted-host-reached-origin")
            criterion = "trusted-eof-and-accounting" if trusted else "changed-host-key-rejected"
            print(f"stage=ssh.{service} result=PASS criterion={criterion}")


if __name__ == "__main__":
    try:
        # OpenSSH StrictModes checks every ancestor up to the runner's home.
        with tempfile.TemporaryDirectory(prefix="goproxy-ssh-", dir=Path.home()) as directory:
            asyncio.run(exercise(Path(sys.argv[1]).resolve(strict=True), Path(directory)))
    except (Failure, OSError, ValueError, EOFError, subprocess.SubprocessError) as exc:
        reason = str(exc) if isinstance(exc, Failure) else "fixture-or-process"
        print(f"stage=ssh result=FAIL criterion={reason}")
        sys.exit(1)
