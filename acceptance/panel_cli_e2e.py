"""Compare external server accounting in a disposable ProxyAdmin Free v5.3.

The panel creates its own database. With the panel stopped, provision two
test mappings in that fresh database. No user, session or counter is seeded.
After startup only the panel writes accounting data. The upstream CLI client
and panel stay the same when the external server is replaced.
"""

import asyncio
from contextlib import ExitStack, closing
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import sys
import tempfile
from types import SimpleNamespace

# The workflow runs both scripts from the same read-only directory with -I.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from tunnel_cli_e2e import CheckFailed, LOOPBACK, finish, owned_sockets, preflight, read_exact, report, spawn


PANEL_SHA256 = "5b14afe201c0d21f47eac0f9786f6a84c42066a2d6889fe3f43edd128a53eee7"
TRANSFER_SIZES = ((65791, 17011), (113917, 32477))


def login_page():
    with closing(http.client.HTTPConnection(LOOPBACK, 32080, timeout=3)) as connection:
        connection.request("GET", "/login/index")
        response = connection.getresponse()
        return response.status == 200 and b"/login/captcha" in response.read(262144)


async def start_panel(roles, panel, work, config):
    await spawn(roles, "bridge", panel, [], work, extra_env={"GPA_CFG_DIR": str(config)})
    for delay in (0, 30):
        if delay:
            await asyncio.sleep(delay)
        if roles["bridge"].returncode is not None:
            raise CheckFailed("panel-foreground-exited")
        try:
            if await asyncio.to_thread(login_page):
                return
        except (OSError, http.client.HTTPException):
            pass
    raise CheckFailed("panel-login-page-not-ready")


def find_panel_db(config):
    found = []
    for path in config.rglob("*"):
        if not path.is_file() or path.is_symlink():
            continue
        with path.open("rb") as stream:
            if stream.read(16) != b"SQLite format 3\0":
                continue
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
            if db.execute("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='gpa_service'").fetchone():
                found.append(path)
    if len(found) != 1:
        raise CheckFailed("panel-owned-service-database")
    return found[0]


def provision(path, bridge_port, routes, client_key):
    with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)) as db, db:
        rows = db.execute("SELECT service_id, type, args FROM gpa_service").fetchall()
        if len(rows) != 1 or rows[0][1] != "bridge":
            raise CheckFailed("panel-pristine-bridge-fixture")
        bridge_id, _, args = rows[0]
        settings = json.loads(args)
        settings.update(port=str(bridge_port), local_type="tcp")
        db.execute("UPDATE gpa_service SET args=?, auto_start=1 WHERE service_id=?",
                   (json.dumps(settings), bridge_id))
        ids = []
        for entry, origin in routes:
            config = dict(protocol="tcp", port=str(entry), client_addr=f"{LOOPBACK}:{origin}",
                          client_key=client_key, http_host="")
            row = db.execute("INSERT INTO gpa_service(type, args) VALUES ('server', ?)", (json.dumps(config),))
            ids.append(row.lastrowid)
        return ids


def counters(path, ids):
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        rows = dict(db.execute(
            "SELECT service_id, traffic FROM gpa_service WHERE type='server' AND service_id IN (?, ?)", ids))
    if set(rows) != set(ids) or any(type(n) is not int or n < 0 for n in rows.values()):
        raise CheckFailed("panel-mapping-counters-missing")
    return [rows[i] for i in ids]


async def transfer(roles, entry, origin, bridge_port, sizes):
    upload, download = (secrets.token_bytes(n) for n in sizes)
    loop = asyncio.get_running_loop()

    async def backend():
        peer, source = await loop.sock_accept(origin)
        with peer:
            peer.setblocking(False)
            if await read_exact(peer, len(upload)) != upload:
                raise CheckFailed("panel-origin-request")
            port = origin.getsockname()[1]
            if not any(f.local_port == source[1] and f.remote_port == port and f.state == "01"
                       for f in owned_sockets(roles["client"].pid, "tcp")):
                raise CheckFailed("panel-origin-client-process")
            panel_peers = {f.remote_port for f in owned_sockets(roles["bridge"].pid, "tcp")
                           if f.local_port == bridge_port and f.state == "01"}
            for role in ("server", "client"):
                if not any(f.local_port in panel_peers and f.remote_port == bridge_port and f.state == "01"
                           for f in owned_sockets(roles[role].pid, "tcp")):
                    raise CheckFailed("panel-bridge-peer-process")
            await loop.sock_sendall(peer, download)

    async def entry_request():
        with socket.socket() as probe:
            probe.setblocking(False)
            await loop.sock_connect(probe, (LOOPBACK, entry))
            await loop.sock_sendall(probe, upload)
            if await read_exact(probe, len(download)) != download:
                raise CheckFailed("panel-entry-reply")

    tasks = [asyncio.create_task(backend()), asyncio.create_task(entry_request())]
    try:
        async with asyncio.timeout(15):
            await asyncio.gather(*tasks)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def measure(stage, binary, roles, work, path, ids, entries, origins, bridge_port, client_key):
    deltas = []
    for index, (entry, origin) in enumerate(zip(entries, origins, strict=True)):
        before = counters(path, ids)
        route = f"tcp://{LOOPBACK}:{entry}@{LOOPBACK}:{origin.getsockname()[1]}"
        server = {}
        try:
            await spawn(server, "server", binary, ["server", "-T", "tcp", "-P", f"{LOOPBACK}:{bridge_port}",
                        "--k", client_key, "--server-id", str(ids[index]), "-r", route], work)
            await asyncio.sleep(2)
            await transfer(roles | server, entry, origin, bridge_port, TRANSFER_SIZES[index])
        finally:
            await finish(server)
        # The v5.3 save daemon persists deltas every ten seconds. Read both
        # rows at once after the stream has closed and the panel has flushed.
        previous = None
        for delay in (30, 60):
            await asyncio.sleep(delay)
            after = counters(path, ids)
            if after[1 - index] != before[1 - index]:
                raise CheckFailed("panel-charged-idle-mapping")
            delta = after[index] - before[index]
            if delta < 0:
                raise CheckFailed("panel-counter-regressed")
            if previous is not None:
                if delta < min(TRANSFER_SIZES[index]):
                    raise CheckFailed("panel-active-mapping-did-not-accrue-transfer")
                if delta != previous:
                    raise CheckFailed("panel-mapping-counter-not-settled")
                deltas.append(delta)
                report(stage, "INFO", f"mapping-{index + 1}-bytes-{delta}")
            previous = delta
    return deltas


async def run(upstream, candidate, panel):
    binaries = preflight(SimpleNamespace(upstream=upstream, candidate=candidate))
    with Path(panel).open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != PANEL_SHA256:
            raise CheckFailed("panel-v53-digest")
    stage = "panel.setup"
    try:
        with tempfile.TemporaryDirectory() as work, ExitStack() as sockets:
            config = Path(work) / "config"
            config.mkdir(mode=0o700)
            bootstrap = {}
            try:
                await start_panel(bootstrap, panel, work, config)
            finally:
                await finish(bootstrap)
            database = find_panel_db(config)

            def reserve():
                sock = sockets.enter_context(socket.socket())
                sock.bind((LOOPBACK, 0))
                return sock

            bridge_guard = reserve()
            bridge_port = bridge_guard.getsockname()[1]
            guards = [reserve(), reserve()]
            entries = [guard.getsockname()[1] for guard in guards]
            origins = [reserve(), reserve()]
            for origin in origins:
                origin.listen(1)
                origin.setblocking(False)
            client_key = secrets.token_hex(12)
            ids = provision(database, bridge_port,
                            [(port, origin.getsockname()[1]) for port, origin in zip(entries, origins, strict=True)],
                            client_key)
            roles = {}
            bridge_guard.close()
            try:
                await start_panel(roles, panel, work, config)
                if not any(f.local_port == bridge_port and f.state == "0A"
                           for f in owned_sockets(roles["bridge"].pid, "tcp")):
                    raise CheckFailed("panel-configured-bridge-not-listening")
                await spawn(roles, "client", binaries["U"], ["client", "-T", "tcp", "-P", f"{LOOPBACK}:{bridge_port}",
                            "--k", client_key], work)
                for guard in guards:
                    guard.close()
                stage = "panel.accounting.U"
                reference = await measure(stage, binaries["U"], roles, work, database, ids, entries,
                                          origins, bridge_port, client_key)
                report(stage, "PASS", "two-active-deltas-and-idle-rows-unchanged")
                stage = "panel.accounting.L"
                actual = await measure(stage, binaries["L"], roles, work, database, ids, entries,
                                       origins, bridge_port, client_key)
                if actual != reference:
                    raise CheckFailed("panel-per-mapping-byte-count-differs-from-release")
                report(stage, "PASS", "per-mapping-byte-deltas-match-release")
            finally:
                await finish(roles)
    except (CheckFailed, OSError, EOFError, sqlite3.Error, ValueError) as exc:
        criterion = str(exc) if isinstance(exc, CheckFailed) else (
            "database-io" if isinstance(exc, sqlite3.Error) else "panel-setup-or-transfer-io")
        report(stage, "BASELINE_FAIL" if stage.endswith(".U") else "FAIL", criterion)
        return 1
    report("run", "PASS", "selected-matrix")
    return 0


if __name__ == "__main__":
    try:
        if len(sys.argv) != 4:
            raise CheckFailed("arguments")
        os.umask(0o077)
        sys.exit(asyncio.run(run(*sys.argv[1:])))
    except (CheckFailed, OSError) as exc:
        report("panel.setup", "FAIL", str(exc) if isinstance(exc, CheckFailed) else "local-resource-unavailable")
    except Exception:
        report("panel.setup", "FAIL", "internal-error")
    sys.exit(1)
