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
from tunnel_cli_e2e import Arguments, CheckFailed, LOOPBACK, finish, owned_sockets, preflight, read_exact, report, spawn, wait_for_sockets


PANEL_SHA256 = "5b14afe201c0d21f47eac0f9786f6a84c42066a2d6889fe3f43edd128a53eee7"
TRANSFER_SIZES = ((65791, 17011), (113917, 32477))
UDP_PACKET_SIZES = ((1021, 509), (1103, 617), (997, 463), (1213, 733))
UNID_TRANSFER_SIZES = (16384, 8192)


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
        for proto, entry, origin in routes:
            config = dict(protocol=proto, port=str(entry), client_addr=f"{LOOPBACK}:{origin}",
                          client_key=client_key, http_host="")
            row = db.execute("INSERT INTO gpa_service(type, args) VALUES ('server', ?)", (json.dumps(config),))
            ids.append(row.lastrowid)
        return ids


def counters(path, ids):
    placeholders = ",".join("?" for _ in ids)
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        rows = dict(db.execute(
            f"SELECT service_id, traffic FROM gpa_service WHERE type='server' AND service_id IN ({placeholders})", ids))
    if set(rows) != set(ids) or any(type(n) is not int or n < 0 for n in rows.values()):
        raise CheckFailed("panel-mapping-counters-missing")
    return [rows[i] for i in ids]


async def transfer(roles, entry, origin, bridge_port, sizes):
    upload, download = (secrets.token_bytes(n) for n in sizes)
    loop = asyncio.get_running_loop()
    origin_phase, entry_phase = "accept", "connect"

    async def backend():
        nonlocal origin_phase
        peer, source = await loop.sock_accept(origin)
        with peer:
            peer.setblocking(False)
            origin_phase = "upload"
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
            origin_phase = "reply"
            await loop.sock_sendall(peer, download)
            origin_phase = "done"

    async def entry_request():
        nonlocal entry_phase
        with socket.socket() as probe:
            probe.setblocking(False)
            await loop.sock_connect(probe, (LOOPBACK, entry))
            entry_phase = "upload"
            await loop.sock_sendall(probe, upload)
            entry_phase = "reply"
            if await read_exact(probe, len(download)) != download:
                raise CheckFailed("panel-entry-reply")
            entry_phase = "done"

    tasks = [asyncio.create_task(backend()), asyncio.create_task(entry_request())]
    try:
        async with asyncio.timeout(15):
            await asyncio.gather(*tasks)
    except TimeoutError as exc:
        raise CheckFailed(f"timeout-entry-{entry_phase}-origin-{origin_phase}") from exc
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def udp_transfer(roles, entry, origin, bridge_port, packets):
    loop = asyncio.get_running_loop()
    origin_port = origin.getsockname()[1]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind((LOOPBACK, 0))
        probe.setblocking(False)
        try:
            async with asyncio.timeout(15):
                for upload_size, download_size in packets:
                    upload = secrets.token_bytes(upload_size)
                    download = secrets.token_bytes(download_size)
                    if probe.sendto(upload, (LOOPBACK, entry)) != len(upload):
                        raise CheckFailed("panel-udp-short-send")
                    received, source = await loop.sock_recvfrom(origin, 65535)
                    if received != upload:
                        raise CheckFailed("panel-udp-origin-request")
                    if source[0] != LOOPBACK or not any(
                        f.local_port == source[1] and f.remote_port in (origin_port, 0)
                        for f in owned_sockets(roles["client"].pid, "udp")
                    ):
                        raise CheckFailed("panel-udp-origin-client-process")
                    panel_peers = {f.remote_port for f in owned_sockets(roles["bridge"].pid, "tcp")
                                   if f.local_port == bridge_port and f.state == "01"}
                    for role in ("server", "client"):
                        if not any(f.local_port in panel_peers and f.remote_port == bridge_port and f.state == "01"
                                   for f in owned_sockets(roles[role].pid, "tcp")):
                            raise CheckFailed("panel-udp-bridge-peer-process")
                    if origin.sendto(download, source) != len(download):
                        raise CheckFailed("panel-udp-short-reply")
                    reply, sender = await loop.sock_recvfrom(probe, 65535)
                    if sender != (LOOPBACK, entry) or reply != download:
                        raise CheckFailed("panel-udp-entry-reply")
        except TimeoutError as exc:
            raise CheckFailed("panel-udp-transfer-timeout") from exc


async def settle_mapping_delta(path, ids, index, before, min_bytes):
    # The v5.3 save daemon persists deltas every ten seconds. Poll until one
    # flush records the active delta and a subsequent tick confirms stability.
    previous = None
    for delay in (15, 15, 15, 15):
        await asyncio.sleep(delay)
        after = counters(path, ids)
        if any(after[j] != before[j] for j in range(len(ids)) if j != index):
            raise CheckFailed("panel-charged-idle-mapping")
        delta = after[index] - before[index]
        if delta < 0:
            raise CheckFailed("panel-counter-regressed")
        if previous is not None and delta == previous and delta >= min_bytes:
            return delta
        previous = delta
    if previous is None or previous < min_bytes:
        raise CheckFailed("panel-active-mapping-did-not-accrue-transfer")
    raise CheckFailed("panel-mapping-counter-not-settled")


async def measure(stage, binary, roles, work, path, ids, mappings, unid_pair, bridge_port, client_key):
    deltas = []
    for index, (proto, guard, origin) in enumerate(mappings):
        before = counters(path, ids)
        entry = guard.getsockname()[1]
        route = f"{proto}://{LOOPBACK}:{entry}@{LOOPBACK}:{origin.getsockname()[1]}"
        server = {}
        try:
            # Keep the other ports reserved throughout earlier accounting intervals.
            guard.close()
            await spawn(server, "server", binary, ["server", "-T", "tcp", "-P", f"{LOOPBACK}:{bridge_port}",
                        "--k", client_key, "--server-id", str(ids[index]), "-r", route], work)
            s_proto = "udp" if proto == "udp" else "tcp"
            s_state = "07" if proto == "udp" else "0A"
            await wait_for_sockets(
                roles | server,
                [("server", s_proto, lambda f: f.local_port == entry and f.state == s_state)],
                max_wait=6, settle=1.0,
            )
            try:
                if proto == "udp":
                    await udp_transfer(roles | server, entry, origin, bridge_port, UDP_PACKET_SIZES)
                else:
                    await transfer(roles | server, entry, origin, bridge_port, TRANSFER_SIZES[index])
            except (CheckFailed, OSError, EOFError) as exc:
                raise CheckFailed(f"mapping-{index + 1}-{proto}-{error_criterion(exc)}") from exc
        finally:
            await finish(server)
        min_bytes = (min(sum(u for u, _ in UDP_PACKET_SIZES), sum(d for _, d in UDP_PACKET_SIZES))
                     if proto == "udp" else min(TRANSFER_SIZES[index]))
        delta = await settle_mapping_delta(path, ids, index, before, min_bytes)
        deltas.append(delta)
        report(stage, "INFO", f"mapping-{index + 1}-{proto}-bytes-{delta}")

    # Verify a server without --server-id transfers traffic without mutating any registered mapping row.
    unid_guard, unid_origin = unid_pair
    before = counters(path, ids)
    unid_entry = unid_guard.getsockname()[1]
    unid_route = f"tcp://{LOOPBACK}:{unid_entry}@{LOOPBACK}:{unid_origin.getsockname()[1]}"
    server = {}
    try:
        unid_guard.close()
        await spawn(server, "server", binary, ["server", "-T", "tcp", "-P", f"{LOOPBACK}:{bridge_port}",
                    "--k", client_key, "-r", unid_route], work)
        await wait_for_sockets(
            roles | server,
            [("server", "tcp", lambda f: f.local_port == unid_entry and f.state == "0A")],
            max_wait=6, settle=1.0,
        )
        try:
            await transfer(roles | server, unid_entry, unid_origin, bridge_port, UNID_TRANSFER_SIZES)
        except (CheckFailed, OSError, EOFError) as exc:
            raise CheckFailed(f"unidentified-server-{error_criterion(exc)}") from exc
    finally:
        await finish(server)
    await asyncio.sleep(15)
    if counters(path, ids) != before:
        raise CheckFailed("panel-charged-unidentified-server")
    report(stage, "INFO", "unidentified-server-excluded")
    return deltas


PANEL_ERRORS = (CheckFailed, OSError, EOFError, sqlite3.Error, ValueError, TimeoutError)


def error_criterion(exc):
    if isinstance(exc, CheckFailed):
        return str(exc)
    if isinstance(exc, sqlite3.Error):
        return "database-io"
    if isinstance(exc, TimeoutError):
        return "panel-setup-or-transfer-timeout"
    return "panel-setup-or-transfer-io"


async def run_measurement(binary, client_binary, panel, root, sockets, stage):
    """Run one binary against a fresh panel database and process graph."""
    work = Path(root) / stage.replace(".", "-")
    work.mkdir(mode=0o700)
    config = work / "config"
    config.mkdir(mode=0o700)
    bootstrap = {}
    try:
        await start_panel(bootstrap, panel, str(work), config)
    finally:
        await finish(bootstrap)
    database = find_panel_db(config)

    def reserve(kind=socket.SOCK_STREAM):
        sock = sockets.enter_context(socket.socket(socket.AF_INET, kind))
        sock.bind((LOOPBACK, 0))
        return sock

    bridge_guard = reserve()
    bridge_port = bridge_guard.getsockname()[1]
    mappings = []
    for proto in ("tcp", "tcp", "udp"):
        kind = socket.SOCK_DGRAM if proto == "udp" else socket.SOCK_STREAM
        guard = reserve(kind)
        origin = reserve(kind)
        if proto == "tcp":
            origin.listen(1)
        origin.setblocking(False)
        mappings.append((proto, guard, origin))
    unid_guard = reserve()
    unid_origin = reserve()
    unid_origin.listen(1)
    unid_origin.setblocking(False)
    client_key = secrets.token_hex(12)
    ids = provision(database, bridge_port,
                    [(proto, guard.getsockname()[1], origin.getsockname()[1]) for proto, guard, origin in mappings],
                    client_key)
    roles = {}
    bridge_guard.close()
    try:
        await start_panel(roles, panel, str(work), config)
        if not any(f.local_port == bridge_port and f.state == "0A"
                   for f in owned_sockets(roles["bridge"].pid, "tcp")):
            raise CheckFailed("panel-configured-bridge-not-listening")
        await spawn(roles, "client", client_binary,
                    ["client", "-T", "tcp", "-P", f"{LOOPBACK}:{bridge_port}", "--k", client_key], str(work))
        return await measure(stage, binary, roles, str(work), database, ids, mappings, (unid_guard, unid_origin),
                             bridge_port, client_key)
    finally:
        await finish(roles)


async def run(upstream, candidate, panel, scope):
    binaries = preflight(SimpleNamespace(upstream=upstream, candidate=candidate))
    with Path(panel).open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != PANEL_SHA256:
            raise CheckFailed("panel-v53-digest")
    with tempfile.TemporaryDirectory() as work, ExitStack() as sockets:
        reference = None
        baseline_error = None
        try:
            reference = await run_measurement(binaries["U"], binaries["U"], panel, work, sockets,
                                              "panel-accounting-U")
        except PANEL_ERRORS as exc:
            baseline_error = error_criterion(exc)
            report("panel.accounting.U", "BASELINE_FAIL", baseline_error)
        else:
            report("panel.accounting.U", "PASS", "tcp-udp-active-deltas-idle-and-unidentified-unchanged")

        try:
            actual = await run_measurement(binaries["L"], binaries["U"], panel, work, sockets,
                                           "panel-accounting-L")
        except PANEL_ERRORS as exc:
            report("panel.accounting.L", "FAIL", error_criterion(exc))
            report("run", "FAIL", "candidate-accounting-failed")
            return 1

        if scope == "vendor":
            if baseline_error is not None:
                report("panel.accounting.L", "PASS", "candidate-accounting-independent-of-baseline")
                report("run", "FAIL", "official-baseline-failed")
                return 1
            if actual != reference:
                report("panel.accounting.L", "FAIL", "panel-per-mapping-byte-count-differs-from-release")
                report("run", "FAIL", "candidate-accounting-differs-from-release")
                return 1
            report("panel.accounting.L", "PASS", "per-mapping-byte-deltas-match-release")
        else:
            if baseline_error is not None:
                report("panel.accounting.L", "PASS", "candidate-accounting-independent-of-baseline")
                report("panel.parity", "BLOCKED", "official-baseline-failed")
            elif actual != reference:
                report("panel.accounting.L", "FAIL", "panel-per-mapping-byte-count-differs-from-release")
                report("run", "FAIL", "candidate-accounting-differs-from-release")
                return 1
            else:
                report("panel.accounting.L", "PASS", "per-mapping-byte-deltas-match-release")

    report("run", "PASS", f"{scope}-matrix")
    return 0


if __name__ == "__main__":
    parser = Arguments(prog="panel_cli_e2e", allow_abbrev=False)
    parser.add_argument("--scope", choices=("supported", "vendor"), default="supported")
    parser.add_argument("upstream")
    parser.add_argument("candidate")
    parser.add_argument("panel")
    try:
        os.umask(0o077)
        args = parser.parse_args()
        sys.exit(asyncio.run(run(args.upstream, args.candidate, args.panel, args.scope)))
    except (CheckFailed, OSError) as exc:
        report("panel.setup", "FAIL", str(exc) if isinstance(exc, CheckFailed) else "local-resource-unavailable")
    except Exception:
        report("panel.setup", "FAIL", "internal-error")
    sys.exit(1)
