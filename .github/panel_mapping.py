"""Observe UI-created mappings and external-server accounting; never seed data."""

import asyncio
from contextlib import ExitStack, closing
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

from panel_cli_e2e import TRANSFER_SIZES, counters, find_panel_db, transfer
from tunnel_cli_e2e import CheckFailed, REPLY_SIZE, REQUEST_SIZE, finish, owned_sockets, preflight, spawn, udp_exchange


ROOT = "http://127.0.0.1:32080"
OUTPUT = Path("/evidence")


async def switch(page, name, enabled):
    control = page.locator(f'input[name="{name}"]')
    if await control.is_checked() != enabled:
        await control.locator("..").click()
    if await control.is_checked() != enabled:
        raise CheckFailed("panel-switch-did-not-change")


async def submit(page, operation, kind, name):
    async with page.expect_response(lambda r: r.request.method == "POST" and
                                   urlsplit(r.url).path == f"/service/{operation}" and
                                   parse_qs(urlsplit(r.url).query).get("type") == [kind]) as pending:
        await page.locator(f'button[onclick*="/service/{operation}?"]').click()
    reply = await pending.value
    payload = await reply.json()
    (OUTPUT / f"{name}-response.json").write_text(json.dumps(payload))
    if reply.status != 200 or payload.get("code") != 1:
        raise CheckFailed("panel-form-not-accepted")


async def action(page, operation, kind, capture, name, row=None):
    scope = row if row is not None else page
    control = scope.locator(f'a[onclick*="/service/{operation}?type={kind}&"]')
    if await control.count() != 1:
        raise CheckFailed("panel-service-action-not-unique")
    await control.click()
    async with page.expect_response(lambda r: r.request.method == "POST" and
                                   urlsplit(r.url).path == f"/service/{operation}" and
                                   parse_qs(urlsplit(r.url).query).get("type") == [kind]) as pending:
        await page.locator(".jconfirm-buttons button.btn-primary").click()
    reply = await pending.value
    payload = await reply.json()
    (OUTPUT / f"{name}-response.json").write_text(json.dumps(payload))
    if reply.status != 200 or payload.get("code") != 1:
        raise CheckFailed("panel-service-action-not-accepted")
    await capture(page, name)


async def exercise(page, structure, config, process, work, result, capture):
    binaries = preflight(SimpleNamespace(upstream="/suite/upstream", candidate="/suite/new"))
    protocol = os.environ.get("PANEL_PROTOCOL", "tcp")
    if protocol not in ("tcp", "udp"):
        raise CheckFailed("unsupported-panel-mapping-protocol")
    result["mapping_protocol"] = protocol
    socket_type = socket.SOCK_DGRAM if protocol == "udp" else socket.SOCK_STREAM
    udp_payload_bytes = 2 * sum(REQUEST_SIZE + REPLY_SIZE + 2 * i for i in range(2))
    links = [link["href"] for link in structure["links"]
             if urlsplit(link["href"]).path == "/service/list" and
             parse_qs(urlsplit(link["href"]).query).get("type") == ["server"] and
             not urlsplit(link["href"]).netloc]
    if len(links) != 1:
        raise CheckFailed("panel-nat-navigation-not-unique")
    listing = ROOT + links[0]
    children = {}
    with ExitStack() as sockets:
        def reserve(kind=socket.SOCK_STREAM):
            sock = sockets.enter_context(socket.socket(type=kind))
            sock.bind(("127.0.0.1", 0))
            return sock

        bridge_guard = reserve()
        bridge_port = bridge_guard.getsockname()[1]
        guards = [reserve(socket_type), reserve(socket_type)]
        entries = [guard.getsockname()[1] for guard in guards]
        origins = [reserve(socket_type), reserve(socket_type)]
        for origin in origins:
            if protocol == "tcp":
                origin.listen(2)
            origin.setblocking(False)
        client_key = secrets.token_hex(12)
        ids = []
        result["mapping_stage"] = "bridge-form"
        await page.goto(listing, wait_until="networkidle")
        await capture(page, "nat-list-initial")
        await page.locator('a[href^="/service/edit?type=bridge&"]').click()
        await capture(page, "bridge-form")
        await page.locator('[name="args_port"]').fill(str(bridge_port))
        await page.locator('[name="args_local_type"]').select_option("tcp")
        await page.locator('[name="args_client_keys"]').fill(client_key)
        await switch(page, "auto_start", True)
        await page.locator('[name="args_p2p"]').select_option("0")
        bridge_guard.close()
        await submit(page, "modify", "bridge", "bridge-save")
        await page.goto(listing, wait_until="networkidle")
        if await page.locator('a[onclick*="/service/start?type=bridge&"]').count():
            await action(page, "start", "bridge", capture, "bridge-start")

        result["mapping_stage"] = "mapping-forms"
        for index in range(2):
            marker = f"hosted-mapping-{index + 1}"
            await page.goto(listing, wait_until="networkidle")
            await page.locator('a[href="/service/add?type=server"]').click()
            await capture(page, f"mapping-{index}-form")
            fields = {"args_port": str(entries[index]),
                      "args_client_addr": f"127.0.0.1:{origins[index].getsockname()[1]}",
                      "args_client_key": client_key, "comment": marker}
            for name, value in fields.items():
                await page.locator(f'[name="{name}"]').fill(value)
            await page.locator('[name="args_protocol"]').select_option(protocol)
            await switch(page, "auto_start", False)
            guards[index].close()
            await submit(page, "save", "server", f"mapping-{index}-save")
            await page.goto(listing, wait_until="networkidle")
            row = page.locator("tr").filter(has=page.locator('a[href^="/service/edit?type=server&"]')).filter(has_text=marker)
            if await row.count() != 1:
                raise CheckFailed("saved-mapping-not-visible")
            edit = await row.locator('a[href^="/service/edit?type=server&"]').get_attribute("href")
            mapping_id = parse_qs(urlsplit(edit).query).get("service_id", [])
            if len(mapping_id) != 1 or not mapping_id[0].isdigit():
                raise CheckFailed("mapping-id-not-issued-by-panel")
            ids.append(int(mapping_id[0]))
            if await row.locator('a[onclick*="/service/stop?type=server&"]').count():
                await action(page, "stop", "server", capture, f"mapping-{index}-stop", row)
            await page.goto(ROOT + edit, wait_until="networkidle")
            await capture(page, f"mapping-{index}-readback")
            for name, value in fields.items():
                if await page.locator(f'[name="{name}"]').input_value() != value:
                    raise CheckFailed("mapping-form-readback-mismatch")
            if await page.locator('[name="args_protocol"]').input_value() != protocol:
                raise CheckFailed("mapping-protocol-readback-mismatch")
        if len(set(ids)) != 2:
            raise CheckFailed("mapping-ids-not-distinct")
        database = find_panel_db(config)
        with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
            rows = db.execute("SELECT service_id, args FROM gpa_service WHERE type='server'").fetchall()
        if {row[0] for row in rows} != set(ids):
            raise CheckFailed("ui-mapping-database-mismatch")
        if counters(database, ids) != [0, 0]:
            raise CheckFailed("fresh-mappings-have-nonzero-counters")
        (OUTPUT / "created-mappings.json").write_text(json.dumps({"ids": ids, "rows": rows}))
        result["ui_created_mappings"] = 2
        result["mapping_readback"] = True
        await page.goto(listing, wait_until="networkidle")
        await capture(page, "mappings-created")
        # No statistics page polling during transfer; the same real session is
        # retained by the parent context for the final authenticated readback.
        await page.goto("about:blank")
        for guard in guards:
            guard.close()

        async def start_servers(label, with_id):
            for index, entry in enumerate(entries if with_id else entries[:1]):
                args = ["server", "-T", "tcp", "-P", f"127.0.0.1:{bridge_port}",
                        "--k", client_key, "-r",
                        f"{protocol}://127.0.0.1:{entry}@127.0.0.1:{origins[index].getsockname()[1]}"]
                if with_id:
                    args += ["--server-id", str(ids[index])]
                await spawn(children, f"server-{index}", binaries[label], args, work)
            await asyncio.sleep(30)
            if process.poll() is not None or any(p.returncode is not None for p in children.values()):
                raise CheckFailed("panel-path-process-exited")
            if not any(f.local_port == bridge_port and f.state == "0A"
                       for f in owned_sockets(process.pid, "tcp")):
                raise CheckFailed("ui-configured-bridge-not-listening")
            for index, entry in enumerate(entries if with_id else entries[:1]):
                if not any(f.local_port == entry and f.state == ("07" if protocol == "udp" else "0A")
                           for f in owned_sockets(children[f"server-{index}"].pid, protocol)):
                    raise CheckFailed("external-server-not-listening")

        async def send(index):
            roles = {"bridge": process, "client": children["client"], "server": children[f"server-{index}"]}
            if protocol == "tcp":
                await transfer(roles, entries[index], origins[index], bridge_port, TRANSFER_SIZES[index])
                return

            def verify_target(peer):
                target_port = origins[index].getsockname()[1]
                if peer[0] != "127.0.0.1" or not any(
                        f.local_port == peer[1] and f.remote_port in (0, target_port)
                        for f in owned_sockets(roles["client"].pid, "udp")):
                    raise CheckFailed("panel-udp-origin-client-process")
                if not any(f.local_port == entries[index] and f.state == "07"
                           for f in owned_sockets(roles["server"].pid, "udp")):
                    raise CheckFailed("panel-udp-entry-server-process")
                # Free's bridge binds a wildcard address. Match its real owned
                # peers, without requiring a loopback-only listening address.
                panel_peers = {f.remote_port for f in owned_sockets(process.pid, "tcp")
                               if f.local_port == bridge_port and f.state == "01"}
                for role in ("server", "client"):
                    if not any(f.local_port in panel_peers and f.remote_port == bridge_port and f.state == "01"
                               for f in owned_sockets(roles[role].pid, "tcp")):
                        raise CheckFailed("panel-udp-bridge-peer-process")

            await udp_exchange("udp-sources", origins[index], ("127.0.0.1", entries[index]),
                               ("127.0.0.1", bridge_port), roles, verify_target=verify_target)

        async def stop_servers():
            servers = {name: child for name, child in children.items() if name.startswith("server-")}
            await finish(servers)
            for name in servers:
                del children[name]

        try:
            await spawn(children, "client", binaries["U"], ["client", "-T", "tcp", "-P",
                        f"127.0.0.1:{bridge_port}", "--k", client_key], work)
            result["mapping_stage"] = "missing-mapping-id-control"
            await start_servers("L", False)
            control_before = counters(database, ids)
            await send(0)
            await stop_servers()
            await asyncio.sleep(30)
            if counters(database, ids) != control_before:
                raise CheckFailed("unmapped-server-charged-ui-mapping")
            result["unmapped_transfer_succeeded"] = True
            result["unmapped_accounting_rejected"] = True

            measurements = {}
            observations = []
            for label in ("U", "L"):
                result["mapping_stage"] = f"external-server-{label}"
                await start_servers(label, True)
                deltas = []
                for index in range(2):
                    before = counters(database, ids)
                    await send(index)
                    name = f"server-{index}"
                    await finish({name: children.pop(name)})
                    previous = None
                    for delay in (30, 60):
                        await asyncio.sleep(delay)
                        if process.poll() is not None:
                            raise CheckFailed("panel-exited-before-accounting")
                        after = counters(database, ids)
                        observations.append({"binary": label, "mapping": index + 1,
                                             "wait_seconds": delay, "before": before, "after": after})
                        (OUTPUT / "accounting-observations.json").write_text(json.dumps(observations))
                        if after[1 - index] != before[1 - index]:
                            raise CheckFailed("panel-charged-idle-mapping")
                        delta = after[index] - before[index]
                        minimum = udp_payload_bytes if protocol == "udp" else min(TRANSFER_SIZES[index])
                        if delta < minimum:
                            raise CheckFailed("panel-active-mapping-did-not-accrue-transfer")
                        if previous is not None and previous != delta:
                            raise CheckFailed("panel-mapping-counter-not-settled")
                        previous = delta
                    deltas.append(previous)
                measurements[label] = deltas
                await stop_servers()
                (OUTPUT / "accounting.json").write_text(json.dumps(measurements))
            if measurements["U"] != measurements["L"]:
                raise CheckFailed("panel-per-mapping-byte-count-differs-from-release")
            expected = [control_before[i] + measurements["U"][i] + measurements["L"][i] for i in range(2)]
            if counters(database, ids) != expected:
                raise CheckFailed("panel-mapping-total-includes-unattributed-bytes")
            result["reference_deltas"] = measurements["U"]
            result["candidate_deltas"] = measurements["L"]
            result["idle_mapping_unchanged"] = True
            result["accounting_matches_release"] = True
            result["total_mapping_accounting_exact"] = True
            if protocol == "udp":
                result["udp_sources_per_mapping"] = 2
                result["udp_rounds_per_source"] = 2
                result["udp_reverse_replies_verified"] = True
            await page.goto(listing, wait_until="networkidle")
            await capture(page, "mappings-after-transfer")
            if await page.locator('a[href^="/service/edit?type=server&"]').count() != 2:
                raise CheckFailed("mapping-list-lost-after-transfer")
            result["mapping_stage"] = "complete"
        finally:
            await finish(children)
