"""One hosted TCP observation per server/bridge/client combination, on isolated loopback."""

import asyncio
from collections import Counter
import contextlib
import runpy
import secrets
import signal
import socket
import tempfile
from types import SimpleNamespace


suite = runpy.run_path("/suite/tunnel_cli_e2e.py")
CheckFailed = suite["CheckFailed"]
report = suite["report"]
PHASES = ("startup", "warm-business", "sealed-business", "teardown")


class OpenUntilWarmReplyDiscovery(suite["DiscoveryFixture"]):
    """The original client can use a separate startup socket before its first business lookup."""

    def __init__(self, stage, roles):
        # The fixture's map policy admits every pre-seal hello. Its ordinary
        # sealed check still drops and counts every later hello, even a duplicate.
        super().__init__("map")
        self.stage = stage
        self.roles = roles
        self.phase = "startup"
        self.peer_ids = {}
        self.counts = {phase: Counter() for phase in PHASES}

    def datagram_received(self, data, peer):
        if data != b"hello":
            return super().datagram_received(data, peer)
        phase = self.phase
        if self.sealed and phase != "teardown":
            phase = "sealed-business"
        if self.sealed:
            owners = self.udp_owners(peer)  # The base class drops these without an owner lookup.
        super().datagram_received(data, peer)
        if not self.sealed:
            owners = self.discovery_owners[peer]  # Sampled by the fixture before sending its response.
        owner = owners[0] if len(owners) == 1 else ("ambiguous" if owners else "unknown")
        self.counts[phase][owner] += 1
        index = self.peer_ids.setdefault(peer, len(self.peer_ids) + 1)
        action = "denied" if self.sealed else "answered"
        report(self.stage + ".hello", "INFO", f"{self.hellos}.{phase}.{owner}.peer-{index}.{action}")

    def report_counts(self):
        for phase, counts in self.counts.items():
            by_owner = ".".join(f"{role}-{counts[role]}" for role in ("server", "client", "unknown", "ambiguous"))
            report(self.stage + ".counts", "INFO", f"{phase}.hellos-{counts.total()}.{by_owner}")
        report(self.stage + ".discovery", "INFO",
               f"sealed-{int(self.sealed)}.answered-peers-{len(self.discovery_peers)}.late-hellos-{self.late_hellos}")


async def observe(binaries, matrix):
    stage = "native-reuse." + matrix
    roles = {}
    discovery = OpenUntilWarmReplyDiscovery(stage, roles)
    host = suite["LOOPBACK"]
    server, bridge_cmd, client = suite["FAMILIES"]["mux"]
    transport = None
    flow_error = None
    drained = False
    with tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as stack:
        def reserve(kind=socket.SOCK_STREAM):
            sock = stack.enter_context(socket.socket(socket.AF_INET, kind))
            sock.bind((host, 0))
            sock.setblocking(False)
            return sock

        try:
            async with asyncio.timeout(45):
                bridge_guard, udp_guard = stack.enter_context(suite["dns_listen_sockets"]())
                bridge = bridge_guard.getsockname()
                parent = f"{host}:{bridge[1]}"
                entry_guards = (reserve(), reserve())
                entries = tuple(guard.getsockname() for guard in entry_guards)
                targets = (reserve(), reserve())
                routes = []
                for entry, target in zip(entries, targets, strict=True):
                    target.listen(1)
                    routes.extend(["-r", f"ptcp://{host}:{entry[1]}@{host}:{target.getsockname()[1]}"])

                alternate = reserve(socket.SOCK_DGRAM)
                alternate_port = str(alternate.getsockname()[1])
                alternate.close()
                bridge_guard.close()
                await suite["spawn"](roles, "bridge", binaries[matrix[1]],
                                     [bridge_cmd, "-t", "tcp", "--p2p", "--p2p-port", alternate_port, "-p", parent],
                                     work)
                await asyncio.sleep(suite["BRIDGE_HEAD_START"])
                if suite["dns_cli_state"](roles["bridge"], bridge[1]) != "owned-listener-live":
                    raise CheckFailed("reuse-bridge-listener-unavailable")
                transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
                    lambda: discovery, sock=udp_guard.dup())
                stack.callback(transport.close)
                endpoint = ["-T", "tcp", "--k", secrets.token_hex(12), "--p2p", "-P", parent]
                await suite["spawn"](roles, "client", binaries[matrix[2]], [client, *endpoint], work)
                for guard in entry_guards:
                    guard.close()
                await suite["spawn"](roles, "server", binaries[matrix[0]], [server, *endpoint, *routes], work)
                await asyncio.sleep(suite["ROUTE_HEAD_START"])
                for role, proc in roles.items():
                    if proc.returncode is not None:
                        raise CheckFailed(f"{role}-exited-before-request")

                # Drain datagrams already queued before issuing the first application request.
                # Labels describe receive windows. A port alone cannot prove why its owner sent a hello.
                try:
                    await discovery.drain()
                except TimeoutError:
                    raise CheckFailed("reuse-discovery-observer-unconfirmed") from None
                discovery.phase = "warm-business"
                report(stage + ".warm", "START", "first-application-request")
                await suite["reused_tcp_exchange"](targets, entries, bridge, roles, discovery, stage, single_session=True)
                if any(proc.returncode is not None for proc in roles.values()):
                    raise CheckFailed("role-exited-during-exchange")
        except CheckFailed as exc:
            flow_error = str(exc)
        except TimeoutError:
            flow_error = "observer-case-deadline"
        except PermissionError:
            flow_error = "fixture-permission-denied"
        except (OSError, EOFError):
            flow_error = "socket-io"
        finally:
            discovery.phase = "teardown"
            try:
                # Keep PIDs available to the receiver and the bridge alive through the final marker.
                await suite["finish"]({name: proc for name, proc in roles.items() if name != "bridge"})
                if transport is not None:
                    try:
                        await discovery.drain()
                        drained = True
                    except (CheckFailed, TimeoutError, OSError):
                        pass
            finally:
                try:
                    await suite["finish"]({"bridge": roles["bridge"]} if "bridge" in roles else {})
                finally:
                    discovery.report_counts()

    failure = "BASELINE_FAIL" if matrix == "UUU" else "FAIL"
    if flow_error:
        report(stage + ".exchange", failure, flow_error)
    else:
        report(stage + ".exchange", "PASS", "two-targets-reverse-replies-eof-and-surviving-stream")
    if discovery.late_hellos:
        report(stage + ".discovery", failure, "new-hello-after-warmup")
    if not drained:
        report(stage, "BLOCKED", "discovery-drain-unconfirmed")
    elif not discovery.sealed:
        report(stage, "BLOCKED", "two-target-allocation-unobserved-before-seal")
    elif flow_error in ("observer-case-deadline", "fixture-permission-denied", "socket-ownership-unavailable"):
        report(stage, "BLOCKED", flow_error)
    elif flow_error or discovery.late_hellos:
        report(stage, failure, flow_error or "reuse-attempted-new-address-discovery")
    else:
        report(stage, "PASS", "two-direct-targets-without-post-warm-discovery-in-this-ordering")
        return True
    return False


async def main():
    loop = asyncio.get_running_loop()
    task = asyncio.current_task()

    def cancel_once():
        if not task.cancelling():
            task.cancel()

    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, cancel_once)
    try:
        async with asyncio.timeout(180):
            binaries = suite["preflight"](SimpleNamespace(upstream="/suite/upstream", candidate="/suite/new"))
            if suite["EXCHANGE_TIMEOUT"] != 12:
                raise CheckFailed("fixture-exchange-deadline-must-be-12s")
            results = []
            for matrix in ("UUU", "LLL", "LUL"):
                results.append(await observe(binaries, matrix))
            return int(not all(results))
    except CheckFailed as exc:
        report("native-reuse.run", "BLOCKED", str(exc))
    except (asyncio.CancelledError, TimeoutError):
        report("native-reuse.run", "BLOCKED", "run-interrupted-or-deadline")
    except OSError:
        report("native-reuse.run", "BLOCKED", "fixture-resource-unavailable")
    finally:
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.remove_signal_handler(sig)
    return 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
