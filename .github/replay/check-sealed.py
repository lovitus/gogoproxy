import asyncio
import runpy
import tempfile
from types import SimpleNamespace


s = runpy.run_path("/suite/tunnel_cli_e2e.py")


async def main():
    binaries = s["preflight"](SimpleNamespace(upstream="/suite/upstream", candidate="/suite/candidate"))
    failed = False
    for matrix in ("UUU", "LLL", "ULU", "LUL", "LUU", "UUL"):
        with tempfile.TemporaryDirectory() as work:
            try:
                async with asyncio.timeout(55):
                    await s["one_case"](binaries, s["FAMILIES"]["mux"], matrix, "tcp-reuse-p2p", "plain", [], work, reuse_udp=True)
                print(matrix, "pass", flush=True)
            except (TimeoutError, OSError, s["CheckFailed"]) as exc:
                print(matrix, "baseline-fail" if matrix == "UUU" else "fail",
                      str(exc) if isinstance(exc, s["CheckFailed"]) else type(exc).__name__, flush=True)
                failed = True
    return int(failed)


raise SystemExit(asyncio.run(main()))
