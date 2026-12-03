"""Preserve error classes and source locations without publishing child output."""

import asyncio
import os
from pathlib import Path
import runpy
import subprocess
import sys
import traceback


phase, service, script, *args = sys.argv[1:]
entry = runpy.run_path(script)
try:
    if service == "tun":
        entry["suite"](args[0], args[1], "tun")
        rc = 0
    else:
        rc = asyncio.run(entry["run"](*args))
except Exception as exc:
    frames = [(f.name, f.lineno) for f in traceback.extract_tb(exc.__traceback__) if f.filename == script]
    print(phase, service, type(exc).__name__, " ".join(f"{name}.{line}" for name, line in frames), flush=True)
    if isinstance(exc, OSError):
        print("errno", exc.errno, flush=True)
    old_panel = service == "panel" and isinstance(exc, UnboundLocalError) and frames[-1][0] == "login_page"
    old_tun = service == "tun" and isinstance(exc, FileNotFoundError) and (
        exc.filename == "/sys/class/net/gp-test/statistics/rx_packets")
    if old_tun:
        print("tun-counter-outside-namespace", flush=True)
    if isinstance(exc, subprocess.TimeoutExpired):
        print("child-timeout", flush=True)
    if isinstance(exc, ValueError) and str(exc).replace("-", "").isalpha() and str(exc).isascii():
        print("criterion", str(exc), flush=True)
    rc = 0 if phase == "old" and (old_panel or old_tun) else 1
else:
    if phase == "old":
        rc = 1
    print(phase, service, "exit", rc, flush=True)
raise SystemExit(rc)
