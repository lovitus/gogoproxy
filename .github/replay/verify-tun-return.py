import runpy
import sys
import traceback


script, executable, namespace, phase = sys.argv[1:]
try:
    runpy.run_path(script)["suite"](executable, namespace, "tun")
except Exception as exc:
    frames = [(frame, line) for frame, line in traceback.walk_tb(exc.__traceback__)
              if frame.f_code.co_filename == script]
    levels = {frame.f_code.co_name: frame for frame, _ in frames}
    mode = levels["exercise"].f_locals if "exercise" in levels else {}
    print(phase, type(exc).__name__, *(f"{f.f_code.co_name}.{n}" for f, n in frames),
          mode.get("stack"), mode.get("via_socks"), flush=True)
    if isinstance(exc, ValueError) and str(exc).replace("-", "").isascii() and str(exc).replace("-", "").isalpha():
        print("criterion", str(exc), flush=True)
    if isinstance(exc, OSError):
        print("errno", exc.errno, flush=True)
    matched = (phase == "old" and isinstance(exc, ValueError) and str(exc) == "application-payload"
               and mode.get("stack") == "system" and mode.get("via_socks") is True
               and "verify" in levels and "tcp_udp_roundtrip" in levels)
    raise SystemExit(0 if matched else 1)
print(phase, "all-six-tun-paths-passed", flush=True)
raise SystemExit(0 if phase == "new" else 1)
