"""Inspect fresh, unmodified vendor applications inside a restricted namespace."""

from contextlib import closing
import hashlib
from html.parser import HTMLParser
import http.client
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import traceback
from urllib.parse import urlsplit


class Resources(HTMLParser):
    def __init__(self):
        super().__init__()
        self.urls = []

    def handle_starttag(self, tag, attributes):
        attrs = dict(attributes)
        name = "src" if tag in ("script", "img") else "href" if tag == "link" else None
        if name and attrs.get(name):
            self.urls.append(attrs[name])


def request(path):
    with closing(http.client.HTTPConnection("127.0.0.1", 32080, timeout=8)) as connection:
        connection.request("GET", path)
        response = connection.getresponse()
        body = response.read(2 * 1024 * 1024 + 1)
        if len(body) > 2 * 1024 * 1024:
            raise ValueError("response-limit")
        return response.status, response.getheaders(), body


def save_reply(destination, name, reply):
    status, headers, body = reply
    (destination / (name + ".body")).write_bytes(body)
    (destination / (name + ".json")).write_text(json.dumps({"status": status, "headers": headers}))


def observe(name, executable, output):
    destination = output / name
    destination.mkdir(mode=0o700)
    verdict = {"application": name, "started": False, "http_status": None,
               "network_interfaces": len(socket.if_nameindex())}
    with tempfile.TemporaryDirectory() as work:
        config = Path("/etc/gpa") if name == "cluster-v23" else Path(work) / "config"
        config.mkdir(mode=0o700, exist_ok=True)
        process = None
        try:
            with (destination / "process.log").open("wb") as log:
                process = subprocess.Popen([executable], cwd=work, stdin=subprocess.DEVNULL,
                                           stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
                                           env={**os.environ, "GPA_CFG_DIR": str(config)})
                verdict["started"] = True
                reply = None
                for delay in (30, 60):
                    time.sleep(delay)
                    if process.poll() is not None:
                        break
                    try:
                        reply = request("/login/index")
                        break
                    except (OSError, http.client.HTTPException):
                        continue
                verdict["exit_code"] = process.poll()
                if reply is not None:
                    save_reply(destination, "login", reply)
                    verdict["http_status"] = reply[0]
                    verdict["login_body_sha256"] = hashlib.sha256(reply[2]).hexdigest()
                    resources = Resources()
                    resources.feed(reply[2].decode("utf-8", errors="replace"))
                    paths = []
                    for address in resources.urls:
                        url = urlsplit(address)
                        if url.scheme or url.netloc or not url.path.startswith("/"):
                            continue
                        path = url.path + ("?" + url.query if url.query else "")
                        if path not in paths:
                            paths.append(path)
                    for index, path in enumerate(paths[:30]):
                        save_reply(destination, f"resource-{index}", request(path))
                    (destination / "resource-paths.json").write_text(json.dumps(paths[:30]))
                    save_reply(destination, "index", request("/"))
        except Exception:
            verdict["error"] = "bootstrap-observer-error"
            (destination / "observer-error.txt").write_text(traceback.format_exc())
        finally:
            if process is not None:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    process.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=5)
                verdict["final_exit_code"] = process.returncode
            paths = []
            for path in sorted(config.rglob("*")):
                if not path.is_file() or path.is_symlink():
                    continue
                relative = path.relative_to(config)
                paths.append(str(relative))
                if path.suffix in (".toml", ".json", ".txt", ".log") and path.stat().st_size <= 4 * 1024 * 1024:
                    target = destination / "config" / relative
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(path, target)
                with path.open("rb") as stream:
                    sqlite = stream.read(16) == b"SQLite format 3\0"
                if sqlite:
                    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
                        schema = db.execute("SELECT type, name, sql FROM sqlite_schema WHERE sql IS NOT NULL").fetchall()
                    target = destination / ("schema-" + hashlib.sha256(str(relative).encode()).hexdigest()[:12] + ".json")
                    target.write_text(json.dumps(schema))
            (destination / "config-paths.json").write_text(json.dumps(paths))
            verdict["config_file_count"] = len(paths)
    verdict["controller_ready"] = verdict.get("http_status") == 200
    (destination / "verdict.json").write_text(json.dumps(verdict, sort_keys=True))
    print(json.dumps(verdict, sort_keys=True), flush=True)
    return verdict["controller_ready"]


if __name__ == "__main__":
    os.umask(0o077)
    destination = Path(sys.argv[1])
    applications = (("free-v53", "/suite/free-panel"), ("cluster-v23", "/suite/cluster-panel"))
    if len(sys.argv) == 3:
        applications = tuple(pair for pair in applications if pair[0] == sys.argv[2])
        if not applications:
            raise SystemExit("unknown application")
    outcomes = [observe(label, binary, destination) for label, binary in applications]
    raise SystemExit(0 if all(outcomes) else 1)
