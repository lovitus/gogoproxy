"""Exercise the native updater on disposable Linux, macOS and Windows executables."""

import contextlib
import gzip
import hashlib
import http.server
import io
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading


def archive(entries):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz", compresslevel=1) as tar:
        for name, data in entries:
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            tar.addfile(entry, io.BytesIO(data))
    return out.getvalue()


@contextlib.contextmanager
def serve(data):
    requests = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *_):
            pass

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}/release", requests
        finally:
            server.shutdown()
            thread.join()


def exercise(binary, expect_failure, data, pin, expected_digest):
    with tempfile.TemporaryDirectory() as work, serve(data) as (url, requests):
        directory = Path(work)
        installed = directory / ("proxy.exe" if sys.platform == "win32" else "proxy")
        shutil.copyfile(binary, installed)
        installed.chmod(0o750)
        before = installed.stat()
        with installed.open("rb") as stream:
            original = hashlib.file_digest(stream, "sha256").digest()
        args = [str(installed), "update", "-f", "--url", url]
        if pin:
            args += ["--sha256", pin]
        result = subprocess.run(args, cwd=work, capture_output=True, timeout=20)
        after = installed.stat()
        with installed.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").digest()
        if requests != ["/release"] or digest != (original if expect_failure else expected_digest):
            return False
        if after.st_mode != before.st_mode:
            return False
        leftovers = set(directory.iterdir()) - {installed}
        if expect_failure:
            return result.returncode != 0 and before.st_ino == after.st_ino and not leftovers
        if leftovers:
            if sys.platform != "win32" or len(leftovers) != 1:
                return False
            backup = leftovers.pop()
            previous = backup / installed.name
            if not backup.name.startswith(".proxy-backup-") or list(backup.iterdir()) != [previous]:
                return False
            with previous.open("rb") as stream:
                if hashlib.file_digest(stream, "sha256").digest() != original:
                    return False
        version = subprocess.run([str(installed), "--version"], capture_output=True, timeout=5)
        return result.returncode == 0 and version.returncode == 0 and b"version" in version.stdout.lower()


def suite(binary):
    image = binary.read_bytes()
    wrong_arch = bytearray(image)
    outside_memory = bytearray(image)
    updated = image + b"\0goproxy-cli-update-fixture\n"
    if sys.platform == "linux" and image[:4] == b"\x7fELF":
        order = "<" if image[5] == 1 else ">"
        machine = struct.unpack_from(order + "H", image, 18)[0]
        struct.pack_into(order + "H", wrong_arch, 18, 183 if machine != 183 else 62)
        wide = image[4] == 2
        word = "Q" if wide else "I"
        entry, table = struct.unpack_from(order + word * 2, image, 24)
        stride, count = struct.unpack_from(order + "HH", image, 54 if wide else 42)
        for idx in range(count):
            start = table + idx * stride
            kind, = struct.unpack_from(order + "I", image, start)
            flags, = struct.unpack_from(order + "I", image, start + (4 if wide else 24))
            base, = struct.unpack_from(order + word, image, start + (16 if wide else 8))
            file_size, = struct.unpack_from(order + word, image, start + (32 if wide else 16))
            if kind == 1 and flags & 1 and base <= entry < base + file_size:
                struct.pack_into(order + word, outside_memory, start + (40 if wide else 20), entry - base)
                break
        else:
            raise ValueError("native-elf-entry-required")
        name = "proxy"
    elif sys.platform == "darwin" and image[:4] == b"\xcf\xfa\xed\xfe":
        cpu, = struct.unpack_from("<I", image, 4)
        arm64, amd64 = 0x0100000C, 0x01000007
        struct.pack_into("<I", wrong_arch, 4, amd64 if cpu == arm64 else arm64)
        commands, = struct.unpack_from("<I", image, 16)
        pos = 32
        for _ in range(commands):
            cmd, size = struct.unpack_from("<II", image, pos)
            if cmd == 0x80000028:  # LC_MAIN
                struct.pack_into("<Q", outside_memory, pos + 8, 0)
                break
            if cmd == 5 and cpu == amd64 and struct.unpack_from("<II", image, pos + 8) == (4, 42):
                struct.pack_into("<Q", outside_memory, pos + 16 + 16*8, 0)
                break
            pos += size
        else:
            raise ValueError("native-macho-entry-required")
        # Changing an ad-hoc identifier produces a distinct runnable image
        # without appending bytes after the Mach-O code signature.
        with tempfile.TemporaryDirectory() as work:
            signed = Path(work) / "proxy"
            shutil.copy2(binary, signed)
            subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", "--identifier",
                            "org.goproxy.update-fixture", signed], check=True, capture_output=True, timeout=15)
            subprocess.run(["/usr/bin/codesign", "--verify", "--strict", signed],
                           check=True, capture_output=True, timeout=15)
            updated = signed.read_bytes()
            if updated == image:
                raise ValueError("distinct-macho-image-required")
        name = "proxy"
    elif sys.platform == "win32" and image[:2] == b"MZ":
        pe = struct.unpack_from("<I", image, 0x3c)[0]
        if image[pe:pe + 4] != b"PE\0\0":
            raise ValueError("native-pe-required")
        machine = struct.unpack_from("<H", image, pe + 4)[0]
        struct.pack_into("<H", wrong_arch, pe + 4, 0xAA64 if machine != 0xAA64 else 0x8664)
        entry, = struct.unpack_from("<I", image, pe + 24 + 16)
        count, = struct.unpack_from("<H", image, pe + 6)
        optional_size, = struct.unpack_from("<H", image, pe + 20)
        for idx in range(count):
            section = pe + 24 + optional_size + idx * 40
            virtual_size, base, raw_size = struct.unpack_from("<III", image, section + 8)
            flags, = struct.unpack_from("<I", image, section + 36)
            if flags & 0x20000000 and base <= entry < base + min(virtual_size, raw_size):
                # Leave the entry byte on disk, just beyond the declared virtual extent.
                offset = max(1, entry - base)
                if offset >= raw_size:
                    raise ValueError("native-pe-section-too-small")
                struct.pack_into("<I", outside_memory, pe + 24 + 16, base + offset)
                struct.pack_into("<I", outside_memory, section + 8, offset)
                break
        else:
            raise ValueError("native-pe-entry-required")
        name = "proxy.exe"
    else:
        raise ValueError("native-executable-required")
    expected_digest = hashlib.sha256(updated).digest()
    tar = archive([("dist/" + name, updated)])
    broken_crc = bytearray(tar)
    broken_crc[-8] ^= 1
    # Verify that the damaged fixture still contains the image up to its trailer.
    try:
        gzip.decompress(broken_crc)
    except gzip.BadGzipFile:
        pass
    else:
        raise ValueError("invalid-corruption-fixture")
    pinned = hashlib.sha256(tar).hexdigest()
    cases = [
        ("truncated-executable", True, image[:64], ""),
        ("wrong-architecture", True, wrong_arch, ""),
        ("entry-outside-loaded-section", True, outside_memory, ""),
        ("gzip-trailer", True, broken_crc, ""),
        ("ambiguous-members", True, archive([(name, image), ("dist/" + name, b"other")]), ""),
        ("wrong-digest", True, tar, "0" * 64),
        ("verified-release", False, tar, pinned),
    ]
    ok = True
    for name, failure, blob, pin in cases:
        passed = exercise(binary, failure, blob, pin, expected_digest)
        print(f"stage=update.{name} result={'PASS' if passed else 'FAIL'} criterion=installed-image-on-disk", flush=True)
        ok &= passed
    return ok


if __name__ == "__main__":
    try:
        passed = suite(Path(sys.argv[1]).resolve(strict=True))
    except (ValueError, OSError, subprocess.SubprocessError):
        print("stage=update result=FAIL criterion=fixture-or-process", flush=True)
        sys.exit(1)
    sys.exit(0 if passed else 1)
