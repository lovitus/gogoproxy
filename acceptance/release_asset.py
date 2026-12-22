"""Select a native public Release executable and verify its source before use."""

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile


def require(ok, criterion):
    if not ok:
        raise SystemExit(f"stage=release result=FAIL criterion={criterion}")


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def fetch(platform, output):
    repo = os.environ["GITHUB_REPOSITORY"]
    tag = os.environ["RELEASE_TAG"]
    require(re.fullmatch(r"v[0-9][0-9A-Za-z.+-]*", tag), "release-tag-input")
    ref = f"refs/tags/{tag}"
    # Resolve both lightweight tags and annotated tags without consulting a
    # same-named branch or the release's default target_commitish.
    remote = f"https://github.com/{repo}"
    lines = subprocess.check_output(
        ["git", "ls-remote", "--tags", remote + ".git", ref, ref + "^{}"],
        text=True, timeout=30).splitlines()
    refs = {name: sha for sha, name in (line.split() for line in lines)}
    revision = refs.get(ref + "^{}", refs.get(ref, ""))
    require(re.fullmatch("[0-9a-f]{40}", revision), "release-tag-commit")

    curl = ["curl", "--fail", "--silent", "--show-error", "--location",
            "--proto", "=https", "--proto-redir", "=https", "--max-redirs", "5",
            "--connect-timeout", "15", "--max-time", "120"]
    release = json.loads(subprocess.check_output(
        curl + [f"https://api.github.com/repos/{repo}/releases/tags/{tag}"]))
    require(release["tag_name"] == tag and not release["draft"], "release-metadata")
    name = f"proxy-{platform}.tar.gz"
    assets = [asset for asset in release["assets"] if asset["name"] == name]
    require(len(assets) == 1, "release-platform-asset")
    with tempfile.TemporaryDirectory(dir=output.parent) as directory:
        archive = Path(directory) / name
        subprocess.run(curl + ["-o", str(archive), f"{remote}/releases/download/{tag}/{name}"], check=True)
        digest = sha256(archive)
        require(assets[0].get("digest") == "sha256:" + digest, "release-archive-digest")
        member = "proxy.exe" if platform.startswith("windows-") else "proxy"
        binary = Path(directory) / member
        with tarfile.open(archive, "r:gz") as tar:
            matches = [entry for entry in tar if entry.name == member]
            require(len(matches) == 1 and matches[0].isfile(), "release-member")
            with tar.extractfile(matches[0]) as src, binary.open("xb") as dst:
                shutil.copyfileobj(src, dst)
        info = json.loads(subprocess.check_output(["go", "version", "-m", "-json", str(binary)]))
        settings = {item["Key"]: item["Value"] for item in info["Settings"]}
        require(info["Path"] == "goproxy" and
                (settings.get("GOOS"), settings.get("GOARCH")) == tuple(platform.split("-")),
                "release-platform")
        require(settings.get("vcs.revision") == revision, "release-tag-revision-mismatch")
        require(settings.get("vcs.modified") == "false", "release-dirty-build")
        checksum = sha256(binary)
        binary.chmod(0o555)
        version = subprocess.run([str(binary), "--version"], cwd=directory,
                                 capture_output=True, timeout=10)
        require(version.returncode == 0 and version.stdout.strip() == f"proxy version {tag}".encode(),
                "release-version-mismatch")
        require(sha256(binary) == checksum, "release-binary-changed")
        binary.rename(output)

    receipt = (f"candidate_platform={platform}\ncandidate_release={tag}\ncandidate_commit={revision}\n"
               f"candidate_archive_sha256={digest}\ncandidate_sha256={checksum}\n")
    print(receipt, end="")
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
        summary.write("```text\n" + receipt + "```\n")


if __name__ == "__main__":
    fetch(sys.argv[1], Path(sys.argv[2]).resolve())
