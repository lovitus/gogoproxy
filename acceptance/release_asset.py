"""Verify a native Release or staged build before exercising the package."""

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
import zipfile


def require(ok, criterion):
    if not ok:
        message = f"stage=release result=FAIL criterion={criterion}"
        if report := os.environ.get("RELEASE_CHECK_REPORT"):
            Path(report).write_text(message + "\n", encoding="ascii")
        raise SystemExit(message)


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def download_release(repo, tag, archive):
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
    name = archive.name
    assets = [asset for asset in release["assets"] if asset["name"] == name]
    require(len(assets) == 1, "release-platform-asset")
    subprocess.run(curl + ["-o", str(archive), f"{remote}/releases/download/{tag}/{name}"], check=True)
    require(assets[0].get("digest") == "sha256:" + sha256(archive), "release-archive-digest")
    return revision, f"candidate_release={tag}\n"


def download_build(repo, archive):
    run_id = os.environ["BUILD_RUN_ID"]
    require(re.fullmatch("[1-9][0-9]*", run_id), "build-run-input")
    # Only the GitHub CLI needs the read-only Actions token.
    token = os.environ.pop("GH_TOKEN")

    def api(path, out=subprocess.PIPE):
        result = subprocess.run(["gh", "api", f"repos/{repo}/actions/{path}"],
                                stdout=out, stderr=subprocess.PIPE, timeout=120,
                                env={**os.environ, "GH_TOKEN": token})
        require(result.returncode == 0, "build-artifact-download" if out != subprocess.PIPE else "build-metadata")
        return result.stdout

    run = json.loads(api(f"runs/{run_id}"))
    require(run["path"] == ".github/workflows/build.yml" and run["event"] == "workflow_dispatch"
            and run["head_repository"]["full_name"] == repo and run["head_branch"] == os.environ["GITHUB_REF_NAME"]
            and run["status"] == "completed" and run["conclusion"] == "success", "build-source")
    name = archive.name.removesuffix(".tar.gz")
    artifacts = json.loads(api(f"runs/{run_id}/artifacts?name={name}"))
    require(artifacts["total_count"] == 1, "build-platform-asset")
    asset = artifacts["artifacts"][0]
    require(asset["name"] == name and not asset["expired"], "build-platform-asset")
    bundle = archive.with_suffix(".zip")
    with bundle.open("xb") as stream:
        api(f"artifacts/{asset['id']}/zip", stream)
    digest = sha256(bundle)
    require(asset.get("digest") == "sha256:" + digest, "build-artifact-digest")
    with zipfile.ZipFile(bundle) as package:
        require(package.namelist() == [archive.name], "build-archive-member")
        with package.open(archive.name) as src, archive.open("xb") as dst:
            shutil.copyfileobj(src, dst)
    return run["head_sha"], (f"candidate_build_run={run_id}\ncandidate_artifact_id={asset['id']}\n"
                             f"candidate_artifact_sha256={digest}\n")


def fetch(platform, output):
    repo = os.environ["GITHUB_REPOSITORY"]
    tag = os.environ["RELEASE_TAG"]
    require(re.fullmatch(r"v[0-9][0-9A-Za-z.+-]*", tag), "release-tag-input")
    with tempfile.TemporaryDirectory(dir=output.parent) as directory:
        archive = Path(directory) / f"proxy-{platform}.tar.gz"
        if os.environ["CANDIDATE_SOURCE"] == "build":
            revision, source = download_build(repo, archive)
        else:
            revision, source = download_release(repo, tag, archive)
        digest = sha256(archive)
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
        require(settings.get("vcs.revision") == revision,
                "build-revision-mismatch" if os.environ["CANDIDATE_SOURCE"] == "build"
                else "release-tag-revision-mismatch")
        require(settings.get("vcs.modified") == "false", "release-dirty-build")
        checksum = sha256(binary)
        binary.chmod(0o555)
        version = subprocess.run([str(binary), "--version"], cwd=directory,
                                 env={k: os.environ[k] for k in ("SYSTEMROOT", "TEMP", "TMP") if k in os.environ},
                                 capture_output=True, timeout=10)
        require(version.returncode == 0 and version.stdout.strip() == f"proxy version {tag}".encode(),
                "release-version-mismatch")
        require(sha256(binary) == checksum, "release-binary-changed")
        binary.rename(output)

    receipt = (source + f"candidate_platform={platform}\ncandidate_version={tag}\ncandidate_commit={revision}\n"
               f"candidate_archive_sha256={digest}\ncandidate_sha256={checksum}\n")
    print(receipt, end="")
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
        summary.write("```text\n" + receipt + "```\n")


if __name__ == "__main__":
    fetch(sys.argv[1], Path(sys.argv[2]).resolve())
