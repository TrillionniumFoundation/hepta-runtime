"""Transport exact public source and observer inputs; never qualify products."""
from __future__ import annotations

import argparse
import configparser
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import stat
import subprocess
import sys
import tarfile
import time
import urllib.request
import zipfile
from email.parser import BytesParser


SOURCES = {
    "runtime": ("hepta-runtime", "0a7727ea05da105dc13269b87c437d8f38c682f3", "73517c4b4313dad8d7eece4bd9d3463026717e01"),
    "hepta": ("Hepta", "c3796719e1a57028d33ae3de28a67a39c14466d1", "b12552eafd58fa5fe742761ad9228889cde56f2c"),
}
PYTHON_URL = "https://github.com/astral-sh/python-build-standalone/releases/download/20260929/cpython-3.12.14%2B20260929-x86_64-unknown-linux-gnu-install_only.tar.gz"
PYTHON_BYTES = 66919180
PYTHON_SHA256 = "06c90b93f419b63371c18f20fed0558a1a901f6518c3c24f755077e048447e7f"
REQUIRED = {"z3-solver": "4.15.4.0", "jsonschema": "4.26.0", "setuptools": "78.1.1", "wheel": "0.46.3"}


def require(value, message):
    if not value:
        raise ValueError(message)


def physical(s):
    return [s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid,
            s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns]


def identity(path, *, git_blob=False):
    require(path.is_absolute() and path.parent.resolve(strict=True) == path.parent, "indirect parent")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        initial = os.fstat(fd)
        require(stat.S_ISREG(initial.st_mode) and initial.st_nlink == 1, "ordinary unaliased file required")
        digest = hashlib.sha256()
        git = hashlib.sha1(b"blob " + str(initial.st_size).encode() + b"\0") if git_blob else None
        count = 0
        while raw := os.read(fd, 1 << 20):
            count += len(raw)
            digest.update(raw)
            if git is not None:
                git.update(raw)
        require(count == initial.st_size and physical(initial) == physical(os.fstat(fd)) == physical(path.lstat()), "file changed while reading")
        result = {"bytes": count, "sha256": digest.hexdigest(), "mode": stat.S_IMODE(initial.st_mode), "physical": physical(initial)}
        if git is not None:
            result["git_blob"] = git.hexdigest()
        return result
    finally:
        os.close(fd)


def write(path, raw):
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    require(path.read_bytes() == raw, "new evidence readback")


def document(path, value):
    write(path, json.dumps(value, sort_keys=True, indent=2, allow_nan=False).encode() + b"\n")
    return identity(path)


def git(root, *args):
    completed = subprocess.run(["git", "--no-replace-objects", "-C", str(root), *args],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=True)
    require(not completed.stderr, "unexpected Git diagnostics")
    return completed.stdout


def source(root, repo, head, tree):
    require((root / ".git").is_dir() and not (root / ".git").is_symlink(), "ordinary Git directory required")
    require(not (root / ".git/objects/info/alternates").exists(), "external Git objects cannot be transported")
    config_raw = (root / ".git/config").read_text()
    config = configparser.RawConfigParser(strict=True)
    config.read_string(config_raw)
    require(config.get('remote "origin"', "url").rstrip("/") in
            {"https://github.com/TrillionniumFoundation/" + repo,
             "https://github.com/TrillionniumFoundation/" + repo + ".git"}, "public exact repository URL required")
    forbidden = ("extraheader", "credential", "authorization", "password", "cookie", "include", "sshcommand", "fsmonitor", "hookspath", "filter ")
    require(not any(word in config_raw.lower() for word in forbidden), "credential or executable Git configuration cannot be transported")
    require(git(root, "rev-parse", "HEAD", "HEAD^{tree}").decode().splitlines() == [head, tree], "source tuple differs")
    commit = git(root, "cat-file", "commit", head)
    require(hashlib.sha1(b"commit " + str(len(commit)).encode() + b"\0" + commit).hexdigest() == head and commit.startswith(("tree " + tree + "\n").encode()), "complete commit identity differs")
    require(not git(root, "status", "--porcelain=v1", "--untracked-files=all"), "source checkout is not exact")
    tracked = {}
    for row in git(root, "ls-tree", "-r", "-z", "--full-tree", head).split(b"\0"):
        if not row:
            continue
        header, raw_name = row.split(b"\t", 1)
        mode, kind, blob = header.decode().split()
        name = raw_name.decode("utf-8")
        require(kind == "blob" and mode in ("100644", "100755"), "ordinary source modes required")
        require(str(PurePosixPath(name)) == name and not name.startswith("/") and ".." not in PurePosixPath(name).parts and name not in tracked, "bad source path")
        actual = identity(root / name, git_blob=True)
        require(actual["git_blob"] == blob and actual["mode"] == int(mode, 8) & 0o777, "complete tracked bytes or mode differ: " + name)
        tracked[name] = {**actual, "git_mode": mode}
    return {"repository": "TrillionniumFoundation/" + repo, "commit": head, "tree": tree,
            "commit_bytes": len(commit), "commit_sha256": hashlib.sha256(commit).hexdigest(), "tracked": tracked}


def snapshot(root):
    result = {"files": {}, "directories": {}}
    for current, dirs, files in os.walk(root, followlinks=False):
        path = Path(current)
        before = path.lstat()
        require(stat.S_ISDIR(before.st_mode), "ordinary directory required")
        names = sorted(dirs + files)
        relative = path.relative_to(root).as_posix()
        result["directories"][relative] = {"names": names, "physical": physical(before), "mode": stat.S_IMODE(before.st_mode)}
        for name in dirs:
            require(not (path / name).is_symlink(), "directory link refused")
        for name in files:
            result["files"][(path / name).relative_to(root).as_posix()] = identity(path / name)
        require(names == sorted(p.name for p in path.iterdir()) and physical(path.lstat()) == physical(before), "directory changed")
    return result


def bind_source_snapshot(sources, captured):
    """Join the earlier complete Git-byte capture to the exact tar inventory.

    This is file custody only. Source qualification still requires the receiving
    original Git/source reader; a transport success never grants it.
    """
    require(set(sources) == set(SOURCES), "source snapshot labels differ")
    total = 0
    for label, (_, commit, tree) in SOURCES.items():
        source_row = sources[label]
        require((source_row["commit"], source_row["tree"]) == (commit, tree),
                "source snapshot tuple differs")
        tracked = source_row["tracked"]
        require(type(tracked) is dict and bool(tracked), "complete tracked source required")
        for name, earlier in tracked.items():
            target = label + "/" + name
            require(target in captured["files"], "tracked source missing from payload snapshot")
            current = captured["files"][target]
            require(all(current[key] == earlier[key]
                        for key in ("bytes", "sha256", "mode", "physical")),
                    "tracked source changed between Git admission and payload snapshot: " + target)
            total += 1
    return total


def wheel_record(path):
    require(path.suffix == ".whl", "only complete wheels admitted")
    row = identity(path)
    with zipfile.ZipFile(path) as archive:
        # Vendored distributions may retain nested .dist-info metadata. Only
        # the single metadata record at the wheel root owns this distribution.
        names = [n for n in archive.namelist()
                 if n.count("/") == 1 and n.endswith(".dist-info/METADATA")]
        require(len(names) == 1, "one root wheel metadata record required")
        metadata = BytesParser().parsebytes(archive.read(names[0]))
        require(len(metadata.get_all("Name", [])) == 1 and
                len(metadata.get_all("Version", [])) == 1 and
                bool(metadata["Name"].strip()) and bool(metadata["Version"].strip()),
                "one nonempty distribution name and version required")
        # Nested metadata and every other member remain in the full CRC read.
        for member in archive.infolist():
            with archive.open(member) as stream:
                while stream.read(1 << 20):
                    pass
        require(archive.testzip() is None, "wheel CRC differs")
    require(identity(path) == row, "wheel changed during complete readback")
    name = metadata["Name"].lower().replace("_", "-")
    return name, {"file": path.name, "version": metadata["Version"],
                  "root_metadata": names[0], **row}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--payload", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    payload, output = args.payload.resolve(strict=True), args.output.absolute()
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    started = time.monotonic_ns()
    report = {"schema": "hepta.runtime.exact-public-common-input-transport.v1", "passed": False,
              "native_product_calls": 0, "model_calls": 0, "common_qualified": False,
              "installed_worker_qualified": False, "owned_native_cleanup_qualified": False}
    try:
        require(sys.version.split()[0] == "3.12.14", "wheel collection interpreter differs")
        python_dir = payload / "python"
        python_dir.mkdir(mode=0o700)
        python_path = python_dir / "python-3.12.14-install-only.tar.gz"
        digest = hashlib.sha256()
        size = 0
        with urllib.request.urlopen(PYTHON_URL, timeout=120) as response, python_path.open("xb") as target:
            while raw := response.read(1 << 20):
                size += len(raw)
                require(size <= PYTHON_BYTES, "Python archive exceeds exact source")
                target.write(raw)
                digest.update(raw)
        require(size == PYTHON_BYTES and digest.hexdigest() == PYTHON_SHA256, "official Python archive identity differs")
        report["official_python"] = {"url": PYTHON_URL, "release_asset_id": 598637699, "bytes": size, "sha256": digest.hexdigest(), "executed": False}
        wheels = {}
        for path in sorted((payload / "wheels").iterdir()):
            name, row = wheel_record(path)
            require(name not in wheels, "duplicate distribution")
            wheels[name] = row
        require(all(name in wheels and wheels[name]["version"] == version for name, version in REQUIRED.items()), "fixed observer requirements differ")
        report["wheels"] = wheels
        report["sources"] = {label: source(payload / label, *spec) for label, spec in SOURCES.items()}
        admitted_sources = report.pop("sources")
        report["source_manifest"] = document(output / "SOURCE-MANIFEST.json", admitted_sources)
        before = snapshot(payload)
        report["tracked_source_snapshot_files"] = bind_source_snapshot(admitted_sources, before)
        report["complete_tracked_source_snapshot_physical_bound"] = True
        report["payload_inventory"] = document(output / "PAYLOAD-INVENTORY.json", before)
        archive_path = output / "public-common-inputs.tar.gz"
        with tarfile.open(archive_path, "w:gz", compresslevel=1, format=tarfile.PAX_FORMAT) as archive:
            for name in sorted(set(before["files"]) | (set(before["directories"]) - {"."})):
                path = payload / name
                info = archive.gettarinfo(str(path), arcname=name)
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                if name in before["files"]:
                    with path.open("rb") as stream:
                        archive.addfile(info, stream)
                else:
                    archive.addfile(info)
        seen = set()
        with tarfile.open(archive_path, "r:gz") as archive:
            for member in archive:
                name = member.name
                require(name not in seen, "duplicate transported path")
                seen.add(name)
                if name in before["directories"]:
                    require(member.isdir() and member.mode == before["directories"][name]["mode"], "directory transport differs")
                else:
                    require(name in before["files"] and member.isfile(), "unexpected transported member")
                    expected = before["files"][name]
                    require(member.mode == expected["mode"] and member.size == expected["bytes"], "file mode/length transport differs")
                    with archive.extractfile(member) as stream:
                        require(hashlib.file_digest(stream, "sha256").hexdigest() == expected["sha256"], "transported complete bytes differ")
        require(seen == set(before["files"]) | (set(before["directories"]) - {"."}), "transport inventory differs")
        require(snapshot(payload) == before, "payload changed after complete tar readback")
        report.update(passed=True, transport=identity(archive_path), transported_files=len(before["files"]),
                      transported_directories=len(before["directories"]) - 1,
                      every_tar_member_full_bytes_and_modes_read=True, complete_terminal_physical_inventory_equal=True)
    except BaseException as error:
        import traceback
        report["error"] = {"type": type(error).__name__, "message": str(error), "traceback": traceback.format_exc()}
    report["elapsed_ns"] = time.monotonic_ns() - started
    document(output / "REPORT.json", report)
    print(json.dumps({"passed": report["passed"], "error": report.get("error"), "native_product_calls": 0}, sort_keys=True))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
