#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build the private Linux payload from an exact clean Runtime checkout.

The existing release workflow performs the build and test gates. This command
packages their inputs/outputs and verifies the resulting archive; it does not
run an installer, qualify a service, or authenticate a publisher.
"""
from __future__ import annotations
import argparse
import atexit
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile

sys.dont_write_bytecode = True
_SOURCE_CACHE = tempfile.TemporaryDirectory(prefix="hepta-release-builder-import-")
atexit.register(_SOURCE_CACHE.cleanup)
sys.pycache_prefix = _SOURCE_CACHE.name
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "deploy")]
from source_byte_boundary import read_indexed_file
from sync_hia_catalog import _git_bytes, _tracked_source_bytes
import release_package_v2 as package

BUILD_COMMAND = "cargo +1.95.0 build --locked --release"


def file_record(raw, mode):
    return {"sha256": package.digest(raw), "bytes": len(raw), "mode": format(mode, "04o")}


def source_identity(root):
    head = _git_bytes(root, "rev-parse", "HEAD").decode().strip()
    tree = _git_bytes(root, "rev-parse", "HEAD^{tree}").decode().strip()
    count = _tracked_source_bytes(root, head)
    return {"commit": head, "tree": tree, "tracked_files": count}


def source_members(root, head):
    result = {}
    for row in _git_bytes(root, "ls-tree", "-r", "-z", "--full-tree", head).split(b"\0"):
        if not row:
            continue
        metadata, path = row.split(b"\t", 1)
        mode, kind, blob = metadata.decode().split()
        package.require(kind == "blob" and mode in ("100644", "100755"),
                        "unsupported release source tree member")
        result[os.fsdecode(path)] = (mode, blob)
    return result


def tracked_bytes(root, name, entries):
    package.relative_name(name)
    package.require(name in entries, "required release input is not tracked: " + name)
    raw, mode = read_indexed_file(root, os.fsencode(name))
    git_mode, expected_blob = entries[name]
    actual_blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw,
                              usedforsecurity=False).hexdigest()
    package.require(actual_blob == expected_blob
                    and stat.S_IMODE(mode) == int(git_mode[-3:], 8),
                    "release source differs from the selected blob: " + name)
    return raw, stat.S_IMODE(mode)


def read_built_binary(root, name, *, retain=False):
    """Read a stable Cargo output; Cargo may hardlink it to its deps entry.

    This allowance is only for the two build inputs. Staged payload members are
    independent copies, and the installer still requires one link per member.
    """
    package.require(name in ("hepta-runtime", "hepta-runtime-jobctl"),
                    "unsupported built binary input")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    directory = os.open(root, flags)
    try:
        for component in ("target", "release"):
            next_directory = os.open(component, flags, dir_fd=directory)
            os.close(directory)
            directory = next_directory
        descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                             | os.O_CLOEXEC, dir_fd=directory)
        with os.fdopen(descriptor, "rb", buffering=0) as stream:
            before = os.fstat(stream.fileno())
            package.require(stat.S_ISREG(before.st_mode) and before.st_nlink >= 1
                            and before.st_uid in (0, os.geteuid())
                            and stat.S_IMODE(before.st_mode) == 0o755,
                            "built binary is not a regular executable with a reviewed owner")
            package.require(before.st_size <= package.MAX_FILE_BYTES,
                            "built binary exceeds byte bound")
            hasher, total, chunks = hashlib.sha256(), 0, []
            for data in iter(lambda: stream.read(1024 * 1024), b""):
                total += len(data)
                package.require(total <= package.MAX_FILE_BYTES,
                                "built binary grew beyond byte bound")
                hasher.update(data)
                if retain:
                    chunks.append(data)
            after = os.fstat(stream.fileno())
            named = os.stat(name, dir_fd=directory, follow_symlinks=False)
            package.require(package.stamp(before) == package.stamp(after)
                            == package.stamp(named) and total == after.st_size,
                            "built binary changed during intake")
            return ({"sha256": hasher.hexdigest(), "bytes": total, "mode": "0755",
                     "identity": package.stamp(after)},
                    b"".join(chunks) if retain else None)
    finally:
        os.close(directory)


def write_new(path, raw, mode):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    path.chmod(mode)


def verify_archive(path, manifest_raw, files):
    expected = {**files, "manifest.json": file_record(manifest_raw, 0o644)}
    seen = set()
    with tarfile.open(path, "r:gz") as archive:
        for member in archive:
            prefix = "hepta-runtime/"
            package.require(member.isfile() and member.name.startswith(prefix),
                            "archive contains a nonregular or outside member")
            name = member.name[len(prefix):]
            package.relative_name(name)
            package.require(name in expected and name not in seen,
                            "archive member inventory differs")
            item = expected[name]
            package.require(member.size == item["bytes"]
                            and member.mode == int(item["mode"], 8),
                            "archive member length or mode differs")
            stream = archive.extractfile(member)
            package.require(stream is not None, "archive member unavailable")
            with stream:
                hasher, count = hashlib.sha256(), 0
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    count += len(chunk)
                    package.require(count <= package.MAX_FILE_BYTES, "archive member exceeds bound")
                    hasher.update(chunk)
            package.require(count == item["bytes"] and hasher.hexdigest() == item["sha256"],
                            "archive member bytes differ")
            seen.add(name)
    package.require(seen == set(expected), "archive omits a selected payload member")
    return len(seen)


def build_release(root, output, *, rustc_version, cargo_version):
    """Package actual selected source and both already built release binaries."""
    root, output = Path(root).absolute(), Path(output).absolute()
    package.require(root.resolve(strict=True) == root, "source root alias refused")
    package.require(output.parent.resolve(strict=True) == output.parent
                    and output != root and root not in output.parents,
                    "release output must be a new directory outside the source checkout")
    package.require(isinstance(rustc_version, str) and rustc_version.startswith("rustc 1.95.0 ")
                    and isinstance(cargo_version, str) and cargo_version.startswith("cargo 1.95.0 "),
                    "private release requires the pinned Rust/Cargo versions")
    before = source_identity(root)
    entries = source_members(root, before["commit"])
    for name, executing in (("scripts/build_private_release.py", Path(__file__)),
                            ("deploy/release_package_v2.py", Path(package.__file__))):
        raw, _ = tracked_bytes(root, name, entries)
        package.require(raw == executing.read_bytes(), "packaging owner differs from selected source: " + name)
    deploy = sorted(name for name in entries if name.startswith("deploy/"))
    package.require(deploy, "tracked deployment payload is empty")
    selected = sorted(set(deploy) | set(package.SOURCE_PAYLOAD) | set(package.MODULE_SOURCE_PAYLOAD)
                      | set(package.REVIEWED_PROGRAM_SOURCE_PAYLOAD)
                      | set(package.PLATFORM_SOURCE_PAYLOAD)
                      | set(package.CURRENT_HOSTED_SOURCE_PAYLOAD)
                      | set(package.OPERATOR_CAPTURE_SOURCE_PAYLOAD))
    # Read all source inputs before publishing the output directory, then match
    # each exact blob again when staging. Hidden Git index flags cannot omit one.
    for name in selected:
        tracked_bytes(root, name, entries)
    lock_raw, _ = tracked_bytes(root, "Cargo.lock", entries)
    binaries = {}
    for name in ("hepta-runtime", "hepta-runtime-jobctl"):
        record, raw = read_built_binary(root, name, retain=True)
        binaries[name] = (record, raw)
    output.mkdir(mode=0o755, exist_ok=False)
    bundle = output / "bundle"
    bundle.mkdir(mode=0o755)
    files = {}
    for name, (record, raw) in binaries.items():
        relative = "bin/" + name
        write_new(bundle / relative, raw, 0o755)
        files[relative] = {key: record[key] for key in ("sha256", "bytes", "mode")}
    for name in selected:
        raw, mode = tracked_bytes(root, name, entries)
        write_new(bundle / name, raw, mode)
        files[name] = file_record(raw, mode)
    manifest = {
        "schema": package.SCHEMA, "payload_profile": package.PROFILE,
        "source_commit": before["commit"], "source_tree": before["tree"],
        "cargo_lock_sha256": package.digest(lock_raw),
        "rustc_version": rustc_version, "cargo_version": cargo_version,
        "build_command": BUILD_COMMAND,
        "hia_source_pair": {"path": "config/hia-source-pair.json",
                            "sha256": files["config/hia-source-pair.json"]["sha256"]},
        "files": files,
    }
    manifest_raw = (json.dumps(manifest, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    manifest_sha = package.digest(manifest_raw)
    write_new(bundle / "manifest.json", manifest_raw, 0o644)
    selected_release = package.verify_release(bundle, bundle / "manifest.json", manifest_sha,
                                             bundle / "bin/hepta-runtime")
    archive_path = output / "hepta-runtime-release.tar.gz"
    with tarfile.open(archive_path, "x:gz") as archive:
        for name in sorted(set(files) | {"manifest.json"}):
            archive.add(bundle / name, arcname="hepta-runtime/" + name, recursive=False)
    archive_members = verify_archive(archive_path, manifest_raw, files)
    package.recheck_selection(selected_release)
    after = source_identity(root)
    package.require(before == after, "selected source changed during packaging")
    for name, (expected, _raw) in binaries.items():
        actual, _ = read_built_binary(root, name)
        package.require(actual == expected, "built release binary changed during packaging")
    write_new(output / "manifest.json", manifest_raw, 0o644)
    with archive_path.open("rb") as stream:
        archive_sha = hashlib.file_digest(stream, "sha256").hexdigest()
    receipt = {
        "schema": "hepta.runtime.private-release-packaging.v1", "status": "PASS",
        "source_before": before, "source_after": after,
        "built_binary_inputs": {name: {"path": str(root / "target/release" / name),
                                       **record} for name, (record, _raw) in binaries.items()},
        "manifest": {"path": str(output / "manifest.json"), "bytes": len(manifest_raw),
                     "sha256": manifest_sha},
        "archive": {"path": str(archive_path), "bytes": archive_path.stat().st_size,
                    "sha256": archive_sha, "verified_members": archive_members},
        "selected_release": selected_release,
        "native_or_mcp_qualified": False, "installed_service_changed": False,
        "publisher_authenticated": False,
    }
    write_new(output / "release-build-receipt.json",
              (json.dumps(receipt, sort_keys=True, indent=2) + "\n").encode(), 0o644)
    return receipt


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--output", type=Path, required=True)
    arguments = parser.parse_args(argv)
    try:
        def version(command):
            return subprocess.check_output(command, text=True, timeout=60).strip()
        result = build_release(arguments.root, arguments.output,
                               rustc_version=version(["rustc", "+1.95.0", "-vV"]),
                               cargo_version=version(["cargo", "+1.95.0", "--version"]))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print("Private release packaging refused: " + str(error), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
