#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Check or regenerate the default HIA catalog from an explicit Hepta checkout.

--check alone verifies the generated deployment contract. A production source
pair additionally supplies --hepta-root and --expected-hepta-sha: the complete
source catalog must match byte for byte, at the exact clean source revision.
--write copies that catalog and regenerates only the default deployment contract.
Frozen C703 and retained owner catalogs are never selected or rewritten here.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "deploy"))
from hia_mcp_catalog import freeze_catalog  # noqa: E402
from mcp_tool_contract import ToolContract  # noqa: E402

SOURCE_CATALOG = Path("docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json")
RUNTIME_CATALOG = Path("src/mcp/hia_tool_catalog.json")
DEPLOY_CONTRACT = Path("deploy/contracts/hepta-hia-agent-native-v1.json")


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON member: {key}")
        result[key] = value
    return result


def _invalid_constant(value):
    raise ValueError(f"non-JSON numeric constant: {value}")


def deployment_bytes(catalog_bytes):
    catalog = json.loads(catalog_bytes, object_pairs_hook=_unique_object,
                         parse_constant=_invalid_constant)
    if (not isinstance(catalog, dict)
            or catalog.get("schema") != "hepta.hia.agent-native-tool-catalog.v1"
            or not isinstance(catalog.get("tools"), list)
            or any(not isinstance(tool, dict) or not isinstance(tool.get("name"), str)
                   for tool in catalog["tools"])):
        raise ValueError("invalid HIA source catalog envelope")
    contract = freeze_catalog(catalog)
    ToolContract(contract).verify_integrity()
    return json.dumps(contract, ensure_ascii=False, indent=2, sort_keys=True,
                      allow_nan=False).encode() + b"\n"


def _git(root, *arguments):
    result = subprocess.run(["git", "-C", str(root), *arguments],
                            capture_output=True, text=True, check=False, timeout=15)
    if result.returncode:
        raise ValueError(f"cannot verify Hepta source checkout: {result.stderr.strip()}")
    return result.stdout.strip()


def _tracked_source_bytes(root, expected_sha):
    """Compare actual regular files with every blob in the selected Git tree.

    Index flags and cached stat information are not byte evidence. In particular,
    assume-unchanged and skip-worktree must not hide a changed Worker or verifier.
    This is a fresh read of the source tree, not a trust cache for later execution.
    """
    root = Path(root).resolve()
    tree = subprocess.run(["git", "-C", str(root), "ls-tree", "-r", "-z",
                           "--full-tree", expected_sha], capture_output=True,
                          check=False, timeout=15)
    if tree.returncode:
        raise ValueError("cannot read the pinned Hepta source tree")

    def stamp(value):
        return (value.st_dev, value.st_ino, value.st_mode, value.st_size,
                value.st_mtime_ns, value.st_ctime_ns)

    count = 0
    for member in tree.stdout.split(b"\0"):
        if not member:
            continue
        metadata, separator, raw_path = member.partition(b"\t")
        fields = metadata.split()
        if (not separator or len(fields) != 3 or fields[0] not in (b"100644", b"100755")
                or fields[1] != b"blob" or re.fullmatch(rb"[0-9a-f]{40}", fields[2]) is None):
            raise ValueError("pinned Hepta source tree requires regular tracked files")
        relative = PurePosixPath(raw_path.decode("utf-8"))
        if relative.is_absolute() or not relative.parts or ".." in relative.parts:
            raise ValueError("invalid path in the pinned Hepta source tree")
        path = root.joinpath(*relative.parts)
        for parent in path.parents:
            if parent == root:
                break
            if parent.is_symlink():
                raise ValueError("tracked Hepta source parent is a symlink: " + str(relative))
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("tracked Hepta source must be a regular file: " + str(relative))
        executable = bool(before.st_mode & stat.S_IXUSR)
        if executable != (fields[0] == b"100755"):
            raise ValueError("tracked Hepta source mode differs from the pinned tree: " + str(relative))
        # Git's object digest binds the blob header and the exact file bytes.
        # It is used here for functional Git object identity, not authorization.
        digest = hashlib.sha1(usedforsecurity=False)
        digest.update(b"blob " + str(before.st_size).encode("ascii") + b"\0")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(path, flags), "rb") as stream:
            if stamp(os.fstat(stream.fileno())) != stamp(before):
                raise ValueError("tracked Hepta source changed before reading: " + str(relative))
            for chunk in iter(lambda: stream.read(1 << 20), b""):
                digest.update(chunk)
            if (stamp(os.fstat(stream.fileno())) != stamp(before)
                    or stamp(path.lstat()) != stamp(before)):
                raise ValueError("tracked Hepta source changed while reading: " + str(relative))
        if digest.hexdigest().encode("ascii") != fields[2]:
            raise ValueError("tracked Hepta source bytes differ from the pinned blob: " + str(relative))
        count += 1
    if not count:
        raise ValueError("pinned Hepta source tree is empty")
    return count


def check_source_revision(hepta_root, expected_sha):
    if re.fullmatch(r"[0-9a-f]{40}", expected_sha) is None:
        raise ValueError("expected Hepta source SHA must be 40 lowercase hexadecimal characters")
    if Path(_git(hepta_root, "rev-parse", "--show-toplevel")).resolve() != hepta_root.resolve():
        raise ValueError("--hepta-root must identify the Hepta checkout root")
    actual = _git(hepta_root, "rev-parse", "HEAD")
    if actual != expected_sha:
        raise ValueError(f"Hepta source revision differs: expected {expected_sha}, found {actual}")
    if _git(hepta_root, "status", "--porcelain=v1", "--untracked-files=normal"):
        raise ValueError("pinned Hepta source checkout is dirty; a revision alone cannot bind its bytes")
    blob = subprocess.run(["git", "-C", str(hepta_root), "show",
                           f"{expected_sha}:{SOURCE_CATALOG.as_posix()}"],
                          capture_output=True, check=False, timeout=15)
    if blob.returncode or blob.stdout != (hepta_root / SOURCE_CATALOG).read_bytes():
        raise ValueError("Hepta catalog bytes differ from the pinned source blob")
    _tracked_source_bytes(hepta_root, expected_sha)
    if _git(hepta_root, "rev-parse", "HEAD") != expected_sha:
        raise ValueError("Hepta source revision changed during byte observation")
    return actual


def _replace_if_different(path, payload):
    if path.is_file() and path.read_bytes() == payload:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=f".{path.name}.", delete=False) as output:
        temporary = Path(output.name)
        try:
            output.write(payload)
            output.flush()
            os.chmod(temporary, path.stat().st_mode & 0o777 if path.exists() else 0o644)
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)
    return True


def synchronize(runtime_root=ROOT, *, hepta_root=None, expected_hepta_sha=None, write=False):
    runtime_root = Path(runtime_root)
    if hepta_root is None and (write or expected_hepta_sha is not None):
        raise ValueError("--hepta-root is required for --write or --expected-hepta-sha")
    source_sha = None
    if hepta_root is not None:
        hepta_root = Path(hepta_root)
        if expected_hepta_sha is not None:
            source_sha = check_source_revision(hepta_root, expected_hepta_sha)
        raw = (hepta_root / SOURCE_CATALOG).read_bytes()
    else:
        raw = (runtime_root / RUNTIME_CATALOG).read_bytes()
    generated = deployment_bytes(raw)
    targets = ((runtime_root / RUNTIME_CATALOG, raw),
               (runtime_root / DEPLOY_CONTRACT, generated))
    changed = []
    if write:
        for path, payload in targets:
            if _replace_if_different(path, payload):
                changed.append(str(path.relative_to(runtime_root)))
    else:
        drift = [str(path.relative_to(runtime_root)) for path, payload in targets
                 if not path.is_file() or path.read_bytes() != payload]
        if drift:
            raise ValueError("HIA catalog drift: " + ", ".join(drift)
                             + "; review the source pair and run --write with --hepta-root")
    return {
        "mode": "write" if write else "check",
        "cross_repository_checked": hepta_root is not None,
        "hepta_source_sha": source_sha,
        "source_revision_checked": expected_hepta_sha is not None,
        "source_bytes_checked": expected_hepta_sha is not None,
        "catalog_sha256": hashlib.sha256(raw).hexdigest(),
        "deployment_contract_sha256": hashlib.sha256(generated).hexdigest(),
        "tool_count": 12,
        "changed": changed,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--check", action="store_true")
    action.add_argument("--write", action="store_true")
    parser.add_argument("--hepta-root", type=Path)
    parser.add_argument("--expected-hepta-sha")
    args = parser.parse_args(argv)
    try:
        result = synchronize(hepta_root=args.hepta_root,
                             expected_hepta_sha=args.expected_hepta_sha, write=args.write)
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        print(f"HIA catalog synchronization failed: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
