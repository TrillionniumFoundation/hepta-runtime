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


def _git_bytes(root, *arguments):
    # The exact-source caller runs this in its isolated inspection process.
    # Reuse the existing passive-config preflight and no-replace Git reads.
    from local_qualification import QualificationError, git
    try:
        return git(Path(root), *arguments)
    except QualificationError as error:
        raise ValueError(str(error)) from error


def _git(root, *arguments):
    return _git_bytes(root, *arguments).decode("utf-8").strip()


# Mirrors the dynamic source roots of the pinned v97 M3 pair. Check these
# independently of the generated manifest and never import Hepta to do so.
M3_PYTHON_ROOTS = (
    "hepta/", "tools/",
    "experiments/hia_compiler_modules_v4/",
    "experiments/hia_compiler_modules_v5/",
    "experiments/hia_compiler_modules_v5_workspace/",
    "experiments/hia_compiler_modules_v5_install/",
    "experiments/hia_compiler_modules_v5_worker/",
    "experiments/hia_compiler_owners_modular/",
    "experiments/hia_word64_consumers/",
    "experiments/hia_compiler_modules_v9_worker/",
    "experiments/hia_compiler_modules_v9_generations/",
)


def check_m3_support(raw, observed, support_sha256):
    """Reconcile declared file digests and the dynamic roots with the verified tree."""
    if raw is None or hashlib.sha256(raw).hexdigest() != support_sha256:
        raise ValueError("M3 support changed during observation")
    support = json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_invalid_constant)
    identity = support.get("source_identity") if isinstance(support, dict) else None
    files = identity.get("files") if isinstance(identity, dict) else None
    if not isinstance(files, dict) or not files:
        raise ValueError("M3 requires a nonempty source identity")
    paths = observed.keys()
    shadow = "rust/hia-core-shadow/"
    required = {shadow + name for name in ("Cargo.toml", "Cargo.lock")}
    for name in paths:
        if name.startswith(M3_PYTHON_ROOTS) and name.endswith(".py"):
            required.add(name)
        if name.startswith(shadow) and name.endswith(".rs"):
            subpath = name[len(shadow):]
            if "/" not in subpath or subpath.startswith(("src/", "tests/", "benches/", "examples/")):
                required.add(name)
    if missing := required - files.keys():
        raise ValueError("M3 support omits source: " + min(missing))
    for name, expected in files.items():
        if name not in paths or not isinstance(expected, str) or not re.fullmatch("[a-f0-9]{64}", expected):
            raise ValueError("invalid M3 support member: " + name)
        if observed[name] != expected:
            raise ValueError("M3 support digest differs: " + name)
    return len(files)


def _tracked_source_bytes(root, expected_sha, *, m3_support_sha256=None):
    """Compare the selected tree, index and every actual regular source file.

    Unchanged assume-unchanged/skip-worktree flags remain accepted only after
    every file's actual bytes and mode have been checked. No index stat cache or
    flag can substitute for those reads or omit a source from the complete tree.
    """
    from source_byte_boundary import read_indexed_file

    root = Path(root)
    tree = _git_bytes(root, "ls-tree", "-r", "-z", "--full-tree", expected_sha)
    entries = {}
    for member in tree.split(b"\0"):
        if not member:
            continue
        metadata, separator, raw_path = member.partition(b"\t")
        fields = metadata.split()
        if (not separator or len(fields) != 3 or fields[0] not in (b"100644", b"100755")
                or fields[1] != b"blob" or re.fullmatch(rb"[0-9a-f]{40}", fields[2]) is None
                or raw_path in entries):
            raise ValueError("pinned Hepta source tree requires unique regular tracked files")
        relative = PurePosixPath(raw_path.decode("utf-8"))
        if relative.is_absolute() or not relative.parts or ".." in relative.parts:
            raise ValueError("invalid path in the pinned Hepta source tree")
        entries[raw_path] = (fields[0], fields[2], relative)
    if not entries:
        raise ValueError("pinned Hepta source tree is empty")

    def check_index():
        indexed = {}
        for member in _git_bytes(root, "ls-files", "--stage", "-z").split(b"\0"):
            if not member:
                continue
            metadata, separator, raw_path = member.partition(b"\t")
            fields = metadata.split()
            if (not separator or len(fields) != 3 or fields[2] != b"0"
                    or raw_path in indexed):
                raise ValueError("source index has an invalid or unmerged entry")
            indexed[raw_path] = (fields[0], fields[1])
        if indexed != {name: entry[:2] for name, entry in entries.items()}:
            raise ValueError("source index differs from HEAD tree")

    def stamp(value):
        return (value.st_dev, value.st_ino, value.st_mode, value.st_nlink, value.st_size,
                value.st_mtime_ns, value.st_ctime_ns)

    check_index()
    observed, support = {}, None
    for raw_path, (mode, expected, relative) in entries.items():
        path = root.joinpath(*relative.parts)
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("tracked Hepta source must be a regular file: " + str(relative))
        # Bind the read to one regular, singly linked descriptor, refusing
        # symlinks at every directory component and enforcing the existing cap.
        raw, source_mode = read_indexed_file(root, raw_path)
        if m3_support_sha256 is not None:
            observed[relative.as_posix()] = hashlib.sha256(raw).hexdigest()
            if raw_path == b"docs/HIA_SELFHOST_CORE_SUPPORT.json":
                support = raw
        if bool(source_mode & 0o111) != (mode == b"100755"):
            raise ValueError("tracked Hepta source mode differs from the pinned tree: " + str(relative))
        if stamp(path.lstat()) != stamp(before):
            raise ValueError("tracked Hepta source changed while reading: " + str(relative))
        digest = hashlib.sha1(usedforsecurity=False)
        digest.update(b"blob " + str(len(raw)).encode("ascii") + b"\0")
        digest.update(raw)
        if digest.hexdigest().encode("ascii") != expected:
            raise ValueError("tracked Hepta source bytes differ from the pinned blob: " + str(relative))
    check_index()
    if _git_bytes(root, "ls-files", "--others", "--exclude-standard", "-z"):
        raise ValueError("untracked source files in pinned Hepta checkout")
    if m3_support_sha256 is not None:
        check_m3_support(support, observed, m3_support_sha256)
    return len(entries)


_SOURCE_INSPECTION = r"""
import json
from pathlib import Path
import sys
import tempfile

# -B does not prevent loading an existing bytecode cache. The inspector imports
# the selected Runtime source through a fresh cache namespace and never imports
# or executes Hepta code.
with tempfile.TemporaryDirectory(prefix="hia-source-byte-inspection-") as cache:
    sys.pycache_prefix = cache
    sys.path.insert(0, sys.argv[1])
    from sync_hia_catalog import SOURCE_CATALOG, _git, _git_bytes, _tracked_source_bytes
    from source_byte_boundary import read_indexed_file

    try:
        root, expected = Path(sys.argv[2]), sys.argv[3]
        if root.resolve(strict=True) != root:
            raise ValueError("Hepta source root must be a canonical checkout path")
        if Path(_git(root, "rev-parse", "--show-toplevel")) != root:
            raise ValueError("--hepta-root must identify the Hepta checkout root")
        actual = _git(root, "rev-parse", "HEAD")
        if actual != expected:
            raise ValueError(
                f"Hepta source revision differs: expected {expected}, found {actual}")
        catalog, _ = read_indexed_file(root, SOURCE_CATALOG.as_posix().encode("utf-8"))
        if catalog != _git_bytes(root, "show", expected + ":" + SOURCE_CATALOG.as_posix()):
            raise ValueError("Hepta catalog bytes differ from the pinned source blob")
        support_sha = sys.argv[4] if len(sys.argv) == 5 else None
        files = _tracked_source_bytes(root, expected, m3_support_sha256=support_sha)
        if _git(root, "rev-parse", "HEAD") != expected:
            raise ValueError("Hepta source revision changed during byte observation")
        print(json.dumps({"hepta_source_sha": actual,
                          "object_format": _git(root, "rev-parse", "--show-object-format"),
                          "source_files": files, "m3_support_sha256": support_sha}))
    except Exception as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(1)
"""


def check_source_revision(hepta_root, expected_sha, *, m3_support_sha256=None):
    if not isinstance(expected_sha, str) or re.fullmatch(r"[0-9a-f]{40}", expected_sha) is None:
        raise ValueError("expected Hepta source SHA must be 40 lowercase hexadecimal characters")
    # CI's build and compiler selections remain in the caller. Only this
    # read-only inspector receives a fixed environment; source identity is not
    # a claim that those build selections or a Worker execution were qualified.
    result = subprocess.run(
        [sys.executable, "-I", "-B", "-S", "-c", _SOURCE_INSPECTION,
         str(ROOT / "scripts"), str(Path(hepta_root).absolute()), expected_sha,
         *([] if m3_support_sha256 is None else [m3_support_sha256])],
        env={"PATH": os.defpath, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"},
        capture_output=True, text=True, check=False, timeout=45,
    )
    if result.returncode:
        raise ValueError(f"cannot verify Hepta source checkout: {result.stderr.strip()}")
    inspected = json.loads(result.stdout, object_pairs_hook=_unique_object,
                           parse_constant=_invalid_constant)
    if (not isinstance(inspected, dict) or inspected.get("hepta_source_sha") != expected_sha
            or inspected.get("m3_support_sha256") != m3_support_sha256
            or inspected.get("object_format") not in ("sha1", "sha256")
            or type(inspected.get("source_files")) is not int or inspected["source_files"] <= 0):
        raise ValueError("Hepta source inspector did not return its complete source identity")
    return inspected["hepta_source_sha"]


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


def synchronize(runtime_root=ROOT, *, hepta_root=None, expected_hepta_sha=None, write=False,
                m3_support_sha256=None):
    if m3_support_sha256 is not None and (
            expected_hepta_sha is None or not isinstance(m3_support_sha256, str)
            or re.fullmatch(r"[a-f0-9]{64}", m3_support_sha256) is None):
        raise ValueError("M3 support inspection requires the pinned checkout and digest")
    runtime_root = Path(runtime_root)
    if hepta_root is None and (write or expected_hepta_sha is not None):
        raise ValueError("--hepta-root is required for --write or --expected-hepta-sha")
    source_sha = None
    if hepta_root is not None:
        hepta_root = Path(hepta_root)
        if expected_hepta_sha is not None:
            source_sha = check_source_revision(hepta_root, expected_hepta_sha, m3_support_sha256=m3_support_sha256)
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
