#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Check or regenerate the default HIA catalog from an explicit Hepta checkout.

--check alone verifies the generated deployment contract. A production source
pair additionally supplies --hepta-root and --expected-hepta-sha: the complete
source catalog must match byte for byte, at the exact clean source revision.
--write copies that catalog, regenerates its deployment contract, and rebinds
only the catalog identity in the nine current source Worker examples.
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
# Isolated CLI execution omits this source directory from sys.path.
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "deploy"))
from hia_mcp_catalog import LINUX_OWNED_MODE, MACOS_SCALAR_MODE, freeze_catalog  # noqa: E402
from mcp_tool_contract import ToolContract  # noqa: E402

SOURCE_CATALOG = Path("docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json")
RUNTIME_CATALOG = Path("src/mcp/hia_tool_catalog.json")
DEPLOY_CONTRACT = Path("deploy/contracts/hepta-hia-agent-native-v1.json")
MACOS_SOURCE_CATALOG = Path("docs/HIA_AGENT_MACOS_ARM64_SCALAR_TOOL_CATALOG.json")
MACOS_RUNTIME_CATALOG = Path("src/mcp/hia_tool_catalog_macos_arm64_scalar_v1.json")
MACOS_DEPLOY_CONTRACT = Path("deploy/contracts/hepta-hia-agent-macos-arm64-scalar-v1.json")
LINUX_OWNED_SOURCE_CATALOG = Path("docs/HIA_AGENT_LINUX_OWNED_TOOL_CATALOG.json")
LINUX_OWNED_RUNTIME_CATALOG = Path("src/mcp/hia_tool_catalog_linux_owned_v1.json")
LINUX_OWNED_DEPLOY_CONTRACT = Path("deploy/contracts/hepta-hia-agent-linux-owned-v1.json")
CURRENT_WORKER_EXAMPLES = (
    Path("config/hia-worker-arm64-object.example.json"),
    Path("config/hia-worker-complete-pipeline-source.example.json"),
    Path("config/hia-worker-scalar-call-execution.example.json"),
    Path("config/hia-worker-selfhost-leaf-execution.example.json"),
    Path("config/hia-worker-selfhost-leaf.example.json"),
    Path("config/hia-worker-selfhost-shared-execution.example.json"),
    Path("config/hia-worker-selfhost-shared.example.json"),
    Path("config/hia-worker-selfhost.example.json"),
    Path("config/hia-worker.example.json"),
)


def _selection(execution_mode):
    if execution_mode is None:
        return SOURCE_CATALOG, RUNTIME_CATALOG, DEPLOY_CONTRACT
    if execution_mode == MACOS_SCALAR_MODE:
        return MACOS_SOURCE_CATALOG, MACOS_RUNTIME_CATALOG, MACOS_DEPLOY_CONTRACT
    if execution_mode == LINUX_OWNED_MODE:
        return LINUX_OWNED_SOURCE_CATALOG, LINUX_OWNED_RUNTIME_CATALOG, LINUX_OWNED_DEPLOY_CONTRACT
    raise ValueError("Unknown reviewed HIA ordinary execution mode")


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON member: {key}")
        result[key] = value
    return result


def _invalid_constant(value):
    raise ValueError(f"non-JSON numeric constant: {value}")


def deployment_bytes(catalog_bytes, *, execution_mode=None):
    catalog = json.loads(catalog_bytes, object_pairs_hook=_unique_object,
                         parse_constant=_invalid_constant)
    if (not isinstance(catalog, dict)
            or catalog.get("schema") != "hepta.hia.agent-native-tool-catalog.v1"
            or not isinstance(catalog.get("tools"), list)
            or any(not isinstance(tool, dict) or not isinstance(tool.get("name"), str)
                   for tool in catalog["tools"])):
        raise ValueError("invalid HIA source catalog envelope")
    contract = freeze_catalog(catalog, execution_mode=execution_mode)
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


def _tracked_source_bytes(root, expected_sha):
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
    for raw_path, (mode, expected, relative) in entries.items():
        path = root.joinpath(*relative.parts)
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("tracked Hepta source must be a regular file: " + str(relative))
        # Bind the read to one regular, singly linked descriptor, refusing
        # symlinks at every directory component and enforcing the existing cap.
        raw, source_mode = read_indexed_file(root, raw_path)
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
    from sync_hia_catalog import _selection, _git, _git_bytes, _tracked_source_bytes
    from source_byte_boundary import read_indexed_file

    try:
        root, expected = Path(sys.argv[2]), sys.argv[3]
        source_catalog, _, _ = _selection(sys.argv[4] if len(sys.argv) > 4 else None)
        if root.resolve(strict=True) != root:
            raise ValueError("Hepta source root must be a canonical checkout path")
        if Path(_git(root, "rev-parse", "--show-toplevel")) != root:
            raise ValueError("--hepta-root must identify the Hepta checkout root")
        actual = _git(root, "rev-parse", "HEAD")
        if actual != expected:
            raise ValueError(
                f"Hepta source revision differs: expected {expected}, found {actual}")
        catalog, _ = read_indexed_file(root, source_catalog.as_posix().encode("utf-8"))
        if catalog != _git_bytes(root, "show", expected + ":" + source_catalog.as_posix()):
            raise ValueError("Hepta catalog bytes differ from the pinned source blob")
        files = _tracked_source_bytes(root, expected)
        if _git(root, "rev-parse", "HEAD") != expected:
            raise ValueError("Hepta source revision changed during byte observation")
        print(json.dumps({"hepta_source_sha": actual,
                          "object_format": _git(root, "rev-parse", "--show-object-format"),
                          "source_files": files}))
    except Exception as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(1)
"""


def check_source_revision(hepta_root, expected_sha, *, execution_mode=None):
    _selection(execution_mode)
    if not isinstance(expected_sha, str) or re.fullmatch(r"[0-9a-f]{40}", expected_sha) is None:
        raise ValueError("expected Hepta source SHA must be 40 lowercase hexadecimal characters")
    # CI's build and compiler selections remain in the caller. Only this
    # read-only inspector receives a fixed environment; source identity is not
    # a claim that those build selections or a Worker execution were qualified.
    result = subprocess.run(
        [sys.executable, "-I", "-B", "-S", "-c", _SOURCE_INSPECTION,
         str(ROOT / "scripts"), str(Path(hepta_root).absolute()), expected_sha]
        + ([execution_mode] if execution_mode is not None else []),
        env={"PATH": os.defpath, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"},
        capture_output=True, text=True, check=False, timeout=45,
    )
    if result.returncode:
        raise ValueError(f"cannot verify Hepta source checkout: {result.stderr.strip()}")
    inspected = json.loads(result.stdout, object_pairs_hook=_unique_object,
                           parse_constant=_invalid_constant)
    if (not isinstance(inspected, dict) or inspected.get("hepta_source_sha") != expected_sha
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



def current_worker_example_targets(runtime_root, catalog_bytes):
    """Rebind only the catalog identity in the nine shipped source examples.

    These fixed repository paths are not installed operator configurations.
    Missing or malformed inputs refuse before any generated target is written.
    Every other JSON field and its existing deterministic encoding is retained.
    """
    from source_byte_boundary import read_indexed_file

    targets = []
    selected_digest = hashlib.sha256(catalog_bytes).hexdigest()
    for relative in CURRENT_WORKER_EXAMPLES:
        raw, _ = read_indexed_file(Path(runtime_root), relative.as_posix().encode("utf-8"))
        value = json.loads(raw, object_pairs_hook=_unique_object,
                           parse_constant=_invalid_constant)
        worker = value.get("hia_worker") if type(value) is dict else None
        if (type(worker) is not dict
                or type(worker.get("catalog_sha256")) is not str
                or re.fullmatch(r"[0-9a-f]{64}", worker["catalog_sha256"]) is None):
            raise ValueError("Current Worker example lacks its catalog identity: " + str(relative))
        encoded = (json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode()
        if encoded != raw:
            raise ValueError("Current Worker example encoding is not deterministic: " + str(relative))
        worker["catalog_sha256"] = selected_digest
        payload = (json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode()
        targets.append((Path(runtime_root) / relative, payload))
    return tuple(targets)


def synchronize(runtime_root=ROOT, *, hepta_root=None, expected_hepta_sha=None, write=False,
                execution_mode=None):
    runtime_root = Path(runtime_root)
    source_catalog, runtime_catalog, deploy_contract = _selection(execution_mode)
    if hepta_root is None and (write or expected_hepta_sha is not None):
        raise ValueError("--hepta-root is required for --write or --expected-hepta-sha")
    source_sha = None
    if hepta_root is not None:
        hepta_root = Path(hepta_root)
        if expected_hepta_sha is not None:
            source_sha = check_source_revision(hepta_root, expected_hepta_sha, execution_mode=execution_mode)
        raw = (hepta_root / source_catalog).read_bytes()
    else:
        raw = (runtime_root / runtime_catalog).read_bytes()
    generated = deployment_bytes(raw, execution_mode=execution_mode)
    targets = ((runtime_root / runtime_catalog, raw),
               (runtime_root / deploy_contract, generated))
    if execution_mode is None:
        targets += current_worker_example_targets(runtime_root, raw)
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
        "tool_count": 14 if execution_mode == LINUX_OWNED_MODE else (12 if execution_mode is None else 4),
        "changed": changed,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--check", action="store_true")
    action.add_argument("--write", action="store_true")
    parser.add_argument("--hepta-root", type=Path)
    parser.add_argument("--expected-hepta-sha")
    parser.add_argument("--execution-mode", choices=(MACOS_SCALAR_MODE, LINUX_OWNED_MODE))
    args = parser.parse_args(argv)
    try:
        result = synchronize(hepta_root=args.hepta_root,
                             expected_hepta_sha=args.expected_hepta_sha, write=args.write,
                             execution_mode=args.execution_mode)
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        print(f"HIA catalog synchronization failed: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
