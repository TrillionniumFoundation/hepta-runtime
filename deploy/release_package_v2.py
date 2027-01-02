#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Check a caller-selected private release before an operator installation.

A digest selects package bytes. It does not authenticate a publisher, prove a
build, qualify HIA execution, or authorize service changes. The default Git
checkout installation remains a separate path.
"""
from __future__ import annotations
import argparse
import ast
import atexit
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import tempfile

# Payload verification never creates cache members in the selected package.
sys.dont_write_bytecode = True
_SOURCE_CACHE = tempfile.TemporaryDirectory(prefix="hepta-release-import-")
atexit.register(_SOURCE_CACHE.cleanup)
sys.pycache_prefix = _SOURCE_CACHE.name

SCHEMA = "hepta-runtime-release-manifest-v2"
PROFILE = "linux-runtime-with-pinned-hia-source-pair-v1"
MAX_FILES = 4096
MAX_FILE_BYTES = 256 * 1024 * 1024
MAX_TOTAL_BYTES = 1024 * 1024 * 1024
MAX_JSON_BYTES = 4 * 1024 * 1024
# Exact hosted START/STATUS and fs-verity source closure. The acceptance entry
# runs from the same installed package; including it grants no execution authority.
REVIEWED_PROGRAM_SOURCE_PAYLOAD = (
    "src/mcp/runtime/hia_worker_entry.py",
    "src/mcp/runtime/hia_worker_connected_exec_v2.py",
    "src/mcp/runtime/hia_worker_verity_image_v1.py",
    "src/mcp/runtime/hia_worker_verity_exec_v1.py",
    "src/mcp/runtime/hia_worker_terminal.py",
    "src/mcp/runtime/hia_worker_terminal_custody.py",
    "src/mcp/runtime/hia_worker_terminal_native.py",
    "src/mcp/runtime/hia_release_terminal.py",
    "src/mcp/runtime/hia_release_ledger_transport.py",
    "src/mcp/runtime/jobs.rs",
    "src/mcp/runtime/hia_reviewed_program.py",
    "src/mcp/runtime/hia_reviewed_program_host.py",
    "deploy/worker-connected-verity/reviewed_program.py",
    "tests/hia_reviewed_program_integration.py",
)
# Generated from platform.py:PLATFORM["platform_payload"]; checked against the
# selected literal before accepting a platform-capable package.
PLATFORM_ENTRY = "deploy/worker-connected-verity/platform.py"
PLATFORM_SOURCE_PAYLOAD = (
    "deploy/worker-connected-verity/README.md",
    "deploy/worker-connected-verity/install.py",
    "deploy/worker-connected-verity/platform.py",
    "deploy/worker-connected-verity/policy.py",
    "deploy/worker-connected-verity/preflight.py",
)

# Explicit hosted control-plane adapter. This does not select native HIASET01.
CURRENT_HOSTED_ENTRY = "deploy/worker-current-hosted.py"
CURRENT_HOSTED_SOURCE_PAYLOAD = (CURRENT_HOSTED_ENTRY,)

# Explicit operator observation capture. Old packages without this entry keep
# their original source domain; a matrix-capable upgrade requires the full set.
OPERATOR_CAPTURE_SOURCE_PAYLOAD = (
    "deploy/capture-operator-acceptance.py",
    "tests/operator_acceptance.py",
    "scripts/hia_release_formal_owner.py",
    "scripts/hia_release_formal.py",
    "scripts/hia_release_bundle.py",
)

SOURCE_PAYLOAD = (
    "config/hia-source-pair.json",
    "config/hia-worker.example.json",
    "src/mcp/hia_tool_catalog.json",
    "src/mcp/hia_tool_catalog_c703_native_v1.json",
    "scripts/check_hia_source_pair.py",
    "scripts/sync_hia_catalog.py",
    "scripts/source_byte_boundary.py",
    "scripts/local_qualification.py",
    "scripts/qualification_path_fence.py",
    "tests/runtime_http_acceptance.py",
    "docs/PRIVATE_RELEASE_INSTALLATION.md",
)
# A source pair from the canonical module registry includes these additional
# captured inputs. Legacy v2 manifests keep their original required domain.
MODULE_SOURCE_PAYLOAD = (
    "scripts/sync_hia_module_sources.py",
    "src/mcp/hia_core_language_registry.json",
    "src/mcp/hia_provider.rs",
)
REQUIRED = frozenset(SOURCE_PAYLOAD) | {
    "bin/hepta-runtime", "bin/hepta-runtime-jobctl",
    "deploy/release_package.py", "deploy/install-operator-user.py",
    "deploy/upgrade-operator-user.py", "deploy/hia_mcp_catalog.py",
    "deploy/mcp_tool_contract.py", "deploy/contracts/hepta-hia-agent-native-v1.json",
    "deploy/contracts/hepta-hia-c703-native-v1.json",
}
MANIFEST_KEYS = {
    "schema", "payload_profile", "source_commit", "source_tree",
    "cargo_lock_sha256", "rustc_version", "cargo_version", "build_command",
    "hia_source_pair", "files",
}


class ReleaseRefused(ValueError):
    """Selected artifact inputs do not satisfy the package contract."""


def require(condition, message):
    if not condition:
        raise ReleaseRefused(message)


def current_hosted_source_contract(raw):
    """Read declarations only; source delivery is not installed execution."""
    try:
        tree = ast.parse(raw, filename=CURRENT_HOSTED_ENTRY)
        values = {}
        for node in tree.body:
            if (isinstance(node, ast.Assign) and len(node.targets) == 1
                    and isinstance(node.targets[0], ast.Name)
                    and node.targets[0].id in {"SCHEMA", "PROFILE", "ENTRY", "SCOPE"}):
                name = node.targets[0].id
                require(name not in values, "duplicate current hosted declaration")
                values[name] = ast.literal_eval(node.value)
    except (SyntaxError, ValueError, TypeError) as error:
        raise ReleaseRefused("current hosted description is not a closed literal") from error
    require(set(values) == {"SCHEMA", "PROFILE", "ENTRY", "SCOPE"}
            and values["SCHEMA"] == "hepta.hia.current-hosted-worker-subject.v1"
            and values["PROFILE"] == "linux-current-hosted-python-worker-v1"
            and values["ENTRY"] == CURRENT_HOSTED_ENTRY
            and type(values["SCOPE"]) is dict
            and values["SCOPE"].get("package_schema") == "hepta-runtime-release-manifest-v2"
            and values["SCOPE"].get("unknown_key_action") == "observe-original-only"
            and all(values["SCOPE"].get(name) is False for name in (
                "native_hiaset01", "native_receipt", "native_hia_worker_qualified",
                "fsverity_typed_worker_qualified", "default_memfd_qualified",
                "installed_typed_mcp_qualified", "automatic_fallback")),
            "current hosted source contract differs")
    return values

def platform_source_contract(raw):
    """Parse the selected platform description without executing its source."""
    try:
        tree = ast.parse(raw, filename=PLATFORM_ENTRY)
        declarations = [node.value for node in tree.body
                        if isinstance(node, ast.Assign) and len(node.targets) == 1
                        and isinstance(node.targets[0], ast.Name)
                        and node.targets[0].id == "PLATFORM"]
        require(len(declarations) == 1, "one literal Worker platform description is required")
        value = ast.literal_eval(declarations[0])
    except (SyntaxError, ValueError, TypeError) as error:
        raise ReleaseRefused("Worker platform description is not a closed literal") from error
    require(type(value) is dict
            and value.get("schema") == "hepta.hia.worker-platform.v1"
            and value.get("profile") == "ubuntu-24.04-connected-fsverity-v1"
            and value.get("mode") == "connected-fsverity-v1"
            and value.get("runtime_field") == "hia_worker_connected_verity"
            and value.get("platform_payload") == list(PLATFORM_SOURCE_PAYLOAD)
            and value.get("automatic_fallback") is False
            and value.get("configuration_qualifies_worker") is False
            and value.get("configuration_qualifies_release_binary_consumer") is False,
            "selected Worker platform declaration differs from package closure")
    return value


def declares_current_hosted(raw):
    if not raw:
        return False
    try:
        tree = ast.parse(raw, filename="deploy/release_package_v2.py")
    except (SyntaxError, UnicodeError) as error:
        raise ReleaseRefused("selected v2 verifier source cannot be parsed") from error
    return any(isinstance(node, ast.Assign)
               and any(isinstance(target, ast.Name) and target.id == "CURRENT_HOSTED_ENTRY"
                       for target in node.targets)
               for node in tree.body)

def declares_worker_platform(raw):
    if not raw:
        return False
    try:
        tree = ast.parse(raw, filename="deploy/release_package_v2.py")
    except (SyntaxError, UnicodeError) as error:
        raise ReleaseRefused("selected v2 verifier source cannot be parsed") from error
    return any(isinstance(node, ast.Assign)
               and any(isinstance(target, ast.Name) and target.id == "PLATFORM_ENTRY"
                       for target in node.targets)
               for node in tree.body)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON member")
        result[key] = value
    return result


def invalid_constant(_value):
    raise ReleaseRefused("non-JSON numeric constant")


def json_value(raw):
    require(len(raw) <= MAX_JSON_BYTES, "release JSON exceeds byte bound")
    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid_constant)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def relative_name(value):
    require(isinstance(value, str) and value and "\\" not in value
            and not any(ord(c) < 32 or ord(c) == 127 for c in value),
            "invalid release member pathname")
    path = PurePosixPath(value)
    require(not path.is_absolute() and str(path) == value and len(path.parts) <= 32
            and all(part not in ("", ".", "..", ".git") for part in path.parts),
            "noncanonical release member pathname")
    return path.parts


def stamp(value):
    return {
        "dev": value.st_dev, "ino": value.st_ino, "mode": value.st_mode,
        "uid": value.st_uid, "gid": value.st_gid, "nlink": value.st_nlink,
        "bytes": value.st_size, "mtime_ns": value.st_mtime_ns,
        "ctime_ns": value.st_ctime_ns,
    }


def canonical_root(path):
    path = Path(path).absolute()
    require(path.resolve(strict=True) == path, "release root contains a path alias")
    value = path.lstat()
    require(stat.S_ISDIR(value.st_mode) and value.st_uid in (0, os.geteuid())
            and stat.S_IMODE(value.st_mode) in (0o700, 0o755), "unsafe release root owner or mode")
    return path


def read_member(root, relative, *, retain=False):
    """Read one bounded regular inode through no-follow directory descriptors."""
    parts = relative_name(relative)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    directory = os.open(root, flags)
    try:
        for part in parts[:-1]:
            next_directory = os.open(part, flags, dir_fd=directory)
            os.close(directory)
            directory = next_directory
        descriptor = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                             | os.O_CLOEXEC, dir_fd=directory)
        with os.fdopen(descriptor, "rb", buffering=0) as stream:
            before = os.fstat(stream.fileno())
            require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                    and before.st_uid in (0, os.geteuid())
                    and stat.S_IMODE(before.st_mode) in (0o644, 0o755),
                    "release member is not a singly linked regular file with a reviewed mode")
            require(before.st_size <= MAX_FILE_BYTES, "release member exceeds byte bound")
            hasher, total, chunks = hashlib.sha256(), 0, []
            while True:
                data = stream.read(1024 * 1024)
                if not data:
                    break
                total += len(data)
                require(total <= MAX_FILE_BYTES, "release member grew beyond byte bound")
                hasher.update(data)
                if retain:
                    chunks.append(data)
            after = os.fstat(stream.fileno())
            named = os.stat(parts[-1], dir_fd=directory, follow_symlinks=False)
            require(stamp(before) == stamp(after) == stamp(named)
                    and total == after.st_size, "release member changed during intake")
            result = {"sha256": hasher.hexdigest(), "bytes": total,
                      "mode": format(stat.S_IMODE(after.st_mode), "04o"),
                      "identity": stamp(after)}
            return result, b"".join(chunks) if retain else None
    finally:
        os.close(directory)


def inventory(root):
    """Enumerate every named member without traversing links or special files."""
    result, directories, total = {}, {}, [0]
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC

    def visit(descriptor, prefix):
        before = os.fstat(descriptor)
        require(stat.S_ISDIR(before.st_mode) and before.st_uid in (0, os.geteuid())
                and stat.S_IMODE(before.st_mode) in (0o700, 0o755), "unsafe release directory owner or mode")
        directories[prefix] = stamp(before)
        require(len(directories) + len(result) <= MAX_FILES, "release directory inventory exceeds bound")
        with os.scandir(descriptor) as entries:
            names = sorted(entry.name for entry in entries)
        for name in names:
            relative = prefix + "/" + name if prefix else name
            relative_name(relative)
            observed = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
            if stat.S_ISDIR(observed.st_mode):
                child = os.open(name, flags, dir_fd=descriptor)
                try:
                    require(stamp(observed) == stamp(os.fstat(child)),
                            "release directory changed during enumeration")
                    visit(child, relative)
                finally:
                    os.close(child)
            else:
                require(stat.S_ISREG(observed.st_mode) and observed.st_nlink == 1,
                        "release payload contains a link or nonregular member")
                result[relative] = stamp(observed)
                total[0] += observed.st_size
                require(len(result) <= MAX_FILES and total[0] <= MAX_TOTAL_BYTES,
                        "release payload exceeds inventory bound")
        require(stamp(before) == stamp(os.fstat(descriptor)),
                "release directory changed during enumeration")

    descriptor = os.open(root, flags)
    try:
        visit(descriptor, "")
    finally:
        os.close(descriptor)
    return {"files": result, "directories": directories}


def _hex(value, size):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{" + str(size) + "}", value) is not None


def check_pair(pair, catalog_raw, template):
    pair_keys = {"catalog_bytes", "catalog_sha256", "default_worker_installation",
                 "default_worker_selection", "hepta_repository", "hepta_source_sha",
                 "language_registry_sha256", "production_activated", "qualification",
                 "runtime_source_rule", "schema", "selfhost_support_sha256", "tool_count"}
    require(isinstance(pair, dict) and set(pair) == pair_keys
            and pair.get("schema") == "hepta.runtime.source-pair.v1"
            and pair.get("hepta_repository") == "TrillionniumFoundation/Hepta"
            and _hex(pair.get("hepta_source_sha"), 40)
            and type(pair.get("tool_count")) is int and pair["tool_count"] == 12
            and pair.get("production_activated") is False,
            "invalid selected HIA source-pair scope")
    for field in ("catalog_sha256", "language_registry_sha256", "selfhost_support_sha256"):
        require(_hex(pair.get(field), 64), "invalid selected source-pair digest")
    require(type(pair.get("catalog_bytes")) is int and pair["catalog_bytes"] == len(catalog_raw)
            and pair["catalog_sha256"] == digest(catalog_raw),
            "selected source-pair catalog bytes differ")
    pins = pair.get("default_worker_installation")
    require(isinstance(pins, dict)
            and set(pins) == {"worker_sha256", "backend_sha256", "catalog_sha256"}
            and all(_hex(value, 64) for value in pins.values())
            and pins["catalog_sha256"] == pair["catalog_sha256"],
            "default Worker selection is not bound to the package catalog")
    require(isinstance(template, dict) and isinstance(template.get("hia_worker"), dict)
            and template["hia_worker"].get("catalog_sha256") == pair["catalog_sha256"],
            "HIA configuration template differs from the selected catalog")


def check_embedded_release_pair(pair, raw):
    """Bind an optional v3 source declaration without granting v3 qualification."""
    if raw is None:
        return
    value = json_value(raw)
    require(type(value) is dict and set(value) == {
                "schema", "profile", "core", "runtime", "build", "qualification"}
            and value["schema"] == "hepta.runtime.release-pair.v1"
            and value["profile"] == "linux-x86_64-core-runtime.v1",
            "unsupported embedded immutable release pair")
    core = value["core"]
    require(type(core) is dict and set(core) == {"repository", "commit", "tree"}
            and core["repository"] == pair["hepta_repository"]
            and core["commit"] == pair["hepta_source_sha"]
            and _hex(core["tree"], 40),
            "embedded release pair differs from selected Core source")
    require(value["runtime"] == {
                "repository": "TrillionniumFoundation/hepta-runtime",
                "revision": "workflow-source"},
            "embedded Runtime source rule differs")
    require(value["build"] == {
                "command": ["cargo", "+1.95.0", "build", "--locked", "--release"],
                "features": "default", "pending_view_profile": "reference",
                "build_contract_profile": "default",
                "binaries": ["hepta-runtime", "hepta-runtime-jobctl"]}
            and value["qualification"] == {
                "cold_seconds": 180, "cold_cleanup_seconds": 3,
                "language_native_assertions": 10,
                "mcp_provider_flags": ["--selfhost-object-producer",
                    "--selfhost-scalar-shared-producer", "--selfhost-scalar-shared-execution",
                    "--selfhost-scalar-leaf-execution"]},
            "embedded release declaration differs from its original scope")


def verify_release(root, manifest_path, expected_manifest_sha256, binary):
    """Verify exact selected payload bytes, including both bins and the HIA pair."""
    require(os.name == "posix" and all(hasattr(os, flag) for flag in
            ("O_NOFOLLOW", "O_DIRECTORY", "O_NONBLOCK", "O_CLOEXEC")),
            "POSIX no-follow file APIs are required")
    require(_hex(expected_manifest_sha256, 64), "an explicit manifest SHA-256 is required")
    root = canonical_root(root)
    manifest_path, binary = Path(manifest_path).absolute(), Path(binary).absolute()
    require(manifest_path == root / "manifest.json", "manifest must be the selected bundle manifest.json")
    require(binary == root / "bin/hepta-runtime", "binary must be the selected bundle runtime member")
    before = inventory(root)
    manifest_record, raw = read_member(root, "manifest.json", retain=True)
    require(manifest_record["mode"] == "0644" and digest(raw) == expected_manifest_sha256,
            "selected manifest digest or mode differs")
    manifest = json_value(raw)
    require(isinstance(manifest, dict) and set(manifest) == MANIFEST_KEYS
            and manifest.get("schema") == SCHEMA and manifest.get("payload_profile") == PROFILE,
            "unsupported private release manifest")
    require(_hex(manifest.get("source_commit"), 40) and _hex(manifest.get("source_tree"), 40)
            and _hex(manifest.get("cargo_lock_sha256"), 64), "invalid declared source identity")
    require(all(isinstance(manifest.get(field), str) and manifest[field]
                for field in ("rustc_version", "cargo_version", "build_command")),
            "missing declared build metadata")
    require(manifest["build_command"] == "cargo +1.95.0 build --locked --release",
            "unsupported private release build command")
    files = manifest.get("files")
    require(isinstance(files, dict) and 0 < len(files) < MAX_FILES
            and REQUIRED <= set(files) and "manifest.json" not in files,
            "private release payload lacks a required member")
    reviewed_members = set(files) & set(REVIEWED_PROGRAM_SOURCE_PAYLOAD)
    require(not reviewed_members or reviewed_members == set(REVIEWED_PROGRAM_SOURCE_PAYLOAD),
            "reviewed program source closure is incomplete")
    module_members = set(files) & set(MODULE_SOURCE_PAYLOAD)
    require(not module_members or module_members == set(MODULE_SOURCE_PAYLOAD),
            "module source projection input set is incomplete")
    capture_members = set(files) & set(OPERATOR_CAPTURE_SOURCE_PAYLOAD)
    require(not capture_members or capture_members == set(OPERATOR_CAPTURE_SOURCE_PAYLOAD),
            "operator capture source closure is incomplete")
    require(set(before["files"]) == set(files) | {"manifest.json"},
            "actual release member inventory differs from manifest")
    expected_directories = {""}
    for name in files:
        parts = relative_name(name)
        expected_directories.update("/".join(parts[:i]) for i in range(1, len(parts)))
    require(set(before["directories"]) == expected_directories,
            "actual release directory inventory differs from manifest")
    observed, retained = {}, {}
    json_members = {
        "config/hia-source-pair.json", "config/hia-worker.example.json",
        "src/mcp/hia_tool_catalog.json", "deploy/contracts/hepta-hia-agent-native-v1.json",
        "deploy/contracts/hia-release-pair.json",
        "src/mcp/hia_core_language_registry.json",
        "scripts/check_hia_source_pair.py",
        "deploy/upgrade-operator-user.py", "deploy/release_package_v2.py", PLATFORM_ENTRY, CURRENT_HOSTED_ENTRY,
    }
    for name, expected in sorted(files.items()):
        relative_name(name)
        require(isinstance(expected, dict) and set(expected) == {"sha256", "bytes", "mode"}
                and _hex(expected["sha256"], 64) and type(expected["bytes"]) is int
                and 0 <= expected["bytes"] <= MAX_FILE_BYTES
                and expected["mode"] in ("0644", "0755"), "invalid release member descriptor")
        actual, content = read_member(root, name, retain=name in json_members)
        require({key: actual[key] for key in expected} == expected,
                "release member bytes or mode differ: " + name)
        require(actual["identity"] == before["files"][name],
                "release member identity changed: " + name)
        observed[name] = actual
        if content is not None:
            require(len(content) <= MAX_JSON_BYTES, "release JSON member exceeds bound")
            retained[name] = content
    require(all(files["bin/" + name]["mode"] == "0755"
                for name in ("hepta-runtime", "hepta-runtime-jobctl")),
            "both selected runtime binaries must be executable")
    require(manifest["hia_source_pair"] == {
        "path": "config/hia-source-pair.json",
        "sha256": files["config/hia-source-pair.json"]["sha256"]},
        "release manifest does not bind its source-pair member")
    try:
        checker = ast.parse(retained["scripts/check_hia_source_pair.py"],
                            filename="scripts/check_hia_source_pair.py")
    except (SyntaxError, UnicodeError) as error:
        raise ReleaseRefused("source-pair checker cannot be parsed") from error
    uses_module_sources = any(
        isinstance(node, ast.ImportFrom) and node.module == "sync_hia_module_sources"
        or isinstance(node, ast.Import)
        and any(alias.name == "sync_hia_module_sources" for alias in node.names)
        for node in ast.walk(checker))
    require(not uses_module_sources or module_members == set(MODULE_SOURCE_PAYLOAD),
            "module source projection input set is incomplete")
    try:
        upgrade = ast.parse(retained["deploy/upgrade-operator-user.py"],
                            filename="deploy/upgrade-operator-user.py")
    except (SyntaxError, UnicodeError) as error:
        raise ReleaseRefused("upgrade source cannot be parsed") from error
    uses_matrix = any(isinstance(node, ast.Call) and (
        isinstance(node.func, ast.Attribute) and node.func.attr == "validate_operator_acceptance_matrix"
        or isinstance(node.func, ast.Name) and node.func.id == "validate_operator_acceptance_matrix")
        for node in ast.walk(upgrade))
    require(not uses_matrix or capture_members == set(OPERATOR_CAPTURE_SOURCE_PAYLOAD),
            "matrix-capable upgrade lacks its complete original capture entry")
    uses_recovery = any(
        isinstance(node, ast.ImportFrom) and node.module == "operator_recovery"
        or isinstance(node, ast.Import)
        and any(alias.name == "operator_recovery" for alias in node.names)
        or isinstance(node, ast.Call)
        and (isinstance(node.func, ast.Attribute) and node.func.attr == "load_operator_recovery"
             or isinstance(node.func, ast.Name) and node.func.id == "load_operator_recovery")
        for node in ast.walk(upgrade))
    require(not uses_recovery or "deploy/operator_recovery.py" in files,
            "private release payload lacks its required recovery source")
    uses_platform = (PLATFORM_ENTRY in files or declares_worker_platform(
        retained.get("deploy/release_package_v2.py", b"")))
    if uses_platform:
        require(set(PLATFORM_SOURCE_PAYLOAD) <= set(files),
                "platform-capable v2 package lacks its complete installation entry")
        platform_source_contract(retained[PLATFORM_ENTRY])
    uses_hosted = (CURRENT_HOSTED_ENTRY in files or declares_current_hosted(
        retained.get("deploy/release_package_v2.py", b"")))
    if uses_hosted:
        require(set(CURRENT_HOSTED_SOURCE_PAYLOAD) <= set(files),
                "current-hosted-capable v2 package lacks its installed adapter")
        current_hosted_source_contract(retained[CURRENT_HOSTED_ENTRY])
    pair = json_value(retained["config/hia-source-pair.json"])
    catalog_raw = retained["src/mcp/hia_tool_catalog.json"]
    check_pair(pair, catalog_raw, json_value(retained["config/hia-worker.example.json"]))
    check_embedded_release_pair(pair, retained.get("deploy/contracts/hia-release-pair.json"))
    if module_members:
        require(digest(retained["src/mcp/hia_core_language_registry.json"])
                == pair["language_registry_sha256"],
                "module source registry differs from selected source pair")
    # Reuse the original deterministic expansion, without changing C703 or
    # selecting a producer, helper, execution adapter or installed service.
    from hia_mcp_catalog import freeze_catalog
    from mcp_tool_contract import ToolContract
    contract = freeze_catalog(json_value(catalog_raw))
    ToolContract(contract).verify_integrity()
    expected_contract = json.dumps(contract, ensure_ascii=False, indent=2,
                                   sort_keys=True, allow_nan=False).encode() + b"\n"
    require(retained["deploy/contracts/hepta-hia-agent-native-v1.json"] == expected_contract,
            "deployment contract differs from the selected default catalog")
    after = inventory(root)
    require(before == after, "release payload identity changed while checking")
    require(manifest_record["identity"] == after["files"]["manifest.json"],
            "selected manifest identity changed while checking")
    return {
        "schema": "hepta.runtime.selected-private-release.v1",
        "root": str(root), "manifest_path": str(manifest_path),
        "manifest_sha256": expected_manifest_sha256,
        "source_commit": manifest["source_commit"], "source_tree": manifest["source_tree"],
        "source_identity_origin": "caller-selected package manifest declaration",
        "publisher_authenticated": False, "build_execution_verified": False,
        "payload_files": len(files), "payload_identity_sha256": digest(canonical(after)),
        "binary": str(binary), "binary_sha256": files["bin/hepta-runtime"]["sha256"],
        "jobctl_sha256": files["bin/hepta-runtime-jobctl"]["sha256"],
        "hia_source_pair": pair,
        "native_or_mcp_qualified": False, "production_activated": False,
    }


def add_selection_arguments(parser):
    parser.add_argument("--release-manifest", type=Path,
                        help="Explicit manifest.json of a selected extracted private release")
    parser.add_argument("--expected-release-manifest-sha256",
                        help="Expected manifest digest from the operator's selected channel")


def select_for_installer(arguments, root):
    selected, expected = arguments.release_manifest, arguments.expected_release_manifest_sha256
    if selected is None and expected is None:
        return None
    require(selected is not None and expected is not None,
            "release manifest and expected manifest digest must be selected together")
    require(arguments.binary is not None, "--binary is required for a package selection")
    output = Path(arguments.out).absolute()
    bundle = Path(root).absolute()
    require(output != bundle and bundle not in output.parents,
            "installation report must be outside the selected release payload")
    return verify_release(root, selected, expected, arguments.binary)


def recheck_selection(selection):
    if selection is None:
        return
    current = verify_release(selection["root"], selection["manifest_path"],
                             selection["manifest_sha256"], selection["binary"])
    require(current == selection, "selected release changed before final use")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--expected-manifest-sha256", required=True)
    parser.add_argument("--binary", type=Path)
    arguments = parser.parse_args(argv)
    try:
        root = arguments.manifest.absolute().parent
        result = verify_release(root, arguments.manifest, arguments.expected_manifest_sha256,
                                arguments.binary or root / "bin/hepta-runtime")
    except (OSError, ValueError, TypeError, KeyError) as error:
        print("Private release refused: " + str(error), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
