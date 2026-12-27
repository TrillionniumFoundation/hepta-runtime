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
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import types

# This is the consumer of the original v3 package, not an alternate builder.
SCHEMA = "hepta.core-runtime.private-release.v3"
PROFILE = "linux-x86_64-core-runtime.v1"
CLIENT_SCHEMA = "hepta.runtime.operator-package-client.v1"
MAX_FILES = 40000
MAX_FILE_BYTES = 256 * 1024 * 1024
MAX_TOTAL_BYTES = 2 * 1024 * 1024 * 1024
MAX_JSON_BYTES = 16 * 1024 * 1024
REVIEWED_MODES = frozenset(("0400", "0600", "0644", "0755"))
EXECUTION_CATALOGS = (
    ("macos-arm64-scalar-executable",
     "src/mcp/hia_tool_catalog_macos_arm64_scalar_v1.json",
     "deploy/contracts/hepta-hia-agent-macos-arm64-scalar-v1.json",
     "core/source/docs/HIA_AGENT_MACOS_ARM64_SCALAR_TOOL_CATALOG.json"),
    ("linux-owned-native-v1",
     "src/mcp/hia_tool_catalog_linux_owned_v1.json",
     "deploy/contracts/hepta-hia-agent-linux-owned-v1.json",
     "core/source/docs/HIA_AGENT_LINUX_OWNED_TOOL_CATALOG.json"),
)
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

SOURCE_PAYLOAD = (
    *CURRENT_HOSTED_SOURCE_PAYLOAD,
    *REVIEWED_PROGRAM_SOURCE_PAYLOAD,
    *PLATFORM_SOURCE_PAYLOAD,
    "Cargo.lock",
    "config/hia-source-pair.json",
    "config/hia-worker.example.json",
    "src/mcp/hia_tool_catalog.json",
    "src/mcp/hia_core_language_registry.json",
    "src/mcp/hia_tool_catalog_c703_native_v1.json",
    *(row[1] for row in EXECUTION_CATALOGS),
    "tests/runtime_http_acceptance.py",
    "docs/PRIVATE_RELEASE_INSTALLATION.md",
)
SOURCE_REQUIRED = frozenset(SOURCE_PAYLOAD) | {
    "deploy/release_package.py",
    "deploy/release_package_v2.py",
    "deploy/install-operator-user.py",
    "deploy/upgrade-operator-user.py",
    "deploy/operator_recovery.py",
    "deploy/hia_mcp_catalog.py",
    "deploy/mcp_tool_contract.py",
    "deploy/contracts/hia-release-pair.json",
    "deploy/contracts/hepta-hia-agent-native-v1.json",
    "deploy/contracts/hepta-hia-c703-native-v1.json",
} | {row[2] for row in EXECUTION_CATALOGS}
BINARY_NAMES = ("hepta-runtime", "hepta-runtime-jobctl")
REQUIRED = SOURCE_REQUIRED | {
    "bin/hepta-runtime", "bin/hepta-runtime-jobctl", "core/cold-B3.bin",
    "qualification/source-before.json", "qualification/build.json",
    "qualification/cold.json", "qualification/cold-nested.json",
    "qualification/language.json", "qualification/language.assertions.json",
    "qualification/mcp.json", "qualification/mcp-calls.jsonl",
    "qualification/formal-admission.json",
}
MANIFEST_KEYS = {
    "schema", "profile", "sources", "source_manifest", "catalog", "build",
    "qualification", "scope", "files", "operator_client",
}
FORMAL_PROFILES = (
    "branch-callee-observed-calls", "counted-observed-calls", "formal",
    "linear-callee-observed-calls", "nested-observed-calls", "selected-heap-models",
)


def operator_client_contract():
    """One source of the explicit installer import and configuration closure."""
    return {
        "schema": CLIENT_SCHEMA,
        "profile": "linux-user-operator-selected-private-release-v1",
        "runtime_members": sorted(SOURCE_REQUIRED),
        "entries": {
            "admit": "deploy/release_package.py",
            "install": "deploy/install-operator-user.py",
            "upgrade": "deploy/upgrade-operator-user.py",
            "reviewed_program": "deploy/worker-connected-verity/reviewed_program.py",
        },
        "imports": {
            "runtime_http_acceptance": "tests/runtime_http_acceptance.py",
            "operator_recovery": "deploy/operator_recovery.py",
            "hia_mcp_catalog": "deploy/hia_mcp_catalog.py",
            "mcp_tool_contract": "deploy/mcp_tool_contract.py",
        },
        "reviewed_program": {
            "runtime_members": sorted(REVIEWED_PROGRAM_SOURCE_PAYLOAD),
            "acceptance_entry": "tests/hia_reviewed_program_integration.py",
            "producer_admission_requires_normal_sources": True,
            "execution_requires_root_owned_operator_and_fsverity_installation": True,
            "package_admission_authorizes_execution": False,
            "default_memfd_qualified": False,
        },
        "current_hosted_worker": {
            "schema": "hepta.hia.current-hosted-worker-subject.v1",
            "profile": "linux-current-hosted-python-worker-v1",
            "runtime_members": list(CURRENT_HOSTED_SOURCE_PAYLOAD),
            "execution_package_schema": "hepta-runtime-release-manifest-v2",
            "source_delivery_only_in_this_v3_package": True,
            "native_receipt": False,
            "installed_typed_mcp_qualified": False,
        },
        "worker_platform": {
            "profile": "ubuntu-24.04-connected-fsverity-v1",
            "description_source": PLATFORM_ENTRY,
            "runtime_members": list(PLATFORM_SOURCE_PAYLOAD),
            "configuration_field": "hia_worker_connected_verity",
            "automatic_fallback": False,
            "package_admission_qualifies_worker": False,
        },
        "git_checkout_required": False,
        "admission_authorizes_service_changes": False,
        "admission_qualifies_installed_service": False,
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


def read_member(root, relative, *, retain=False, limit=MAX_FILE_BYTES):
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
                    and format(stat.S_IMODE(before.st_mode), "04o") in REVIEWED_MODES,
                    "release member is not a singly linked regular file with a reviewed mode")
            require(0 <= before.st_size <= limit <= MAX_FILE_BYTES, "release member exceeds byte bound")
            hasher, total, chunks = hashlib.sha256(), 0, []
            blob = hashlib.sha1(b"blob " + str(before.st_size).encode() + b"\0", usedforsecurity=False)
            while True:
                data = stream.read(1024 * 1024)
                if not data:
                    break
                total += len(data)
                require(total <= limit, "release member grew beyond byte bound")
                hasher.update(data)
                blob.update(data)
                if retain:
                    chunks.append(data)
            after = os.fstat(stream.fileno())
            named = os.stat(parts[-1], dir_fd=directory, follow_symlinks=False)
            require(stamp(before) == stamp(after) == stamp(named)
                    and total == after.st_size, "release member changed during intake")
            result = {"sha256": hasher.hexdigest(), "bytes": total,
                      "mode": format(stat.S_IMODE(after.st_mode), "04o"),
                      "identity": stamp(after), "git_blob": blob.hexdigest()}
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


def pin(raw):
    return {"bytes": len(raw), "sha256": digest(raw)}


def row_pin(value):
    return {key: value[key] for key in ("bytes", "sha256")}


def valid_pin(value):
    return (type(value) is dict and set(value) == {"bytes", "sha256"}
            and type(value["bytes"]) is int and 0 <= value["bytes"] <= MAX_FILE_BYTES
            and _hex(value["sha256"], 64))


def git_tree(rows):
    """Reconstruct the declaration's tree without requiring a Git checkout."""
    root = {}
    for row in rows.values():
        parts = relative_name(row["path"])
        node = root
        for part in parts[:-1]:
            require(part not in node or type(node[part]) is dict, "source file/directory collision")
            node = node.setdefault(part, {})
        require(parts[-1] not in node, "duplicate source member")
        node[parts[-1]] = row
    def tree(node):
        entries = []
        for name, value in node.items():
            if "path" in value and type(value.get("path")) is str:
                entries.append((name.encode(), value["mode"].encode(), bytes.fromhex(value["git_blob"])))
            else:
                entries.append((name.encode() + b"/", b"40000", tree(value)))
        raw = b"".join(mode + b" " + name.removesuffix(b"/") + b"\0" + oid
                       for name, mode, oid in sorted(entries))
        return hashlib.sha1(b"tree " + str(len(raw)).encode() + b"\0" + raw,
                            usedforsecurity=False).digest()
    return tree(root).hex()


def source_rows(value):
    require(type(value) is dict and set(value) == {"commit", "tree", "files"}
            and _hex(value["commit"], 40) and _hex(value["tree"], 40)
            and type(value["files"]) is list and 0 < len(value["files"]) < MAX_FILES,
            "invalid complete source declaration")
    rows = {}
    for row in value["files"]:
        require(type(row) is dict and set(row) == {"path", "mode", "git_blob", "bytes", "sha256"}
                and row["mode"] in ("100644", "100755") and _hex(row["git_blob"], 40)
                and valid_pin(row_pin(row)), "invalid original source row")
        relative_name(row["path"])
        require(row["path"] not in rows, "duplicate original source row")
        rows[row["path"]] = row
    require(git_tree(rows) == value["tree"], "declared complete Git tree differs")
    return rows


def captured_module(root, name, relative, raw, dependencies=None):
    """Execute exactly captured Python source; neither pyc nor sys.modules wins."""
    module = types.ModuleType(name)
    module.__file__ = str(root / relative)
    if dependencies:
        import builtins
        original_import = builtins.__import__
        def selected_import(imported, globals=None, locals=None, fromlist=(), level=0):
            if level == 0 and imported in dependencies:
                return dependencies[imported]
            return original_import(imported, globals, locals, fromlist, level)
        module.__dict__["__builtins__"] = {**vars(builtins), "__import__": selected_import}
    exec(compile(raw, str(root / relative), "exec", dont_inherit=True), module.__dict__)
    return module


def check_pair(root, pair, retained, files, sources):
    pair_keys = {"catalog_bytes", "catalog_sha256", "default_worker_installation",
                 "default_worker_selection", "hepta_repository", "hepta_source_sha",
                 "language_registry_sha256", "production_activated", "qualification",
                 "runtime_source_rule", "schema", "selfhost_support_sha256", "tool_count"}
    catalog_raw = retained["src/mcp/hia_tool_catalog.json"]
    require(type(pair) is dict and set(pair) == pair_keys
            and pair["schema"] == "hepta.runtime.source-pair.v1"
            and pair["hepta_repository"] == "TrillionniumFoundation/Hepta"
            and pair["hepta_source_sha"] == sources["hepta"]["commit"]
            and type(pair["tool_count"]) is int and pair["tool_count"] == 12
            and pair["production_activated"] is False,
            "invalid selected HIA source-pair scope")
    for field in ("catalog_sha256", "language_registry_sha256", "selfhost_support_sha256"):
        require(_hex(pair[field], 64), "invalid selected source-pair digest")
    require(type(pair["catalog_bytes"]) is int and pair["catalog_bytes"] == len(catalog_raw)
            and pair["catalog_sha256"] == digest(catalog_raw)
            and row_pin(files["core/source/docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json"]) == pin(catalog_raw),
            "selected source-pair catalog bytes differ")
    for field, name in (("selfhost_support_sha256", "HIA_SELFHOST_CORE_SUPPORT.json"),
                        ("language_registry_sha256", "HIA_LANGUAGE_REGISTRY.json")):
        require(files["core/source/docs/" + name]["sha256"] == pair[field],
                "selected source-pair document differs: " + name)
    require(row_pin(files["core/source/docs/HIA_LANGUAGE_REGISTRY.json"])
            == pin(retained["src/mcp/hia_core_language_registry.json"]),
            "Runtime module registry projection differs from complete Core source")
    identities = pair["default_worker_installation"]
    require(type(identities) is dict and set(identities) == {
                "worker_sha256", "backend_sha256", "catalog_sha256"}
            and all(_hex(value, 64) for value in identities.values())
            and identities["catalog_sha256"] == pair["catalog_sha256"],
            "default Worker declaration is not bound to the package catalog")
    template = json_value(retained["config/hia-worker.example.json"])
    require(type(template) is dict and type(template.get("hia_worker")) is dict
            and template["hia_worker"].get("catalog_sha256") == pair["catalog_sha256"],
            "HIA configuration template differs from the selected catalog")
    # Reuse the shipped original catalog authorities, from their verified
    # source bytes.  No Worker, network, service or cached Python module runs.
    tool = captured_module(root, "_selected_mcp_tool_contract",
                           "deploy/mcp_tool_contract.py", retained["deploy/mcp_tool_contract.py"])
    catalog = captured_module(root, "_selected_hia_mcp_catalog",
                              "deploy/hia_mcp_catalog.py", retained["deploy/hia_mcp_catalog.py"],
                              {"mcp_tool_contract": tool})
    for profile, source, contract_name in (
            ("default", "src/mcp/hia_tool_catalog.json", "deploy/contracts/hepta-hia-agent-native-v1.json"),
            ("c703-native-v1", "src/mcp/hia_tool_catalog_c703_native_v1.json",
             "deploy/contracts/hepta-hia-c703-native-v1.json")):
        contract = catalog.freeze_catalog(json_value(retained[source]), profile)
        tool.ToolContract(contract).verify_integrity()
        expected = json.dumps(contract, ensure_ascii=False, indent=2, sort_keys=True,
                              allow_nan=False).encode() + b"\n"
        require(retained[contract_name] == expected,
                "deployment contract differs from its selected catalog: " + profile)
    for mode, source, contract_name, core_source in EXECUTION_CATALOGS:
        require(core_source in files and row_pin(files[core_source]) == pin(retained[source]),
                "selected execution catalog differs from complete Core source: " + mode)
        contract = catalog.freeze_catalog(json_value(retained[source]), "default",
                                          execution_mode=mode)
        tool.ToolContract(contract).verify_integrity()
        expected = json.dumps(contract, ensure_ascii=False, indent=2, sort_keys=True,
                              allow_nan=False).encode() + b"\n"
        require(retained[contract_name] == expected,
                "deployment contract differs from its selected execution catalog: " + mode)


def check_source_binding(root, manifest, retained, observed):
    raw = retained["qualification/source-before.json"]
    require(pin(raw) == manifest["source_manifest"], "original full source manifest differs")
    source = json_value(raw)
    require(type(source) is dict and set(source) == {
                "schema", "profile", "contract", "sources", "catalog"}
            and source["schema"] == SCHEMA + ".source" and source["profile"] == PROFILE
            and type(source["sources"]) is dict and set(source["sources"]) == {"runtime", "hepta"},
            "unsupported original complete source manifest")
    require(manifest["sources"] == {
                name: {key: value[key] for key in ("commit", "tree")}
                for name, value in source["sources"].items()},
            "package source identities differ from complete original inventory")
    rows = {name: source_rows(value) for name, value in source["sources"].items()}
    files = manifest["files"]
    expected_runtime = {name for name in rows["runtime"] if name.startswith("deploy/")} | SOURCE_REQUIRED
    require(expected_runtime <= set(files) and SOURCE_REQUIRED <= set(rows["runtime"]),
            "operator import/source closure missing from original Runtime tree")
    actual_runtime = {name for name in files
                      if name.startswith("deploy/") or name in SOURCE_PAYLOAD}
    require(actual_runtime == expected_runtime, "shipped Runtime source closure differs")
    require({name.removeprefix("core/source/") for name in files
             if name.startswith("core/source/")} == set(rows["hepta"]),
            "complete shipped Core source membership differs")
    for name, observed_row in observed.items():
        if name.startswith("core/source/"):
            row = rows["hepta"][name.removeprefix("core/source/")]
        elif name in expected_runtime:
            row = rows["runtime"][name]
        else:
            require(name in {"bin/" + value for value in BINARY_NAMES}
                    or name == "core/cold-B3.bin" or name.startswith("qualification/"),
                    "undeclared package member class")
            continue
        require(row_pin(observed_row) == row_pin(row)
                and observed_row["git_blob"] == row["git_blob"]
                and observed_row["mode"] == ("0755" if row["mode"] == "100755" else "0644"),
                "actual package source differs from complete original tree: " + name)
    release_pair_raw = retained["deploy/contracts/hia-release-pair.json"]
    require(source["contract"] == pin(release_pair_raw), "release source-pair contract differs")
    release_pair = json_value(release_pair_raw)
    require(type(release_pair) is dict and set(release_pair) == {
                "schema", "profile", "core", "runtime", "build", "qualification"}
            and release_pair["schema"] == "hepta.runtime.release-pair.v1"
            and release_pair["profile"] == PROFILE
            and release_pair["core"] == {
                "repository": "TrillionniumFoundation/Hepta", **manifest["sources"]["hepta"]}
            and release_pair["runtime"] == {
                "repository": "TrillionniumFoundation/hepta-runtime", "revision": "workflow-source"},
            "original immutable release pair differs")
    require(release_pair["qualification"] == {
                "cold_seconds": 180, "cold_cleanup_seconds": 3, "language_native_assertions": 10,
                "mcp_provider_flags": ["--selfhost-object-producer", "--selfhost-scalar-shared-producer",
                    "--selfhost-scalar-shared-execution", "--selfhost-scalar-leaf-execution"]},
            "original release qualification declaration differs")
    build_raw = retained["qualification/build.json"]
    build = json_value(build_raw)
    require(canonical(build) == canonical(manifest["build"]) and build.get("schema") == SCHEMA + ".build"
            and canonical(build.get("source")) == canonical(source) and build.get("source_before") == pin(raw)
            and build.get("whole_release_qualified") is False,
            "retained original build/source bytes differ")
    require(build["build"] == release_pair["build"] == {
                "command": ["cargo", "+1.95.0", "build", "--locked", "--release"],
                "features": "default", "pending_view_profile": "reference",
                "build_contract_profile": "default", "binaries": list(BINARY_NAMES)},
            "original default release build declaration differs")
    workflow = build.get("workflow")
    require(type(workflow) is dict and set(workflow) == {
                "repository", "runtime_commit", "run_id", "run_attempt"}
            and workflow["repository"] == "TrillionniumFoundation/hepta-runtime"
            and workflow["runtime_commit"] == manifest["sources"]["runtime"]["commit"]
            and all(type(workflow[k]) is str and re.fullmatch(r"[1-9][0-9]*", workflow[k])
                    for k in ("run_id", "run_attempt")), "original release run declaration differs")
    require(type(build["files"]) is dict and set(build["files"]) == set(BINARY_NAMES),
            "both original release binaries required")
    for name in BINARY_NAMES:
        require(build["files"][name] == files["bin/" + name]
                and files["bin/" + name]["mode"] == "0755",
                "selected binary differs from original build declaration")
    require(build["cargo_lock"] == row_pin(files["Cargo.lock"]), "Cargo lock differs")
    require(manifest["catalog"] == source["catalog"] == pin(retained["src/mcp/hia_tool_catalog.json"]),
            "original Core/Runtime catalog pin differs")
    pair = json_value(retained["config/hia-source-pair.json"])
    check_pair(root, pair, retained, files, manifest["sources"])
    qualification = manifest["qualification"]
    require(type(qualification) is dict and set(qualification) == {
                "cold", "cold_B3", "language", "language_assertions", "mcp",
                "required_mcp_checks", "formal", "original_formal_profiles"},
            "original package qualification declaration missing")
    for field, name in (("cold", "qualification/cold.json"), ("cold_B3", "core/cold-B3.bin"),
                        ("language", "qualification/language.json"),
                        ("language_assertions", "qualification/language.assertions.json"),
                        ("mcp", "qualification/mcp.json"), ("formal", "qualification/formal-admission.json")):
        require(qualification[field] == row_pin(files[name]),
                "retained qualification bytes differ: " + field)
    require(qualification["original_formal_profiles"] == list(FORMAL_PROFILES)
            and type(qualification["required_mcp_checks"]) is list
            and qualification["required_mcp_checks"]
            and all(type(name) is str for name in qualification["required_mcp_checks"]),
            "original proof/profile declaration differs")
    require(canonical(manifest["scope"]) == canonical({
                "platform": "linux-x86_64-lp64", "worker_json_and_journal": "hosted_python",
                "actual_release_binary_qualified": True, "native_hia_scalar_consumers_qualified": True,
                "whole_worker_native": False, "full_language_formally_proved": False,
                "mac_or_android_release_qualified": False, "service_installed": False,
                "cross_boot_recovery_qualified": False}),
            "unsupported original package scope")
    return pair

def _verify_v3_release(root, manifest_path, expected_manifest_sha256, binary):
    """Admit caller-selected v3 bytes; never infer execution or host authority."""
    require(os.name == "posix" and all(hasattr(os, flag) for flag in
            ("O_NOFOLLOW", "O_DIRECTORY", "O_NONBLOCK", "O_CLOEXEC")),
            "POSIX no-follow file APIs are required")
    require(_hex(expected_manifest_sha256, 64), "an explicit manifest SHA-256 is required")
    root = canonical_root(root)
    manifest_path, binary = Path(manifest_path).absolute(), Path(binary).absolute()
    require(manifest_path == root / "manifest.json", "manifest must be the selected bundle manifest.json")
    require(binary == root / "bin/hepta-runtime", "binary must be the selected bundle runtime member")
    before = inventory(root)
    manifest_record, raw = read_member(root, "manifest.json", retain=True, limit=MAX_JSON_BYTES)
    require(manifest_record["mode"] == "0600" and digest(raw) == expected_manifest_sha256,
            "selected v3 manifest digest or mode differs")
    manifest = json_value(raw)
    require(type(manifest) is dict and set(manifest) == MANIFEST_KEYS
            and manifest["schema"] == SCHEMA and manifest["profile"] == PROFILE,
            "unsupported private release manifest")
    require(canonical(manifest["operator_client"]) == canonical(operator_client_contract()),
            "explicit v3 operator client closure required")
    files = manifest["files"]
    require(type(files) is dict and 0 < len(files) < MAX_FILES
            and REQUIRED <= set(files) and "manifest.json" not in files,
            "private release payload lacks a required member")
    require(set(before["files"]) == set(files) | {"manifest.json"},
            "actual release member inventory differs from manifest")
    expected_directories = {""}
    for name in files:
        parts = relative_name(name)
        expected_directories.update("/".join(parts[:i]) for i in range(1, len(parts)))
    require(set(before["directories"]) == expected_directories,
            "actual release directory inventory differs from manifest")
    keep = {
        "qualification/source-before.json", "qualification/build.json",
        "config/hia-source-pair.json", "config/hia-worker.example.json",
        "src/mcp/hia_tool_catalog.json", "src/mcp/hia_tool_catalog_c703_native_v1.json",
        "src/mcp/hia_core_language_registry.json",
        "deploy/contracts/hia-release-pair.json",
        "deploy/contracts/hepta-hia-agent-native-v1.json",
        "deploy/contracts/hepta-hia-c703-native-v1.json",
        "deploy/mcp_tool_contract.py", "deploy/hia_mcp_catalog.py", PLATFORM_ENTRY, CURRENT_HOSTED_ENTRY,
    } | {row[1] for row in EXECUTION_CATALOGS} | {row[2] for row in EXECUTION_CATALOGS}
    observed, retained = {}, {}
    for name, expected in sorted(files.items()):
        relative_name(name)
        require(type(expected) is dict and set(expected) == {"sha256", "bytes", "mode"}
                and valid_pin(row_pin(expected)) and expected["mode"] in REVIEWED_MODES,
                "invalid release member descriptor")
        actual, content = read_member(root, name, retain=name in keep,
                                      limit=MAX_JSON_BYTES if name in keep else MAX_FILE_BYTES)
        require({key: actual[key] for key in expected} == expected,
                "release member bytes or mode differ: " + name)
        require(actual["identity"] == before["files"][name],
                "release member identity changed: " + name)
        observed[name] = actual
        if content is not None:
            retained[name] = content
    platform_source_contract(retained[PLATFORM_ENTRY])
    current_hosted_source_contract(retained[CURRENT_HOSTED_ENTRY])
    pair = check_source_binding(root, manifest, retained, observed)
    after = inventory(root)
    require(before == after, "release payload identity changed while checking")
    require(manifest_record["identity"] == after["files"]["manifest.json"],
            "selected manifest identity changed while checking")
    return {
        "schema": "hepta.runtime.selected-private-release.v2",
        "root": str(root), "manifest_path": str(manifest_path),
        "manifest_sha256": expected_manifest_sha256,
        "source_commit": manifest["sources"]["runtime"]["commit"],
        "source_tree": manifest["sources"]["runtime"]["tree"],
        "core": manifest["sources"]["hepta"],
        "source_identity_origin": "caller-selected package manifest and exact retained source inventory",
        "publisher_authenticated": False, "build_execution_verified": False,
        "payload_files": len(files), "payload_identity_sha256": digest(canonical(after)),
        "binary": str(binary), "binary_sha256": files["bin/hepta-runtime"]["sha256"],
        "jobctl_sha256": files["bin/hepta-runtime-jobctl"]["sha256"],
        "http_client": {**files["tests/runtime_http_acceptance.py"],
                        "identity": observed["tests/runtime_http_acceptance.py"]["identity"]},
        "hia_source_pair": pair, "original_workflow": manifest["build"]["workflow"],
        "native_or_mcp_qualified": False, "production_activated": False,
        "service_installed": False, "git_checkout_required": False,
    }


def add_selection_arguments(parser):
    parser.add_argument("--release-manifest", type=Path,
                        help="Explicit manifest.json of a selected extracted v3 private release")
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
    require(output.resolve(strict=False) == output, "installation report path alias refused")
    require(output != bundle and bundle not in output.parents,
            "installation report must be outside the selected release payload")
    return verify_release(root, selected, expected, arguments.binary)


def recheck_selection(selection):
    if selection is None:
        return
    current = verify_release(selection["root"], selection["manifest_path"],
                             selection["manifest_sha256"], selection["binary"])
    require(canonical(current) == canonical(selection), "selected release changed before final use")


def _load_v3_http_client(root, selection=None):
    """Load the actual acceptance Client without accepting cached source."""
    root = Path(root)
    relative = "tests/runtime_http_acceptance.py"
    if selection is None:
        raw = (root / relative).read_bytes()
    else:
        recheck_selection(selection)
        record, raw = read_member(root, relative, retain=True, limit=MAX_JSON_BYTES)
        require({key: record[key] for key in ("bytes", "sha256", "mode", "identity")}
                == selection["http_client"], "selected HTTP client object changed")
    module = captured_module(root, "_selected_runtime_http_acceptance", relative, raw)
    return module.Client



STANDALONE_SCHEMA = "hepta-runtime-release-manifest-v2"


def _standalone_action(action):
    """Use the reviewed standalone consumer, with its separate closed scope."""
    source = canonical_root(Path(__file__).absolute().parents[1])
    snapshots = {}
    modules = {}
    for name, relative in (
        ("mcp_tool_contract", "deploy/mcp_tool_contract.py"),
        ("hia_mcp_catalog", "deploy/hia_mcp_catalog.py"),
        ("release_package_v2", "deploy/release_package_v2.py"),
    ):
        pin, raw = read_member(source, relative, retain=True, limit=MAX_JSON_BYTES)
        snapshots[relative] = (pin, raw)
        modules[name] = captured_module(source, "_standalone_" + name, relative, raw,
                                       dependencies=modules)
    try:
        return action(modules["release_package_v2"])
    except ValueError as error:
        raise ReleaseRefused(str(error)) from error
    finally:
        for relative, expected in snapshots.items():
            require(read_member(source, relative, retain=True, limit=MAX_JSON_BYTES) == expected,
                    "standalone consumer source changed: " + relative)


def verify_release(root, manifest_path, expected_manifest_sha256, binary):
    """Select an exact manifest domain; malformed v3 never falls back to v2."""
    require(_hex(expected_manifest_sha256, 64), "an explicit manifest SHA-256 is required")
    root = canonical_root(root)
    require(Path(manifest_path).absolute() == root / "manifest.json",
            "manifest must be the selected bundle manifest.json")
    selected = read_member(root, "manifest.json", retain=True, limit=MAX_JSON_BYTES)
    require(digest(selected[1]) == expected_manifest_sha256, "selected manifest digest differs")
    header = json_value(selected[1])
    require(type(header) is dict, "selected manifest must be an object")
    if header.get("schema") == SCHEMA:
        result = _verify_v3_release(root, manifest_path, expected_manifest_sha256, binary)
    elif header.get("schema") == STANDALONE_SCHEMA:
        result = _standalone_action(lambda module: module.verify_release(
            root, manifest_path, expected_manifest_sha256, binary))
    else:
        raise ReleaseRefused("unsupported private release manifest domain")
    require(read_member(root, "manifest.json", retain=True, limit=MAX_JSON_BYTES) == selected,
            "selected manifest changed during domain admission")
    return result


def load_http_client(root, selection=None):
    """Compile the selected Client bytes for either explicit package domain."""
    if selection is None or selection.get("schema") == "hepta.runtime.selected-private-release.v2":
        return _load_v3_http_client(root, selection)
    require(selection.get("schema") == "hepta.runtime.selected-private-release.v1",
            "unsupported selected release domain")
    recheck_selection(selection)
    root = canonical_root(root)
    manifest_pin, manifest_raw = read_member(root, "manifest.json", retain=True, limit=MAX_JSON_BYTES)
    require(digest(manifest_raw) == selection["manifest_sha256"], "standalone manifest changed")
    manifest = json_value(manifest_raw)
    require(manifest["schema"] == STANDALONE_SCHEMA, "standalone Client manifest domain differs")
    relative = "tests/runtime_http_acceptance.py"
    pin, raw = read_member(root, relative, retain=True, limit=MAX_JSON_BYTES)
    require({key: pin[key] for key in ("bytes", "sha256", "mode")} == manifest["files"][relative],
            "standalone Client bytes differ from the selected manifest")
    module = captured_module(root, "_selected_standalone_http_acceptance", relative, raw)
    require(read_member(root, relative, retain=True, limit=MAX_JSON_BYTES) == (pin, raw),
            "standalone Client changed during source load")
    require(read_member(root, "manifest.json", retain=True, limit=MAX_JSON_BYTES) == (manifest_pin, manifest_raw),
            "standalone manifest changed during Client load")
    recheck_selection(selection)
    return module.Client


def load_operator_recovery(root, selection=None):
    """Compile only the admitted recovery source; no observation is performed."""
    root = canonical_root(root)
    relative = "deploy/operator_recovery.py"
    selected_manifest = None
    if selection is not None:
        recheck_selection(selection)
        require(str(root) == selection["root"], "recovery root differs from selected package")
        selected_manifest = read_member(root, "manifest.json", retain=True, limit=MAX_JSON_BYTES)
        require(digest(selected_manifest[1]) == selection["manifest_sha256"],
                "selected recovery manifest changed")
        manifest = json_value(selected_manifest[1])
        domains = {
            "hepta.runtime.selected-private-release.v1": STANDALONE_SCHEMA,
            "hepta.runtime.selected-private-release.v2": SCHEMA,
        }
        require(selection.get("schema") in domains
                and manifest.get("schema") == domains[selection["schema"]],
                "selected recovery manifest domain differs")
        require(relative in manifest["files"], "selected package lacks the recovery source")
    source_pin, raw = read_member(root, relative, retain=True, limit=MAX_JSON_BYTES)
    if selection is not None:
        require({key: source_pin[key] for key in ("bytes", "sha256", "mode")}
                == manifest["files"][relative], "selected recovery source bytes differ")
    module = captured_module(root, "_selected_operator_recovery", relative, raw)
    require(module.SCHEMA == "hepta.operator.independent-recovery.v1"
            and callable(module.capture_recovery) and callable(module.recheck_recovery),
            "selected recovery source interface missing")
    require(read_member(root, relative, retain=True, limit=MAX_JSON_BYTES) == (source_pin, raw),
            "selected recovery source changed during load")
    if selection is not None:
        require(read_member(root, "manifest.json", retain=True, limit=MAX_JSON_BYTES)
                == selected_manifest, "selected recovery manifest changed during load")
        recheck_selection(selection)
    return module


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--expected-manifest-sha256", required=True)
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--check-client-import", action="store_true",
                        help="Also load pinned Client and recovery source, without connecting to any endpoint")
    arguments = parser.parse_args(argv)
    try:
        root = arguments.manifest.absolute().parent
        result = verify_release(root, arguments.manifest, arguments.expected_manifest_sha256,
                                arguments.binary or root / "bin/hepta-runtime")
        if arguments.check_client_import:
            client = load_http_client(root, result)
            require(callable(client) and callable(getattr(client, "call", None)),
                    "selected HTTP Client interface missing")
            manifest = json_value(read_member(root, "manifest.json", retain=True, limit=MAX_JSON_BYTES)[1])
            recovery_present = "deploy/operator_recovery.py" in manifest["files"]
            if recovery_present:
                load_operator_recovery(root, result)
            # Loader custody compares the original selection exactly. Add CLI
            # observations only after both captured imports have completed.
            result["client_import_checked"] = True
            result["recovery_import_checked"] = recovery_present
    except (OSError, ValueError, TypeError, KeyError) as error:
        print("Private release refused: " + str(error), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
