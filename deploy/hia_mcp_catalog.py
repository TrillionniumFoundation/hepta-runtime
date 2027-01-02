#!/usr/bin/env python3
# Copyright 2026-2027 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Freeze the registered HIA contract and verify an actual native tools/list.

The HIA-only contract uses an exact build-profile allowlist: twelve current tools
or the unchanged eleven-tool C703 family. It does not replace the full-operator facade's whole-catalog pin or
publish additional tools through the separate public gateway policy.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
from pathlib import Path, PurePosixPath

from mcp_tool_contract import ANNOTATIONS, ToolContract, canonical, make_contract

ROOT = Path(__file__).resolve().parents[1]
CATALOG_PATH = ROOT / "src/mcp/hia_tool_catalog.json"
MACOS_SCALAR_MODE = "macos-arm64-scalar-executable"
MACOS_SCALAR_CATALOG = ROOT / "src/mcp/hia_tool_catalog_macos_arm64_scalar_v1.json"
MACOS_SCALAR_TOOLS = frozenset({"hia_describe", "hia_artifact", "hia_read", "hia_scalar_slot"})
LINUX_OWNED_MODE = "linux-owned-native-v1"
LINUX_OWNED_CATALOG = ROOT / "src/mcp/hia_tool_catalog_linux_owned_v1.json"
LINUX_OWNED_TOOL_ORDER = ("hia_describe", "hia_artifact", "hia_read", "hia_context",
    "hia_inspect", "hia_candidate", "hia_verify", "hia_emit", "hia_evaluate",
    "hia_adopt", "hia_rollback", "hia_slot_status", "hia_owned_slot", "hia_owned_observe")

BUILD_CONTRACTS = {
    "default": CATALOG_PATH,
    "c703-native-v1": ROOT / "src/mcp/hia_tool_catalog_c703_native_v1.json",
}


def catalog_path(build_contract_profile, *, execution_mode=None):
    if execution_mode is not None:
        if execution_mode not in (MACOS_SCALAR_MODE, LINUX_OWNED_MODE) or build_contract_profile != "default":
            raise ValueError("Unknown or mixed ordinary HIA execution selection")
        return LINUX_OWNED_CATALOG if execution_mode == LINUX_OWNED_MODE else MACOS_SCALAR_CATALOG
    try:
        return BUILD_CONTRACTS[build_contract_profile]
    except KeyError:
        raise ValueError("Unknown reviewed HIA build contract profile") from None
LEGACY_TOOL_NAMES = frozenset({
    "hia_describe", "hia_artifact", "hia_read", "hia_context", "hia_inspect",
    "hia_candidate", "hia_verify", "hia_emit", "hia_evaluate", "hia_adopt", "hia_rollback",
})
TOOL_NAMES = LEGACY_TOOL_NAMES | {"hia_slot_status"}
BUILD_TOOL_NAMES = {"default": TOOL_NAMES, "c703-native-v1": LEGACY_TOOL_NAMES}

# Declaration locations, not another copy of the profile values. These are the
# finite selectors used by the shipped current configuration examples. The
# source-pair workflow checks the complete Git bytes before reading these files.
WORKER_PROFILE_SOURCES = {
    "selfhost_delivery_profile": ("hia_emit", (
        ("hepta/hia_compiler_producer.py", "SELFHOST_SCALAR_SHARED_DELIVERY"),
        ("hepta/hia_compiler_producer.py", "SELFHOST_SCALAR_LEAF_DELIVERY"))),
    "selfhost_execution_profile": ("hia_evaluate", (
        ("hepta/hia_compiler_producer.py", "SELFHOST_SCALAR_SHARED_EXECUTION"),
        ("hepta/hia_compiler_producer.py", "SELFHOST_SCALAR_LEAF_EXECUTION"))),
    "hosted_scalar_object_profile": ("hia_emit", (
        ("hepta/hia_arm64_scalar.py", "PROFILE"),
        ("hepta/hia_android_arm64_scalar.py", "PROFILE"))),
    "complete_pipeline_source_profile": ("hia_emit", (
        ("hepta/hia_complete_pipeline_producer.py", "PROFILE"),)),
    "scalar_call_execution_profile": ("hia_evaluate", (
        ("hepta/hia_scalar_call_execution_scope.py", "PROFILE"),)),
}


def tool_names(build_contract_profile, *, execution_mode=None):
    catalog_path(build_contract_profile, execution_mode=execution_mode)
    if execution_mode == LINUX_OWNED_MODE:
        return frozenset(LINUX_OWNED_TOOL_ORDER)
    return MACOS_SCALAR_TOOLS if execution_mode is not None else BUILD_TOOL_NAMES[build_contract_profile]


def registered_tools(build_contract_profile="default", *, execution_mode=None):
    catalog = json.loads(catalog_path(build_contract_profile, execution_mode=execution_mode).read_bytes())
    return registered_tools_from_catalog(catalog, build_contract_profile, execution_mode=execution_mode)


def registered_tools_from_catalog(catalog, build_contract_profile="default", *, execution_mode=None):
    """Apply the same closed registration rules to an explicit source catalog."""
    tools = catalog["tools"]
    expected_names = tool_names(build_contract_profile, execution_mode=execution_mode)
    if execution_mode == MACOS_SCALAR_MODE:
        declaration = catalog.get("execution_declaration")
        if (catalog.get("execution_mode") != execution_mode
                or not isinstance(declaration, dict)
                or declaration.get("schema") != "hepta.hia.ordinary-execution-mode.v1"
                or declaration.get("execution_mode") != execution_mode
                or declaration.get("registry_grants_execution") is not False
                or declaration.get("host") != {"system": "Darwin", "machine": "arm64"}
                or declaration.get("agent", {}).get("catalog_tools") !=
                   ["hia_describe", "hia_artifact", "hia_read", "hia_scalar_slot"]):
            raise ValueError("Explicit Mac catalog lacks its complete matching execution declaration")
    elif execution_mode == LINUX_OWNED_MODE:
        declaration = catalog.get("execution_declaration")
        if (catalog.get("execution_mode") != execution_mode
                or type(declaration) is not dict
                or declaration.get("schema") != "hepta.hia.ordinary-execution-mode.v1"
                or declaration.get("execution_mode") != execution_mode
                or declaration.get("registry_grants_execution") is not False
                or declaration.get("host") != {"system": "Linux", "machine": "x86_64"}
                or declaration.get("agent", {}).get("catalog_tools") != list(LINUX_OWNED_TOOL_ORDER)
                or declaration.get("operator") != {
                    "fields": ["owner", "namespace", "binding_sha256", "access"],
                    "access": ["observe_only", "mutate"],
                    "read_only_tools": ["hia_describe", "hia_read", "hia_slot_status", "hia_owned_observe"],
                    "request_arguments_grant_authority": False, "context_grants_authority": False}):
            raise ValueError("Explicit Linux owned catalog lacks its complete matching execution declaration")
    if len(tools) != len(expected_names) or {tool["name"] for tool in tools} != expected_names:
        raise ValueError("HIA registry and exact reviewed allowlist differ")
    result = []
    for tool in tools:
        definition = dict(tool)
        definition["title"] = tool["name"].replace("_", " ").upper()
        result.append(definition)
    return result


def native_tools(value):
    if isinstance(value, dict) and "result" in value:
        value = value["result"]
    if isinstance(value, dict):
        # An exact family comparison needs the complete observation. A page
        # can contain all known tools while later pages add HIA routes.
        # MCP only signals the final page by omitting this opaque cursor.
        if "nextCursor" in value:
            raise ValueError("Complete tools/list required; collect every page before verification")
        value = value.get("tools")
    if not isinstance(value, list):
        raise ValueError("An actual tools/list result is required")
    return value


def verify_native(value, build_contract_profile="default", *, execution_mode=None):
    listing = native_tools(value)
    if any(not isinstance(tool, dict) or not isinstance(tool.get("name"), str)
           for tool in listing):
        raise ValueError("Actual tools/list contains an invalid tool definition")
    actual = [tool for tool in listing if tool["name"].startswith("hia_")]
    expected_names = tool_names(build_contract_profile, execution_mode=execution_mode)
    if len(actual) != len(expected_names) or {tool.get("name") for tool in actual} != expected_names:
        raise ValueError("Actual native HIA registration differs from the exact allowlist")
    expected = {tool["name"]: tool for tool in registered_tools(build_contract_profile, execution_mode=execution_mode)}
    for tool in actual:
        required = expected[tool["name"]]
        for key in ("name", "title", "description", "inputSchema", "outputSchema"):
            # Python equality collapses JSON false/0 and true/1, including
            # nested schema members. Compare the same typed canonical bytes
            # used by the contract digest before accepting a live definition.
            if canonical(tool.get(key)) != canonical(required[key]):
                raise ValueError(f"Actual HIA {tool['name']} {key} differs from its reviewed definition")
        annotations = tool.get("annotations")
        if (not isinstance(annotations, dict)
                or any(type(annotations.get(key)) is not bool
                       or annotations[key] is not required["annotations"][key]
                       for key in ANNOTATIONS)):
            raise ValueError(f"Actual HIA {tool['name']} operation annotations differ")
    return actual


# Only these two source declarations may use the reviewed, non-executed reexport.
_ARM64_PROFILE_REEXPORTS = {
    "hepta/hia_arm64_scalar.py": (("MACOS_PROFILE", "PROFILE"), ("MACOS_TARGET", "TARGET")),
    "hepta/hia_android_arm64_scalar.py": (("ANDROID_PROFILE", "PROFILE"), ("ANDROID_TARGET", "TARGET")),
}
_ARM64_PROFILE_CONSTANTS = {
    "MACOS_PROFILE": "hepta.hia.program.macos-arm64-scalar-object-hosted.v1",
    "MACOS_TARGET": "arm64-apple-macos13",
    "ANDROID_PROFILE": "hepta.hia.program.android-arm64-scalar-object-hosted.v1",
    "ANDROID_TARGET": "aarch64-linux-android",
}


def _worker_profile_value(core_source, parsed, relative, name):
    if relative not in parsed:
        parsed[relative] = ast.parse((core_source / relative).read_bytes(), filename=relative)
    tree = parsed[relative]
    imports = []
    if name == "PROFILE" and relative in _ARM64_PROFILE_REEXPORTS:
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)) and (
                    isinstance(node, ast.ImportFrom) and node.module == "hia_arm64_scalar_profiles"
                    or any((alias.asname or alias.name.split(".")[0]) in {"PROFILE", "TARGET"}
                           for alias in node.names)):
                imports.append(node)
    if not imports:
        assignments = [node.value for node in tree.body
            if isinstance(node, ast.Assign) and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name) and node.targets[0].id == name]
        if (len(assignments) != 1 or not isinstance(assignments[0], ast.Constant)
                or type(assignments[0].value) is not str):
            raise ValueError("One literal Core profile declaration required: " + relative + ":" + name)
        return assignments[0].value

    expected = _ARM64_PROFILE_REEXPORTS[relative]
    selected = imports[0]
    if (len(imports) != 1 or selected not in tree.body
            or not isinstance(selected, ast.ImportFrom) or selected.level != 1
            or selected.module != "hia_arm64_scalar_profiles"
            or tuple((alias.name, alias.asname) for alias in selected.names) != expected
            or any(isinstance(node, ast.ImportFrom)
                   and any(alias.name == "*" for alias in node.names)
                   for node in ast.walk(tree))):
        raise ValueError("Exact reviewed Core profile reexport required: " + relative)
    # Reject explicit shadowing anywhere in this finite source form. This is a
    # declaration check, not a general evaluator or a proof of Python execution.
    for node in ast.walk(tree):
        if (isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del))
                and node.id in {"PROFILE", "TARGET"}
                or isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef,
                                     ast.ExceptHandler, ast.MatchAs, ast.MatchStar))
                and node.name in {"PROFILE", "TARGET"}
                or isinstance(node, ast.arg) and node.arg in {"PROFILE", "TARGET"}
                or isinstance(node, ast.MatchMapping) and node.rest in {"PROFILE", "TARGET"}):
            raise ValueError("Core profile reexport cannot be shadowed: " + relative)

    shared = "hepta/hia_arm64_scalar_profiles.py"
    if shared not in parsed:
        parsed[shared] = ast.parse((core_source / shared).read_bytes(), filename=shared)
    body = parsed[shared].body
    if (body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant)
            and type(body[0].value.value) is str):
        body = body[1:]
    values = {}
    for node in body:
        if (not isinstance(node, ast.Assign) or len(node.targets) != 1
                or not isinstance(node.targets[0], ast.Name)
                or node.targets[0].id not in _ARM64_PROFILE_CONSTANTS
                or node.targets[0].id in values
                or not isinstance(node.value, ast.Constant) or type(node.value.value) is not str
                or node.value.value != _ARM64_PROFILE_CONSTANTS[node.targets[0].id]):
            raise ValueError("Four fixed literal ARM64 profile constants required")
        values[node.targets[0].id] = node.value.value
    if values != _ARM64_PROFILE_CONSTANTS:
        raise ValueError("Four fixed literal ARM64 profile constants required")
    return values[expected[0][0]]


def verify_worker_profiles(configurations, core_source=None, *, execution_mode=None):
    """Check current example catalog/profile declarations without launching Core.

    This is an early consistency check, not installation or execution
    qualification. The caller must separately bind ``core_source`` to its exact
    selected commit and check all source bytes. Runtime still validates complete
    operator selections and actual Worker replies through its existing paths.
    """
    if execution_mode == LINUX_OWNED_MODE:
        return _verify_linux_owned_worker_profiles(configurations, core_source)
    if execution_mode is not None:
        return _verify_macos_worker_profiles(configurations, core_source, execution_mode)
    raw = catalog_path("default").read_bytes()
    catalog_digest = hashlib.sha256(raw).hexdigest()
    tools = {tool["name"]: tool for tool in registered_tools()}
    if core_source is not None:
        core_source = Path(core_source)
        if (core_source / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json").read_bytes() != raw:
            raise ValueError("Selected Core and Runtime catalog bytes differ")
    accepted = {}
    parsed = {}
    for field, (tool, sources) in WORKER_PROFILE_SOURCES.items():
        schema = tools[tool]["outputSchema"]["properties"]["result"]["properties"][field]
        values = schema.get("enum", [schema.get("const")])
        if (not isinstance(values, list) or not values
                or any(type(value) is not str or not value for value in values)
                or len(set(values)) != len(values)):
            raise ValueError("Finite string profile declaration required: " + field)
        accepted[field] = set(values)
        if core_source is not None:
            declared = []
            for relative, name in sources:
                declared.append(_worker_profile_value(core_source, parsed, relative, name))
            if len(set(declared)) != len(declared) or set(declared) != accepted[field]:
                raise ValueError("Selected Core profile differs from Runtime catalog: " + field)
    for configuration in configurations:
        worker = configuration.get("hia_worker") if isinstance(configuration, dict) else None
        if not isinstance(worker, dict) or worker.get("catalog_sha256") != catalog_digest:
            raise ValueError("Worker configuration differs from the current catalog binding")
        for field, value in worker.items():
            if field.endswith("_profile"):
                if field not in accepted or type(value) is not str or value not in accepted[field]:
                    raise ValueError("Worker profile differs from the current catalog declaration: " + field)


def _verify_macos_worker_profiles(configurations, core_source, execution_mode):
    raw = catalog_path("default", execution_mode=execution_mode).read_bytes()
    catalog = json.loads(raw)
    registered_tools_from_catalog(catalog, execution_mode=execution_mode)
    digest = hashlib.sha256(raw).hexdigest()
    if core_source is not None:
        core_source = Path(core_source)
        if (core_source / "docs/HIA_AGENT_MACOS_ARM64_SCALAR_TOOL_CATALOG.json").read_bytes() != raw:
            raise ValueError("Selected Mac Core and Runtime catalog bytes differ")
        source = ast.parse((core_source / "hepta/hia_macos_scalar_profile.py").read_bytes())
        declaration = catalog["execution_declaration"]
        for name, expected in (
                ("MODE", execution_mode),
                ("EXECUTION_PROFILE", declaration["execution_profile"]),
                ("SLOT_PROFILE", declaration["slot_profile"]),
                ("TOOL", declaration["agent"]["tool"])):
            values = [node.value for node in source.body
                      if isinstance(node, ast.Assign) and len(node.targets) == 1
                      and isinstance(node.targets[0], ast.Name) and node.targets[0].id == name]
            if (len(values) != 1 or not isinstance(values[0], ast.Constant)
                    or type(values[0].value) is not str or values[0].value != expected):
                raise ValueError("Selected Core ordinary Mac declaration differs: " + name)
    allowed = {"host", "python_executable", "working_directory", "state_root",
               "artifact_roots", "worker_sha256", "backend_sha256", "catalog_sha256",
               "timeout_seconds", "memory_max_bytes", "execution_mode", "macos_clang", "macos_sdk"}
    for configuration in configurations:
        worker = configuration.get("hia_worker") if isinstance(configuration, dict) else None
        if (not isinstance(worker, dict) or set(worker) - allowed
                or worker.get("execution_mode") != execution_mode
                or worker.get("catalog_sha256") != digest
                or any(configuration.get(key) is not None for key in
                       ("hia_native_read", "hia_legacy_observation", "hia_worker_terminal"))):
            raise ValueError("Worker configuration mixes ordinary Mac and another HIA selection")
        for key in ("macos_clang", "macos_sdk"):
            value = worker.get(key)
            if (type(value) is not str or value.startswith("//") or not PurePosixPath(value).is_absolute()
                    or str(PurePosixPath(value)) != value or ".." in PurePosixPath(value).parts):
                raise ValueError("Ordinary Mac selection requires fixed absolute compiler and SDK paths")


def _verify_linux_owned_worker_profiles(configurations, core_source):
    raw = catalog_path("default", execution_mode=LINUX_OWNED_MODE).read_bytes()
    catalog = json.loads(raw)
    registered_tools_from_catalog(catalog, execution_mode=LINUX_OWNED_MODE)
    digest = hashlib.sha256(raw).hexdigest()
    if core_source is not None:
        core_source = Path(core_source)
        if (core_source / "docs/HIA_AGENT_LINUX_OWNED_TOOL_CATALOG.json").read_bytes() != raw:
            raise ValueError("Selected Linux owned Core and Runtime catalog bytes differ")
        source = ast.parse((core_source / "hepta/hia_linux_owned_profile.py").read_bytes())
        declaration = catalog["execution_declaration"]
        for name, expected in (("MODE", LINUX_OWNED_MODE),
                ("EXECUTION_PROFILE", declaration["execution_profile"]),
                ("TOOL", "hia_owned_slot"), ("OBSERVE_TOOL", "hia_owned_observe")):
            values = [node.value for node in source.body
                      if isinstance(node, ast.Assign) and len(node.targets) == 1
                      and isinstance(node.targets[0], ast.Name) and node.targets[0].id == name]
            if (len(values) != 1 or not isinstance(values[0], ast.Constant)
                    or type(values[0].value) is not str or values[0].value != expected):
                raise ValueError("Selected Core Linux owned declaration differs: " + name)
    allowed = {"host", "python_executable", "working_directory", "state_root",
               "artifact_roots", "worker_sha256", "backend_sha256", "catalog_sha256",
               "timeout_seconds", "memory_max_bytes", "execution_mode", "linux_owned"}
    for configuration in configurations:
        worker = configuration.get("hia_worker") if type(configuration) is dict else None
        if (type(worker) is not dict or set(worker) - allowed
                or worker.get("execution_mode") != LINUX_OWNED_MODE
                or worker.get("catalog_sha256") != digest
                or any(configuration.get(key) is not None for key in
                       ("hia_native_read", "hia_legacy_observation", "hia_worker_terminal"))):
            raise ValueError("Worker configuration mixes Linux owned and another HIA selection")
        operator = worker.get("linux_owned")
        if (type(operator) is not dict
                or set(operator) != {"owner", "namespace", "binding_sha256", "access"}
                or operator["access"] not in ("observe_only", "mutate")
                or type(operator["binding_sha256"]) is not str
                or re.fullmatch(r"[0-9a-f]{64}", operator["binding_sha256"]) is None):
            raise ValueError("Linux owned selection requires its complete fixed operator binding")
        for key in ("owner", "namespace"):
            value = operator[key]
            if (type(value) is not str or not 1 <= len(value) <= 192
                    or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:/-]*", value) is None):
                raise ValueError("Linux owned operator identity must be complete ASCII")


def freeze(build_contract_profile="default", *, execution_mode=None):
    catalog = json.loads(catalog_path(build_contract_profile, execution_mode=execution_mode).read_bytes())
    return freeze_catalog(catalog, build_contract_profile, execution_mode=execution_mode)


def freeze_catalog(catalog, build_contract_profile="default", *, execution_mode=None):
    result = make_contract(registered_tools_from_catalog(catalog, build_contract_profile,
                                                      execution_mode=execution_mode))
    result["name"] = "Hepta HIA Agent Native Tools"
    if execution_mode is not None:
        result["name"] += " — " + execution_mode
    elif build_contract_profile != "default":
        result["name"] += " — " + build_contract_profile
    result["execution_backend"] = "Pinned HIA worker through the existing native durable process owner"
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-tools", type=Path, help="Actual tools/list JSON to verify before freezing")
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--build-contract-profile", choices=tuple(BUILD_CONTRACTS), default="default")
    parser.add_argument("--execution-mode", choices=(MACOS_SCALAR_MODE, LINUX_OWNED_MODE))
    parser.add_argument("--worker-config", type=Path, nargs="+", default=[],
                        help="Check current worker configuration catalog/profile declarations before freezing")
    parser.add_argument("--profile-core-source", type=Path,
                        help="Compare profile declarations with an independently source-checked Core checkout")
    args = parser.parse_args()
    if args.profile_core_source is not None and not args.worker_config:
        parser.error("--profile-core-source requires --worker-config")
    if args.worker_config:
        if args.build_contract_profile != "default":
            parser.error("current worker configuration checks require the default build contract")
        verify_worker_profiles([json.loads(path.read_bytes()) for path in args.worker_config],
                               args.profile_core_source, execution_mode=args.execution_mode)
    if args.native_tools:
        verify_native(json.loads(args.native_tools.read_bytes()), args.build_contract_profile,
                      execution_mode=args.execution_mode)
    contract = freeze(args.build_contract_profile, execution_mode=args.execution_mode)
    ToolContract(contract).verify_integrity()
    payload = json.dumps(contract, ensure_ascii=False, indent=2, sort_keys=True).encode() + b"\n"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(payload)
    print(json.dumps({"contract_file_sha256": hashlib.sha256(payload).hexdigest(),
                      "contract_catalog_sha256": contract["catalog_sha256"],
                      "hia_catalog_file_sha256": hashlib.sha256(catalog_path(args.build_contract_profile, execution_mode=args.execution_mode).read_bytes()).hexdigest(),
                      "tool_count": len(tool_names(args.build_contract_profile, execution_mode=args.execution_mode)),
                      "worker_profile_configurations_checked": len(args.worker_config),
                      "core_profile_declarations_checked": args.profile_core_source is not None,
                      "actual_native_catalog_verified": args.native_tools is not None}, sort_keys=True))


if __name__ == "__main__":
    main()
