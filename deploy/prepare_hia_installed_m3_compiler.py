#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited. Licensed under the Apache License, Version 2.0.
"""Prepare a separate installed M3 selection through the source-owned public API.

This controller does not rebuild an image, rewrite original lineage records, or
qualify MCP. Source preparation and actual installed admission remain different
steps; the installed entry calls the package-safe selector on the real copies.
"""
from __future__ import annotations

import copy
import importlib
import math
import os
from pathlib import Path
import stat
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import package_private_release as base
import package_hia_release_pair as pair
import hia_installed_worker_entry as entry

PROFILE = "installed-module-m3-native-core-object-v1"
SCHEMA = "hepta.runtime.installed-m3-compiler-preparation.v1"
SOURCE_SCHEMA = "hepta.hia.installed-m3-preparation.v1"
MANIFEST_SCHEMA = "hepta.hia.installed-m3-native-core.v1"
SOURCE_API = "tools.prepare_hia_installed_m3_core.prepare"
SOURCE_MODULE = "tools/prepare_hia_installed_m3_core.py"
POLICY_MODULE = "hepta/hia_installed_m3_core_producer.py"
MANIFEST_LIMIT = 1 << 20
PAYLOAD_FILE_LIMIT = 8 << 20

SOURCE_REPORT_FIELDS = {
    "schema", "status", "profile", "manifest_path", "manifest_sha256",
    "native_helpers_path", "native_helpers_sha256", "compiler_manifest_path",
    "compiler_manifest_sha256", "identity", "native_files", "source",
    "original_source_records_rewritten", "original_physical_custody_restored",
    "default_selected", "installed_MCP_verified", "target_program_executed",
    "whole_worker_native", "production_activated",
}
FALSE_SOURCE_SCOPES = (
    "original_source_records_rewritten", "original_physical_custody_restored",
    "default_selected", "installed_MCP_verified", "target_program_executed",
    "whole_worker_native", "production_activated",
)


def remaining(deadline):
    base.require(type(deadline) in (int, float) and math.isfinite(deadline)
        and time.monotonic() < deadline,
        "installed M3 preparation exhausted its original caller deadline")


def same(left, right):
    return type(left) is type(right) and base.canonical(left) == base.canonical(right)


def capture_copy(path, maximum=PAYLOAD_FILE_LIMIT):
    """Read one owned copy through its stable FD, including its link count."""
    path = Path(path)
    base.require(path.is_absolute() and path.resolve(strict=True) == path,
                 "portable copy traverses a symbolic link")
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        base.require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
            and before.st_uid in (0, os.getuid()) and not before.st_mode & 0o7022
            and 0 <= before.st_size <= maximum, "portable copy is not a bounded owned ordinary file")
        chunks, length = [], 0
        while length <= before.st_size:
            chunk = os.read(fd, min(1 << 20, before.st_size + 1 - length))
            if not chunk:
                break
            chunks.append(chunk)
            length += len(chunk)
        raw = b"".join(chunks)
        fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink",
                  "st_size", "st_mtime_ns", "st_ctime_ns")
        identity = lambda row: tuple(getattr(row, name) for name in fields)
        base.require(len(raw) == before.st_size and identity(before) == identity(os.fstat(fd))
            == identity(path.lstat()), "portable copy changed while read")
        return raw, {"bytes": len(raw), "sha256": base.sha256(raw),
                     "mode": format(stat.S_IMODE(before.st_mode), "04o")}
    finally:
        os.close(fd)


def source_api(hepta, sources):
    """Import only the exact source-side API after complete Git admission."""
    hepta = Path(hepta)
    if str(hepta) not in sys.path:
        sys.path.insert(0, str(hepta))
    module = importlib.import_module("tools.prepare_hia_installed_m3_core")
    policy = importlib.import_module("hepta.hia_installed_m3_core_producer")
    for imported, name in ((module, SOURCE_MODULE), (policy, POLICY_MODULE)):
        path = hepta / name
        base.require(Path(imported.__file__).resolve(strict=True) == path
            and base.capture(path, maximum=PAYLOAD_FILE_LIMIT)[1]["sha256"]
                == sources["files"][name]["sha256"],
            "installed M3 preparation imported a different source-owned API")
    contract = policy.contract()
    base.require(contract.get("schema") == MANIFEST_SCHEMA
        and contract.get("profile") == PROFILE and contract.get("prepare_api") == SOURCE_API
        and contract.get("external_helpers_allowed") is False,
        "installed M3 source API exposes a different closed selection contract")
    return module.prepare, contract


def expected_package_sources(hepta, sources, installed_files):
    """Join every actual module and explicit resource to source and wheel bytes."""
    names = {name for name in sources["files"]
             if name.startswith("hepta/") and name.endswith(".py")
             and not name.startswith("hepta/_data/")}
    names.update(pair.resource_names(Path(hepta)))
    base.require(bool(names), "installed M3 needs the complete package source inventory")
    result = {}
    for name in sorted(names):
        base.relative(name)
        source = sources["files"].get(name)
        installed_name = name if name.startswith("hepta/") else "hepta/_data/" + name
        copied = installed_files.get(installed_name)
        base.require(type(source) is dict and type(copied) is dict
            and type(source.get("bytes")) is int and type(copied.get("bytes")) is int
            and source["bytes"] >= 0 and source["bytes"] == copied["bytes"]
            and source["sha256"] == copied["sha256"],
            "installed M3 package module or explicit resource differs: " + name)
        result[name] = {key: source[key] for key in ("bytes", "sha256")}
    return result


def check_preparation(report, output, *, sources, package_sources, contract):
    """Inspect returned files, never infer a schema or rewrite historical paths."""
    output = Path(output)
    base.require(type(report) is dict and set(report) == SOURCE_REPORT_FIELDS
        and report["schema"] == SOURCE_SCHEMA and report["status"] == "PREPARED_NOT_QUALIFIED"
        and report["profile"] == PROFILE
        and all(report[name] is False for name in FALSE_SOURCE_SCOPES),
        "source preparation is incomplete or claims an installed qualification")
    source = report["source"]
    base.require(type(source) is dict and set(source) == {"commit", "tree", "support_sha256"}
        and source["commit"] == sources["commit"] and source["tree"] == sources["tree"]
        and source["support_sha256"]
            == sources["files"]["docs/HIA_SELFHOST_CORE_SUPPORT.json"]["sha256"],
        "portable preparation lost its complete source commit, tree or support")
    native = output / "native"
    manifest = native / "installed-m3-manifest.json"
    base.require(report["manifest_path"] == str(manifest),
                 "portable manifest escaped its new native directory")
    manifest_raw, manifest_identity = capture_copy(manifest, maximum=MANIFEST_LIMIT)
    base.require(manifest_identity["sha256"] == report["manifest_sha256"],
                 "portable manifest differs from the source preparation pin")
    body = base.document(manifest_raw)
    base.require(body.get("schema") == MANIFEST_SCHEMA and body.get("profile") == PROFILE
        and body.get("qualification") == "source-prepared-not-installed-qualified"
        and same(body.get("source"), source)
        and same(body.get("package_sources"), package_sources)
        and same(body.get("files"), report["native_files"]),
        "portable manifest lost the exact source-owned package or payload inventory")
    manifest_scope = body.get("scope")
    base.require(body.get("target") == contract["target"]
        and same(manifest_scope, contract["scope"]),
        "portable preparation changed the source-owned target or qualification scope")
    identity = report["identity"]
    base.require(type(identity) is dict and identity.get("schema") == MANIFEST_SCHEMA
        and identity.get("profile") == PROFILE and identity.get("manifest_sha256") == report["manifest_sha256"]
        and same(identity.get("source"), source) and same(identity.get("scope"), manifest_scope)
        and identity.get("native_helpers_sha256") == report["native_helpers_sha256"]
        and identity.get("compiler_manifest_sha256") == report["compiler_manifest_sha256"],
        "source preparation identity does not bind its actual portable selection")
    expected = copy.deepcopy(report["native_files"])
    base.require("installed-m3-manifest.json" not in expected,
                 "portable manifest cannot inventory itself")
    for name, pin in expected.items():
        base.relative(name)
        base.require(type(pin) is dict and set(pin) == {"bytes", "sha256", "mode"}
            and type(pin["bytes"]) is int and 0 <= pin["bytes"] <= PAYLOAD_FILE_LIMIT,
            "portable payload has an invalid source-owned file pin")
        raw, observed = capture_copy(native / name)
        base.require(same(observed, pin), "portable payload changed after source admission: " + name)
    expected["installed-m3-manifest.json"] = manifest_identity
    base.require(same(entry.inventory(native), expected),
                 "portable native directory has a missing, replaced or unlisted member")
    identities = {}
    for name, field in (("compiler_manifest", "compiler"), ("native_helpers", "native_helpers")):
        selected = body.get(field)
        base.require(type(selected) is dict and set(selected) == {"path", "sha256"},
                     "portable component selector is not its actual relative binding")
        member = base.relative(selected["path"])
        path = native / member
        base.require(report[name + "_path"] == str(path)
            and report[name + "_sha256"] == selected["sha256"]
            and expected.get(member, {}).get("sha256") == selected["sha256"],
            "portable component path or pin differs from the closed native inventory")
        identities[name] = copy.deepcopy(expected[member])
    report_raw, report_identity = capture_copy(output / "preparation.json")
    base.require(same(base.document(report_raw), report),
                 "source preparation return differs from its durable original report")
    binding = {
        "profile": PROFILE, "manifest_path": str(manifest), "manifest_identity": manifest_identity,
        "compiler_manifest_path": report["compiler_manifest_path"],
        "compiler_manifest_identity": identities["compiler_manifest"],
        "native_helpers_path": report["native_helpers_path"],
        "native_helpers_identity": identities["native_helpers"],
        "source": copy.deepcopy(source), "installed_identity": copy.deepcopy(identity),
    }
    return binding, expected, report_identity


def prepare(hepta, output, *, sources, installed_files, module_manifest,
            module_manifest_sha256, helper_manifests, compiler, cold_report, deadline):
    """Call the original source API once within the caller's unchanged deadline."""
    remaining(deadline)
    hepta, output = Path(hepta), Path(output)
    base.require(hepta.is_absolute() and hepta.resolve(strict=True) == hepta
        and output.is_absolute() and output.resolve() == output and not output.exists()
        and not output.is_relative_to(hepta),
        "installed M3 preparation needs its canonical source and fresh external output")
    before = base.source_snapshot(hepta, sources["commit"])
    base.require(same(before, sources), "complete Hepta source differs before portable preparation")
    remaining(deadline)
    package_sources = expected_package_sources(hepta, sources, installed_files)
    api, contract = source_api(hepta, sources)
    remaining(deadline)
    source_report = api(output, module_manifest=module_manifest,
        module_manifest_sha256=module_manifest_sha256, helper_manifests=helper_manifests,
        compiler=compiler, cold_report=cold_report, deadline=deadline)
    remaining(deadline)
    binding, files, original_report = check_preparation(
        source_report, output, sources=sources, package_sources=package_sources, contract=contract)
    remaining(deadline)
    after = base.source_snapshot(hepta, sources["commit"])
    base.require(same(before, after), "complete source changed during installed M3 preparation")
    base.require(same(source_api(hepta, sources)[1], contract),
                 "source-owned portable preparation contract changed")
    remaining(deadline)
    report = {
        "schema": SCHEMA, "status": "PREPARED_NOT_QUALIFIED", "profile": PROFILE,
        "selection": "explicit_only", "source_api": SOURCE_API,
        "source_preparation_path": str(output / "preparation.json"),
        "source_preparation_identity": original_report,
        "object_compiler": binding, "native_root": str(output / "native"),
        "native_files": files, "source": copy.deepcopy(source_report["source"]),
        "available": False, "default_selected": False, "installed_MCP_verified": False,
        "qualification_inherited": False, "target_program_executed": False,
        "whole_worker_native": False, "production_activated": False,
    }
    base.write_json(output / "runtime-preparation.json", report)
    remaining(deadline)
    base.require(same(base.document(capture_copy(output / "runtime-preparation.json")[0]), report)
        and same(entry.inventory(output / "native"), files),
        "Runtime preparation report or installed native bytes changed before return")
    remaining(deadline)
    return report
