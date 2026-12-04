#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Admit and stage a pinned native bootstrap distribution without compiling it.

F is the frozen Hepta source commit. D is its direct child, either adding the
historical bootstrap directory or renewing exactly four declared distribution files. These checks establish transport/source custody; the
native prebuild still has to rebuild and compare all seven initial roots.
"""
from __future__ import annotations

import argparse
from hashlib import sha1, sha256
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import struct


SPEC = importlib.util.spec_from_file_location(
    "hia_native_helper_mcp_integration", Path(__file__).with_name("hia_native_helper_mcp_integration.py"))
custody = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(custody)

PREFIX = "native/bootstrap/linux-x86_64"
ROOT_NAMES = ("hia-seed-assembly", "hia-seed-projector", "hia-seed-backend",
              "hia-seed-filter-pack", "hia-cold-qualification-driver",
              "hia-independent-subprocess", "hia-cold-process-owner")
ENTRY = "hia-cold-build"
REQUIRED_SOURCES = {
    "docs/HIA_NATIVE_SOURCE_AUTHORITY.json",
    "examples/hia_bootstrap/cold_build_sources.hiadat",
    "examples/hia_bootstrap/cold_build_recipe.hiadat",
    "examples/hia_bootstrap/cold_build_entry.hepta",
    "examples/hia_bootstrap/cold_build_entry_packer.hepta",
}
MIB = 1024 * 1024


def relative_name(value):
    custody.require(type(value) is str and len(value) <= 4095
        and re.fullmatch(r"[A-Za-z0-9_./-]+", value) is not None
        and all(part not in {"", ".", "..", ".git", "__pycache__"} for part in value.split("/")),
        "bootstrap distribution contains an unsafe relative path")
    return value


def pin_row(value, maximum, *, executable=False):
    fields = {"path", "bytes", "sha256"} if executable else {"bytes", "sha256"}
    custody.require(type(value) is dict and set(value) == fields
        and type(value.get("bytes")) is int
        and (1 if executable else 0) <= value["bytes"] <= maximum
        and type(value.get("sha256")) is str
        and re.fullmatch(r"[0-9a-f]{64}", value["sha256"]) is not None
        and value["sha256"] != "0" * 64, "bootstrap distribution has an invalid file extent or pin")
    return value


def git_tree(root):
    raw = subprocess.check_output(["git", "--no-replace-objects", "-C", str(root),
                                   "ls-tree", "-r", "-z", "HEAD"])
    rows = {}
    for item in raw.split(b"\0"):
        if item:
            metadata, name = item.split(b"\t", 1)
            mode, kind, pin = metadata.split()
            rows[name.decode("utf-8")] = (mode.decode(), kind.decode(), pin.decode())
    return rows


def checked_file(root, name, row, maximum, *, executable=False):
    relative_name(name)
    pin_row(row, maximum, executable=executable)
    raw = custody.ordinary_bytes(root / name, maximum, allow_empty=not executable)
    custody.require(len(raw) == row["bytes"] and sha256(raw).hexdigest() == row["sha256"],
                    "bootstrap distribution file differs from its manifest: " + name)
    return raw


def blob_identity(raw, mode):
    value = sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0")
    value.update(raw)
    return mode, "blob", value.hexdigest()



FRONTEND_PREFIX = "native/frontend/linux-x86_64"
FRONTEND_ENTRY = "hia-native-distribution"
FRONTEND_HELPER = "hia-subprocess-wheel"
RETAINED_BOOTSTRAP_EVIDENCE = (
    "evidence/construction-report.json",
    "evidence/custody.json",
    "evidence/entry-packet.hiaqbe",
    "evidence/initial-tools-report.json",
    "evidence/published-build-campaign.json",
    "evidence/source-manifest.json",
)
CURRENT_FILES = {
    PREFIX + "/bin/" + ENTRY: "100755",
    PREFIX + "/manifest.json": "100644",
    FRONTEND_PREFIX + "/bin/" + FRONTEND_ENTRY: "100755",
    FRONTEND_PREFIX + "/manifest.json": "100644",
}


def source_manifest_bytes(rows):
    """Serialize the declared HIASXM01 transport table, without compiling."""
    raw = bytearray(b"HIASXM01" + struct.pack("<3Q", len(rows), 1, 0))
    for name, row in sorted(rows.items()):
        relative_name(name)
        pin_row(row, 64 * MIB)
        encoded = name.encode("ascii")
        raw.extend(struct.pack("<2Q", len(encoded), row["bytes"]))
        raw.extend(bytes.fromhex(row["sha256"]))
        raw.extend(encoded)
    return bytes(raw)


def checked_directory(root, declared, tree, prefix):
    """Bind every actual directory member, physical mode and complete Git blob."""
    actual_files, actual_directories = set(), set()
    for path in root.rglob("*"):
        custody.require(not path.is_symlink(), "current distribution paths cannot be symbolic links")
        relative = path.relative_to(root).as_posix()
        (actual_directories if path.is_dir() else actual_files).add(relative)
    directories = {parent.as_posix() for name in declared for parent in Path(name).parents
                   if parent != Path(".")}
    custody.require(actual_files == set(declared) and actual_directories == directories,
                    "current distribution has missing or undeclared files or directories")
    expected = {}
    for name, (raw, mode) in declared.items():
        following = custody.ordinary_bytes(root / name, len(raw), allow_empty=not raw)
        custody.require(following == raw, "current distribution changed during complete readback: " + name)
        custody.require((root / name).stat().st_mode & 0o7777 == int(mode, 8) & 0o777,
                        "current distribution physical mode differs: " + name)
        expected[prefix + "/" + name] = blob_identity(raw, mode)
    custody.require(expected == {name: row for name, row in tree.items()
                                 if name.startswith(prefix + "/")},
                    "current distribution complete bytes or modes differ from Git")


def admit_current_frontend(hepta, distribution, tree, bootstrap, bootstrap_raw, source_rows):
    """Read the paired frontend as data; its construction claims are not a gate."""
    root = distribution / FRONTEND_PREFIX
    raw = custody.ordinary_bytes(root / "manifest.json", MIB)
    document = custody.native_json(raw)
    fields = {"bootstrap", "cold_only_protocol", "construction", "entry_binding",
              "entry_protocol", "executables", "native_policy", "native_sha",
              "native_sources", "schema", "source_manifest", "subprocess_policy",
              "target", "whole_cold_qualified", "whole_native_distribution_qualified"}
    custody.require(type(document) is dict and set(document) == fields
        and document["schema"] == "hepta.hia.native-distribution-frontend.v1"
        and document["target"] == "linux-x86_64"
        and document["entry_protocol"] == "hepta.hia.native-distribution-build.v1"
        and document["cold_only_protocol"] == "hepta.hia.native-distribution-cold.v1"
        and document["whole_cold_qualified"] is False
        and document["whole_native_distribution_qualified"] is False,
        "current frontend declaration or qualification scope differs")
    names = (*ROOT_NAMES, ENTRY)
    expected_bootstrap = {
        "manifest": {"bytes": len(bootstrap_raw), "sha256": sha256(bootstrap_raw).hexdigest()},
        "executables": {name: {key: bootstrap["executables"][name][key] for key in ("bytes", "sha256")}
                        for name in names},
    }
    custody.require(document["bootstrap"] == expected_bootstrap,
                    "current frontend belongs to another bootstrap")
    construction = document["construction"]
    custody.require(type(construction) is dict
        and construction.get("method") == "seven-seed-native-assembly-projector-backend-packer"
        and construction.get("root_names") == list(ROOT_NAMES)
        and construction.get("root_count") == 7
        and construction.get("bootstrap_publication_count_unchanged") == 8
        and construction.get("additional_trust_roots") == 0
        and construction.get("independent_rebuilds") == 2
        and all(construction.get(key) is True for key in (
            "complete_product_bytes_equal", "native_packer_and_binder_executed", "source_and_inputs_unchanged"))
        and construction.get("target_or_successor_compiler_used_for_compilation") is False,
        "current frontend construction declaration differs")
    products = document["executables"]
    custody.require(type(products) is dict and set(products) == {FRONTEND_ENTRY, FRONTEND_HELPER},
                    "current frontend executable domain differs")
    declared = {"manifest.json": (raw, "100644")}
    contents = {}
    for name, row in products.items():
        custody.require(type(row) is dict and set(row) == {"path", "mode", "bytes", "sha256"}
            and row["path"] == "bin/" + name and type(row["mode"]) is int and row["mode"] == 0o500,
            "current frontend executable declaration differs")
        checked = {key: row[key] for key in ("path", "bytes", "sha256")}
        content = checked_file(root, row["path"], checked, 16 * MIB, executable=True)
        contents[name] = content
        declared[row["path"]] = (content, "100755")
    digests = [bootstrap["executables"][name]["sha256"] for name in names]
    digests.append(products[FRONTEND_HELPER]["sha256"])
    binding = document["entry_binding"]
    entry = contents[FRONTEND_ENTRY]
    custody.require(type(binding) is dict and set(binding) == {"order", "sha256", "table_offset"}
        and binding["order"] == [*names, FRONTEND_HELPER] and binding["sha256"] == digests
        and type(binding["table_offset"]) is int and 176 <= binding["table_offset"] <= len(entry) - 288,
        "current frontend nine-input binding declaration differs")
    offset = binding["table_offset"]
    custody.require(entry[offset:offset + 288] == b"".join(bytes.fromhex(value) for value in digests),
                    "current frontend complete nine-input binding differs")
    for name in ("native_policy", "native_sha", "subprocess_policy"):
        pin_row(document[name], MIB)
        custody.require(document[name]["bytes"] > 0, "current frontend policy image is empty")
    policy_size, sha_size = document["native_policy"]["bytes"], document["native_sha"]["bytes"]
    helper_size = document["subprocess_policy"]["bytes"]
    custody.require(offset + 288 <= len(entry) - policy_size - sha_size
        and helper_size <= len(contents[FRONTEND_HELPER]),
        "current frontend policy extent overlaps its binding")
    for content, row in ((entry[-sha_size:], document["native_sha"]),
                         (entry[-sha_size-policy_size:-sha_size], document["native_policy"]),
                         (contents[FRONTEND_HELPER][-helper_size:], document["subprocess_policy"])):
        custody.require(len(content) == row["bytes"] and sha256(content).hexdigest() == row["sha256"],
                        "current frontend policy bytes differ")
    native_sources = document["native_sources"]
    required = {"examples/hia_bootstrap/" + name + ".hepta" for name in (
        "native_distribution_entry", "native_distribution_entry_packer", "native_distribution_entry_bind",
        "subprocess_wheel", "subprocess_wheel_packer")}
    custody.require(type(native_sources) is dict and required <= set(native_sources)
        and set(native_sources) <= set(source_rows)
        and all(row == source_rows[name] for name, row in native_sources.items()),
        "current frontend sources differ from the complete frozen source")
    source_row = document["source_manifest"]
    custody.require(type(source_row) is dict and set(source_row) == {"path", "bytes", "sha256"}
        and source_row["path"] == "sources.hiasxm", "current frontend source table path differs")
    table = checked_file(root, source_row["path"], source_row, MIB, executable=True)
    custody.require(table == source_manifest_bytes(native_sources),
                    "current frontend source table differs from actual source bytes")
    declared[source_row["path"]] = (table, "100644")
    checked_directory(root, declared, tree, FRONTEND_PREFIX)
    return {"manifest": {"bytes": len(raw), "sha256": sha256(raw).hexdigest()},
            "executables": products, "source_count": len(native_sources),
            "construction_receipts_read": False, "native_executed": False}


def admit_current_distribution(hepta, distribution, source, published, source_tree, distribution_tree):
    """Admit the normal four-file renewal; every other Git object stays equal."""
    changed = {name for name in source_tree.keys() | distribution_tree.keys()
               if source_tree.get(name) != distribution_tree.get(name)}
    custody.require(set(source_tree) == set(distribution_tree) and changed == set(CURRENT_FILES)
        and all(source_tree[name][:2] == (mode, "blob")
                and distribution_tree[name][:2] == (mode, "blob")
                for name, mode in CURRENT_FILES.items()),
        "current distribution must replace exactly its four declared files")
    root = distribution / PREFIX
    raw = custody.ordinary_bytes(root / "manifest.json", MIB)
    manifest = custody.native_json(raw)
    fields = {"schema", "target", "source", "source_manifest", "executables",
              "current_root_derivation", "historical_initial_root_inputs",
              "historical_initial_root_source", "construction"}
    custody.require(type(manifest) is dict and set(manifest) == fields
        and manifest["schema"] == "hepta.hia.native-bootstrap-distribution.v1"
        and manifest["target"] == "linux-x86_64"
        and manifest["source"] == {"repository": "TrillionniumFoundation/Hepta", **source},
        "current bootstrap does not bind the exact frozen source and target")
    previous_raw = custody.ordinary_bytes(hepta / PREFIX / "manifest.json", MIB)
    custody.require(blob_identity(previous_raw, "100644") == source_tree[PREFIX + "/manifest.json"],
                    "previous bootstrap manifest differs from frozen Git bytes")
    previous = custody.native_json(previous_raw)
    custody.require(manifest["historical_initial_root_source"] == {
        "repository": "TrillionniumFoundation/Hepta", "commit": "5622dafbcfa10ad0c6f99214994ee7dcf71523e0",
        "tree": "3987d656b5baf0138abe2ad8500f798a72bd45f5"}
        and manifest["historical_initial_root_source"] == previous.get("historical_initial_root_source")
        and manifest["historical_initial_root_inputs"] == previous.get("historical_initial_root_inputs")
        and set(manifest["historical_initial_root_inputs"]) == set(ROOT_NAMES),
        "current bootstrap changed its historical trust roots")
    for row in manifest["historical_initial_root_inputs"].values():
        pin_row(row, 64 * MIB, executable=False)
    contract, sources = custody.admit_hepta_source_contract(hepta)
    custody.require(type(contract.get("native_cold_qualification")) is dict
        and contract["native_cold_qualification"].get("schema") == "hepta.hia.selfhost-cold-replay.v2",
        "current bootstrap requires the frozen native source contract")
    authority = custody.native_json(custody.ordinary_bytes(hepta / "docs/HIA_NATIVE_SOURCE_AUTHORITY.json", MIB))
    custody.require(type(authority) is dict and set(authority) == {"schema", "paths"}
        and authority["schema"] == "hepta.hia.native-source-authority.v1"
        and authority["paths"] == sorted(sources),
        "current source authority differs from the complete frozen contract")
    source_rows = {}
    for name, expected in sources.items():
        content = custody.ordinary_bytes(hepta / name, 64 * MIB, allow_empty=True)
        custody.require(sha256(content).hexdigest() == expected, "current frozen source changed: " + name)
        source_rows[name] = {"bytes": len(content), "sha256": expected}
    total = sum(row["bytes"] for row in source_rows.values())
    custody.require(total <= 2 * 1024 * MIB, "current source exceeds the two-GiB capture boundary")
    table = source_manifest_bytes(source_rows)
    pin_row(manifest["source_manifest"], MIB)
    custody.require(manifest["source_manifest"] == {"bytes": len(table), "sha256": sha256(table).hexdigest()},
                    "current bootstrap source manifest differs from actual frozen source")
    executables = manifest["executables"]
    custody.require(type(executables) is dict and set(executables) == {*ROOT_NAMES, ENTRY},
                    "current bootstrap must contain exactly seven roots and one entry")
    declared = {"manifest.json": (raw, "100644")}
    for name, row in executables.items():
        custody.require(type(row) is dict and row.get("path") == "bin/" + name,
                        "current bootstrap executable path differs")
        content = checked_file(root, row["path"], row, MIB if name == ENTRY else 64 * MIB, executable=True)
        declared[row["path"]] = (content, "100755")
    retained = {}
    for name in RETAINED_BOOTSTRAP_EVIDENCE:
        selected = PREFIX + "/" + name
        custody.require(source_tree.get(selected) == distribution_tree.get(selected)
            and source_tree.get(selected, ())[:2] == ("100644", "blob"),
            "retained bootstrap evidence changed its complete Git identity")
        old = custody.ordinary_bytes(hepta / selected, 64 * MIB)
        following = custody.ordinary_bytes(root / name, 64 * MIB)
        custody.require(old == following and blob_identity(old, "100644") == source_tree[selected]
            and (hepta / selected).stat().st_mode & 0o7777 == 0o644,
            "retained bootstrap evidence differs from actual predecessor bytes")
        declared[name] = (following, "100644")
        retained[name] = {"bytes": len(old), "sha256": sha256(old).hexdigest()}
    checked_directory(root, declared, distribution_tree, PREFIX)
    derivation = manifest["current_root_derivation"]
    custody.require(type(derivation) is dict and derivation.get("name") == "hia-cold-qualification-driver"
        and derivation.get("source_path") == "examples/hia_bootstrap/cold_qualification_driver.hepta"
        and derivation.get("source") == source_rows.get(derivation.get("source_path"))
        and derivation.get("product") == {key: executables["hia-cold-qualification-driver"][key]
                                         for key in ("bytes", "sha256")}
        and derivation.get("whole_cold_qualification_claimed") is False,
        "current bootstrap driver derivation declaration differs")
    construction = manifest["construction"]
    custody.require(type(construction) is dict
        and construction.get("scope") == "original_seven_stage_native_construction_only"
        and construction.get("original_root_count") == 7
        and construction.get("bootstrap_executable_count") == 8
        and construction.get("additional_trust_roots") == 0
        and construction.get("all_seven_current_roots_source_rebuilt_equal") is True
        and construction.get("eighth_entry_source_rebuilt_equal") is True
        and construction.get("whole_cold_qualified") is False
        and construction.get("whole_native_delivery_qualified") is False,
        "current bootstrap construction declaration or qualification scope differs")
    frontend = admit_current_frontend(hepta, distribution, distribution_tree, manifest, raw, source_rows)
    return {"source": source, "distribution": published,
            "distribution_profile": "four-file-current-renewal-v1",
            "manifest_sha256": sha256(raw).hexdigest(), "manifest_bytes": len(raw),
            "native_source_count": len(sources), "native_source_bytes": total,
            "source_manifest_sha256": sha256(custody.encoded(sources)).hexdigest(),
            "native_source_table": manifest["source_manifest"],
            "executables": executables, "evidence": {}, "frontend": frontend,
            "retained_historical_evidence": {"files": retained, "source": source,
                "current_construction_evidence": False, "historical_pass_relabelled": False},
            "construction_receipts_read": False, "native_executed": False}, sources


def admit_distribution(hepta, distribution, expected_source, expected_distribution):
    source = custody.source_identity(hepta, expected_source)
    published = custody.source_identity(distribution, expected_distribution)
    commit = subprocess.check_output(["git", "--no-replace-objects", "-C", str(distribution),
                                      "cat-file", "commit", expected_distribution])
    parents = [line[7:].decode("ascii") for line in commit.split(b"\n\n", 1)[0].splitlines()
               if line.startswith(b"parent ")]
    custody.require(parents == [expected_source],
                    "bootstrap distribution must be a direct child of the frozen source commit")
    source_tree, distribution_tree = git_tree(hepta), git_tree(distribution)
    prefix = PREFIX + "/"
    if any(name.startswith(prefix) for name in source_tree):
        binding, sources = admit_current_distribution(
            hepta, distribution, source, published, source_tree, distribution_tree)
        # Re-read every source and delivered member physically. Reusing the
        # first manifest's cached rows cannot establish terminal custody.
        again, following_sources = admit_current_distribution(
            hepta, distribution, source, published, source_tree, distribution_tree)
        custody.require(again == binding and following_sources == sources
            and custody.source_identity(hepta, expected_source) == source
            and custody.source_identity(distribution, expected_distribution) == published
            and git_tree(hepta) == source_tree and git_tree(distribution) == distribution_tree,
            "current distribution or frozen source changed during terminal readback")
        return binding, sources
    custody.require(not any(name.startswith(prefix) for name in source_tree)
        and {name: row for name, row in distribution_tree.items() if not name.startswith(prefix)} == source_tree,
        "bootstrap distribution changed files outside its sole added directory")
    root = distribution / PREFIX
    manifest_bytes = custody.ordinary_bytes(root / "manifest.json", MIB)
    manifest = custody.native_json(manifest_bytes)
    custody.require(type(manifest) is dict
        and set(manifest) == {"schema", "target", "source", "source_files", "executables", "evidence"}
        and manifest["schema"] == "hepta.hia.native-bootstrap-distribution.v1"
        and manifest["target"] == "linux-x86_64"
        and manifest["source"] == {"repository": "TrillionniumFoundation/Hepta", **source},
        "bootstrap distribution does not bind this exact frozen source and target")
    source_files, executables, evidence = (manifest[name] for name in ("source_files", "executables", "evidence"))
    custody.require(type(source_files) is dict and REQUIRED_SOURCES <= set(source_files)
        and len(source_files) <= 4096, "bootstrap distribution omits required source authority or entry files")
    custody.require(type(executables) is dict and set(executables) == {*ROOT_NAMES, ENTRY},
                    "bootstrap distribution must contain exactly seven initial roots and one entry")
    custody.require(type(evidence) is dict and 1 <= len(evidence) <= 4096,
                    "bootstrap distribution must retain its original construction evidence")
    contract, sources = custody.admit_hepta_source_contract(hepta)
    custody.require(type(contract.get("native_cold_qualification")) is dict
        and contract["native_cold_qualification"].get("schema") == "hepta.hia.selfhost-cold-replay.v2",
        "bootstrap distribution requires the frozen native source contract")
    authority = custody.native_json(custody.ordinary_bytes(hepta / "docs/HIA_NATIVE_SOURCE_AUTHORITY.json", MIB))
    custody.require(type(authority) is dict and set(authority) == {"schema", "paths"}
        and authority["schema"] == "hepta.hia.native-source-authority.v1"
        and type(authority["paths"]) is list and 1 <= len(authority["paths"]) <= 4096
        and all(type(name) is str for name in authority["paths"])
        and authority["paths"] == sorted(sources),
        "native source authority differs from the complete frozen source contract")
    total_source_bytes = sum((hepta / name).stat().st_size for name in sources)
    custody.require(total_source_bytes <= 2 * 1024 * MIB,
                    "native source export exceeds the public two-GiB capture boundary")
    for name, row in source_files.items():
        custody.require(name in sources, "bootstrap distribution names source outside the frozen native authority")
        checked_file(hepta, name, row, 64 * MIB)
    declared = {"manifest.json": blob_identity(manifest_bytes, "100644")}
    for name, row in executables.items():
        maximum = MIB if name == ENTRY else 64 * MIB
        pin_row(row, maximum, executable=True)
        custody.require(row["path"] == "bin/" + name,
                        "bootstrap executable path differs from its fixed root name")
        raw = checked_file(root, row["path"], row, maximum, executable=True)
        declared[row["path"]] = blob_identity(raw, "100755")
    evidence_bytes = 0
    for name, row in evidence.items():
        relative_name(name)
        custody.require(name != "manifest.json" and name != "bin" and not name.startswith("bin/"),
                        "bootstrap evidence overlaps an executable or its manifest")
        raw = checked_file(root, name, row, 64 * MIB)
        evidence_bytes += len(raw)
        custody.require(evidence_bytes <= 2 * 1024 * MIB,
                        "bootstrap construction evidence exceeds the two-GiB transport boundary")
        declared[name] = blob_identity(raw, "100644")
    actual_files, actual_directories = set(), set()
    for path in root.rglob("*"):
        custody.require(not path.is_symlink(), "bootstrap distribution paths cannot be symbolic links")
        relative = path.relative_to(root).as_posix()
        (actual_directories if path.is_dir() else actual_files).add(relative)
    expected_directories = {parent.as_posix() for name in declared for parent in Path(name).parents
                            if parent != Path(".")}
    custody.require(actual_files == set(declared) and actual_directories == expected_directories,
                    "bootstrap distribution has missing or undeclared files or directories")
    actual_blobs = {prefix + name: row for name, row in declared.items()}
    custody.require(actual_blobs == {name: row for name, row in distribution_tree.items() if name.startswith(prefix)},
                    "bootstrap distribution bytes or executable modes differ from the pinned Git tree")
    binding = {"source": source, "distribution": published,
               "manifest_sha256": sha256(manifest_bytes).hexdigest(), "manifest_bytes": len(manifest_bytes),
               "native_source_count": len(sources), "native_source_bytes": total_source_bytes,
               "source_manifest_sha256": sha256(custody.encoded(sources)).hexdigest(),
               "executables": executables, "evidence": evidence}
    return binding, sources


def stage_distribution(hepta, distribution, expected_source, expected_distribution, output):
    binding, sources = admit_distribution(hepta, distribution, expected_source, expected_distribution)
    custody.require(not output.exists() and not any(path.is_symlink() for path in (output, *output.parents)),
                    "bootstrap staging requires a fresh ordinary output path")
    output.mkdir(mode=0o700)
    (output / "bootstrap").mkdir(mode=0o700)
    (output / "source").mkdir(mode=0o700)
    for name, row in binding["executables"].items():
        maximum = MIB if name == ENTRY else 64 * MIB
        raw = checked_file(distribution / PREFIX, row["path"], row, maximum, executable=True)
        target = output / ENTRY if name == ENTRY else output / "bootstrap" / name
        target.write_bytes(raw)
        target.chmod(0o500)
        custody.require(sha256(custody.ordinary_bytes(target, maximum)).hexdigest() == row["sha256"],
                        "staged bootstrap executable differs from its captured bytes")
    for name, pin in sources.items():
        raw = custody.ordinary_bytes(hepta / name, 64 * MIB, allow_empty=True)
        custody.require(sha256(raw).hexdigest() == pin, "native source changed while staging: " + name)
        target = output / "source" / name
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        target.write_bytes(raw)
        target.chmod(0o400)
        custody.require(sha256(custody.ordinary_bytes(target, 64 * MIB, allow_empty=True)).hexdigest() == pin,
                        "staged native source differs from its captured bytes")
    following, following_sources = admit_distribution(hepta, distribution, expected_source, expected_distribution)
    custody.require(following == binding and following_sources == sources,
                    "bootstrap distribution or frozen source changed while staging")
    return {**binding, "staged": {"source": str(output / "source"), "bootstrap": str(output / "bootstrap"),
                                 "entry": str(output / ENTRY)}}


def admit_staged_distribution(hepta, distribution, expected_source, expected_distribution, output):
    """Re-admit actual staged bytes from F/D, never from a self-reported receipt."""
    binding, sources = admit_distribution(hepta, distribution, expected_source, expected_distribution)
    output = Path(output).absolute()
    custody.require(not any(path.is_symlink() for path in (output, *output.parents)) and output.is_dir(),
                    "native bootstrap staging must remain an ordinary directory")
    expected = {ENTRY, *("bootstrap/" + name for name in ROOT_NAMES),
                *("source/" + name for name in sources)}
    actual_files, actual_directories = set(), set()
    for path in output.rglob("*"):
        custody.require(not path.is_symlink(), "native bootstrap staging contains a symbolic link")
        relative = path.relative_to(output).as_posix()
        (actual_directories if path.is_dir() else actual_files).add(relative)
    directories = {parent.as_posix() for name in expected for parent in Path(name).parents
                   if parent != Path(".")}
    custody.require(actual_files == expected and actual_directories == directories,
                    "native bootstrap staging has missing or undeclared paths")
    for name, row in binding["executables"].items():
        path = output / ENTRY if name == ENTRY else output / "bootstrap" / name
        raw = custody.ordinary_bytes(path, MIB if name == ENTRY else 64 * MIB)
        custody.require(len(raw) == row["bytes"] and sha256(raw).hexdigest() == row["sha256"]
                        and path.stat().st_mode & 0o7777 == 0o500,
                        "staged native executable differs from its admitted distribution: " + name)
    for name, pin in sources.items():
        path = output / "source" / name
        raw = custody.ordinary_bytes(path, 64 * MIB, allow_empty=True)
        custody.require(sha256(raw).hexdigest() == pin and path.stat().st_mode & 0o7777 == 0o400,
                        "staged native source differs from its frozen source: " + name)
    return {**binding, "staged": {"source": str(output / "source"), "bootstrap": str(output / "bootstrap"),
                                 "entry": str(output / ENTRY)}}, sources


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta", required=True, type=Path)
    parser.add_argument("--distribution", required=True, type=Path)
    parser.add_argument("--expected-hepta-source", required=True)
    parser.add_argument("--expected-distribution", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args(argv)
    report_path = args.report.absolute()
    custody.require(not report_path.exists() and report_path.parent.is_dir()
        and not any(path.is_symlink() for path in (report_path, *report_path.parents)),
        "bootstrap distribution requires a fresh ordinary admission report in an existing directory")
    report = {"schema": "hepta.runtime.native-bootstrap-distribution-admission.v1", "status": "HOLD",
              "scope": "pinned artifact transport and exact source copy; no compiler or seed construction",
              "fresh_native_cold_qualified": False, "whole_native_qualified": False}
    try:
        report["binding"] = stage_distribution(args.hepta.resolve(), args.distribution.resolve(),
            args.expected_hepta_source, args.expected_distribution, args.output.absolute())
        report["status"] = "BOOTSTRAP_DISTRIBUTION_ADMITTED"
    except Exception as exc:
        report["error"] = {"type": type(exc).__name__, "message": str(exc)}
        raise
    finally:
        custody.write_json(report_path, report)
    print(json.dumps({"status": report["status"], "report_sha256": custody.digest(report_path)}, sort_keys=True))


if __name__ == "__main__":
    main()

