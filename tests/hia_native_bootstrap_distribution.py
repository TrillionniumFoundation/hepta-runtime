#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Admit and stage a pinned native bootstrap distribution without compiling it.

F is the frozen Hepta source commit. D is its direct child, adding only the
declared distribution. These checks establish transport/source custody; the
native prebuild still has to rebuild and compare all seven initial roots.
"""
from __future__ import annotations

import argparse
from hashlib import sha1, sha256
import importlib.util
import json
from pathlib import Path
import re
import struct
import subprocess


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
FRONTEND_PREFIX = "native/frontend/linux-x86_64"
FRONTEND_NAMES = ("hia-native-distribution", "hia-subprocess-wheel")
CURRENT_FIELDS = {"schema", "target", "source", "source_manifest", "executables",
                  "current_root_derivation", "historical_initial_root_source",
                  "historical_initial_root_inputs", "construction"}
HISTORICAL_ROOT_SOURCE = {"repository": "TrillionniumFoundation/Hepta",
    "commit": "5622dafbcfa10ad0c6f99214994ee7dcf71523e0",
    "tree": "3987d656b5baf0138abe2ad8500f798a72bd45f5"}
HISTORICAL_ROOT_PINS = {
    "hia-seed-assembly": {"bytes": 2253647, "sha256": "671a968198e651e79e87a17a1ca3cf2fddcfaaf37572666479b9057ff670968c"},
    "hia-seed-projector": {"bytes": 418284, "sha256": "bded06c364aa15811da6f3d005b31e06342df6261705db636692d73f41e37369"},
    "hia-seed-backend": {"bytes": 150975, "sha256": "d7d02d3dcd889c18e95645857df2b36871319ed11734df2ab4d9a8f42a1b66fb"},
    "hia-seed-filter-pack": {"bytes": 14373, "sha256": "bd9f7c5d09a044737c549f860a581bb44e9d5e007fd9dd1ce15524cafff918f0"},
    "hia-cold-qualification-driver": {"bytes": 515477, "sha256": "a741e4a0bc27f7f5bd4820080913f80a999957e4fa51b49df1655c26977693de"},
    "hia-independent-subprocess": {"bytes": 155730, "sha256": "85d1e1a6b05351a4bc35ec210b69fa86d32ea7f63dfb629c477d93af606ee99b"},
    "hia-cold-process-owner": {"bytes": 169691, "sha256": "c1afe45376530e8a59b40164b85ee54a129d158fccf33fc45d0f7f91818d49c6"},
}
# Current frontend construction uses the rolling nonalias SHA policy. The
# separate nonrolling source can belong to F's authority without being an input
# to these two derived products; accepting either name would hide that mismatch.
FRONTEND_SOURCE_NAMES = {"examples/hia_bootstrap/" + name + ".hepta" for name in (
    "cold_sha256_alias_packer", "cold_sha256_nonalias_rolling", "cold_sha256_stream",
    "native_distribution_entry", "native_distribution_entry_bind", "native_distribution_entry_packer",
    "seed_backend_filter_packer", "seed_cold_endian_shift_backend", "seed_div_backend",
    "seed_word_backend", "selfhost", "source_build_packer", "subprocess_wheel", "subprocess_wheel_packer")}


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


def content_pin(raw):
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}


def native_source_manifest(rows):
    """Encode the complete physical source inventory, without importing Hepta."""
    custody.require(type(rows) is dict and 1 <= len(rows) <= 4096,
                    "current native source manifest has another source domain")
    result = bytearray(b"HIASXM01" + struct.pack("<3Q", len(rows), 1, 0))
    for name in sorted(rows):
        relative_name(name)
        row = pin_row(rows[name], 64 * MIB)
        encoded = name.encode("ascii")
        result.extend(struct.pack("<2Q", len(encoded), row["bytes"]))
        result.extend(bytes.fromhex(row["sha256"]))
        result.extend(encoded)
    return bytes(result)


def producer_pin(row):
    """Validate a retained producer reference; never open its foreign path."""
    pin_row(row, 64 * MIB, executable=True)
    path = row["path"]
    custody.require(type(path) is str and 1 <= len(path) <= 4095 and path.startswith("/")
        and "\0" not in path and all(part not in {"", ".", ".."} for part in path[1:].split("/")),
        "current construction reference has an unsafe producer path")
    return {key: row[key] for key in ("bytes", "sha256")}


def current_elf(raw, name):
    custody.require(len(raw) >= 64 and raw[:7] == b"\x7fELF\x02\x01\x01"
        and struct.unpack_from("<H", raw, 18)[0] == 62,
        "current distribution member is not a Linux x86-64 ELF: " + name)
    offset = struct.unpack_from("<Q", raw, 32)[0]
    extent, count = struct.unpack_from("<HH", raw, 54)
    custody.require(extent == 56 and 1 <= count <= 128 and offset + extent * count <= len(raw),
                    "current distribution ELF program table is incomplete: " + name)
    for index in range(count):
        kind, unused_flags, file_offset, unused_va, unused_pa, file_size, memory_size, unused_align = (
            struct.unpack_from("<II6Q", raw, offset + extent * index))
        custody.require(kind != 3 and file_offset + file_size <= len(raw) and memory_size >= file_size,
                        "current distribution ELF has a hosted interpreter or invalid segment: " + name)


def current_inventory(root, declared, tree, prefix):
    actual_files, actual_directories = set(), set()
    for path in root.rglob("*"):
        custody.require(not path.is_symlink(), "current distribution paths cannot be symbolic links")
        relative = path.relative_to(root).as_posix()
        (actual_directories if path.is_dir() else actual_files).add(relative)
    directories = {parent.as_posix() for name in declared for parent in Path(name).parents
                   if parent != Path(".")}
    custody.require(actual_files == set(declared) and actual_directories == directories,
                    "current distribution has missing or undeclared files or directories")
    custody.require({prefix + "/" + name: row for name, row in declared.items()}
        == {name: row for name, row in tree.items() if name.startswith(prefix + "/")},
        "current distribution bytes or executable modes differ from the pinned Git tree")
    for name, row in declared.items():
        mode = (root / name).stat().st_mode & 0o7777
        custody.require(not mode & 0o7022 and bool(mode & 0o111) == (row[0] == "100755"),
                        "current distribution physical executable mode differs: " + name)


def admit_current_distribution(hepta, distribution, source, published, source_tree,
                               distribution_tree, manifest, manifest_bytes):
    """Admit the explicit current export; construction claims remain unqualified.

    D may replace the thirteen publication paths already inherited by F. Every
    other Git entry is unchanged, including old evidence. That retained evidence
    never substitutes for fresh prebuild, cold, post-build or release execution.
    """
    custody.require(type(manifest) is dict and set(manifest) == CURRENT_FIELDS
        and manifest["schema"] == "hepta.hia.native-bootstrap-distribution.v1"
        and manifest["target"] == "linux-x86_64"
        and manifest["source"] == {"repository": "TrillionniumFoundation/Hepta", **source},
        "current bootstrap distribution does not bind this exact frozen source and target")
    declared_paths = {PREFIX + "/manifest.json", FRONTEND_PREFIX + "/manifest.json",
        FRONTEND_PREFIX + "/sources.hiasxm", *(PREFIX + "/bin/" + name for name in (*ROOT_NAMES, ENTRY)),
        *(FRONTEND_PREFIX + "/bin/" + name for name in FRONTEND_NAMES)}
    custody.require({name: row for name, row in distribution_tree.items() if name not in declared_paths}
        == {name: row for name, row in source_tree.items() if name not in declared_paths},
        "current distribution changed files outside its thirteen publication paths")
    contract, sources = custody.admit_hepta_source_contract(hepta)
    custody.require(type(contract.get("native_cold_qualification")) is dict
        and contract["native_cold_qualification"].get("schema") == "hepta.hia.selfhost-cold-replay.v2",
        "current bootstrap distribution requires the frozen native source contract")
    authority = custody.native_json(custody.ordinary_bytes(hepta / "docs/HIA_NATIVE_SOURCE_AUTHORITY.json", MIB))
    custody.require(type(authority) is dict and set(authority) == {"schema", "paths"}
        and authority["schema"] == "hepta.hia.native-source-authority.v1"
        and type(authority["paths"]) is list and 1 <= len(authority["paths"]) <= 4096
        and all(type(name) is str for name in authority["paths"])
        and authority["paths"] == sorted(sources) and REQUIRED_SOURCES <= set(sources),
        "current native source authority differs from the complete frozen source contract")
    source_rows, total_source_bytes = {}, 0
    for name, expected in sources.items():
        raw = custody.ordinary_bytes(hepta / name, 64 * MIB, allow_empty=True)
        row = content_pin(raw)
        custody.require(row["sha256"] == expected, "current native source changed during capture: " + name)
        source_rows[name] = row
        total_source_bytes += len(raw)
        custody.require(total_source_bytes <= 2 * 1024 * MIB,
                        "native source export exceeds the public two-GiB capture boundary")
    source_manifest = native_source_manifest(source_rows)
    custody.require(pin_row(manifest["source_manifest"], MIB) == content_pin(source_manifest),
                    "current bootstrap source manifest differs from every actual frozen source")
    custody.require(manifest["historical_initial_root_source"] == HISTORICAL_ROOT_SOURCE
        and type(manifest["historical_initial_root_inputs"]) is dict
        and set(manifest["historical_initial_root_inputs"]) == set(ROOT_NAMES),
        "current bootstrap changed its original seven-root source or domain")
    for name, row in manifest["historical_initial_root_inputs"].items():
        custody.require(pin_row(row, 64 * MIB) == HISTORICAL_ROOT_PINS[name],
                        "current bootstrap changed an original trust-root pin")
    executables = manifest["executables"]
    custody.require(type(executables) is dict and set(executables) == {*ROOT_NAMES, ENTRY},
                    "current bootstrap must contain exactly seven initial roots and one entry")
    root = distribution / PREFIX
    declared = {"manifest.json": blob_identity(manifest_bytes, "100644")}
    products = {}
    for name, row in executables.items():
        maximum = MIB if name == ENTRY else 64 * MIB
        pin_row(row, maximum, executable=True)
        custody.require(row["path"] == "bin/" + name, "current bootstrap executable path differs")
        raw = checked_file(root, row["path"], row, maximum, executable=True)
        current_elf(raw, name)
        if name in ROOT_NAMES and name != "hia-cold-qualification-driver":
            custody.require(content_pin(raw) == HISTORICAL_ROOT_PINS[name],
                            "current bootstrap changed an unreplaced original trust root")
        declared[row["path"]] = blob_identity(raw, "100755")
        products[name] = raw
    derivation = manifest["current_root_derivation"]
    custody.require(type(derivation) is dict and set(derivation) == {"name", "source_path", "source",
        "policy", "sha256_flat", "product", "native_packer", "independent_reference_author",
        "independent_complete_byte_comparison", "whole_cold_qualification_claimed"}
        and derivation["name"] == "hia-cold-qualification-driver"
        and derivation["source_path"] == "examples/hia_bootstrap/cold_qualification_driver.hepta"
        and derivation["independent_complete_byte_comparison"] is True
        and derivation["whole_cold_qualification_claimed"] is False,
        "current driver derivation has another source or claims cold qualification")
    custody.require(derivation["source_path"] in source_rows
        and pin_row(derivation["source"], 64 * MIB) == source_rows[derivation["source_path"]],
        "current driver derivation does not bind its actual frozen HIA source")
    author_name = "tools/generate_hia_cold_qualification_driver.py"
    author = derivation["independent_reference_author"]
    # The independent Python author belongs to frozen F, outside the native-only
    # 1881-file authority. Bind its Git bytes without adding it to that authority.
    author_raw = custody.ordinary_bytes(hepta / author_name, 64 * MIB)
    author_mode = source_tree.get(author_name, (None,))[0]
    custody.require(author_mode in {"100644", "100755"}
        and blob_identity(author_raw, author_mode) == source_tree[author_name]
        and producer_pin(author) == content_pin(author_raw)
        and author["path"].endswith("/" + author_name),
        "current driver derivation does not bind its actual independent source author")
    producer_pin(derivation["native_packer"])
    driver = products["hia-cold-qualification-driver"]
    custody.require(pin_row(derivation["product"], 64 * MIB) == content_pin(driver),
                    "current driver derivation product differs from the actual delivered ELF")
    policy, sha = (pin_row(derivation[name], MIB) for name in ("policy", "sha256_flat"))
    custody.require(policy["bytes"] > 0 and sha["bytes"] > 0
        and policy["bytes"] + sha["bytes"] < len(driver)
        and content_pin(driver[-sha["bytes"]:]) == sha
        and content_pin(driver[-sha["bytes"]-policy["bytes"]:-sha["bytes"]]) == policy,
        "current driver lost its complete native policy or SHA image")
    construction = manifest["construction"]
    expected_construction = {"scope": "original_seven_stage_native_construction_only",
        "original_root_count": 7, "bootstrap_executable_count": 8, "additional_trust_roots": 0,
        "eighth_entry_source_rebuilt_equal": True, "all_seven_current_roots_source_rebuilt_equal": True,
        "whole_cold_qualified": False, "whole_native_delivery_qualified": False}
    custody.require(type(construction) is dict and set(construction) == {*expected_construction, "reports"}
        and all(type(construction[key]) is type(value) and construction[key] == value
                for key, value in expected_construction.items())
        and type(construction["reports"]) is dict
        and set(construction["reports"]) == {"preseed", "preparation", "construction"},
        "current construction references changed scope or claim whole qualification")
    for row in construction["reports"].values():
        producer_pin(row)
    evidence, evidence_bytes = {}, 0
    for name, expected in source_tree.items():
        if name.startswith(PREFIX + "/evidence/"):
            relative = name[len(PREFIX) + 1:]
            relative_name(relative)
            raw = custody.ordinary_bytes(distribution / name, 64 * MIB, allow_empty=True)
            evidence_bytes += len(raw)
            custody.require(evidence_bytes <= 2 * 1024 * MIB
                and blob_identity(raw, "100644") == expected,
                "current distribution changed its inherited historical evidence")
            declared[relative] = expected
            evidence[relative] = content_pin(raw)
    current_inventory(root, declared, distribution_tree, PREFIX)
    frontend = admit_current_frontend(distribution, distribution_tree, manifest_bytes,
                                      executables, source_rows)
    return {"source": source, "distribution": published,
        "manifest_sha256": sha256(manifest_bytes).hexdigest(), "manifest_bytes": len(manifest_bytes),
        "native_source_count": len(sources), "native_source_bytes": total_source_bytes,
        "source_manifest_sha256": sha256(custody.encoded(sources)).hexdigest(),
        "native_source_manifest": content_pin(source_manifest), "executables": executables,
        "evidence": evidence, "historical_evidence_only": True,
        "current_export": {"format": "source-manifest-and-derived-frontend-v1", "frontend": frontend,
            "construction_references": construction, "current_root_derivation": derivation,
            "fresh_native_cold_qualified": False, "whole_native_qualified": False}}, sources


def admit_current_frontend(distribution, distribution_tree, bootstrap_raw, bootstrap, source_rows):
    root = distribution / FRONTEND_PREFIX
    raw = custody.ordinary_bytes(root / "manifest.json", MIB)
    document = custody.native_json(raw)
    custody.require(type(document) is dict and set(document) == {"schema", "target", "entry_protocol",
        "cold_only_protocol", "executables", "bootstrap", "entry_binding", "native_sources",
        "source_manifest", "native_policy", "native_sha", "subprocess_policy", "construction",
        "whole_cold_qualified", "whole_native_distribution_qualified"}
        and document["schema"] == "hepta.hia.native-distribution-frontend.v1"
        and document["target"] == "linux-x86_64"
        and document["entry_protocol"] == "hepta.hia.native-distribution-build.v1"
        and document["cold_only_protocol"] == "hepta.hia.native-distribution-cold.v1"
        and document["whole_cold_qualified"] is False
        and document["whole_native_distribution_qualified"] is False,
        "current frontend has another schema, protocol or whole-qualification claim")
    expected_bootstrap = {"manifest": content_pin(bootstrap_raw), "executables": {
        name: {key: row[key] for key in ("bytes", "sha256")} for name, row in bootstrap.items()}}
    custody.require(document["bootstrap"] == expected_bootstrap,
                    "current frontend does not bind the exact bootstrap manifest and eight products")
    construction = document["construction"]
    expected = {"method": "seven-seed-native-assembly-projector-backend-packer",
        "root_names": list(ROOT_NAMES), "root_count": 7, "bootstrap_publication_count_unchanged": 8,
        "additional_trust_roots": 0, "independent_rebuilds": 2, "complete_product_bytes_equal": True,
        "native_packer_and_binder_executed": True, "target_or_successor_compiler_used_for_compilation": False,
        "source_and_inputs_unchanged": True}
    custody.require(type(construction) is dict and set(construction) == {*expected, "receipts"}
        and all(type(construction[key]) is type(value) and construction[key] == value
                for key, value in expected.items())
        and type(construction["receipts"]) is list and len(construction["receipts"]) == 2,
        "current frontend construction has another root, rebuild or scope domain")
    for row in construction["receipts"]:
        pin_row(row, 64 * MIB)
    native_sources = document["native_sources"]
    custody.require(type(native_sources) is dict and set(native_sources) == FRONTEND_SOURCE_NAMES
        and FRONTEND_SOURCE_NAMES <= source_rows.keys(), "current frontend source domain differs")
    for name, row in native_sources.items():
        custody.require(pin_row(row, 64 * MIB) == source_rows[name],
                        "current frontend does not bind its actual frozen source: " + name)
    source_row = document["source_manifest"]
    pin_row(source_row, MIB, executable=True)
    custody.require(source_row["path"] == "sources.hiasxm", "current frontend source manifest path differs")
    source_raw = checked_file(root, "sources.hiasxm", source_row, MIB, executable=True)
    custody.require(source_raw == native_source_manifest(native_sources),
                    "current frontend source table differs from every actual frozen source")
    executables = document["executables"]
    custody.require(type(executables) is dict and set(executables) == set(FRONTEND_NAMES),
                    "current frontend must contain exactly its two derived products")
    declared = {"manifest.json": blob_identity(raw, "100644"),
                "sources.hiasxm": blob_identity(source_raw, "100644")}
    products = {}
    for name, row in executables.items():
        custody.require(type(row) is dict and set(row) == {"path", "bytes", "sha256", "mode"}
            and type(row["mode"]) is int and row["mode"] == 0o500 and row["path"] == "bin/" + name,
            "current frontend executable path or declared mode differs")
        pinned = {key: row[key] for key in ("path", "bytes", "sha256")}
        data = checked_file(root, row["path"], pinned, 16 * MIB, executable=True)
        current_elf(data, name)
        products[name] = data
        declared[row["path"]] = blob_identity(data, "100755")
    binding = document["entry_binding"]
    order = [*ROOT_NAMES, ENTRY, "hia-subprocess-wheel"]
    digests = [bootstrap[name]["sha256"] for name in (*ROOT_NAMES, ENTRY)]
    digests.append(executables["hia-subprocess-wheel"]["sha256"])
    custody.require(type(binding) is dict and set(binding) == {"order", "sha256", "table_offset"}
        and binding["order"] == order and binding["sha256"] == digests
        and type(binding["table_offset"]) is int, "current frontend entry binding domain differs")
    entry, offset = products["hia-native-distribution"], binding["table_offset"]
    custody.require(176 <= offset <= len(entry) - 288
        and entry[offset:offset + 288] == b"".join(bytes.fromhex(value) for value in digests),
        "current frontend entry does not contain its complete nine-input SHA table")
    policy, sha, subprocess_policy = (pin_row(document[name], MIB)
        for name in ("native_policy", "native_sha", "subprocess_policy"))
    custody.require(all(row["bytes"] > 0 for row in (policy, sha, subprocess_policy))
        and offset + 288 <= len(entry) - policy["bytes"] - sha["bytes"]
        and content_pin(entry[-sha["bytes"]:]) == sha
        and content_pin(entry[-sha["bytes"]-policy["bytes"]:-sha["bytes"]]) == policy
        and subprocess_policy["bytes"] < len(products["hia-subprocess-wheel"])
        and content_pin(products["hia-subprocess-wheel"][-subprocess_policy["bytes"]:]) == subprocess_policy,
        "current frontend products lost their complete native policy images")
    current_inventory(root, declared, distribution_tree, FRONTEND_PREFIX)
    return {"manifest": content_pin(raw), "source_manifest": source_row, "native_sources": native_sources,
            "executables": executables, "entry_binding": binding, "construction_references": construction}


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
    root = distribution / PREFIX
    manifest_bytes = custody.ordinary_bytes(root / "manifest.json", MIB)
    manifest = custody.native_json(manifest_bytes)
    if type(manifest) is dict and set(manifest).intersection(
            {"source_manifest", "current_root_derivation", "historical_initial_root_inputs"}):
        return admit_current_distribution(hepta, distribution, source, published,
            source_tree, distribution_tree, manifest, manifest_bytes)
    prefix = PREFIX + "/"
    custody.require(not any(name.startswith(prefix) for name in source_tree)
        and {name: row for name, row in distribution_tree.items() if not name.startswith(prefix)} == source_tree,
        "bootstrap distribution changed files outside its sole added directory")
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
