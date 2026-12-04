#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Admit the explicitly selected committed-root, thirteen-file delivery profile.

This reader establishes source and transport custody. It does not qualify a
constructor, cold replay, release, Worker, MCP operation, or lifecycle. The
original execution-chain reader must still reconstruct and compare all seven
current roots and the entry, then admit the original cold/post/release receipts.
The historical six-field distribution reader is a separate, unchanged module.
"""
from __future__ import annotations

import argparse
from hashlib import sha1, sha256
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import struct
import subprocess

PROFILE = "committed-seven-roots-thirteen-delivery-v1"
TUPLE_SCHEMA = "hepta.runtime.common-native-source-tuple.v2"
CANDIDATE_PROFILE = "committed_seven_roots_and_derived_native_frontend"
BOOTSTRAP = "native/bootstrap/linux-x86_64"
FRONTEND = "native/frontend/linux-x86_64"
ROOT_NAMES = ("hia-seed-assembly", "hia-seed-projector", "hia-seed-backend",
              "hia-seed-filter-pack", "hia-cold-qualification-driver",
              "hia-independent-subprocess", "hia-cold-process-owner")
ENTRY = "hia-cold-build"
PRODUCTS = ("hia-native-distribution", "hia-subprocess-wheel")
FRONTEND_SOURCE_NAMES = (
    "examples/hia_bootstrap/cold_sha256_alias_packer.hepta",
    "examples/hia_bootstrap/cold_sha256_nonalias_rolling.hepta",
    "examples/hia_bootstrap/cold_sha256_stream.hepta",
    "examples/hia_bootstrap/native_distribution_entry.hepta",
    "examples/hia_bootstrap/native_distribution_entry_bind.hepta",
    "examples/hia_bootstrap/native_distribution_entry_packer.hepta",
    "examples/hia_bootstrap/seed_backend_filter_packer.hepta",
    "examples/hia_bootstrap/seed_cold_endian_shift_backend.hepta",
    "examples/hia_bootstrap/seed_div_backend.hepta",
    "examples/hia_bootstrap/seed_word_backend.hepta",
    "examples/hia_bootstrap/selfhost.hepta",
    "examples/hia_bootstrap/source_build_packer.hepta",
    "examples/hia_bootstrap/subprocess_wheel.hepta",
    "examples/hia_bootstrap/subprocess_wheel_packer.hepta"
)
DELIVERY_FILES = tuple(sorted(
    [BOOTSTRAP + "/bin/" + name for name in (*ROOT_NAMES, ENTRY)]
    + [BOOTSTRAP + "/manifest.json"]
    + [FRONTEND + "/bin/" + name for name in PRODUCTS]
    + [FRONTEND + "/manifest.json", FRONTEND + "/sources.hiasxm"]))
CONTRACT = "docs/HIA_SELFHOST_CORE_SUPPORT.json"
AUTHORITY = "docs/HIA_NATIVE_SOURCE_AUTHORITY.json"
CAPTURE_TABLE = "examples/hia_bootstrap/cold_build_sources.hiadat"
MIB = 1024 * 1024
BOOTSTRAP_FIELDS = {
    "construction", "current_root_derivation", "executables",
    "historical_initial_root_inputs", "historical_initial_root_source",
    "schema", "source", "source_manifest", "target"}
FRONTEND_FIELDS = {
    "bootstrap", "cold_only_protocol", "construction", "entry_binding",
    "entry_protocol", "executables", "native_policy", "native_sha",
    "native_sources", "schema", "source_manifest", "subprocess_policy",
    "target", "whole_cold_qualified", "whole_native_distribution_qualified"}


def require(value, message):
    if not value:
        raise ValueError(message)


def closed(value, fields, label):
    require(type(value) is dict and set(value) == set(fields),
            label + " has a different complete field inventory")
    return value


def read_json(raw):
    def fields(pairs):
        result = {}
        for name, value in pairs:
            require(name not in result, "duplicate JSON field: " + name)
            result[name] = value
        return result
    def invalid(value):
        raise ValueError("invalid JSON numeric token: " + value)
    return json.loads(raw, object_pairs_hook=fields, parse_constant=invalid)


def digest(value, length=64):
    return (type(value) is str and re.fullmatch("[0-9a-f]{%d}" % length, value) is not None
            and value != "0" * length)


def pin(raw):
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}


def pin_row(row, *, extra=(), minimum=0, maximum=64 * MIB):
    closed(row, {"bytes", "sha256", *extra}, "file binding")
    require(type(row["bytes"]) is int and minimum <= row["bytes"] <= maximum
            and digest(row["sha256"]), "invalid complete file binding")
    return {key: row[key] for key in ("bytes", "sha256")}


def relative_name(value):
    require(type(value) is str and 1 <= len(value.encode("ascii", "strict")) <= 4095
            and re.fullmatch(r"[A-Za-z0-9_./-]+", value) is not None
            and not value.startswith("/")
            and all(part not in {"", ".", "..", ".git", "__pycache__"} for part in value.split("/")),
            "unsafe relative source or delivery path")
    return value


def repository_identity(row, *, repository=True):
    closed(row, {"commit", "tree", *({"repository"} if repository else set())},
           "repository identity")
    require(digest(row["commit"], 40) and digest(row["tree"], 40),
            "repository identity requires complete nonzero commit and tree")
    if repository:
        require(row["repository"] == "TrillionniumFoundation/Hepta", "wrong source repository")
    return row


def git(root, *arguments):
    return subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(root), *arguments],
        env=dict(os.environ, GIT_OPTIONAL_LOCKS="0", GIT_NO_LAZY_FETCH="1"),
        stderr=subprocess.PIPE, timeout=30)


def git_tree(root):
    result = {}
    for entry in git(root, "ls-tree", "-r", "-z", "HEAD").split(b"\0"):
        if not entry:
            continue
        metadata, raw_name = entry.split(b"\t", 1)
        mode, kind, blob = metadata.decode("ascii").split()
        name = raw_name.decode("utf-8")
        require(name not in result and digest(blob, 40), "source tree contains a duplicate or invalid leaf")
        result[name] = (mode, kind, blob)
    require(result, "empty Git tree")
    return result


def source_identity(root, expected):
    require(digest(expected, 40), "source commit is not a full nonzero Git identity")
    require(git(root, "rev-parse", "HEAD").decode().strip() == expected,
            "source HEAD differs from the selected commit")
    require(not git(root, "status", "--porcelain", "--untracked-files=no").strip(),
            "selected tracked source is modified")
    return {"commit": expected, "tree": git(root, "rev-parse", "HEAD^{tree}").decode().strip()}


def blob_identity(raw, mode):
    return (mode, "blob",
            sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest())


def stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


class Capture:
    """Fresh complete bytes and terminal path/identity checks, never a cache."""
    def __init__(self):
        self.files = {}
        self.directories = {}
        self.ancestors = {}

    def path(self, root, name):
        relative_name(name)
        root = Path(root).absolute()
        require(root.resolve(strict=True) == root, "selected root is redirected")
        path = root / name
        for directory in (path.parent, *path.parent.parents):
            info = directory.lstat()
            require(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode),
                    "selected input traverses a non-directory or symlink")
            if directory == root or directory.is_relative_to(root):
                current = (stamp(info), tuple(sorted(os.listdir(directory))))
                table = self.directories
            else:
                # Output is a sibling, so outside-root mtime/ctime are not frozen.
                current = (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid)
                table = self.ancestors
            require(directory not in table or table[directory] == current,
                    "input ancestor or directory changed")
            table[directory] = current
        return path

    def read(self, root, name, *, tree=None, maximum=64 * MIB):
        path = self.path(root, name)
        before = path.lstat()
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and 0 <= before.st_size <= maximum, "input is not a bounded single-link regular file")
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            require(stamp(os.fstat(stream.fileno())) == stamp(before), "input changed before open")
            raw = stream.read(maximum + 1)
            require(len(raw) == before.st_size and stamp(os.fstat(stream.fileno())) == stamp(before),
                    "input grew, shrank, or changed during full read")
        require(stamp(path.lstat()) == stamp(before), "input path changed during read")
        record = {"raw": raw, "stamp": stamp(before)}
        require(path not in self.files or self.files[path] == record,
                "input differs from its earlier complete observation")
        self.files[path] = record
        if tree is not None:
            require(name in tree, "input is not in the selected Git tree: " + name)
            mode = tree[name][0]
            require(stat.S_IMODE(before.st_mode) == (0o755 if mode == "100755" else 0o644)
                    and blob_identity(raw, mode) == tree[name],
                    "input bytes or POSIX mode differ from the complete Git leaf: " + name)
        return raw

    def finish(self):
        for path, expected in self.files.items():
            before = path.lstat()
            require(stamp(before) == expected["stamp"], "input identity changed at terminal read")
            fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as stream:
                require(stamp(os.fstat(stream.fileno())) == expected["stamp"], "terminal open changed")
                raw = stream.read(len(expected["raw"]) + 1)
                require(raw == expected["raw"] and stamp(os.fstat(stream.fileno())) == expected["stamp"],
                        "input complete bytes changed at terminal read")
            require(stamp(path.lstat()) == expected["stamp"], "terminal input path changed")
        for path, expected in self.directories.items():
            require((stamp(path.lstat()), tuple(sorted(os.listdir(path)))) == expected,
                    "selected directory identity or full name inventory changed")
        for path, expected in self.ancestors.items():
            info = path.lstat()
            require((info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid) == expected,
                    "outside-root ancestor identity changed")


def source_manifest(rows):
    require(type(rows) is dict and 1 <= len(rows) <= 4096, "invalid source manifest count")
    raw = b"HIASXM01" + struct.pack("<3Q", len(rows), 1, 0)
    for name, row in sorted(rows.items()):
        relative_name(name)
        pin_row(row)
        encoded = name.encode("ascii")
        raw += struct.pack("<2Q", len(encoded), row["bytes"]) + bytes.fromhex(row["sha256"]) + encoded
    return raw


def parse_source_manifest(raw):
    require(len(raw) >= 32 and raw[:8] == b"HIASXM01", "invalid source manifest header")
    count, version, reserved = struct.unpack_from("<3Q", raw, 8)
    require(version == 1 and reserved == 0 and 1 <= count <= 4096, "invalid source manifest domain")
    rows, offset, previous = {}, 32, ""
    for _ in range(count):
        require(offset + 48 <= len(raw), "truncated source manifest record")
        extent, size = struct.unpack_from("<2Q", raw, offset)
        checksum = raw[offset + 16:offset + 48].hex()
        offset += 48
        require(1 <= extent <= 4095 and offset + extent <= len(raw), "invalid source path extent")
        name = raw[offset:offset + extent].decode("ascii")
        relative_name(name)
        require(name > previous, "source manifest is not sorted and unique")
        rows[name] = {"bytes": size, "sha256": checksum}
        pin_row(rows[name])
        previous, offset = name, offset + extent
    require(offset == len(raw) and source_manifest(rows) == raw, "noncanonical complete source manifest")
    return rows


def validate_tree_delta(source_tree, distribution_tree):
    expected = set(DELIVERY_FILES)
    require(expected <= source_tree.keys() and expected <= distribution_tree.keys(),
            "current profile requires all thirteen files in both source and delivery")
    require(set(source_tree) == set(distribution_tree),
            "delivery added or removed a source path")
    require(all(source_tree[name] == distribution_tree[name]
                for name in source_tree if name not in expected),
            "delivery changed a path outside the thirteen declared outputs")
    for name in expected:
        mode = "100755" if "/bin/" in name else "100644"
        require(source_tree[name][:2] == (mode, "blob")
                and distribution_tree[name][:2] == (mode, "blob"),
                "delivery source or output mode/type differs")
    for name in ROOT_NAMES:
        path = BOOTSTRAP + "/bin/" + name
        require(source_tree[path] == distribution_tree[path],
                "delivery changed a committed initial root")
    require(source_tree[BOOTSTRAP + "/manifest.json"] != distribution_tree[BOOTSTRAP + "/manifest.json"]
            and source_tree[FRONTEND + "/manifest.json"] != distribution_tree[FRONTEND + "/manifest.json"],
            "delivery did not publish source-bound manifests")


def validate_runtime_selection(document, candidate, runtime_catalog):
    closed(document, {"schema", "target", "current", "historical_references"}, "current tuple")
    require(document["schema"] == TUPLE_SCHEMA and document["target"] == "linux-x86_64",
            "current distribution requires its explicit tuple schema")
    current = closed(document["current"],
                     {"hepta_source", "bootstrap_distribution", "distribution_profile"}, "current tuple row")
    require(current["distribution_profile"] == PROFILE, "current distribution profile is not explicitly selected")
    source = closed(current["hepta_source"], {"commit", "tree", "catalog_sha256"}, "selected F")
    require(digest(source["commit"], 40) and digest(source["tree"], 40)
            and digest(source["catalog_sha256"]), "selected F is incomplete")
    delivery = closed(current["bootstrap_distribution"], {"commit", "tree", "parent"}, "selected D")
    require(all(digest(value, 40) for value in delivery.values())
            and delivery["parent"] == source["commit"] and delivery["commit"] != source["commit"],
            "selected D must be an exact, distinct sole child of F")
    history = document["historical_references"]
    require(type(history) is list, "historical references are not a list")
    seen = set()
    for row in history:
        closed(row, {"hepta_source_commit", "bootstrap_distribution_commit"}, "historical reference")
        pair = (row["hepta_source_commit"], row["bootstrap_distribution_commit"])
        require(all(digest(value, 40) for value in pair) and pair[0] != pair[1] and pair not in seen,
                "invalid historical reference")
        seen.add(pair)
    closed(candidate, {"schema", "profile", "target", "hepta"}, "current native candidate")
    require(candidate["schema"] == "hepta.runtime.current-native-candidate.v1"
            and candidate["profile"] == CANDIDATE_PROFILE and candidate["target"] == "linux-x86_64",
            "current native candidate has a different execution profile")
    require(candidate["hepta"] == {"commit": delivery["commit"], "tree": delivery["tree"],
                                   "catalog_sha256": source["catalog_sha256"]},
            "the two committed selectors name different complete current deliveries")
    require(pin(runtime_catalog)["sha256"] == source["catalog_sha256"],
            "selected current catalog differs from the Runtime bytes")
    return source, delivery


def native_sources(source, tree, capture):
    raw = capture.read(source, CONTRACT, tree=tree)
    contract = read_json(raw)
    require(type(contract) is dict and contract.get("schema") == "hepta.hia.selfhost-core-support.v1"
            and type(contract.get("profile")) is str
            and type(contract.get("source_identity")) is dict
            and type(contract["source_identity"].get("files")) is dict
            and contract["source_identity"]["files"], "source contract is incomplete")
    hashes = dict(contract["source_identity"]["files"])
    require(CONTRACT not in hashes, "recursive support contract binding")
    hashes[CONTRACT] = pin(raw)["sha256"]
    authority = read_json(capture.read(source, AUTHORITY, tree=tree, maximum=MIB))
    closed(authority, {"schema", "paths"}, "native source authority")
    require(authority["schema"] == "hepta.hia.native-source-authority.v1"
            and type(authority["paths"]) is list and authority["paths"] == sorted(hashes)
            and 1 <= len(hashes) <= 4096, "native authority and complete support contract differ")
    native = contract.get("native_cold_qualification")
    require(type(native) is dict and native.get("schema") == "hepta.hia.selfhost-cold-replay.v2",
            "current distribution requires the frozen native-v2 cold contract")
    rows = {}
    for name, checksum in sorted(hashes.items()):
        relative_name(name)
        require(digest(checksum) and not name.endswith((".py", ".pyc", ".pyo", ".so", ".pyd")),
                "native source authority contains a foreign or invalid input")
        observed = pin(capture.read(source, name, tree=tree))
        require(observed["sha256"] == checksum, "native source differs from the complete contract: " + name)
        rows[name] = observed
    require(sum(row["bytes"] for row in rows.values()) <= 2 * 1024 * MIB,
            "native source exceeds the original two-GiB transport bound")
    table = capture.read(source, CAPTURE_TABLE, tree=tree, maximum=MIB)
    require(len(table) >= 32 and table[:8] == b"HIATBS01"
            and struct.unpack_from("<3Q", table, 8) == (1, len(rows), 0), "native capture header differs")
    names, offset = [], 32
    for _ in rows:
        require(offset + 8 <= len(table), "truncated capture length")
        length, = struct.unpack_from("<Q", table, offset)
        offset += 8
        end, padded = offset + length, offset + length + (-length) % 8
        require(1 <= length <= 4095 and padded <= len(table) and not any(table[end:padded]),
                "invalid native capture extent")
        names.append(table[offset:end].decode("ascii"))
        offset = padded
    require(offset == len(table) and names == sorted(rows), "native capture inventory differs")
    return contract, rows


def elf_header(raw, name):
    require(len(raw) >= 64 and raw[:7] == b"\x7fELF\x02\x01\x01"
            and struct.unpack_from("<H", raw, 18)[0] == 62,
            "delivered image is not Linux x86-64 ELF: " + name)
    offset, = struct.unpack_from("<Q", raw, 32)
    extent, count = struct.unpack_from("<HH", raw, 54)
    require(extent == 56 and count <= 128 and offset + extent * count <= len(raw),
            "delivered ELF program table is incomplete")
    require(all(struct.unpack_from("<I", raw, offset + extent * i)[0] != 3 for i in range(count)),
            "delivered native image requires a hosted interpreter")


def prior_report(row, label):
    pin_row(row, extra={"path"}, minimum=1)
    path = row["path"]
    require(type(path) is str and 1 <= len(path.encode()) <= 4095 and path.startswith("/")
            and not any(ord(char) < 32 for char in path)
            and ".." not in PurePosixPath(path).parts,
            label + " has an invalid declared report path")


def validate_manifests(*, identity, source_rows, original_manifest, bootstrap_raw,
                       frontend_raw, frontend_sources_raw, products, reference_author):
    """Validate whole current declarations against independently read inputs.

    The declared prior-report digests are retained as declarations. They do not
    stand in for the subsequent original native prebuild or cold execution.
    """
    bootstrap, frontend = read_json(bootstrap_raw), read_json(frontend_raw)
    closed(original_manifest, BOOTSTRAP_FIELDS, "committed-root bootstrap manifest")
    closed(bootstrap, BOOTSTRAP_FIELDS, "current bootstrap manifest")
    closed(frontend, FRONTEND_FIELDS, "current frontend manifest")
    for document in (original_manifest, bootstrap):
        require(document["schema"] == "hepta.hia.native-bootstrap-distribution.v1"
                and document["target"] == "linux-x86_64", "bootstrap schema or target differs")
        repository_identity(document["source"])
        repository_identity(document["historical_initial_root_source"])
    require(bootstrap["source"] == {"repository": "TrillionniumFoundation/Hepta", **identity},
            "delivery bootstrap manifest does not bind exact F")
    require(bootstrap["source_manifest"] == pin(source_manifest(source_rows)),
            "bootstrap source manifest does not bind the complete physical F authority")
    roots = closed(bootstrap["executables"], {*ROOT_NAMES, ENTRY}, "bootstrap executable inventory")
    original_roots = closed(original_manifest["executables"],
                            {*ROOT_NAMES, ENTRY}, "committed executable inventory")
    require(bootstrap["historical_initial_root_source"] == original_manifest["historical_initial_root_source"]
            and bootstrap["historical_initial_root_inputs"] == original_manifest["historical_initial_root_inputs"],
            "delivery relabelled its retained initial trust roots")
    historical = closed(bootstrap["historical_initial_root_inputs"],
                        ROOT_NAMES, "retained initial root inventory")
    for name in ROOT_NAMES:
        pin_row(historical[name], minimum=1)
        require(pin_row(original_roots[name], extra={"path"}, minimum=1)
                == pin_row(roots[name], extra={"path"}, minimum=1),
                "current output differs from the committed initial root")
    construction = closed(bootstrap["construction"], {
        "additional_trust_roots", "all_seven_current_roots_source_rebuilt_equal",
        "bootstrap_executable_count", "eighth_entry_source_rebuilt_equal",
        "original_root_count", "reports", "scope", "whole_cold_qualified",
        "whole_native_delivery_qualified"}, "bootstrap construction declaration")
    require(type(construction["additional_trust_roots"]) is int
            and construction["additional_trust_roots"] == 0
            and type(construction["bootstrap_executable_count"]) is int
            and construction["bootstrap_executable_count"] == 8
            and type(construction["original_root_count"]) is int
            and construction["original_root_count"] == 7
            and construction["all_seven_current_roots_source_rebuilt_equal"] is True
            and construction["eighth_entry_source_rebuilt_equal"] is True
            and construction["scope"] == "original_seven_stage_native_construction_only"
            and construction["whole_cold_qualified"] is False
            and construction["whole_native_delivery_qualified"] is False,
            "bootstrap declaration changes trust roots or claims later qualification")
    reports = closed(construction["reports"], {"construction", "preparation", "preseed"},
                     "bootstrap report inventory")
    for name, row in reports.items():
        prior_report(row, name)
    for name in (*ROOT_NAMES, ENTRY):
        row = roots[name]
        expected = pin_row(row, extra={"path"}, minimum=1,
                           maximum=MIB if name == ENTRY else 64 * MIB)
        require(row["path"] == "bin/" + name and expected == pin(products[name]),
                "bootstrap executable bytes or fixed path differ: " + name)
        elf_header(products[name], name)
    derivation = closed(bootstrap["current_root_derivation"], {
        "independent_complete_byte_comparison", "independent_reference_author", "name",
        "native_packer", "policy", "product", "sha256_flat", "source", "source_path",
        "whole_cold_qualification_claimed"}, "current root derivation")
    require(derivation["name"] == "hia-cold-qualification-driver"
            and derivation["source_path"] == "examples/hia_bootstrap/cold_qualification_driver.hepta"
            and derivation["independent_complete_byte_comparison"] is True
            and derivation["whole_cold_qualification_claimed"] is False,
            "current root derivation changes its source or qualification scope")
    require(derivation["source"] == source_rows.get(derivation["source_path"])
            and derivation["product"] == pin(products[derivation["name"]]),
            "current root derivation differs from its actual source or image")
    author = derivation["independent_reference_author"]
    prior_report(author, "current-root reference author")
    require(PurePosixPath(author["path"]).name == "generate_hia_cold_qualification_driver.py"
            and pin_row(author, extra={"path"}, minimum=1) == pin(reference_author),
            "current-root reference author differs from its complete F Git source")
    prior_report(derivation["native_packer"], "current-root native packer")
    for key in ("policy", "sha256_flat"):
        pin_row(derivation[key], minimum=1, maximum=MIB)
    require(frontend["schema"] == "hepta.hia.native-distribution-frontend.v1"
            and frontend["target"] == "linux-x86_64"
            and frontend["entry_protocol"] == "hepta.hia.native-distribution-build.v1"
            and frontend["cold_only_protocol"] == "hepta.hia.native-distribution-cold.v1"
            and frontend["whole_cold_qualified"] is False
            and frontend["whole_native_distribution_qualified"] is False,
            "frontend entry or qualification scope differs")
    front_bootstrap = closed(frontend["bootstrap"], {"manifest", "executables"}, "frontend bootstrap binding")
    require(front_bootstrap["manifest"] == pin(bootstrap_raw)
            and front_bootstrap["executables"] == {
                name: {key: row[key] for key in ("bytes", "sha256")} for name, row in roots.items()},
            "frontend does not bind the complete same bootstrap")
    declared_products = closed(frontend["executables"], PRODUCTS, "frontend products")
    for name in PRODUCTS:
        row = declared_products[name]
        require(pin_row(row, extra={"mode", "path"}, minimum=1, maximum=16 * MIB) == pin(products[name])
                and row["path"] == "bin/" + name and type(row["mode"]) is int and row["mode"] == 0o500,
                "frontend product differs from its declared complete protected bytes")
        elf_header(products[name], name)
    declared = closed(frontend["construction"], {
        "method", "root_names", "root_count", "bootstrap_publication_count_unchanged",
        "additional_trust_roots", "independent_rebuilds", "complete_product_bytes_equal",
        "native_packer_and_binder_executed", "target_or_successor_compiler_used_for_compilation",
        "source_and_inputs_unchanged", "receipts"}, "frontend construction declaration")
    require(declared["method"] == "seven-seed-native-assembly-projector-backend-packer"
            and declared["root_names"] == list(ROOT_NAMES)
            and type(declared["root_count"]) is int and declared["root_count"] == 7
            and type(declared["bootstrap_publication_count_unchanged"]) is int
            and declared["bootstrap_publication_count_unchanged"] == 8
            and type(declared["additional_trust_roots"]) is int and declared["additional_trust_roots"] == 0
            and type(declared["independent_rebuilds"]) is int and declared["independent_rebuilds"] == 2
            and declared["complete_product_bytes_equal"] is True
            and declared["native_packer_and_binder_executed"] is True
            and declared["target_or_successor_compiler_used_for_compilation"] is False
            and declared["source_and_inputs_unchanged"] is True
            and type(declared["receipts"]) is list and len(declared["receipts"]) == 2,
            "frontend declaration does not preserve the complete original construction scope")
    for row in declared["receipts"]:
        pin_row(row, minimum=1)
    binding = closed(frontend["entry_binding"], {"order", "sha256", "table_offset"}, "frontend companion table")
    order = [*ROOT_NAMES, ENTRY, "hia-subprocess-wheel"]
    require(binding["order"] == order and binding["sha256"] == [pin(products[name])["sha256"] for name in order]
            and type(binding["table_offset"]) is int, "frontend companion order or complete digests differ")
    entry, offset = products["hia-native-distribution"], binding["table_offset"]
    require(176 <= offset <= len(entry) - 288
            and entry[offset:offset + 288] == b"".join(bytes.fromhex(value) for value in binding["sha256"]),
            "frontend entry bytes do not contain the complete nine-input table")
    for name in ("native_policy", "native_sha", "subprocess_policy"):
        pin_row(frontend[name], minimum=1, maximum=MIB)
    policy_size, sha_size = frontend["native_policy"]["bytes"], frontend["native_sha"]["bytes"]
    require(offset + 288 <= len(entry) - policy_size - sha_size
            and pin(entry[-sha_size:]) == frontend["native_sha"]
            and pin(entry[-sha_size-policy_size:-sha_size]) == frontend["native_policy"],
            "frontend lost the complete native policy or SHA image")
    subprocess_size = frontend["subprocess_policy"]["bytes"]
    require(subprocess_size <= len(products["hia-subprocess-wheel"])
            and pin(products["hia-subprocess-wheel"][-subprocess_size:]) == frontend["subprocess_policy"],
            "subprocess product lost its complete native policy image")
    require(derivation["sha256_flat"] == frontend["native_sha"],
            "current-root and frontend SHA image declarations differ")
    root_image = products[derivation["name"]]
    root_policy_size = derivation["policy"]["bytes"]
    require(root_policy_size + sha_size < len(root_image)
            and pin(root_image[-sha_size:]) == derivation["sha256_flat"]
            and pin(root_image[-sha_size-root_policy_size:-sha_size]) == derivation["policy"],
            "current-root image lost its complete policy or SHA image")
    row = frontend["source_manifest"]
    require(pin_row(row, extra={"path"}, minimum=1, maximum=MIB) == pin(frontend_sources_raw)
            and row["path"] == "sources.hiasxm", "frontend source manifest bytes or path differ")
    frontend_sources = parse_source_manifest(frontend_sources_raw)
    require(set(frontend_sources) == set(FRONTEND_SOURCE_NAMES)
            and frontend_sources == frontend["native_sources"]
            and all(source_rows.get(name) == row for name, row in frontend_sources.items()),
            "frontend source bindings differ from the complete physical F source")
    required = {"examples/hia_bootstrap/" + name + ".hepta" for name in
                ("native_distribution_entry", "native_distribution_entry_packer",
                 "native_distribution_entry_bind", "subprocess_wheel", "subprocess_wheel_packer")}
    require(required <= frontend_sources.keys(), "frontend omitted a production source")
    return bootstrap, frontend


def runtime_metadata_identity(root, expected):
    """Runtime metadata only; Capture separately reads the fixed reader inputs."""
    require(type(expected) is str and re.fullmatch("[0-9a-f]{40}", expected),
            "complete Runtime commit required")
    actual = git(root, "rev-parse", "HEAD").decode("ascii").strip()
    tree = git(root, "rev-parse", "HEAD^{tree}").decode("ascii").strip()
    require(actual == expected and re.fullmatch("[0-9a-f]{40}", tree),
            "Runtime Git metadata differs from the exact selected source")
    return {"commit": actual, "tree": tree}


def admitted_runtime(runtime, expected, capture):
    runtime = Path(runtime).absolute()
    identity = runtime_metadata_identity(runtime, expected)
    tree = git_tree(runtime)
    own_name = "tests/hia_current_bootstrap_distribution.py"
    require(Path(__file__).absolute() == runtime / own_name, "reader is outside the exact Runtime checkout")
    capture.read(runtime, own_name, tree=tree, maximum=MIB)
    tuple_raw = capture.read(runtime, ".github/hia-common-source-tuple.json", tree=tree, maximum=MIB)
    candidate_raw = capture.read(runtime, ".github/hia-current-native-candidate.json", tree=tree, maximum=MIB)
    catalog = capture.read(runtime, "src/mcp/hia_tool_catalog.json", tree=tree, maximum=MIB)
    source, delivery = validate_runtime_selection(read_json(tuple_raw), read_json(candidate_raw), catalog)
    return identity, source, delivery, catalog, {
        "tuple": pin(tuple_raw), "candidate": pin(candidate_raw), "catalog": pin(catalog)}


def admit_distribution(hepta, distribution, expected_source, expected_distribution, *,
                       runtime_source, expected_runtime_source):
    """Read exactly the selected F/D and preserve the historical reader domain."""
    hepta, distribution, runtime_source = (
        Path(value).absolute() for value in (hepta, distribution, runtime_source))
    capture = Capture()
    runtime, selected_source, selected_delivery, catalog, selection = admitted_runtime(
        runtime_source, expected_runtime_source, capture)
    source = source_identity(hepta, expected_source)
    published = source_identity(distribution, expected_distribution)
    require(source == {key: selected_source[key] for key in ("commit", "tree")}
            and published == {key: selected_delivery[key] for key in ("commit", "tree")},
            "physical checkouts differ from the complete explicit tuple")
    raw_commit = git(distribution, "cat-file", "commit", expected_distribution)
    parents = [line[7:].decode("ascii") for line in raw_commit.split(b"\n\n", 1)[0].splitlines()
               if line.startswith(b"parent ")]
    require(parents == [expected_source], "delivery is not the actual sole direct child of F")
    source_tree, delivery_tree = git_tree(hepta), git_tree(distribution)
    validate_tree_delta(source_tree, delivery_tree)
    source_catalog = capture.read(hepta, "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json", tree=source_tree, maximum=MIB)
    require(source_catalog == catalog, "actual F and Runtime catalog bytes differ")
    _, rows = native_sources(hepta, source_tree, capture)
    delivery = {name: capture.read(distribution, name, tree=delivery_tree, maximum=64 * MIB)
                for name in DELIVERY_FILES}
    original_raw = capture.read(hepta, BOOTSTRAP + "/manifest.json", tree=source_tree, maximum=MIB)
    products = {}
    for name in (*ROOT_NAMES, ENTRY, *PRODUCTS):
        prefix = BOOTSTRAP if name in (*ROOT_NAMES, ENTRY) else FRONTEND
        products[name] = delivery[prefix + "/bin/" + name]
    for name in ROOT_NAMES:
        raw = capture.read(hepta, BOOTSTRAP + "/bin/" + name, tree=source_tree)
        require(raw == products[name], "delivered initial root bytes differ from F")
    for root, names in ((distribution / BOOTSTRAP / "bin", {*ROOT_NAMES, ENTRY}),
                        (distribution / FRONTEND / "bin", set(PRODUCTS)),
                        (distribution / FRONTEND, {"bin", "manifest.json", "sources.hiasxm"})):
        require(set(os.listdir(root)) == names, "current executable directory inventory differs")
    reference = capture.read(hepta, "tools/generate_hia_cold_qualification_driver.py",
                             tree=source_tree, maximum=MIB)
    bootstrap, frontend = validate_manifests(
        identity=source, source_rows=rows, original_manifest=read_json(original_raw),
        bootstrap_raw=delivery[BOOTSTRAP + "/manifest.json"],
        frontend_raw=delivery[FRONTEND + "/manifest.json"],
        frontend_sources_raw=delivery[FRONTEND + "/sources.hiasxm"],
        products=products, reference_author=reference)
    require(source_identity(hepta, expected_source) == source
            and source_identity(distribution, expected_distribution) == published
            and runtime_metadata_identity(runtime_source, expected_runtime_source) == runtime
            and git_tree(hepta) == source_tree and git_tree(distribution) == delivery_tree,
            "source identities or full tree inventories changed")
    capture.finish()
    binding = {
        "profile": PROFILE, "runtime": runtime, "source": source, "distribution": published,
        "selection": selection,
        "runtime_source_scope": {"profile": "current-distribution-runtime-inputs-v1",
            "whole_runtime_physical_inventory": False,
            "git_tree_metadata": True,
            "physical_paths": ["tests/hia_current_bootstrap_distribution.py",
                ".github/hia-common-source-tuple.json", ".github/hia-current-native-candidate.json",
                "src/mcp/hia_tool_catalog.json"]},
        "manifest_sha256": pin(delivery[BOOTSTRAP + "/manifest.json"])["sha256"],
        "manifest_bytes": len(delivery[BOOTSTRAP + "/manifest.json"]),
        "native_source_count": len(rows), "native_source_bytes": sum(row["bytes"] for row in rows.values()),
        "source_manifest_sha256": sha256(json.dumps({name: row["sha256"] for name, row in rows.items()},
            sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest(),
        "executables": bootstrap["executables"],
        "delivery_members": {name: pin(raw) for name, raw in delivery.items()},
        "frontend": {"manifest": pin(delivery[FRONTEND + "/manifest.json"]),
                     "sources": pin(delivery[FRONTEND + "/sources.hiasxm"]),
                     "executables": frontend["executables"], "entry_binding": frontend["entry_binding"]},
        "declared_prior_reports": {"bootstrap": bootstrap["construction"]["reports"],
                                  "frontend": frontend["construction"]["receipts"]},
        "qualification_executed": False,
        "native_prebuild_root_comparison_required": True,
        "fresh_native_cold_qualified": False, "whole_native_qualified": False}
    return binding, {name: row["sha256"] for name, row in rows.items()}


def publish(path, raw, mode):
    path = Path(path)
    require(not path.exists() and not path.is_symlink(), "staged output already exists")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
        os.fchmod(stream.fileno(), mode)


def staged_bytes(output, binding, sources):
    output = Path(output).absolute()
    require(output.resolve(strict=True) == output and output.is_dir(), "staging is redirected")
    expected = {ENTRY, *("bootstrap/" + name for name in ROOT_NAMES),
                *("source/" + name for name in sources)}
    expected_directories = {parent.as_posix() for name in expected for parent in Path(name).parents
                            if parent != Path(".")}
    actual_files, actual_directories = set(), set()
    for path in output.rglob("*"):
        info = path.lstat()
        require(stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode),
                "staging contains a symlink or special file")
        relative = path.relative_to(output).as_posix()
        (actual_directories if stat.S_ISDIR(info.st_mode) else actual_files).add(relative)
    require(actual_files == expected and actual_directories == expected_directories,
            "staging has a missing or undeclared file or directory")
    capture = Capture()
    for name in (*ROOT_NAMES, ENTRY):
        relative = ENTRY if name == ENTRY else "bootstrap/" + name
        raw = capture.read(output, relative, maximum=MIB if name == ENTRY else 64 * MIB)
        require(pin(raw) == {key: binding["executables"][name][key] for key in ("bytes", "sha256")}
                and stat.S_IMODE((output / relative).lstat().st_mode) == 0o500,
                "staged executable bytes or protected mode differ")
    for name, checksum in sources.items():
        relative = "source/" + name
        raw = capture.read(output, relative)
        require(pin(raw)["sha256"] == checksum
                and stat.S_IMODE((output / relative).lstat().st_mode) == 0o400,
                "staged native source bytes or protected mode differ")
    capture.finish()
    return {"source": str(output / "source"), "bootstrap": str(output / "bootstrap"),
            "entry": str(output / ENTRY)}, capture


def stage_distribution(hepta, distribution, expected_source, expected_distribution, output, *,
                       runtime_source, expected_runtime_source):
    options = {"runtime_source": runtime_source, "expected_runtime_source": expected_runtime_source}
    binding, sources = admit_distribution(hepta, distribution, expected_source, expected_distribution, **options)
    output = Path(output).absolute()
    require(output.parent.resolve(strict=True) == output.parent
            and not output.exists() and not output.is_symlink()
            and all(not output.is_relative_to(Path(root).absolute())
                    for root in (hepta, distribution, runtime_source)),
            "staging requires a new canonical independent output directory")
    output.mkdir(mode=0o700)
    (output / "bootstrap").mkdir(mode=0o700)
    (output / "source").mkdir(mode=0o700)
    capture = Capture()
    for name, row in binding["executables"].items():
        relative = BOOTSTRAP + "/bin/" + name
        raw = capture.read(distribution, relative, maximum=MIB if name == ENTRY else 64 * MIB)
        require(pin(raw) == {key: row[key] for key in ("bytes", "sha256")}, "delivery changed before staging")
        target = output / ENTRY if name == ENTRY else output / "bootstrap" / name
        publish(target, raw, 0o500)
    for name, checksum in sources.items():
        raw = capture.read(hepta, name)
        require(pin(raw)["sha256"] == checksum, "native source changed before staging")
        target = output / "source" / name
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        publish(target, raw, 0o400)
    staged, staged_capture = staged_bytes(output, binding, sources)
    following, following_sources = admit_distribution(
        hepta, distribution, expected_source, expected_distribution, **options)
    require(following == binding and following_sources == sources, "F/D binding changed during staging")
    capture.finish()
    staged_capture.finish()
    return {**binding, "staged": staged}


def admit_staged_distribution(hepta, distribution, expected_source, expected_distribution, output, *,
                              runtime_source, expected_runtime_source):
    options = {"runtime_source": runtime_source, "expected_runtime_source": expected_runtime_source}
    binding, sources = admit_distribution(hepta, distribution, expected_source, expected_distribution, **options)
    staged, staged_capture = staged_bytes(output, binding, sources)
    following, following_sources = admit_distribution(
        hepta, distribution, expected_source, expected_distribution, **options)
    require(following == binding and following_sources == sources, "F/D changed while re-admitting staged bytes")
    staged_capture.finish()
    return {**binding, "staged": staged}, sources


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime-source", "hepta", "distribution", "output", "report"):
        parser.add_argument("--" + name, required=True, type=Path)
    for name in ("expected-runtime-source", "expected-hepta-source", "expected-distribution"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args(argv)
    report_path = args.report.absolute()
    require(report_path.parent.resolve(strict=True) == report_path.parent
            and not report_path.exists() and not report_path.is_symlink(),
            "admission report must be a new ordinary path")
    report = {"schema": "hepta.runtime.current-bootstrap-distribution-admission.v1",
              "profile": PROFILE, "status": "HOLD",
              "scope": "exact committed-root F/D transport and source custody; no target execution",
              "qualification_executed": False, "fresh_native_cold_qualified": False,
              "whole_native_qualified": False, "native_prebuild_root_comparison_required": True}
    try:
        report["binding"] = stage_distribution(
            args.hepta, args.distribution, args.expected_hepta_source, args.expected_distribution,
            args.output, runtime_source=args.runtime_source,
            expected_runtime_source=args.expected_runtime_source)
        report["status"] = "CURRENT_BOOTSTRAP_DISTRIBUTION_ADMITTED"
    except Exception as exc:
        report["error"] = {"type": type(exc).__name__, "message": str(exc)}
    publish(report_path, (json.dumps(report, sort_keys=True, indent=2) + "\n").encode(), 0o600)
    print(json.dumps({"status": report["status"], "report": str(report_path),
                      "report_sha256": sha256(report_path.read_bytes()).hexdigest()}, sort_keys=True))
    return 0 if report["status"] == "CURRENT_BOOTSTRAP_DISTRIBUTION_ADMITTED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
