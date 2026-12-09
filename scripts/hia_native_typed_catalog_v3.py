# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Admit the explicit typed-workspace.v3 catalog and derive its native binding.

This is a source construction/checking tool. It never validates an arbitrary
user workspace, executes a native image, or grants installation qualification.
The original v2 validator and its complete source remain separate inputs.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import stat


RELATION = "native/hia_typed_workspace_v3_catalog_relation.json"
RELATION_PIN = {'bytes': 17968, 'sha256': 'e8cac05ad840419c1a79d99205c4e1ea198bb7dc24ceef13c825d247fcdc3fa9'}
CATALOG = "src/mcp/hia_tool_catalog.json"
CONTRACT = "deploy/contracts/hepta-hia-agent-native-v1.json"
SERVER = "src/mcp/server.rs"
CONTROLS = "src/mcp/hia_contract_tests.rs"
BUILDER = "scripts/public_nine_build.py"
PRIOR_VALIDATOR = "native/config_validation_span_native_jobs_current_catalog_v2.hepta"
PRIOR_COMPOSITION = "native/config_validation_span_native_jobs_current_catalog_v2_composition.json"
VALIDATOR = "native/config_validation_span_native_jobs_current_catalog_v3.hepta"
COMPOSITION = "native/config_validation_span_native_jobs_current_catalog_v3_composition.json"
SOURCE_FILES = (CATALOG, CONTRACT, SERVER, CONTROLS)
FALSE_FLAGS = ("current_product_qualified", "historical_pass_relabelled",
               "whole_runtime_replaced", "old_stack_removal_qualified",
               "production_activated")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def complete_pin(raw, mode="100644"):
    return {**identity(raw), "git_blob": hashlib.sha1(
        b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(), "mode": mode}


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode()


def _stamp(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_nlink,
            value.st_uid, value.st_gid, value.st_size, value.st_mtime_ns,
            value.st_ctime_ns)


def _take(root, name):
    relative = Path(name)
    require(not relative.is_absolute() and ".." not in relative.parts
            and relative.as_posix() == name, "typed catalog source path escaped")
    path = root / name
    require(path.resolve(strict=True) == path, "typed catalog source is a symlink")
    before = path.lstat()
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        first = os.fstat(descriptor)
        require(stat.S_ISREG(first.st_mode) and first.st_nlink == 1
                and stat.S_IMODE(first.st_mode) == 0o644
                and 0 <= first.st_size <= 1 << 20
                and _stamp(before) == _stamp(first),
                "typed catalog source descriptor differs: " + name)
        chunks = []
        remaining = first.st_size + 1
        while remaining:
            part = os.read(descriptor, min(65536, remaining))
            if not part:
                break
            chunks.append(part)
            remaining -= len(part)
        raw = b"".join(chunks)
        require(len(raw) == first.st_size and _stamp(os.fstat(descriptor)) == _stamp(first),
                "typed catalog source changed during read: " + name)
    finally:
        os.close(descriptor)
    require(path.resolve(strict=True) == path and _stamp(path.lstat()) == _stamp(first),
            "typed catalog source path changed during read: " + name)
    return raw, _stamp(first)


def _capture(root, name, expected, captured):
    row = _take(root, name)
    actual = complete_pin(row[0])
    require(set(expected) <= set(actual) and set(expected) >= {"bytes", "sha256"}
            and all(actual[key] == value for key, value in expected.items()),
            "typed catalog complete source identity differs: " + name)
    require(name not in captured or row == captured[name],
            "typed catalog repeated source observation differs: " + name)
    captured[name] = row
    return row[0]


def _recheck(root, captured):
    for name, observed in captured.items():
        require(_take(root, name) == observed,
                "typed catalog complete physical source changed: " + name)


def _parse(raw):
    def pairs(rows):
        result = {}
        for name, value in rows:
            require(name not in result, "typed catalog JSON has duplicate names")
            result[name] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs)


def _inverse(current, row, name):
    require(complete_pin(current) == row["current"],
            "typed catalog current endpoint differs: " + name)
    pieces = []
    cursor = delta = 0
    for change in row["edits"]:
        require(set(change) == {"offset", "prior", "current"}
                and type(change["offset"]) is int and change["offset"] >= 0
                and isinstance(change["prior"], str) and isinstance(change["current"], str)
                and (change["prior"] or change["current"]),
                "typed catalog edit is not canonical: " + name)
        before, after = change["prior"].encode(), change["current"].encode()
        offset = change["offset"] + delta
        require(cursor <= offset <= len(current) and offset + len(after) <= len(current)
                and current[offset:offset + len(after)] == after,
                "typed catalog complete inverse differs: " + name)
        pieces.extend((current[cursor:offset], before))
        cursor = offset + len(after)
        delta += len(after) - len(before)
    pieces.append(current[cursor:])
    prior = b"".join(pieces)
    require(complete_pin(prior) == row["prior"],
            "typed catalog prior endpoint differs: " + name)
    pieces = []
    cursor = 0
    for change in row["edits"]:
        before, after = change["prior"].encode(), change["current"].encode()
        offset = change["offset"]
        require(cursor <= offset <= len(prior) and offset + len(before) <= len(prior)
                and prior[offset:offset + len(before)] == before,
                "typed catalog complete forward differs: " + name)
        pieces.extend((prior[cursor:offset], after))
        cursor = offset + len(before)
    pieces.append(prior[cursor:])
    require(b"".join(pieces) == current, "typed catalog forward endpoint differs: " + name)
    return prior


def _catalog_semantics(prior, current, relation):
    original, actual = _parse(prior), _parse(current)
    wanted = copy.deepcopy(original)
    require(type(wanted.get("tools")) is list and len(wanted["tools"]) == 11,
            "typed catalog original tool domain differs")
    names = [tool["name"] for tool in wanted["tools"]]
    require(len(set(names)) == 11 and names[0] == "hia_describe"
            and names[5] == "hia_candidate",
            "typed catalog original tool order differs")
    semantic = relation["catalog_semantic_changes"]
    require(len(semantic) == 3 and [row["path"] for row in semantic] == [
        ["tools", 0, "description"],
        ["tools", 5, "description"],
        ["tools", 5, "inputSchema", "properties", "change", "oneOf", 0,
         "properties", "format", "enum"]],
        "typed catalog declared semantic domain differs")
    for row in semantic:
        target = wanted
        for part in row["path"][:-1]:
            target = target[part]
        key = row["path"][-1]
        require(target[key] == row["prior"], "typed catalog original semantic value differs")
        target[key] = row["current"]
    require(semantic[2]["prior"] == ["hia-asm.v1", "core-json"]
            and semantic[2]["current"] == ["hia-asm.v1", "core-json", "typed-workspace-json.v3"],
            "typed catalog format extension differs")
    for index in (0, 1):
        require(type(semantic[index]["prior"]) is str
                and type(semantic[index]["current"]) is str
                and semantic[index]["current"].startswith(semantic[index]["prior"] + " "),
                "typed catalog description extension differs")
    require(actual == wanted, "typed catalog has an undeclared semantic change")
    return semantic


def _contract_bindings(previous, current, semantic):
    digests = {}
    for label, bodies in (("prior", previous), ("current", current)):
        tools = copy.deepcopy(_parse(bodies[CATALOG])["tools"])
        for tool in tools:
            require("title" not in tool, "typed catalog unexpectedly carries a title")
            tool["title"] = tool["name"].replace("_", " ").upper()
        tools.sort(key=lambda tool: tool["name"])
        canonical = json.dumps(tools, sort_keys=True, ensure_ascii=False,
                               separators=(",", ":")).encode()
        digest = hashlib.sha256(canonical).hexdigest()
        deployed = _parse(bodies[CONTRACT])
        require(deployed["schema"] == "hepta-native-tool-contract-v1"
                and deployed["tool_count"] == 11
                and deployed["tools"] == tools and deployed["catalog_sha256"] == digest,
                "typed catalog complete deployment contract differs")
        digests[label] = digest
    server = previous[SERVER]
    for row in semantic[:2]:
        old = ('description = "' + row["prior"] + '"').encode()
        new = ('description = "' + row["current"] + '"').encode()
        require(server.count(old) == 1, "typed catalog server description anchor differs")
        server = server.replace(old, new, 1)
    require(server == current[SERVER],
            "typed catalog server changed beyond the two descriptions")
    return digests


def _prepared(root, captured):
    raw = _capture(root, RELATION, RELATION_PIN, captured)
    relation = _parse(raw)
    require(relation["schema"] == "hepta.runtime.typed-workspace-v3-catalog-source-relation.v1"
            and relation["historical_admission_only"] is True
            and all(relation[name] is False for name in FALSE_FLAGS)
            and set(relation["files"]) == set(SOURCE_FILES)
            and relation["prior_source_commit"] == "767f97a6d224611545b3e0f41c379ad326c5916a"
            and relation["prior_complete_tuple_also_at_public_commit"]
                == "73d66a1dfc2d38d0a865e1f40544bdaa9ab9f5c1",
            "typed catalog source relation scope differs")
    previous, current = {}, {}
    for name in SOURCE_FILES:
        row = relation["files"][name]
        current[name] = _capture(root, name, row["current"], captured)
        previous[name] = _inverse(current[name], row, name)
    semantic = _catalog_semantics(previous[CATALOG], current[CATALOG], relation)
    contract_digests = _contract_bindings(previous, current, semantic)
    builder = _capture(root, BUILDER, relation["builder"]["current"], captured)
    old_builder = _inverse(builder, relation["builder"], BUILDER)
    before = b"('validation', 'config_validation_span_native_jobs_current_catalog_v2', 'history.v1')"
    after = b"('validation', 'config_validation_span_native_jobs_current_catalog_v3', 'history.v1')"
    require(old_builder.count(before) == 1 and builder == old_builder.replace(before, after, 1),
            "typed catalog selected builder changed beyond the exact validator member")
    validator = _capture(root, PRIOR_VALIDATOR, relation["prior_validator"], captured)
    composition = _capture(root, PRIOR_COMPOSITION, relation["prior_composition"], captured)
    prior_proof = _parse(composition)
    require(prior_proof["schema"] == "hepta.runtime.native-current-catalog-digest.v2"
            and identity(validator) == prior_proof["source"]
            and identity(previous[CATALOG]) == {
                key: prior_proof["catalog"][key] for key in ("bytes", "sha256")},
            "typed catalog complete v2 baseline differs")
    before_wire = b"o" + identity(previous[CATALOG])["sha256"].encode() + b'{\n  "ho'
    after_wire = b"o" + identity(current[CATALOG])["sha256"].encode() + b'{\n  "ho'
    require(len(before_wire) == len(after_wire) == 72
            and len(prior_proof["catalog_constant_changes"]) == 9,
            "typed catalog native envelope extent differs")
    text = validator.decode()
    changes = []
    for index, old in enumerate(prior_proof["catalog_constant_changes"]):
        before_value = int.from_bytes(before_wire[index * 8:(index + 1) * 8], "little")
        after_value = int.from_bytes(after_wire[index * 8:(index + 1) * 8], "little")
        require(old["address"] == 24864 + index * 8 and old["function"] == "f57"
                and old["after"] == before_value,
                "typed catalog old native constant differs")
        old_line = old["new_line"]
        require(old_line.count(str(before_value)) == 1, "typed catalog constant spelling differs")
        new_line = old_line.replace(str(before_value), str(after_value), 1)
        require(text.count(old_line) == 1 and new_line != old_line,
                "typed catalog native constant anchor differs")
        text = text.replace(old_line, new_line, 1)
        changes.append({"address": old["address"], "function": "f57",
                        "before": before_value, "after": after_value,
                        "old_line": old_line, "new_line": new_line})
    inverse = text
    for row in reversed(changes):
        require(inverse.count(row["new_line"]) == 1, "typed catalog native inverse anchor differs")
        inverse = inverse.replace(row["new_line"], row["old_line"], 1)
    generated = text.encode()
    require(inverse.encode() == validator
            and complete_pin(generated) == relation["current_validator"],
            "typed catalog whole native program relation differs")
    proof = {
        "schema": "hepta.runtime.native-current-catalog-explicit-schema.v3",
        "source": identity(generated),
        "baseline": {"path": PRIOR_VALIDATOR, **identity(validator)},
        "baseline_composition": {"path": PRIOR_COMPOSITION, **identity(composition)},
        "prior_catalog": {"path": CATALOG, **identity(previous[CATALOG])},
        "catalog": {"path": CATALOG, **identity(current[CATALOG])},
        "complete_four_source_relation": {"path": RELATION, **identity(raw)},
        "complete_four_source_tuple": {name: relation["files"][name]["current"] for name in SOURCE_FILES},
        "catalog_semantic_changes": semantic,
        "titled_sorted_tool_contract_sha256": contract_digests,
        "catalog_constant_changes": changes,
        "changed_functions": ["f57"],
        "whole_prior_program_inverse_exact": True,
        "whole_four_source_inverses_exact": True,
        "tool_schemas_unchanged": False,
        "exact_declared_tool_schema_changes_only": True,
        "selected_builder": {"path": BUILDER, **identity(builder)},
        "native_executed": False,
        "new_workspace_semantics_qualified": False,
        **dict.fromkeys(FALSE_FLAGS, False)}
    return generated, proof, previous, relation


def derive_current_validator(root):
    root = Path(root).resolve(strict=True)
    captured = {}
    try:
        generated, proof, _, _ = _prepared(root, captured)
        return generated, proof
    finally:
        _recheck(root, captured)


def prior_sources(root):
    """Return four complete predecessor bodies as explicitly labelled data."""
    root = Path(root).resolve(strict=True)
    captured = {}
    try:
        _, _, previous, relation = _prepared(root, captured)
        observation = {
            "schema": "hepta.runtime.typed-workspace-v3-catalog-predecessor-observation.v1",
            "source_relation": dict(RELATION_PIN),
            "current": {name: relation["files"][name]["current"] for name in SOURCE_FILES},
            "prior": {name: relation["files"][name]["prior"] for name in SOURCE_FILES},
            "physical": {name: list(captured[name][1]) for name in captured},
            "historical_admission_only": True, "native_or_rust_executed": False,
            **dict.fromkeys(FALSE_FLAGS, False)}
        return previous, observation
    finally:
        _recheck(root, captured)


def verify_current_validator(root):
    root = Path(root).resolve(strict=True)
    captured = {}
    try:
        raw, proof, _, relation = _prepared(root, captured)
        actual = _capture(root, VALIDATOR, relation["current_validator"], captured)
        composition = _capture(root, COMPOSITION, complete_pin(encoded(proof)), captured)
        require(actual == raw and composition == encoded(proof),
                "typed catalog selected native files differ")
        return {"source": VALIDATOR, "identity": identity(raw),
                "composition": COMPOSITION, "composition_identity": identity(composition),
                "complete_four_source_relation": dict(RELATION_PIN),
                "whole_prior_program_inverse_exact": True,
                "whole_four_source_inverses_exact": True,
                "tool_schemas_unchanged": False,
                "exact_declared_tool_schema_changes_only": True,
                "native_executed": False, "new_workspace_semantics_qualified": False,
                **dict.fromkeys(FALSE_FLAGS, False)}
    finally:
        _recheck(root, captured)
