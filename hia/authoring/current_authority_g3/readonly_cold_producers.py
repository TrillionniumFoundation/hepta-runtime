# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Read already captured cold products without opening their original paths.

This is a data reader for an explicit, externally sealed capsule. The live
collector must admit the complete compiler lineage before copying and again
after the read-only gates. This module does not instantiate a compiler, replace
that live admission, map an image, or grant execution authority.

The original v2 metadata checks, complete B3 invocation checks and public
manifest projection are extracted from their captured source without changing
their function ASTs. Original absolute paths remain data and resolve only
through the sealed physical-origin index to actual independent capsule copies.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import json
from pathlib import Path
import re
import types


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def unique(items):
    result = {}
    for name, value in items:
        require(name not in result, "duplicate captured producer JSON key")
        result[name] = value
    return result


def absolute(value):
    require(type(value) is str and value and "\\" not in value and "\0" not in value,
            "canonical original absolute path required")
    path = Path(value)
    require(path.is_absolute() and path.as_posix() == value
            and all(part not in (".", "..") for part in path.parts),
            "original path is not a canonical absolute identity")
    return path


def functions(raw, names, namespace, filename, *, class_name=None):
    """Load complete captured function ASTs into an explicit data-only context."""
    tree = ast.parse(raw, filename=filename)
    body = tree.body
    if class_name is not None:
        classes = [node for node in body if isinstance(node, ast.ClassDef) and node.name == class_name]
        require(len(classes) == 1, "one complete captured producer class required")
        body = classes[0].body
    selected = [node for node in body if isinstance(node, ast.FunctionDef) and node.name in names]
    require(len(selected) == len(names) and {node.name for node in selected} == set(names),
            "complete captured producer function inventory differs")
    module = ast.Module(body=copy.deepcopy(selected), type_ignores=[])
    ast.fix_missing_locations(module)
    exec(compile(module, filename, "exec", dont_inherit=True), namespace)
    return {node.name: {"source": pin(ast.get_source_segment(raw.decode(), node).encode()),
                       "ast_sha256": pin(ast.dump(node, include_attributes=False).encode())["sha256"]}
            for node in selected}


class CapturedPaths:
    """Original names identify copies; no operation reads an original path."""
    def __init__(self, view):
        view.check()
        self.view = view
        raw = view.read("PHYSICAL_ORIGINS.json")
        require(pin(raw) == view.source["physical_origins"], "fixed origin index differs")
        index = json.loads(raw, object_pairs_hook=unique)
        require(index["files"] == view.origins and type(index["copies"]) is dict
                and set(index["copies"]) == set(view.artifacts), "complete origin-to-copy domain differs")
        self.by_origin = {}
        for name, origins in index["copies"].items():
            require(type(origins) is list and origins and origins == sorted(set(origins)),
                    "canonical complete copied origin list required")
            for origin in origins:
                absolute(origin)
                require(origin in view.origins, "copied file cites an uncaptured origin")
                self.by_origin.setdefault(origin, []).append(name)
        require(set(self.by_origin) == set(view.origins), "origin index contains an unused member")
        self.reads = {}

    def read(self, path):
        self.view.check()
        name = str(absolute(str(path)))
        require(name in self.by_origin, "original identity is outside the sealed capsule")
        values = [self.view.read(relative) for relative in self.by_origin[name]]
        raw = values[0]
        require(all(value == raw for value in values), "independent copies of one original disagree")
        require(name not in self.reads or self.reads[name] == raw,
                "original producer bytes changed during semantic readback")
        self.reads[name] = raw
        return raw

    def record(self, row):
        require(type(row) is dict and set(row) == {"path", "bytes", "sha256"}
                and type(row["bytes"]) is int and row["bytes"] > 0
                and type(row["sha256"]) is str and re.fullmatch("[0-9a-f]{64}", row["sha256"]),
                "complete original pinned record required")
        raw = self.read(absolute(row["path"]))
        require(pin(raw) == {key: row[key] for key in ("bytes", "sha256")},
                "original pinned producer record differs")
        return raw

    def directory(self, folder):
        self.view.check()
        folder = absolute(str(folder))
        names = sorted(name for name in self.by_origin if Path(name).is_relative_to(folder))
        require(names, "complete captured producer directory is empty")
        return {str(Path(name).relative_to(folder)): pin(self.read(name)) for name in names}

    def recheck(self):
        self.view.check()
        for name, raw in tuple(self.reads.items()):
            require(self.read(name) == raw, "captured original changed at the reader boundary")


class CapturedDirectory:
    def __init__(self, paths, folder, inventories):
        self.paths, self.folder = paths, absolute(str(folder))
        self.rows = paths.directory(self.folder)
        require(str(self.folder) in inventories and set(self.rows) == set(inventories[str(self.folder)]),
                "complete live-admitted producer directory inventory differs")
        self.expected = inventories[str(self.folder)]

    def recheck(self):
        require(self.paths.directory(self.folder) == self.rows == self.expected,
                "complete captured producer directory changed")


class ColdProducts:
    """Re-evaluate actual cold producer bytes under one sealed lineage.

    ``selection`` is part of SOURCE.metadata. In particular it is not read
    from the mutable CAPTURE container or accepted from a report's PASS tag.
    Source admission and executable decisions remain outside this class.
    """
    def __init__(self, view, selection):
        view.check()
        require(type(selection) is dict and selection in view.source["metadata"]["cold_product_selections"],
                "cold product selection is not bound by the external source seal")
        require(selection.get("schema") == "hia.readonly-captured-cold-products.v1"
                and selection.get("live_complete_lineage_admitted_by_collector") is True
                and selection.get("offline_execution_authority") is False,
                "explicit offline cold-product scope required")
        self.view, self.selection = view, selection
        self.paths = CapturedPaths(view)
        self.runtime, self.hepta = absolute(selection["runtime_root"]), absolute(selection["hepta_root"])
        self.runtime_tuple, self.expected_hepta = selection["runtime_source"], selection["hepta_source"]
        self.binding_raw = self.paths.record(selection["runtime_binding"])
        self.binding = json.loads(self.binding_raw, object_pairs_hook=unique)
        require(self.binding.get("schema") == "hepta.runtime.public-source-closure.v2"
                and type(self.binding.get("sources")) is dict and self.binding["sources"],
                "complete captured Runtime source binding required")
        self.profile_raw = self.paths.record(selection["compiler_profile"])
        self.profile = json.loads(self.profile_raw, object_pairs_hook=unique)
        self.descriptor = selection["compiler_custody"]
        require(type(self.descriptor) is dict and set(self.descriptor) == {"schema", "record", "pin"}
                and self.descriptor["schema"] == "hepta.runtime.current-service-compiler-bootstrap.v2",
                "complete original compiler descriptor required")
        self.custody_raw = self.paths.record({"path": self.descriptor["record"], **self.descriptor["pin"]})
        self.custody = json.loads(self.custody_raw, object_pairs_hook=unique)
        self.sources = self.custody["source_manifest"]
        require(self.profile.get("schema") == "hepta.runtime.public-hia-service-compiler.v2"
                and self.custody["schema"] == "hepta.runtime.current-service-compiler-custody.v2"
                and self.custody["source_identity"] == self.expected_hepta
                and self.profile["source_commit"] == self.expected_hepta["commit"]
                and self.profile["source_tree"] == self.expected_hepta["tree"]
                and self.custody["mode"] == self.profile["mode"] == "cold-b3-and-recursive-bool-g3.v1"
                and self.custody["whole_public_runtime_qualified"] is False
                and self.custody["production_activated"] is False,
                "sealed actual compiler lineage or qualification scope differs")
        self.read = self.paths.read
        self.read_record = self.paths.record
        self.helper = types.SimpleNamespace(require=require, identity=pin, unique=unique)
        self.retained = []
        public_raw = self.bound("scripts/public_current_member_compiler.py")
        paired_raw = self.bound("scripts/public_current_paired_audit.py")
        namespace = {"copy": copy, "json": json, "Path": Path, "re": re,
                     "read": self.read, "pin": pin, "unique": unique}
        names = {"BUFFER_PROFILES", "CAPACITIES", "ABI", "CURRENT_MODE", "CURRENT_QUALIFICATION"}
        found = {}
        for node in ast.parse(public_raw).body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                if node.targets[0].id in names:
                    expression = ast.Expression(copy.deepcopy(node.value))
                    found[node.targets[0].id] = eval(compile(expression, "<captured-public-constant>",
                        "eval", dont_inherit=True), {"__builtins__": {}})
        require(set(found) == names, "whole original public capacity and ABI declarations required")
        namespace.update(found)
        self.function_sources = {"public": functions(public_raw,
            ("require", "read_pinned_record", "admit_current_manifest", "project_manifest"), namespace,
            str(self.runtime / "scripts/public_current_member_compiler.py"))}
        self.api = types.SimpleNamespace(**namespace, encode=encode)
        self.core = types.SimpleNamespace(profile=self.profile, sources=self.sources, hepta=self.hepta,
            context=types.SimpleNamespace(selection=None),
            admission=types.SimpleNamespace(EvidenceTree=lambda folder, unused:
                CapturedDirectory(self.paths, folder, selection["complete_producer_directories"])))
        self.build = types.SimpleNamespace(expected_hepta=self.expected_hepta)
        paired_namespace = {"json": json, "Path": Path, "sha": lambda raw: pin(raw)["sha256"],
                            "current_api": self.api}
        self.function_sources["paired"] = functions(paired_raw, ("admit_cold_inner",), paired_namespace,
            str(self.runtime / "scripts/public_current_paired_audit.py"), class_name="CompilerPair")
        self._cold = paired_namespace["admit_cold_inner"]

    def bound(self, name):
        require(type(name) is str and not Path(name).is_absolute() and ".." not in Path(name).parts,
                "canonical captured Runtime source required")
        raw = self.paths.read(self.runtime / name)
        require(self.binding["sources"].get(name) == pin(raw), "complete captured Runtime source differs")
        return raw

    def admit_inner(self, manifest, image):
        self.view.check()
        require(type(manifest) is dict and manifest.get("producer_path") == "cold-b3",
                "this offline reader only admits the actual captured cold producers")
        result = self.api.admit_current_manifest(manifest, self.descriptor, self.expected_hepta, self.sources)
        result["complete_cold_producer"] = self._cold(self, manifest, image)
        self.recheck()
        return result

    def recheck(self):
        self.view.check()
        for item in self.retained:
            item.recheck()
        self.paths.recheck()

    def proof(self):
        self.recheck()
        return {"schema": "hia.readonly-complete-cold-producer-readback.v1",
                "compiler_custody": self.descriptor, "complete_original_function_sources": self.function_sources,
                "original_absolute_paths_opened": False, "native_or_rust_executions": 0,
                "live_compiler_admission_replaced": False, "offline_execution_authority": False}
