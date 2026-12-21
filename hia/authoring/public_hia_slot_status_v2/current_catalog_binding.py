#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Explicit current catalog binding for the unchanged retained transaction suite."""
from __future__ import annotations
import ast
import hashlib
import textwrap
from types import FunctionType

CATALOG_SHA = "6b6800f9033d8f1e54438b241be86f747f9cb2597258a14fbc478f0eec5b5e18"
LEGACY_CATALOG_SHA = "96718468897a64b9518bb886ce846f23319c9f446d4f87f97e67d57607abe771"
PROTOCOL_SHA = "252ce72e0008f50c9630afd8a0008e9af9de734a59afa4654cdceba773a2ca46"
SUPPORT_SHA = "ac84e6e0e2b22047f955d46cd240398fcdbcbadcb7fab143a8c57697c56ea544"
FIXTURE_SHA = "b04cfa096342b5f8ce69dc0b4b897e0b85118e914e27c9181a2201138ff0ac51"
ORIGINAL_FIXTURE_SHA = "81675396bd5b1ebfbec43db7b909fac9baddbcb4aec2d1b2627e9229e80ae7a8"

def require(value, message):
    if not value:
        raise ValueError(message)

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def catalog_identity(value):
    require(type(value) is str and value == CATALOG_SHA,
            "the explicitly reviewed complete current catalog is required")
    return value

class CatalogBoundRunner:
    """Always pass the selected catalog into the original guarded schema Runner."""
    def __init__(self, original, catalog_sha, runner_type):
        self.catalog_sha256 = catalog_identity(catalog_sha)
        require(type(original) is runner_type, "actual original schema Runner required")
        self.original, self.rows = original, original.rows
        self._bound_catalog = self.catalog_sha256
        self.explicit_catalog_calls = 0

    def call(self, label, raw, expected, *, catalog=None, **kwargs):
        require(self.catalog_sha256 == self._bound_catalog == CATALOG_SHA,
                "bound current schema catalog changed")
        require(catalog is None or type(catalog) is str and catalog == self._bound_catalog,
                "schema call attempted a different catalog")
        before = len(self.rows)
        result = self.original.call(label, raw, expected, catalog=self._bound_catalog, **kwargs)
        require(self.rows is self.original.rows and len(self.rows) == before + 1
                and self.rows[-1]["catalog_sha256"] == self._bound_catalog,
                "actual original schema observation lost its explicit catalog")
        self.explicit_catalog_calls += 1
        return result

def derived_current_protocol(protocol_owner, raw, catalog_sha):
    """Change exactly the input workspace catalog expression, preserving its inverse."""
    catalog_sha = catalog_identity(catalog_sha)
    require(type(raw) is bytes and pin(raw)["sha256"] == PROTOCOL_SHA,
            "complete retained protocol source differs")
    require(protocol_owner.CATALOG_SHA == LEGACY_CATALOG_SHA
            and isinstance(protocol_owner.Protocol.invoke, FunctionType)
            and protocol_owner.Protocol.invoke.__globals__ is vars(protocol_owner),
            "original protocol globals or invoke binding changed")
    tree = ast.parse(raw)
    classes = [node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "Protocol"]
    require(len(classes) == 1, "exact original protocol class required")
    nodes = [node for node in classes[0].body if isinstance(node, ast.FunctionDef) and node.name == "invoke"]
    require(len(nodes) == 1, "exact original protocol invoke required")
    node = nodes[0]
    original = textwrap.dedent("\n".join(raw.decode().splitlines()[node.lineno-1:node.end_lineno]) + "\n")
    before = "    initial[8:72] = CATALOG_SHA.encode()\n"
    after = "    initial[8:72] = self.catalog_sha256.encode()\n"
    require(original.count(before) == 1 and original.count("CATALOG_SHA") == 1,
            "exactly one original input catalog binding required")
    derived = original.replace(before, after, 1)
    require(derived.replace(after, before, 1) == original,
            "complete original protocol invoke inverse differs")
    namespace = dict(vars(protocol_owner))
    exec(compile(derived, str(protocol_owner.__file__) + ":current-catalog-invoke", "exec"), namespace)
    invoke = namespace["invoke"]
    require(protocol_owner.CATALOG_SHA == LEGACY_CATALOG_SHA,
            "original protocol global catalog changed")

    class CurrentProtocol(protocol_owner.Protocol):
        def __init__(self, run, sdk, output, *, catalog_sha):
            self.catalog_sha256 = catalog_identity(catalog_sha)
            self._bound_catalog = self.catalog_sha256
            self.explicit_catalog_invocations = 0
            super().__init__(run, sdk, output)

        def invoke(self, service, tool, arguments, journal, entry):
            require(self.catalog_sha256 == self._bound_catalog == catalog_sha
                    and service.catalog_sha256 == self._bound_catalog,
                    "actual service catalog differs before protocol dispatch")
            self.explicit_catalog_invocations += 1
            return invoke(self, service, tool, arguments, journal, entry)

    proof = {"retained_protocol": pin(raw), "original_invoke": pin(original.encode()),
        "current_invoke": pin(derived.encode()), "whole_original_invoke_inverse_exact": True,
        "only_original_body_change": "input workspace catalog comes from the explicit selected current catalog",
        "actual_service_catalog_checked_before_dispatch": True,
        "legacy_protocol_catalog_constant_unchanged": True, "catalog_sha256": catalog_sha}
    return CurrentProtocol, proof

def check_schema_runner_source(raw, support):
    require(type(raw) is bytes and pin(raw)["sha256"] == SUPPORT_SHA
            and support.CATALOG_SHA == LEGACY_CATALOG_SHA,
            "complete retained output Runner and its unchanged legacy default required")
    tree = ast.parse(raw)
    node = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "Runner")
    source = "\n".join(raw.decode().splitlines()[node.lineno-1:node.end_lineno]) + "\n"
    require(source.count("catalog=CATALOG_SHA") == 1,
            "exact retained schema default binding required")
    return {"retained_support": pin(raw), "original_runner": pin(source.encode()),
        "original_runner_unchanged": True, "explicit_catalog_argument_on_every_call": True,
        "different_catalog_refused_before_original_runner": True}

def fixture_case_domain(raw, original_raw):
    require(type(raw) is bytes and pin(raw) == {"bytes": 38040, "sha256": FIXTURE_SHA},
            "complete reviewed current fixture differs")
    require(type(original_raw) is bytes and pin(original_raw) == {
            "bytes": 32430, "sha256": ORIGINAL_FIXTURE_SHA},
            "complete fixed original fixture differs")
    def original_class(data):
        nodes = [n for n in ast.parse(data).body
                 if isinstance(n, ast.ClassDef) and n.name == "SlotStatusCases"]
        require(len(nodes) == 1, "exact complete transaction fixture class required")
        return nodes[0]
    node, old = original_class(raw), original_class(original_raw)
    require(ast.dump(node, include_attributes=False) == ast.dump(old, include_attributes=False),
            "complete original transaction class, helpers or case bodies changed")
    methods = {n.name: pin(ast.dump(n, include_attributes=False).encode())
               for n in node.body if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")}
    require(len(methods) == 17
            and "test_request_requires_all_three_fields_and_no_extra_authority" in methods,
            "the complete original seventeen-case fixture domain is required")
    return {"current_fixture": pin(raw), "original_fixture": pin(original_raw),
        "all_seventeen_case_methods": methods,
        "complete_original_transaction_class_AST_unchanged": True,
        "selected_transaction_cases": 16, "additional_protocol_cases": 2}
