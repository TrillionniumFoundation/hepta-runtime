#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Bind the unchanged result oracle to the current service's reference-method layout."""
from __future__ import annotations
import ast
import hashlib
import sys
from types import FunctionType, SimpleNamespace

RESULT_SUPPORT_SHA = "ed379fcbc3311305c64417f37d5d151c7832a556dd37c504c7a145bef93ce0cd"
CURRENT_SERVICE_PIN = {"bytes": 235600,
    "sha256": "8d2b1e6b01a15e9ed18656969ba1076853e6310e6cc6392d8cdc21490e43877d"}

def require(value, message):
    if not value:
        raise ValueError(message)

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def current_result_owner(original, raw, service_type, service_raw):
    """Keep the original oracle code; change only its private proxy constructor."""
    require(type(raw) is bytes and pin(raw)["sha256"] == RESULT_SUPPORT_SHA,
            "complete retained result support source required")
    require(type(service_raw) is bytes and pin(service_raw) == CURRENT_SERVICE_PIN,
            "complete reviewed current service source required")
    require(type(service_type) is type and service_type.__name__ == "HIAAgentService"
            and getattr(sys.modules.get(service_type.__module__), "HIAAgentService", None) is service_type
            and service_type.__new__ is object.__new__,
            "actual current service class with the ordinary object allocator required")
    method = service_type._hia_slot_status
    reference = service_type._reference_slot_status_result
    foreign = original.foreign_oracle
    require(isinstance(foreign, FunctionType) and foreign.__closure__ is None
            and foreign.__globals__ is vars(original)
            and foreign.__globals__.get("SimpleNamespace") is SimpleNamespace,
            "unchanged original result oracle and constructor binding required")
    tree = ast.parse(service_raw)
    node = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "HIAAgentService")
    functions = {n.name: n for n in node.body if isinstance(n, ast.FunctionDef)}
    lines = service_raw.decode().splitlines()
    method_sources = {name: pin(("\n".join(lines[functions[name].lineno-1:
        functions[name].end_lineno]) + "\n").encode())
        for name in ("_hia_slot_status", "_reference_slot_status_result")}
    proof = {"retained_result_support": pin(raw), "current_service": pin(service_raw),
        "current_method_sources": method_sources, "oracle_calls": 0,
        "original_foreign_oracle_code_object_unchanged": True,
        "private_oracle_constructor_binding_only": True,
        "complete_current_service_reference_methods_used": True,
        "current_service_initializer_executed_by_oracle": False,
        "native_result_execution_substituted": False,
        "original_result_module_foreign_oracle_binding_unchanged": True}

    def proxy_factory(**fields):
        require(set(fields) == {"catalog_sha256", "_slot_status_snapshot", "_observe_slot"}
                and fields["_slot_status_snapshot"] is None and callable(fields["_observe_slot"]),
                "exact original three-field oracle constructor required")
        proxy = object.__new__(service_type)
        for name, value in fields.items():
            setattr(proxy, name, value)
        # The oracle executes the current reference method. The real transaction
        # still calls the independently admitted HIA ResultCaller.
        proxy._slot_result = None
        require(type(proxy) is service_type
                and proxy._reference_slot_status_result.__func__ is reference,
                "current reference method binding differs")
        return proxy

    namespace = dict(foreign.__globals__)
    namespace["SimpleNamespace"] = proxy_factory
    preserved = FunctionType(foreign.__code__, namespace, foreign.__name__, foreign.__defaults__)
    preserved.__kwdefaults__ = foreign.__kwdefaults__
    require(preserved.__code__ is foreign.__code__, "original oracle code changed")

    def current_foreign_oracle(selected_method, payload, ledger_schema):
        require(selected_method is method
                and service_type._reference_slot_status_result is reference
                and original.foreign_oracle is foreign
                and original.SimpleNamespace is SimpleNamespace,
                "actual current method or retained oracle binding changed")
        value = preserved(selected_method, payload, ledger_schema)
        require(service_type._reference_slot_status_result is reference
                and original.foreign_oracle is foreign,
                "actual oracle binding changed during comparison")
        proof["oracle_calls"] += 1
        return value

    selected = SimpleNamespace(**{**vars(original), "foreign_oracle": current_foreign_oracle})
    require(selected.transaction_suite is original.transaction_suite
            and selected.ResultCaller is original.ResultCaller
            and selected.ERRORS is original.ERRORS,
            "actual transaction, native caller or refusal domain changed")
    return selected, proof
