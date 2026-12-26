#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Exact native receipts for the separate v4 journal; no legacy-key authority.

The transport must own the original private stdio child and bind its executable,
configuration, controller directory and role. No alias discovery or fallback is
performed here. A missing original response never becomes a second start.
"""
import base64
import importlib.util
from pathlib import Path

path = Path(__file__).resolve().with_name("mac_runtime_namespace_v4.py")
spec = importlib.util.spec_from_file_location("namespace_v4_native_journal", path)
N = importlib.util.module_from_spec(spec)
spec.loader.exec_module(N)


def envelope(original, raw):
    N.require(type(raw) is bytes and len(raw) <= N.MAX_COMPACT_RECEIPT, "bounded native binding receipt required")
    value = N.U.P.decode(raw)
    N.require(type(value) is dict and type(value.get("job")) is dict, "native original job receipt required")
    result = {"job_id": value["job"].get("id"), "host": original["endpoint"]["host"],
              "generation": original["endpoint"]["generation"],
              "request_sha256": original["request_sha256"],
              "response_base64": base64.b64encode(raw).decode(), "response_sha256": N.U.sha(raw)}
    N.RouteJournal._response(original, result)
    return result


class NativeReceiptAdapter:
    def __init__(self, transport):
        self.transport = transport

    def _observe(self, original):
        endpoint = N._endpoint(original["endpoint"])
        arguments = N.U.P.decode(base64.b64decode(original["request_base64"], validate=True))
        N.require(original["operation"] == "process_start", "only native process_start is normalized")
        raw = self.transport.call_tool(endpoint, "process_observe_original_v4", arguments)
        N.require(type(raw) is bytes and len(raw) <= N.MAX_NATIVE_OBSERVATION, "bounded native observation required")
        value = N.U.P.decode(raw)
        N.require(type(value) is dict and value.get("schema") == "hepta.operator.original-observation.v4"
                  and value.get("role") in ("production", "recovery")
                  and value.get("observation_only") is True
                  and value.get("absence_authorizes_replay") is False,
                  "native observation-only contract required")
        N.require(value.get("host") == endpoint["host"] and value.get("ssh_target") == endpoint["ssh_target"]
                  and value.get("request_key") == original["key"]
                  and value.get("request_digest") == N.native_request_digest(arguments)
                  and value.get("controller_state") == endpoint["controller_state"]
                  and value.get("remote_namespace") == endpoint["remote_namespace"],
                  "native request or physical namespace differs from original route")
        observed = value.get("observation")
        if observed is None:
            return value, None
        N.require(type(observed) is dict and observed.get("observation_only") is True
                  and observed.get("retried_launch") is False and observed.get("launch") is None,
                  "native observer must not retry a launch")
        return value, envelope(original, N.encode(observed))

    def reconcile_original(self, original):
        _, result = self._observe(original)
        return result

    def dispatch_original(self, original):
        observation, existing = self._observe(original)
        if existing is not None:
            return existing
        N.require(observation["role"] == "production", "recovery child cannot start a job")
        arguments = N.U.P.decode(base64.b64decode(original["request_base64"], validate=True))
        # The journal has fsynced its intent and obtained a separate legacy-key
        # decision before this entry. A preflight absence alone is not permission.
        raw = self.transport.call_tool(original["endpoint"], "process_start", arguments)
        accepted = envelope(original, raw)
        _, witnessed = self._observe(original)
        if witnessed is None:
            raise N.UnknownOriginal("original native record is unavailable after dispatch")
        N.require(witnessed["job_id"] == accepted["job_id"], "native receipt and original observer disagree")
        return accepted

    def observe_original(self, method, original, arguments=None):
        N.require(method in N.RECOVERY_METHODS, "closed native management method set")
        _, witnessed = self._observe(original)
        if witnessed is None:
            raise N.UnknownOriginal("original native record remains unavailable")
        N.require(witnessed["job_id"] == original["response"]["job_id"], "original job binding changed")
        if arguments is None:
            arguments = {"host": original["endpoint"]["host"], "job_id": witnessed["job_id"]}
        N.require(type(arguments) is dict and arguments.get("host") == original["endpoint"]["host"]
                  and arguments.get("job_id") == witnessed["job_id"], "original management route required")
        raw = self.transport.call_tool(original["endpoint"], method, arguments)
        N.require(type(raw) is bytes and len(raw) <= N.MAX_MANAGEMENT_RESPONSE, "bounded native management response required")
        value = N.U.P.decode(raw)
        N.require(type(value) is dict and value.get("job_id") == witnessed["job_id"],
                  "management response belongs to another original job")
        # Existing status/read/wait formats omit host. Its authority is the
        # original bound native request, never an invented response field.
        if "host" in value:
            N.require(value["host"] == original["endpoint"]["host"], "management response host differs")
        return value
