#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Separate stdio v4 routing entry; default new-key admission remains closed.

This is an opt-in candidate, not an installation script. Old v3 configurations
and controllers are untouched. There is deliberately no allow-new-keys flag:
only a separately implemented and qualified legacy authority can grant that
capability. This entry can observe or replay retained journal responses.
"""
import argparse
import importlib.util
import os
from pathlib import Path
import signal
import sys
import time

path = Path(__file__).resolve().with_name("mac_runtime_namespace_v4_stdio.py")
spec = importlib.util.spec_from_file_location("namespace_v4_gateway_transport", path)
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)
N, A = S.N, S.A


class OwnerInterrupted(BaseException):
    """A session deadline or shutdown is never converted into an RPC reply."""


class NativeOwnerPool:
    def __init__(self, endpoints, deployments, active_generation, role, deadline):
        N.require(type(deployments) is dict and set(deployments) == {x["generation"] for x in endpoints},
                  "every exact generation requires one private native deployment")
        self.endpoints = {x["generation"]:x for x in endpoints}
        self.deployments, self.active_generation = deployments, active_generation
        self.role, self.deadline = role, deadline
        self.children, self.history, self.used, self.counter = {}, [], set(), 0
        for value in deployments.values():
            N.require(type(value) is dict and set(value) == {"binary", "configuration", "evidence_root"},
                      "closed private native deployment required")
            N.directory_identity(value["evidence_root"])

    def child(self, endpoint):
        generation = endpoint["generation"]
        N.require(self.endpoints.get(generation) == endpoint, "immutable original native endpoint required")
        if generation in self.children and not self.children[generation].closed:
            return self.children[generation]
        role = ("production" if self.role == "production" and generation == self.active_generation
                and generation not in self.used else "recovery")
        self.used.add(generation)
        self.counter += 1
        deployment = self.deployments[generation]
        evidence = Path(deployment["evidence_root"]) / ("owner-%08d" % self.counter)
        child = S.NativeChild(endpoint, binary=deployment["binary"], configuration=deployment["configuration"],
                              evidence=evidence, role=role, deadline=self.deadline)
        self.children[generation] = child
        self.history.append(child)
        return child

    def call_tool(self, endpoint, method, arguments):
        return self.child(endpoint).call_tool(endpoint, method, arguments)

    def close(self):
        errors = []
        deadline = time.monotonic() + 30
        for child in self.history:
            try:
                if child.process is not None and child.process.stdin is not None and not child.process.stdin.closed:
                    child.process.stdin.close()
            except Exception as error:
                errors.append({"error":type(error).__name__ + ": " + str(error)})
        for child in self.history:
            try:
                child.close(deadline=deadline)
                if not child.receipt.get("clean_natural_eof", False):
                    errors.append(child.receipt)
            except BaseException as error:
                errors.append({"error":type(error).__name__ + ": " + str(error)})
        return errors


class Gateway:
    def __init__(self, journal, pool, role, active_generation):
        N.require(role in ("production", "recovery"), "explicit gateway role required")
        N.require(active_generation in pool.endpoints, "manifest-bound active generation required")
        self.journal, self.pool, self.role, self.generation = journal, pool, role, active_generation
        # A default empty journal cannot establish legacy ownership. There is no
        # environment-variable or command-line path that substitutes a boolean.
        self.gate = N.DispatchGate(journal, A.NativeReceiptAdapter(pool), role=role)

    def tools(self):
        endpoint = self.pool.endpoints[self.generation]
        value = self.pool.child(endpoint).rpc("tools/list", {})
        N.require(type(value) is dict and type(value.get("tools")) is list and not value.get("nextCursor"),
                  "complete native closed tool catalog required")
        allowed = {"process_observe_original_v4", "process_status", "process_read", "process_wait"}
        if self.role == "production":
            allowed.add("process_start")
        actual = {x.get("name") for x in value["tools"]}
        N.require(actual <= allowed and allowed - {"process_start"} <= actual,
                  "native child advertised capabilities outside its role")
        for tool in value["tools"]:
            if tool["name"] == "process_start":
                tool["description"] = ("V4 immutable original-key routing. Replays only retained original responses "
                    "or observes the original route. New-key legacy eligibility is not installed and is refused.")
            elif tool["name"] == "process_observe_original_v4":
                tool["description"] = "V4 original-key observation. Exact original arguments are required; missing journal or native metadata never authorizes replay."
        return value

    def call_tool(self, method, arguments):
        N.require(type(arguments) is dict, "structured original arguments required")
        if method == "process_start":
            N.require(self.role == "production", "recovery entry cannot allocate effects")
            key = arguments.get("idempotency_key")
            # An existing original always keeps its generation, including after
            # a rollback. A caller cannot select a replacement route.
            previous = self.journal.original(key)
            generation = previous["endpoint"]["generation"] if previous else self.generation
            response = self.gate.submit(method, key, arguments, generation)
            return N.U.P.decode(__import__("base64").b64decode(response["response_base64"], validate=True))
        if method == "process_observe_original_v4":
            key = arguments.get("idempotency_key")
            request = N._request("process_start", key, arguments)
            original = self.journal.original(key, request)
            N.require(original is not None, "missing original journal route")
            if original["state"] == "accepted":
                response = self.gate.backend.reconcile_original(original)
                if response is None:
                    raise N.UnknownOriginal("original native record remains unavailable")
                N.require(response["job_id"] == original["response"]["job_id"], "observed original job changed")
            else:
                response = self.gate.recover_original(key)
            return N.U.P.decode(__import__("base64").b64decode(response["response_base64"], validate=True))
        N.require(method in N.RECOVERY_METHODS, "gateway closed management allowlist")
        self.journal.reload()
        matches = [entry for entry in self.journal.entries.values() if entry["state"] == "accepted"
                   and entry["endpoint"]["host"] == arguments.get("host")
                   and entry["response"]["job_id"] == arguments.get("job_id")]
        N.require(len(matches) == 1, "missing or ambiguous original job route")
        entry = matches[0]
        return self.gate.manage(method, entry["key"], arguments["host"], arguments["job_id"], arguments)

    def dispatch(self, request):
        N.require(type(request) is dict and request.get("jsonrpc") == "2.0", "JSON-RPC object required")
        method, params = request.get("method"), request.get("params", {})
        N.require(type(params) is dict, "structured JSON-RPC parameters required")
        if method == "initialize":
            N.require(params.get("protocolVersion") == "2025-11-25", "gateway requires its explicit initialize protocol")
            return {"protocolVersion":"2025-11-25", "capabilities":{"tools":{}},
                    "serverInfo":{"name":"hepta-operator-namespace-v4", "version":"4"},
                    "instructions":"Original-route gateway. New-key legacy authority is unavailable; new effects are refused. Recovery has no PTY, filesystem, HIA, cancellation or retirement capabilities."}
        if method == "ping":
            return {}
        if method == "tools/list":
            return self.tools()
        N.require(method == "tools/call" and set(params) <= {"name", "arguments"},
                  "gateway exposes only initialization, ping and its closed tools")
        result = self.call_tool(params.get("name"), params.get("arguments", {}))
        return {"content":[{"type":"text", "text":N.encode(result).decode()}], "isError":False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--journal", required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--deployments", required=True)
    parser.add_argument("--deployments-sha256", required=True)
    parser.add_argument("--active-generation", required=True)
    parser.add_argument("--role", choices=("production", "recovery"), required=True)
    parser.add_argument("--session-seconds", type=int, default=3600)
    args = parser.parse_args()
    N.require(1 <= args.session_seconds <= 3600, "bounded private session required")
    deadline = time.monotonic() + args.session_seconds
    def terminated(*unused):
        raise OwnerInterrupted("private gateway owner terminated")
    previous_term, previous_alarm = signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGALRM)
    signal.signal(signal.SIGTERM, terminated)
    signal.signal(signal.SIGALRM, terminated)
    journal, pool = None, None
    cleanup_errors = []
    try:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise OwnerInterrupted("private gateway session deadline expired during admission")
        # This one timer includes admission and blocking stdin. No later phase
        # receives a fresh session allowance; cleanup has its own bounded clock.
        signal.setitimer(signal.ITIMER_REAL, remaining)
        raw, _ = N.U.P.snapshot(args.deployments, N.MAX_REQUEST, private=True)
        N.require(N.U.sha(raw) == args.deployments_sha256, "private deployment binding changed")
        deployments = N.U.P.decode(raw)
        journal = N.RouteJournal(args.journal, args.manifest_sha256)
        pool = NativeOwnerPool(journal.manifest["endpoints"], deployments, args.active_generation, args.role, deadline)
        gateway = Gateway(journal, pool, args.role, args.active_generation)
        while True:
            if time.monotonic() >= deadline:
                raise OwnerInterrupted("private gateway session deadline expired")
            raw = sys.stdin.buffer.readline(2 * N.MAX_REQUEST + 1)
            if time.monotonic() >= deadline:
                raise OwnerInterrupted("private gateway input arrived after its session deadline")
            if not raw:
                break
            N.require(len(raw) <= 2 * N.MAX_REQUEST and raw.endswith(b"\n"), "bounded complete gateway frame required")
            request = N.U.P.decode(raw)
            N.require(type(request) is dict, "JSON-RPC object required")
            if "id" not in request:
                N.require(request.get("method") == "notifications/initialized", "unsupported gateway notification")
                continue
            try:
                result = gateway.dispatch(request)
                if time.monotonic() >= deadline:
                    raise OwnerInterrupted("private gateway response exceeded its session deadline")
                reply = {"jsonrpc":"2.0", "id":request["id"], "result":result}
            except Exception as error:
                if time.monotonic() >= deadline:
                    raise OwnerInterrupted("private gateway error arrived after its session deadline") from error
                reply = {"jsonrpc":"2.0", "id":request["id"],
                         "error":{"code":-32000,"message":type(error).__name__ + ": " + str(error)}}
            raw_reply = N.encode(reply)
            N.require(len(raw_reply) <= N.MAX_MCP_RESPONSE_FRAME, "bounded gateway response frame exceeded")
            sys.stdout.buffer.write(raw_reply); sys.stdout.buffer.flush()
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        try:
            try:
                if pool is not None:
                    cleanup_errors = pool.close()
            finally:
                if journal is not None:
                    journal.close()
        finally:
            signal.signal(signal.SIGTERM, previous_term)
            signal.signal(signal.SIGALRM, previous_alarm)
    N.require(not cleanup_errors, "one or more original native children lack natural EOF cleanup")


if __name__ == "__main__":
    main()
