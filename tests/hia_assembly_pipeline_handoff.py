#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read-only qualification handoff between two separately selected MCP workers.

This is evidence handling for the existing finite object-consumer fixture. It
does not install a producer, combine selections or authorize execution. The
second worker receives only the canonical Core bytes through its existing
core-json interface. Native execution still belongs to the unchanged, explicit
reviewed-object consumer.
"""
from __future__ import annotations

import base64
import copy
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat

SCHEMA = "hepta.runtime.assembly-pipeline-handoff.v1"
PIPELINE_PROFILE = "hepta.hia.agent.complete-pipeline-source-object.v1"
PARSER = "HEPTA_HIA_ASSEMBLY_CORE_MANIFEST"
RENDERER = "HEPTA_HIA_ASSEMBLY_RENDERER_MANIFEST"
IDENTITY = "HEPTA_HIA_AGENT_IDENTITY_MANIFEST"
NATIVE_SOURCES = {
    PARSER: "examples/hia_bootstrap/assembly_core_frontend.hepta",
    RENDERER: "examples/hia_bootstrap/assembly_renderer.hepta",
}
MAX_MEMBER_BYTES = 1 << 20
MAX_TOTAL_BYTES = 8 << 20
MAX_PAGES = 128
MAX_CALLS = 2048
SCOPE = {
    "handoff": "same-source-canonical-Core-between-distinct-ordinary-MCP-workers",
    "second_profile": PIPELINE_PROFILE,
    "first_candidate_workload_executed": False,
    "handoff_grants_execution": False,
    "same_worker_composition": False,
    "whole_worker_native": False,
    "all_input_refinement_proved": False,
    "production_activated": False,
    "models_called": 0,
}
REVIEWED_SOURCE = """hia-asm.v2 hepta.hia.program.v8 mcp_native_object_use
exports(probe_zero,probe_five,probe_eight)
fn sum_to(limit:u32) -> (u32) effects() entry(entry)
block entry(limit:u32)
  zero:u32 = const 0
  jump loop(limit,zero,zero)
block loop(n:u32,index:u32,total:u32)
  more:bool = compare.lt(index,n)
  branch more body(n,index,total) done(total)
block body(n_body:u32,index_body:u32,total_body:u32)
  one:u32 = const 1
  next_total:u32 = int.add.wrap(total_body,index_body)
  next_index:u32 = int.add.wrap(index_body,one)
  jump loop(n_body,next_index,next_total)
block done(result:u32)
  ret(result)
end
fn probe_zero() -> (u32) effects() entry(entry)
block entry()
  limit:u32 = const 0
  sum:u32 = call sum_to(limit)
  offset:u32 = const 37
  answer:u32 = int.add.wrap(sum,offset)
  ret(answer)
end
fn probe_five() -> (u32) effects() entry(entry)
block entry()
  limit:u32 = const 5
  sum:u32 = call sum_to(limit)
  offset:u32 = const 37
  answer:u32 = int.add.wrap(sum,offset)
  ret(answer)
end
fn probe_eight() -> (u32) effects() entry(entry)
block entry()
  limit:u32 = const 8
  sum:u32 = call sum_to(limit)
  offset:u32 = const 37
  answer:u32 = int.add.wrap(sum,offset)
  ret(answer)
end
"""


def require(condition, message):
    if not condition:
        raise RuntimeError("E_HIA_ASSEMBLY_HANDOFF: " + message)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def same(left, right):
    # Python equality otherwise permits 0/False, 1/True and integer/float swaps.
    return encoded(left) == encoded(right)


def digest(raw):
    return sha256(raw).hexdigest()


def decoded(raw):
    def pairs(rows):
        result = {}
        for key, value in rows:
            require(key not in result, "duplicate JSON key")
            result[key] = value
        return result

    def constant(_):
        raise RuntimeError("E_HIA_ASSEMBLY_HANDOFF: nonfinite JSON number")

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def is_digest(value, length=64):
    return type(value) is str and re.fullmatch("[0-9a-f]{" + str(length) + "}", value) is not None


def artifact(value):
    require(type(value) is dict and set(value) == {"id", "uri", "sha256"}
            and type(value["id"]) is str and 0 < len(value["id"]) <= 128
            and type(value["uri"]) is str
            and re.fullmatch(r"hia://artifacts/[0-9a-f]{32}", value["uri"]) is not None
            and is_digest(value["sha256"]), "original artifact reference required")
    return value


def origin_binding(report, *, cold_raw, native_sources):
    """Construct data identity from a current qualifier, never from the handoff."""
    return {"sources": copy.deepcopy(report["sources"]),
            "runtime_binary_sha256": report["runtime_binary_sha256"],
            "cold_report_sha256": digest(cold_raw),
            "cold_source_binding": copy.deepcopy(report["cold_source_binding"]),
            "catalog_sha256": report["installation"]["catalog_sha256"],
            "native_sources": {name: digest(native_sources[name]) for name in NATIVE_SOURCES.values()}}


def observe_completed_qualifiers(first, second, *, runtime_source, hepta_source, reviewed_cases):
    """Gate actual qualifier reports; authored unit records remain data controls."""
    require(first.get("schema") == "hepta.runtime.hia-native-helper-integration.v1"
            and second.get("schema") == "hepta.runtime.complete-pipeline-source-mcp.v1"
            and first.get("status") == second.get("status") == "PASS"
            and first.get("cleanup_errors") == second.get("cleanup_errors") == [],
            "both original qualifier reports must finish successfully")
    for report, keys in ((first, (
            "ordinary_mcp_native_v1_v2_core_positions_and_refusals",
            "ordinary_mcp_native_assembly_renderer_discovery_roundtrip",
            "separate_reviewed_v2_Core_v8_source_map_and_original_worker_handoff",
            "read_only_reviewed_handoff_preserved")), (second, (
            "original_assembly_Core_positions_request_worker_and_source_pair",
            "two_distinct_original_MCP_profiles_and_unchanged_Core_handoff",
            "actual_MCP_object_HIA_linked_and_three_native_results",
            "complete_original_worker_reports_and_confirmed_terminals",
            "same_key_and_restart_keep_original_jobs_results_and_terminals",
            "original_assembly_handoff_preserved_after_second_worker_restart"))):
        require(all(report.get("checks", {}).get(key) is True for key in keys),
                "original handoff, custody or execution checks are incomplete")
    handoff = first.get("reviewed_assembly_handoff")
    require(type(handoff) is dict and same(handoff, second.get("assembly_handoff"))
            and same(handoff.get("scope"), SCOPE) and is_digest(handoff.get("sha256")),
            "second qualifier substituted the first original handoff")
    origins = handoff["origins"]
    require(origins["sources"]["runtime"]["commit"] == runtime_source
            and origins["sources"]["hepta"]["commit"] == hepta_source,
            "handoff reports belong to a different selected source pair")
    for report in (first, second):
        require(same(report.get("sources"), origins["sources"])
                and report.get("runtime_binary_sha256") == origins["runtime_binary_sha256"]
                and same(report.get("cold_source_binding"), origins["cold_source_binding"])
                and report.get("installation", {}).get("catalog_sha256") == origins["catalog_sha256"],
                "qualifier source, binary, cold or catalog identity differs")
    require(first.get("cold_report_sha256") == origins["cold_report_sha256"]
            and second.get("selection", {}).get("complete_pipeline_source_cold_report_sha256")
                == origins["cold_report_sha256"], "qualifiers used different original cold reports")
    scene = second.get("scene", {})
    transferred = scene.get("assembly_handoff", {})
    require(same({key: value for key, value in transferred.items() if key not in {
                "second_input", "second_candidate", "second_profile", "canonical_Core_transferred_unchanged"}}, handoff)
            and transferred.get("second_profile") == PIPELINE_PROFILE
            and transferred.get("canonical_Core_transferred_unchanged") is True
            and artifact(transferred["second_input"])["sha256"]
                == artifact(transferred["second_candidate"])["sha256"] == handoff["core_sha256"],
            "second request did not consume the exact first canonical Core")
    workers = second.get("original_workers", {})
    require(set(workers) == {"hia_candidate", "hia_verify", "hia_emit"}
            and len({row["owner"]["id"] for row in workers.values()}) == 3
            and all(row["owner"]["id"] != handoff["first_job_id"]
                    and row["worker"]["profile_sha256"] != handoff["first_profile_sha256"]
                    for row in workers.values()), "two separate original profile/owner chains required")
    consumed = second.get("external_object_consumer", {})
    require(same(scene.get("external_object_consumer"), consumed)
            and consumed.get("schema") == "hepta.runtime.complete-pipeline-object-consumer.v1"
            and consumed.get("status") == "PASS" and consumed.get("generated_object_executed") is True
            and same(consumed.get("cases_passed"), len(reviewed_cases))
            and len(consumed.get("cases", [])) == len(reviewed_cases)
            and same(consumed.get("candidate"), transferred["second_candidate"])
            and consumed.get("MCP_emit_remains_object_only") is True
            and all(consumed.get(key) is False for key in (
                "source_receipt_rewritten", "external_host_linker_used", "external_host_assembler_used",
                "machine_refinement_proved", "arbitrary_program_execution_authorized", "production_deployed")),
            "original reviewed consumer lacks complete execution or changed its scope")
    for actual, (entry, _count, expected) in zip(consumed["cases"], reviewed_cases, strict=True):
        execution = actual.get("execution", {})
        require(actual.get("entry") == entry and actual.get("execution_attempted") is True
                and execution.get("status") == "PASS" and execution.get("executable_process_observed") is True
                and same(execution.get("expected_exit"), expected)
                and same(execution.get("returncode"), expected),
                "every original reviewed target result is required")
    return {"status": "PASS", "schema": SCHEMA + ".qualification-observation",
            "handoff_sha256": handoff["sha256"], "core_sha256": handoff["core_sha256"],
            "source_sha256": handoff["source_sha256"], "first_job_id": handoff["first_job_id"],
            "second_job_ids": {tool: row["owner"]["id"] for tool, row in workers.items()},
            "target_cases": len(reviewed_cases), "scope": copy.deepcopy(SCOPE),
            "target_execution_authority": "separate_explicit_reviewed_fixture_consumer"}


def collect_first(session, *, call_start, reviewed_cases, expected_core):
    """Use only public tool calls in a fresh context, without evaluating the Core."""
    source = session.artifact(REVIEWED_SOURCE)
    workload = {"schema": "hepta.hia.agent.workload.v1", "cases": [
        {"function": name, "arguments": [], "expected": {"status": "returned", "values": [expected]}}
        for name, _loop_count, expected in reviewed_cases], "warmup_iterations": 0, "repetitions": 1}
    session.freeze(workload, objective={"schema": "hepta.hia.agent.objective.v1",
        "metric": "artifact_bytes", "required_claims": ["core_admission"],
        "allow_unchanged": True, "min_improvement_ratio": 0.0})
    arguments = session.arguments(change={"kind": "import", "format": "hia-asm.v2", "source": source})
    response = session.client.call("hia_candidate", arguments)
    call = {"tool": "hia_candidate", "arguments": arguments, "response": response}
    result = response["result"]
    members = {"source.hia": session.read(source), "core.json": session.read(result["candidate"]),
               "diagnostics.json": session.read(result["diagnostics"]),
               "discovery.json": session.read(session.discovery["manifest"])}
    require(members["core.json"] == expected_core, "first MCP returned a different reviewed Core")
    diagnostic = decoded(members["diagnostics.json"])
    members["map-index.json"] = session.read(diagnostic["source_map"])
    index = decoded(members["map-index.json"])
    require(type(index.get("pages")) is list and 0 < len(index["pages"]) <= MAX_PAGES,
            "first MCP omitted its bounded complete source-map pages")
    for i, reference in enumerate(index["pages"]):
        members[f"map-page-{i:04}.json"] = session.read(reference)
    members["request-chain.json"] = encoded(copy.deepcopy(session.client.records[call_start:])) + b"\n"
    return {"source": source, "core": result["candidate"], "diagnostics": result["diagnostics"],
            "map_index": diagnostic["source_map"], "map_pages": index["pages"],
            "manifest": session.discovery["manifest"]}, members, call


def _read_chains(calls, reference, expected):
    """Reconstruct the retained public hia_read responses, including all cursors."""
    active = None
    cursor = None
    seen = set()
    completed = 0
    for row in calls:
        if row.get("tool") != "hia_read" or row.get("arguments", {}).get("artifact") != reference:
            continue
        args, response = row["arguments"], row["response"]
        require(response.get("status") == "completed", "artifact read was not completed")
        limit = args.get("max_bytes")
        require(type(limit) is int and 512 <= limit <= 65536, "artifact read limit changed")
        if "cursor" not in args:
            require(active is None, "artifact read abandoned a nonterminal page")
            active, cursor, seen = bytearray(), None, set()
        require(active is not None and args.get("cursor") == cursor, "artifact cursor chain changed")
        page = response.get("result", {})
        require(same(page.get("artifact"), reference) and type(page.get("content")) is str
                and "next_cursor" in page, "artifact read response lost its original identity")
        if page.get("encoding") == "utf8":
            chunk = page["content"].encode("utf-8")
        else:
            require(page.get("encoding") == "base64", "unsupported artifact read encoding")
            chunk = base64.b64decode(page["content"], validate=True)
        require(len(chunk) <= limit and len(active) + len(chunk) <= MAX_MEMBER_BYTES,
                "artifact read exceeded its original bound")
        active.extend(chunk)
        cursor = page["next_cursor"]
        if cursor is None:
            require(bytes(active) == expected, "artifact reads differ from the retained original bytes")
            completed += 1
            active = None
        else:
            require(type(cursor) is str and cursor and cursor not in seen and chunk,
                    "artifact read repeated a cursor or made no byte progress")
            seen.add(cursor)
    require(completed > 0 and active is None, "complete original artifact read chain required")


def _terminal(value, owner, stdout, stderr):
    require(type(value) is dict and value.get("job_id") == owner["id"]
            and value.get("state") == "succeeded"
            and type(value.get("exit_code")) is int and value["exit_code"] == 0
            and is_digest(value.get("launch_nonce"), 32)
            and all(value.get(key) is True for key in (
                "terminal_publication_confirmed", "output_complete", "output_durable"))
            and value.get("timed_out") is False and value.get("cancelled") is False,
            "original worker lacks a complete successful terminal")
    for name, raw in (("stdout", stdout), ("stderr", stderr)):
        require(same(value.get("log_bytes", {}).get(name), {"seen": len(raw), "stored": len(raw)})
                and value.get("log_synced", {}).get(name) is True
                and value.get("log_truncated", {}).get(name) is False
                and value.get("log_errors", {}).get(name) is None,
                "original worker output is incomplete or truncated")


def validate(header, members, *, expected_origins, expected_core, assemble_with_map):
    """Functional consistency checks; callers retain the actual process evidence."""
    require(type(header) is dict and set(header) == {
        "schema", "scope", "origins", "first", "artifacts", "members"}
        and header["schema"] == SCHEMA and same(header["scope"], SCOPE),
        "handoff schema or permission scope changed")
    require(same(header["origins"], expected_origins), "source, binary, cold or catalog origin changed")
    origins = header["origins"]
    require(set(origins) == {"sources", "runtime_binary_sha256", "cold_report_sha256",
            "cold_source_binding", "catalog_sha256", "native_sources"}
            and set(origins["sources"]) == {"runtime", "hepta"}
            and all(set(row) == {"commit", "tree"} and all(is_digest(row[k], 40) for k in row)
                    for row in origins["sources"].values())
            and all(is_digest(origins[key]) for key in (
                "runtime_binary_sha256", "cold_report_sha256", "catalog_sha256"))
            and set(origins["native_sources"]) == set(NATIVE_SOURCES.values())
            and all(is_digest(v) for v in origins["native_sources"].values()),
            "complete current source identities required")
    refs = header["artifacts"]
    require(type(refs) is dict and set(refs) == {
        "source", "core", "diagnostics", "map_index", "map_pages", "manifest"}
        and type(refs["map_pages"]) is list and 0 < len(refs["map_pages"]) <= MAX_PAGES,
        "complete bounded artifact inventory required")
    refs_by_path = {"source.hia": refs["source"], "core.json": refs["core"],
                   "diagnostics.json": refs["diagnostics"], "map-index.json": refs["map_index"],
                   "discovery.json": refs["manifest"],
                   **{f"map-page-{i:04}.json": ref for i, ref in enumerate(refs["map_pages"])}}
    expected_names = set(refs_by_path) | {"request-chain.json", "worker.stdout", "worker.stderr",
                                        "bundle.json", "parser-manifest.json", "renderer-manifest.json"}
    require(set(members) == set(header["members"]) == expected_names,
            "missing, extra or duplicate handoff member")
    require(sum(len(raw) for raw in members.values()) <= MAX_TOTAL_BYTES, "handoff total byte limit exceeded")
    for name, raw in members.items():
        require(type(raw) is bytes and len(raw) <= MAX_MEMBER_BYTES
                and same(header["members"][name], {"bytes": len(raw), "sha256": digest(raw)}),
                "handoff member bytes or metadata differ: " + name)
    references = list(refs_by_path.values())
    require(len({artifact(ref)["uri"] for ref in references}) == len(references)
            and len({ref["id"] for ref in references}) == len(references),
            "artifact identities or source-map pages were duplicated")
    for name, reference in refs_by_path.items():
        require(digest(members[name]) == reference["sha256"], "artifact digest differs: " + name)
    require(members["source.hia"] == REVIEWED_SOURCE.encode("utf-8")
            and members["core.json"] == expected_core
            and decoded(expected_core).get("schema") == "hepta.hia.program.v8",
            "only the original reviewed v2/Core-v8 fixture may be handed off")
    checked, mapping = assemble_with_map(REVIEWED_SOURCE, source_name=refs["source"]["uri"])
    require(checked.canonical_bytes == expected_core, "independent assembly reference changed canonical Core")
    diagnostic, index = decoded(members["diagnostics.json"]), decoded(members["map-index.json"])
    require(same(diagnostic.get("source_map"), refs["map_index"])
            and index.get("schema") == "hepta.hia.assembly-source-map-index.v1"
            and index.get("complete") is True and same(index.get("pages"), refs["map_pages"]),
            "diagnostic lost its complete original source map")
    nodes = []
    for i in range(len(refs["map_pages"])):
        page = decoded(members[f"map-page-{i:04}.json"])
        require(page.get("source_sha256") == refs["source"]["sha256"]
                and page.get("core_sha256") == refs["core"]["sha256"]
                and type(page.get("nodes")) is list, "source-map page origin changed")
        nodes.extend(page["nodes"])
    actual = {key: value for key, value in index.items() if key not in {"pages", "node_count", "complete"}}
    actual.update(schema=mapping["schema"], nodes=nodes)
    require(type(index.get("node_count")) is int and index["node_count"] == len(nodes)
            and same(actual, mapping), "complete original positions or expanded origins changed")
    first = header["first"]
    require(type(first) is dict and set(first) == {"profile", "installation", "components", "call", "owner",
            "terminal", "restart_terminal", "capture", "replay", "inventory_before", "inventory_after"},
            "complete first original owner chain required")
    pins, profile, call = first["installation"], first["profile"], first["call"]
    require(type(pins) is dict and set(pins) == {
        "worker_sha256", "backend_sha256", "catalog_sha256", "native_helpers_sha256"}
        and all(is_digest(v) for v in pins.values()) and pins["catalog_sha256"] == origins["catalog_sha256"]
        and type(profile) is dict and all(profile.get(k) == v for k, v in pins.items())
        and set(profile) == {"host", "python_executable", "working_directory", "state_root", "artifact_roots",
            "worker_sha256", "backend_sha256", "catalog_sha256", "native_helpers_sha256",
            "native_helpers_manifest", "timeout_seconds", "memory_max_bytes"}
        and profile["host"] == "loopback"
        and same({k: profile[k] for k in ("timeout_seconds", "memory_max_bytes")},
                 {"timeout_seconds": 120, "memory_max_bytes": 1073741824}),
        "native-helper profile, original worker bounds or installation changed")
    bundle = decoded(members["bundle.json"])
    require(digest(members["bundle.json"]) == pins["native_helpers_sha256"]
            and bundle.get("schema") == "hepta.hia.native-helpers.v1"
            and bundle.get("target") == "linux-x86_64-lp64"
            and bundle.get("abi") == "hia-byte-six-argument-v1"
            and type(bundle.get("helpers")) is list and len(bundle["helpers"]) == 3
            and {row.get("selector") for row in bundle["helpers"]} == {IDENTITY, PARSER, RENDERER},
            "original three-helper bundle required")
    discovery = decoded(members["discovery.json"])
    require(same(discovery.get("installation"), pins), "native discovery installation changed")
    frontend = discovery.get("selected_capabilities", {}).get("frontend", {})
    require(frontend.get("assembly_parser_owner") == "hia-native"
            and frontend.get("assembly_source_positions_owner") == "hia-native"
            and frontend.get("assembly_position_presentation_owner") == "hosted-python"
            and frontend.get("assembly_renderer_owner") == "hia-native"
            and frontend.get("native_assembly_core_selected") is True
            and frontend.get("native_assembly_renderer_selected") is True
            and frontend.get("native_stdio_frontend_selected") is False,
            "both separately selected native presentation owners required")
    require(set(first["components"]) == {PARSER, RENDERER}, "both selected component bindings required")
    for selector, name, kind, binding_key in (
            (PARSER, "parser-manifest.json", "assembly-core", "native_assembly_binding"),
            (RENDERER, "renderer-manifest.json", "assembly-renderer", "native_assembly_renderer_binding")):
        component, manifest = first["components"][selector], decoded(members[name])
        require(component.get("selector") == selector and component.get("manifest_sha256") == digest(members[name])
                and manifest.get("schema") == "hepta.hia." + kind + "-native.v1"
                and component.get("source_sha256") == manifest.get("source_sha256")
                    == origins["native_sources"][NATIVE_SOURCES[selector]]
                and component.get("compiler_sha256") == manifest.get("compiler_sha256")
                    == origins["cold_source_binding"]["compiler_sha256"]
                and is_digest(manifest.get("image_sha256"))
                and component.get("image_sha256") == manifest["image_sha256"]
                and same(frontend.get(binding_key), {k: component[k] for k in (
                    "source_sha256", "image_sha256", "manifest_sha256")})
                and sum(same(row, {k: component[k] for k in (
                    "selector", "manifest_path", "manifest_sha256")}) for row in bundle["helpers"]) == 1,
                "native source, compiler, bundle or discovery binding changed")
    require(type(call) is dict and set(call) == {"tool", "arguments", "response"}
            and call["tool"] == "hia_candidate", "original first candidate call required")
    args, response = call["arguments"], call["response"]
    require(set(args) == {"request_key", "catalog_sha256", "context", "change"}
            and type(args["request_key"]) is str and args["request_key"]
            and type(args["context"]) is dict and set(args["context"]) == {"id", "sha256"}
            and type(args["context"]["id"]) is str and args["context"]["id"]
            and is_digest(args["context"]["sha256"])
            and args["catalog_sha256"] == pins["catalog_sha256"]
            and same(args["change"], {"kind": "import", "format": "hia-asm.v2", "source": refs["source"]})
            and response.get("status") == "completed", "first request or admission changed")
    result = response.get("result", {})
    require(same(result.get("candidate"), refs["core"]) and same(result.get("diagnostics"), refs["diagnostics"])
            and result.get("core_admitted") is True and result.get("adopted") is False
            and result.get("behavior_equivalence_proved") is False and result.get("base_program") is None,
            "first response granted a different claim or returned different Core")
    worker = decoded(members["worker.stdout"])
    profile_sha = digest(encoded(profile))
    request = {"schema": "hia-agent-worker-request-v1", "tool": call["tool"], "arguments": args,
               "profile_sha256": profile_sha, "catalog_sha256": pins["catalog_sha256"]}
    require(members["worker.stderr"] == b"" and worker.get("schema") == "hia-agent-worker-report-v1"
            and worker.get("complete") is True and worker.get("tool") == call["tool"]
            and worker.get("profile_sha256") == profile_sha and worker.get("request_sha256") == digest(encoded(request))
            and same(worker.get("response"), response) and all(worker.get(k) == v for k, v in pins.items()),
            "complete original worker request/profile/report binding changed")
    owner = first["owner"]
    require(type(owner.get("id")) is str and owner["id"]
            and owner.get("idempotency_key") == "hia-agent-" + digest(encoded({
                "tool": call["tool"], "key": args["request_key"]})), "original owner key changed")
    for key in ("terminal", "restart_terminal"):
        _terminal(first[key], owner, members["worker.stdout"], members["worker.stderr"])
    require(first["terminal"]["launch_nonce"] == first["restart_terminal"]["launch_nonce"]
            and same(first["replay"], {"same_process": response, "after_restart": response})
            and type(first["inventory_before"]) is list
            and all(type(value) is str and value for value in first["inventory_before"])
            and len(set(first["inventory_before"])) == len(first["inventory_before"])
            and owner["id"] in first["inventory_before"]
            and same(first["inventory_before"], first["inventory_after"]),
            "replay replaced an original owner or changed its result")
    capture = first["capture"]
    require(capture.get("job_id") == owner["id"] and capture.get("host") == "loopback"
            and capture.get("status") == "COMPLETE", "original output capture changed owner")
    for stream in ("stdout", "stderr"):
        raw, row = members["worker." + stream], capture.get("streams", {}).get(stream, {})
        require(type(row.get("retained_bytes")) is int and row["retained_bytes"] == len(raw)
                and row.get("sha256") == digest(raw)
                and same(row.get("observation"), {"eof": True, "next_offset": len(raw), "size": len(raw)}),
                "original stdout/stderr capture is incomplete")
    calls = decoded(members["request-chain.json"])
    require(type(calls) is list and 0 < len(calls) <= MAX_CALLS
            and all(type(row) is dict and set(row) == {"tool", "arguments", "response", "elapsed_ns"}
                and type(row["elapsed_ns"]) is str and re.fullmatch(r"[0-9]{1,32}", row["elapsed_ns"]) is not None
                and row.get("tool") in {
                "hia_describe", "hia_artifact", "hia_read", "hia_context", "hia_candidate"}
                and row.get("response", {}).get("status") == "completed" for row in calls)
            and sum(same({key: row[key] for key in ("tool", "arguments", "response")}, call)
                    for row in calls) == 1,
            "first request chain gained execution/activation or lost its unique candidate")
    uploads = [row for row in calls if row.get("tool") == "hia_artifact"
               and same(row.get("response", {}).get("result", {}).get("artifact"), refs["source"])]
    require(len(uploads) == 1 and same(uploads[0]["arguments"].get("source"), {
        "kind": "utf8", "text": REVIEWED_SOURCE}), "source upload was rebound to another request")
    contexts = [row for row in calls if row.get("tool") == "hia_context"
                and same(row.get("response", {}).get("result", {}).get("context"), args["context"])]
    require(len(contexts) == 1 and contexts[0]["arguments"].get("baseline_program") is None,
            "first candidate lost its original fresh context")
    budget = contexts[0]["arguments"].get("budget", {})
    require(set(budget) == {"max_candidates", "max_model_tokens", "max_total_wall_ms", "max_native_wall_ms",
                           "max_memory_bytes", "cost_policy"}
            and same({k: v for k, v in budget.items() if k != "cost_policy"},
                     {"max_candidates": 128, "max_model_tokens": 0, "max_total_wall_ms": 600000,
                      "max_native_wall_ms": 10000, "max_memory_bytes": "536870912"}),
            "first fresh context changed the original qualifier budgets")
    for name, reference in refs_by_path.items():
        _read_chains(calls, reference, members[name])
    return {"core_sha256": digest(expected_core), "source_sha256": refs["source"]["sha256"],
            "positions": len(nodes), "map_pages": len(refs["map_pages"]),
            "first_job_id": owner["id"], "first_request_sha256": worker["request_sha256"],
            "first_profile_sha256": profile_sha, "scope": copy.deepcopy(SCOPE)}


def _identity(value):
    return tuple(getattr(value, key) for key in ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid",
        "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns"))


def read_original(path, *, maximum=MAX_MEMBER_BYTES):
    require(path.is_absolute() and path.resolve(strict=True) == path, "canonical nonsymlink original required")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
                and before.st_nlink == 1 and stat.S_IMODE(before.st_mode) == 0o400
                and 0 <= before.st_size <= maximum, "bounded read-only single-link original required")
        raw = bytearray()
        while len(raw) <= before.st_size:
            part = os.read(fd, before.st_size + 1 - len(raw))
            if not part:
                break
            raw.extend(part)
        after = os.fstat(fd)
        named = path.stat(follow_symlinks=False)
        require(len(raw) == before.st_size and _identity(before) == _identity(after) == _identity(named),
                "original changed during read")
        return bytes(raw), _identity(before)
    finally:
        os.close(fd)


class ReviewedHandoff:
    def __init__(self, manifest, expected_sha256, *, expected_origins, expected_core, assemble_with_map):
        self.manifest = Path(manifest)
        require(is_digest(expected_sha256), "explicit original handoff digest required")
        self.root = self.manifest.parent
        directory = self.root.stat(follow_symlinks=False)
        require(self.manifest.name == "manifest.json" and self.root.resolve(strict=True) == self.root
                and stat.S_ISDIR(directory.st_mode) and directory.st_uid == os.getuid()
                and stat.S_IMODE(directory.st_mode) == 0o500, "private read-only handoff directory required")
        self.snapshots = {}
        raw, identity = read_original(self.manifest)
        require(digest(raw) == expected_sha256, "original handoff manifest digest changed")
        self.snapshots[self.manifest] = (identity, digest(raw))
        self.header = decoded(raw)
        names = self.header.get("members")
        require(type(names) is dict and 1 <= len(names) <= MAX_PAGES + 11
                and all(type(name) is str and re.fullmatch(r"[a-z0-9.-]+", name)
                        and name not in {".", "..", "manifest.json"} for name in names),
                "bounded ordinary handoff names required")
        require(all(type(row) is dict and set(row) == {"bytes", "sha256"}
                    and type(row["bytes"]) is int and 0 <= row["bytes"] <= MAX_MEMBER_BYTES
                    and is_digest(row["sha256"]) for row in names.values())
                and sum(row["bytes"] for row in names.values()) <= MAX_TOTAL_BYTES,
                "bounded original member metadata required before reads")
        require({p.name for p in self.root.iterdir()} == set(names) | {"manifest.json"},
                "handoff contains an omitted or foreign member")
        self.members = {}
        for name in sorted(names):
            member, identity = read_original(self.root / name)
            self.members[name] = member
            self.snapshots[self.root / name] = (identity, digest(member))
        self.observation = validate(self.header, self.members, expected_origins=expected_origins,
            expected_core=expected_core, assemble_with_map=assemble_with_map)
        self.directory_identity = _identity(self.root.stat(follow_symlinks=False))
        require(self.directory_identity == _identity(directory), "handoff directory changed during admission")
        self.sha256 = expected_sha256

    @property
    def core(self):
        return self.members["core.json"]

    def check_preserved(self):
        require(_identity(self.root.stat(follow_symlinks=False)) == self.directory_identity,
                "handoff directory changed after admission")
        for path, (identity, pin) in self.snapshots.items():
            raw, current = read_original(path)
            require(current == identity and digest(raw) == pin, "handoff original changed after admission")

    def summary(self):
        return {"manifest": str(self.manifest), "sha256": self.sha256,
                "origins": copy.deepcopy(self.header["origins"]), **copy.deepcopy(self.observation)}


def seal(root, header, members, *, expected_origins, expected_core, assemble_with_map):
    """Keep exact captured bytes; no generated substitute for a worker artifact."""
    root = Path(root)
    require(root.is_absolute() and root.parent.resolve(strict=True) == root.parent and not root.exists(),
            "fresh private handoff directory required")
    header = copy.deepcopy(header)
    header["members"] = {name: {"bytes": len(raw), "sha256": digest(raw)} for name, raw in members.items()}
    validate(header, members, expected_origins=expected_origins, expected_core=expected_core,
             assemble_with_map=assemble_with_map)
    manifest_raw = encoded(header) + b"\n"
    require(len(manifest_raw) <= MAX_MEMBER_BYTES, "handoff manifest byte limit exceeded")
    root.mkdir(mode=0o700)
    for name, raw in {**members, "manifest.json": manifest_raw}.items():
        fd = os.open(root / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    root.chmod(0o500)
    return ReviewedHandoff(root / "manifest.json", digest(manifest_raw), expected_origins=expected_origins,
        expected_core=expected_core, assemble_with_map=assemble_with_map)
