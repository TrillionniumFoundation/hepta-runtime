# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explicit, finite reviewed HIA programs; no general Worker authority.

A successful original MCP producer and its original HIA linker provide every
byte. This hosted boundary separately admits those originals. An administrator
must install each exact image before the resource factory can capture it.
"""
from __future__ import annotations
from dataclasses import dataclass
import hashlib
import json
import math
import os
import re
import struct
import threading
import time

SCHEMA = "hepta.hia.reviewed-program-delivery.v1"
PROFILE = "complete-pipeline-reviewed-program-connected-fsverity-v1"
CAPTURE_SCHEMA = "hepta.hia.reviewed-program-entry-capture.v1"
SELECTION_SCHEMA = "hepta.hia.reviewed-program-selection.v1"
CASES = (("probe_zero", 0, 37), ("probe_five", 5, 47), ("probe_eight", 8, 65))
REQUIRED_CHECKS = (
    "actual_matching_cold_pipeline_and_worker_installation",
    "actual_tools_list_and_registered_family",
    "actual_MCP_candidate_Core_proof_native_object_and_complete_originals",
    "actual_MCP_object_HIA_linked_and_three_native_results",
    "complete_original_worker_reports_and_confirmed_terminals",
    "same_key_and_restart_keep_original_jobs_results_and_terminals",
    "fixed_sources_and_original_inputs_preserved",
)
_TOKEN = object()


def require(value, message):
    if not value:
        raise ValueError("E_HIA_REVIEWED_PROGRAM: " + message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def digest(raw):
    require(type(raw) is bytes, "immutable complete bytes required")
    return hashlib.sha256(raw).hexdigest()


def pin(raw):
    return {"bytes": len(raw), "sha256": digest(raw)}


def decode(raw):
    require(type(raw) is bytes and len(raw) <= 16 << 20, "bounded original JSON required")
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate JSON key")
            result[key] = value
        return result
    def constant(_):
        raise ValueError("E_HIA_REVIEWED_PROGRAM: nonfinite JSON")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def identity(value):
    require(type(value) is dict and set(value) == {"commit", "tree"},
            "exact original source identity required")
    require(all(type(x) is str and re.fullmatch("[0-9a-f]{40}", x)
                and x != "0" * 40 for x in value.values()),
            "final source identity is not fixed")
    return dict(value)


def guard(deadline, cancelled=None):
    require(type(deadline) in (int, float) and math.isfinite(deadline),
            "original finite absolute deadline required")
    if cancelled is not None and cancelled():
        raise InterruptedError("reviewed program original owner cancelled")
    if time.monotonic() >= deadline:
        raise TimeoutError("reviewed program original deadline expired")


@dataclass(frozen=True)
class Program:
    name: str
    expected_exit: int
    image: bytes
    descriptor: bytes
    source_pair: tuple
    owner_pid: int
    owner_thread: int
    _token: object

    def check(self):
        require(self._token is _TOKEN and self.owner_pid == os.getpid()
                and self.owner_thread == threading.get_ident(),
                "program admission belongs to another scope")
        require((self.name, self.expected_exit) in
                tuple((name, expected) for name, _count, expected in CASES),
                "unreviewed program entry")
        value = decode(self.descriptor)
        require(value.get("schema") == SCHEMA and value.get("profile") == PROFILE
                and value.get("entry") == self.name
                and type(value.get("expected_exit")) is int
                and value["expected_exit"] == self.expected_exit
                and value.get("image") == pin(self.image)
                and value.get("source_pair") == dict(self.source_pair),
                "program descriptor or complete image changed")
        require(value.get("execution_authority") == "separate_root_installed_image_required"
                and value.get("whole_business_worker_qualified") is False
                and value.get("connected_fsverity_execution_qualified") is False
                and value.get("execution_consumer_recovery_qualified") is False,
                "delivery cannot grant execution or recovery qualification")


def required_names():
    names = {"report.json", "object-consumer/report.json",
             "object-consumer/reference.json", "object-consumer/delivered-core.o",
             "object-consumer/delivered-workspace.receipt.json",
             "object-consumer/linker/build.json", "object-consumer/linker/hia-elf-link",
             "producer-input/cold-report.json", "producer-input/B3.bin"}
    for entry, _count, _expected in CASES:
        names.update("object-consumer/" + entry + suffix for suffix in
                     (".elf", ".binding.json", ".link-input", ".link.json",
                      ".link.stderr", ".execute.json", ".execute.stdout",
                      ".execute.stderr"))
    return frozenset(names)


def admit(originals, *, source_pair, runtime_binary_sha256, reviewed, deadline):
    """Use the caller's complete original source/owner fence and cold admission.

    The caller first uses the existing current-source cold admission. Its B3 and
    cold report are captured here in full. The reviewed module is pinned Runtime
    source; an artifact payload cannot choose Python code or a verifier.
    """
    guard(deadline)
    require(type(originals) is dict and set(originals) == required_names()
            and all(type(raw) is bytes for raw in originals.values()),
            "complete fixed producer member set required")
    require(type(source_pair) is dict and set(source_pair) == {"runtime", "hepta"},
            "both actual source identities required")
    pair = {name: identity(source_pair[name]) for name in ("runtime", "hepta")}
    require(type(runtime_binary_sha256) is str
            and re.fullmatch("[0-9a-f]{64}", runtime_binary_sha256)
            and runtime_binary_sha256 != "0" * 64,
            "actual Runtime binary identity required")
    require(tuple(reviewed.CASES) == CASES and
            reviewed.PROFILE == "hepta.runtime.complete-pipeline-object-consumer.v1",
            "original reviewed consumer differs")
    outer = decode(originals["report.json"])
    consumer = decode(originals["object-consumer/report.json"])
    require(outer.get("schema") == "hepta.runtime.complete-pipeline-source-mcp.v1"
            and outer.get("status") == "PASS" and outer.get("cleanup_errors") == []
            and outer.get("sources") == pair and outer.get("sources_after") == pair
            and outer.get("runtime_binary_sha256") == runtime_binary_sha256,
            "actual complete producer did not close on this pair")
    require(all(outer.get("checks", {}).get(name) is True for name in REQUIRED_CHECKS),
            "original producer, object or replay check is missing")
    scope = outer.get("scope", {})
    require(scope.get("worker_json_and_journal") == "hosted_python"
            and scope.get("whole_worker_native") is False
            and scope.get("production_deployed") is False
            and scope.get("generated_object_executed") is True
            and scope.get("execution_authority") ==
                "separate_explicit_reviewed_fixture_consumer",
            "original hosted and finite execution scope changed")
    scene = outer.get("scene", {})
    require(scene.get("external_object_consumer") == consumer
            and outer.get("external_object_consumer") == consumer
            and scene.get("generated_object_executed") is True,
            "consumer is not the actual producer scene")
    require([row.get("tool") for row in scene.get("original_calls", [])] ==
            ["hia_candidate", "hia_verify", "hia_emit"],
            "actual public producer call set differs")
    require(consumer.get("schema") == reviewed.PROFILE
            and consumer.get("status") == "PASS"
            and type(consumer.get("cases_passed")) is int
            and consumer["cases_passed"] == len(CASES),
            "all original native consumer cases must have passed")
    flags = {"MCP_emit_remains_object_only": True,
             "source_receipt_rewritten": False, "external_host_linker_used": False,
             "external_host_assembler_used": False, "generated_object_executed": True,
             "machine_refinement_proved": False,
             "arbitrary_program_execution_authorized": False,
             "production_deployed": False}
    require(all(consumer.get(key) is value for key, value in flags.items()),
            "original consumer limitations changed")
    guard(deadline)
    reference = reviewed.reference_observations(reviewed.fixture())
    require(decode(originals["object-consumer/reference.json"]) == reference
            and consumer.get("reference") == reference
            and consumer.get("candidate", {}).get("sha256") == reference["core_sha256"]
            and consumer.get("installation") == outer.get("installation"),
            "actual candidate, Core observations or installation changed")
    original = originals["object-consumer/delivered-core.o"]
    inner_raw = originals["object-consumer/delivered-workspace.receipt.json"]
    inner = decode(inner_raw)
    require(inner == scene.get("inner_receipt")
            and inner.get("output_sha256") == digest(original)
            and inner.get("source_export", {}).get("object_only") is True
            and inner["source_export"].get("generated_object_executed") is False
            and consumer.get("object_sha256") == digest(original)
            and consumer.get("producer_receipt_sha256") == digest(inner_raw),
            "complete original object-only delivery changed")
    obj = reviewed.bind_object(original)
    build_raw = originals["object-consumer/linker/build.json"]
    linker = originals["object-consumer/linker/hia-elf-link"]
    built = decode(build_raw)
    from tools.qualify_hia_selfhost_cli import inspect_executable
    from tools.generate_hia_elf_linker import MAGIC
    require(built.get("schema") == "hepta.hia.elf-static-linker-build.v1"
            and built.get("status") == "NATIVE_ELF_LINKER_BUILT"
            and built.get("runtime_Python_or_external_linker_required") is False
            and built.get("compiler_sha256") == digest(originals["producer-input/B3.bin"])
            and built.get("cold_report_sha256") ==
                digest(originals["producer-input/cold-report.json"])
            and built.get("executable") == inspect_executable(linker)
            and consumer.get("linker_sha256") == digest(linker)
            and consumer.get("linker_build_sha256") == digest(build_raw),
            "actual same-source HIA linker or cold compiler changed")
    rows = consumer.get("cases")
    require(type(rows) is list and len(rows) == len(CASES)
            and [row.get("entry") for row in rows] == [x[0] for x in CASES],
            "original three-case inventory changed")
    originals_pins = {name: pin(raw) for name, raw in sorted(originals.items())}
    admitted = []
    for (name, count, expected), row in zip(CASES, rows):
        guard(deadline)
        stem = "object-consumer/" + name
        image = originals[stem + ".elf"]
        binding = reviewed.bind_linked(image, obj, name)
        require(decode(originals[stem + ".binding.json"]) == binding == row.get("binding")
                and row.get("execution_attempted") is True,
                "complete original final ELF binding changed")
        entry = name.encode("ascii")
        wire = struct.pack("<4Q", MAGIC, 1, len(entry), 0) + entry
        wire += struct.pack("<Q", len(original)) + original
        require(originals[stem + ".link-input"] == wire
                and originals[stem + ".link.stderr"] == b"",
                "actual HIA linker input or complete stderr changed")
        link = decode(originals[stem + ".link.json"])
        require(type(link.get("seals")) is int and link["seals"] == 15
                and link.get("linker_sha256") == digest(linker),
                "actual HIA linker sealed reference changed")
        reviewed.validate_link_capture(link.get("capture"), wire, image)
        executed = decode(originals[stem + ".execute.json"])
        require(executed == row.get("execution")
                and executed.get("schema") == reviewed.PROFILE + ".execution"
                and executed.get("status") == "PASS"
                and type(executed.get("expected_exit")) is int
                and executed["expected_exit"] == expected
                and type(executed.get("returncode")) is int
                and executed["returncode"] == expected
                and executed.get("final_sha256") == digest(image)
                and executed.get("wall_limit_seconds") == reviewed.EXECUTION_SECONDS
                and executed.get("stream_limit_bytes") == 0
                and executed.get("capture_scope") == "owned_process_group_and_direct_leader"
                and executed.get("arbitrary_code_sandbox") is False
                and executed.get("execution") == "held-parent-sealed-memfd-exec"
                and executed.get("descriptor_seals") == 15,
                "original native observation is incomplete or changed")
        for field in ("stream_bodies_retained", "executable_process_observed",
                      "leader_reaped", "owned_process_group_cleanup_returned",
                      "exact_sealed_bytes_before_and_after"):
            require(executed.get(field) is True, "original native closure missing: " + field)
        for stream in ("stdout", "stderr"):
            require(originals[stem + ".execute." + stream] == b""
                    and executed.get(stream) == {
                        "bytes": 0, "sha256": digest(b""), "observed_total_bytes": 0,
                        "prefix_complete": True, "evidence_scope": "completed_bounded_capture"},
                    "original native stream is incomplete")
        descriptor = canonical({
            "schema": SCHEMA, "profile": PROFILE, "entry": name,
            "loop_count": count, "expected_exit": expected, "image": pin(image),
            "source_pair": pair, "runtime_binary_sha256": runtime_binary_sha256,
            "candidate": consumer["candidate"], "object": pin(original),
            "linker": pin(linker), "binding": binding,
            "producer_originals": originals_pins,
            "producer_tool_replay_qualified": True,
            "producer_native_reference_observed": True,
            "execution_authority": "separate_root_installed_image_required",
            "connected_fsverity_execution_qualified": False,
            "execution_consumer_recovery_qualified": False,
            "whole_business_worker_qualified": False,
            "machine_refinement_proved": False,
        })
        program = Program(name, expected, image, descriptor, tuple(pair.items()),
                          os.getpid(), threading.get_ident(), _TOKEN)
        program.check()
        admitted.append(program)
    guard(deadline)
    return tuple(admitted)


def prepare_entry(program, *, installation, runtime_sources, images, entry_api,
                  deadline, cancelled=None):
    """Return resources, with no fork, no release and no implied legacy subject."""
    guard(deadline, cancelled)
    require(type(program) is Program, "admitted reviewed Program required")
    program.check()
    manifest = images.validate_capture(installation)
    require(manifest["runtime_sources"] == runtime_sources,
            "installed Runtime source closure differs")
    image = anchor = stdin = None
    primary = None
    try:
        with images.selected_image(installation, digest(program.image),
                                   len(program.image), deadline, cancelled or (lambda: False)) as selected:
            fd, raw, physical, _row, captured = selected
            require(raw == program.image and captured == manifest,
                    "administrator image differs from original HIA linker bytes")
            guard(deadline, cancelled)
            image = entry_api._hr_seal(raw)
            stdin = entry_api._hr_seal(b"", "hepta-reviewed-program-stdin", 0o400)
            anchor = os.dup(fd)
            os.set_inheritable(anchor, False)
            require(images.physical(os.fstat(anchor)) == physical,
                    "owned image anchor differs")
            receipt = {
                "schema": CAPTURE_SCHEMA, "profile": PROFILE, "entry": program.name,
                "expected_exit": program.expected_exit,
                "subject_sha256": digest(program.descriptor),
                "entry_sha256": digest(raw), "image_bytes": len(raw),
                "stdin_sha256": digest(b""), "stdin_bytes": 0,
                "installation_sha256": installation["sha256"],
                "original_deadline_monotonic": deadline,
                "legacy_worker_factory_used": False,
                "legacy_worker_envelope_qualified": False,
                "native_program_started": False,
            }
        guard(deadline, cancelled)
        resource = entry_api.HiaCapturedWorkerEntry(
            image, anchor, stdin, digest(program.descriptor),
            digest(program.image), digest(b""), deadline)
        image = anchor = stdin = None
        return resource, receipt
    except BaseException as error:
        primary = error
        raise
    finally:
        for fd in (image, anchor, stdin):
            if fd is not None:
                try:
                    os.close(fd)
                except BaseException as error:
                    if primary is None:
                        raise
                    primary.add_note("reviewed program descriptor close: " + repr(error))
