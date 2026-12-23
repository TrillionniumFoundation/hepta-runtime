#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Execute the retained protocol suite with separately admitted current-G3 images.

The caller must finish complete current-source compiler/consumer/packer custody
before constructing these sealed images. This module preserves the actual SDK,
session, schema, real SQL transaction and full MCP-byte oracle from the retained
415-call composition. It does not enable an ordinary or installed service.
"""
from __future__ import annotations
import collections
import ctypes
import fcntl
import hashlib
import json
import mmap
import os
from pathlib import Path
import sys
import time
import traceback
from types import FunctionType, ModuleType, SimpleNamespace

ROLES = ("sdk", "http_session", "input_schema", "agent_journal", "slot_ledger",
         "slot_result", "output_schema", "mcp_reply")
SOURCE_PINS = {
    "sdk": (315736, "0b5d0c5ab127b13f7a61ab7abb4ae0d9af90070df64520608fcc715a87c56ea6"),
    "http_session": (296429, "bc7cf1dc344ddf71d487d81f60ee357fc3e21d2af186c196f73e7221df5860cb"),
    "input_schema": (453979, "96b78b152216505fa8b95bcf8661eb78cdfe58fbfcc5d9da492828332f41a2b2"),
    "agent_journal": (407711, "e9742fa222d573061d97c679ea3093d7eb0e935666d97bd09e1578dc2b868825"),
    "slot_ledger": (110025, "fbd8e74c95458534c61bdd06ce90dfc1a0fb46950df366846b29c3670a8359b9"),
    "slot_result": (349307, "8dd62b3183a210c4c46738ffb4ca24945a730bfb657807da150b9a2e8899758b"),
    "output_schema": (535307, "f2bf9e8dbd7e9b7bd71b6792a193453b3a4c434ea82594e3923a314517ea82f3"),
    "mcp_reply": (170892, "296fb8b66990908845e8ca1d55937579ebf3077c14876b68c7abaf7305804781"),
}
SUPPORT_PINS = {
    "protocol": ("qualify_protocol_transactions.py", "60517a1dbaca2d22b370ac838dd93d02c32eefce6a44425142ec24bc34fb8e0c"),
    "support": ("qualify_output_schema.py", "ac84e6e0e2b22047f955d46cd240398fcdbcbadcb7fab143a8c57697c56ea544"),
    "sdk": ("qualify_sdk_native.py", "3f54449c21ffa38b279ac991f3edfb2849c8ddf69014bb70dd7375d79ee2f3b1"),
    "base": ("qualify_slot_transactions.py", "1d1b67e331835b40f679b549c2dff676a07dc1376a63b59390f73d67915ee8c0"),
    "result": ("qualify_slot_result.py", "ed379fcbc3311305c64417f37d5d151c7832a556dd37c504c7a145bef93ce0cd"),
}
FIXTURE_SHA = "81675396bd5b1ebfbec43db7b909fac9baddbcb4aec2d1b2627e9229e80ae7a8"
CATALOG_SHA = "96718468897a64b9518bb886ce846f23319c9f446d4f87f97e67d57607abe771"
EXPECTED_CALLS = {"sdk": 46, "http_session": 46, "input_schema": 42, "agent_journal": 159,
                  "slot_ledger": 21, "slot_result": 25, "output_schema": 34, "mcp_reply": 42}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def imported(name, path, raw):
    """Execute the already captured bytes without reopening their source path."""
    require(name not in sys.modules and type(raw) is bytes and 0 < len(raw) <= 8 << 20,
            "fresh private module and complete captured source bytes required")
    require(Path(path).is_absolute(), "absolute captured source name required")
    value = ModuleType(name)
    value.__file__, value.__package__ = str(path), ""
    sys.modules[name] = value
    try:
        exec(compile(raw, str(path), "exec"), value.__dict__)
    except BaseException:
        if sys.modules.get(name) is value:
            del sys.modules[name]
        raise
    return value


def captured_derived_runner(original, inputs, sdk_path, sdk_source):
    """Keep the retained derivation code and bind its one import to captured bytes."""
    require(isinstance(original, FunctionType) and original.__closure__ is None,
            "retained SDK derivation function without a closure required")
    sdk_path = Path(sdk_path)
    require(sdk_path.is_absolute() and type(sdk_source) is bytes
            and 0 < len(sdk_source) <= 8 << 20
            and pin(sdk_source)["sha256"] == SUPPORT_PINS["sdk"][1]
            and original.__globals__.get("SDK_CALLER_SHA") == SUPPORT_PINS["sdk"][1],
            "captured qualified SDK source and retained derivation must agree")

    def captured_import(name, path):
        require(name == "slot_business_sdk_caller" and Path(path) == sdk_path,
                "retained SDK derivation requested another import")
        return imported(name, sdk_path, sdk_source)

    namespace = dict(original.__globals__)
    namespace["imported"] = captured_import
    preserved = FunctionType(original.__code__, namespace, original.__name__, original.__defaults__)
    preserved.__kwdefaults__ = original.__kwdefaults__
    return preserved(inputs, sdk_path)


class Inputs:
    """Use the current compiler's descriptor-bound immutable file capture."""
    def __init__(self, capture_file):
        self.capture_file = capture_file
        self.captures = {}

    def read(self, path):
        path = Path(path)
        require(path.is_absolute(), "absolute immutable source path required")
        key = str(path)
        if key not in self.captures:
            self.captures[key] = self.capture_file(path, 8 << 20)
        else:
            self.captures[key].recheck()
        return self.captures[key].raw

    def recheck(self):
        for capture in self.captures.values():
            capture.recheck()


class SealedClassicImage:
    """Map only the full classic bytes returned by the current-G3 admission."""
    def __init__(self, role, raw, source, custody):
        require(role in ROLES and type(raw) is bytes and 384 < len(raw) <= 8 << 20,
                "complete bounded classic image required")
        require(type(source) is bytes and pin(source) == {
            "bytes": SOURCE_PINS[role][0], "sha256": SOURCE_PINS[role][1]},
            "complete selected HIA source differs: " + role)
        self.role, self.raw, self.size = role, raw, len(raw)
        self.source = pin(source)
        self.proof = custody
        self.address = None
        self.entry = None
        libc = ctypes.CDLL(None, use_errno=True)
        libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
        libc.mmap.restype = ctypes.c_void_p
        libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        libc.munmap.restype = ctypes.c_int
        self.libc = libc
        fd = os.memfd_create("hia-current-service-" + role, os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        try:
            at = 0
            while at < len(raw):
                wrote = os.write(fd, raw[at:])
                require(wrote > 0, "sealed image write did not progress")
                at += wrote
            fcntl.fcntl(fd, 1033, 15)
            require(fcntl.fcntl(fd, 1034) == 15, "complete image seals differ")
            address = libc.mmap(None, len(raw), mmap.PROT_READ | mmap.PROT_EXEC, mmap.MAP_PRIVATE, fd, 0)
            require(address not in (None, ctypes.c_void_p(-1).value), "sealed RX mapping failed")
            self.address = address
            self.entry = ctypes.CFUNCTYPE(ctypes.c_uint64, *([ctypes.c_void_p, ctypes.c_uint64] * 3))(address)
            self.recheck()
        except BaseException:
            self.close()
            raise
        finally:
            os.close(fd)

    def recheck(self):
        require(self.address is not None and ctypes.string_at(self.address, self.size) == self.raw,
                "complete selected RX bytes changed")

    def close(self):
        self.entry = None
        if self.address is not None:
            address, self.address = self.address, None
            require(self.libc.munmap(address, self.size) == 0, "sealed RX mapping was not released")


def execute(*, runtime, hepta, output, inputs, images, compiler_custody, recheck_producers):
    """Run after the caller has admitted all eight complete producer chains."""
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
            "isolated nonoptimized execution without bytecode writes required")
    require(not any(key.startswith("HEPTA_HIA_") for key in os.environ), "ambient native selectors refused")
    require(set(images) == set(ROLES) and all(type(images[role]) is SealedClassicImage for role in ROLES),
            "exact eight sealed current-source images required")
    require(output.is_absolute() and not output.exists(), "fresh absolute protocol output required")
    output.mkdir(mode=0o700, parents=True)
    helper = runtime / "authoring/public_hia_slot_status_v1"
    loaded = {}
    support_sources = {}
    captured_support = {}
    for key, (name, digest) in SUPPORT_PINS.items():
        path = helper / name
        raw = inputs.read(path)
        require(pin(raw)["sha256"] == digest, "retained protocol support differs: " + key)
        support_sources[name] = pin(raw)
        captured_support[key] = raw
        loaded[key] = imported("_current_g3_protocol_" + key, path, raw)
    strict_path = helper / "transaction_result_admission.py"
    strict_raw = inputs.read(strict_path)
    require(pin(strict_raw)["sha256"] == "8edb2c250fd1592fdb2fee4e0c69702222cfac653adaf1ae3d072807f045eb24",
            "strict actual result admission source differs")
    strict = imported("_current_g3_result_admission", strict_path, strict_raw)
    support_sources[strict_path.name] = pin(strict_raw)
    own = inputs.read(Path(__file__).resolve())
    protocol_owner, support, sdk, base, result_owner = [loaded[k] for k in ("protocol", "support", "sdk", "base", "result")]
    from tools.build_hia_json_preflight import current_sources
    from hepta import hia_agent_journal_native as journal_module
    from hepta.hia_agent_service import HIAAgentService
    require(Path(journal_module.__file__).resolve().is_relative_to(hepta)
            and Path(sys.modules[HIAAgentService.__module__].__file__).resolve().is_relative_to(hepta),
            "actual business imports escape selected current source")
    manifest = current_sources()
    fixture_path = hepta / "tests/test_hia_agent_slot_status.py"
    fixture_raw = inputs.read(fixture_path)
    require(pin(fixture_raw)["sha256"] == FIXTURE_SHA, "complete original transaction fixture differs")
    fixture = imported("_current_g3_slot_original_cases", fixture_path, fixture_raw)
    catalog = inputs.read(hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json")
    require(pin(catalog)["sha256"] == CATALOG_SHA, "complete public catalog differs")
    Runner, runner_proof = captured_derived_runner(base.derived_runner, inputs,
        helper / "qualify_sdk_native.py", captured_support["sdk"])
    entry, journal_proof = base.development_journal_entry(inputs, journal_module)
    require(journal_proof["original_function"]["sha256"] ==
            "7aace760d9e09b4f69374f4b29d4456ab97dee3429a39fab9124a62e0e8fd66c",
            "retained actual journal transaction function changed")
    strict_rows = []
    base_namespace = SimpleNamespace(**vars(base))
    base_namespace.transaction_suite = strict.captured_transaction_suite(base.transaction_suite, 18, strict_rows)
    selections = {}
    for role in ("agent_journal", "slot_ledger"):
        image = images[role]
        selected = {"schema": "hepta.runtime.current-g3-slot-component-selection.v1", "role": role,
            "source": image.source, "image": pin(image.raw), "producer_custody": image.proof,
            "compiler_custody": compiler_custody,
            "ordinary_installed_helper_manifest": False, "ordinary_service_qualified": False}
        raw = canonical(selected)
        path = output / (role + ".CURRENT_G3_SELECTION.json")
        path.write_bytes(raw)
        require(inputs.read(path) == raw, "exact current image selection changed")
        selections[role] = {"manifest_sha256": pin(raw)["sha256"],
                            "source_sha256": image.source["sha256"], "image_sha256": pin(image.raw)["sha256"]}
    started = time.monotonic()
    run = schema_run = protocol = None
    report = {"schema": "hepta.runtime.current-g3-composed-slot-protocol.v1", "status": "HOLD",
        "source_author": pin(own), "support_sources": support_sources, "original_fixture": pin(fixture_raw),
        "compiler_custody": compiler_custody, "source_manifest": manifest,
        "caller": runner_proof, "journal_adapter": journal_proof,
        "current_G3_image_custody": {role: images[role].proof for role in ROLES},
        "images": {role: {"source": images[role].source, "image": pin(images[role].raw)} for role in ROLES},
        "strict_transaction_result_observations": strict_rows,
        "controlled_SDK_or_session_descriptor": False,
        "controlled_input_or_output_schema_acknowledgement": False,
        "controlled_slot_result_or_ledger_receipt": False,
        "original_SQLite_connection_and_transactions": True, "hosted_SQL_and_object_transport": True,
        "hosted_inner_business_envelope": True, "native_MCP_reply_renderer": True,
        "original_dispatch_and_audit_owners_executed": False, "durable_worker_executed": False,
        "ordinary_public_service_qualified": False, "full_service_chain_qualified": False,
        "cold_qualified": False, "production_selector_changed": False, "default_route_enabled": False,
        "old_stack_removed": False, "prior_development_observations_relabelled": False}
    try:
        recheck_producers()
        for image in images.values():
            image.recheck()
        run = Runner(images, output / "native-cases", support)
        journal = base.DevelopmentImage("agent_journal", run, selections["agent_journal"])
        ledger = base.DevelopmentImage("slot_ledger", run, selections["slot_ledger"])
        journal.bind_catalog(catalog)
        schema_run = support.Runner(images["output_schema"], output / "schema-cases")
        protocol = protocol_owner.Protocol(run, sdk, output)
        protocol.initialize()
        result = protocol_owner.compose_suite(base_namespace, result_owner, fixture, entry, journal, ledger,
                                              output, schema_run, protocol,
                                              result_source=captured_support["result"])
        report["transactions"] = result
        require(result["tests_run"] == 18 and result["strict_result_admitted"] is True
                and result["actual_result_captured"] is True and result["success"] is True
                and not result["skipped"] and not result["expected_failures"] and not result["unexpected_successes"],
                "all original and protocol transaction cases must pass strictly")
        require(protocol.pending is None and len(protocol.refusals) == 10, "protocol completion/refusal count differs")
        business = [row for row in protocol.requests if "actual_business_response" in row]
        require(all(row.get("native_output_schema") is True and row.get("native_MCP_reply") is True
                    and row.get("full_RPC_bytes_equal") is True for row in business),
                "actual business return bypassed complete native output/reply")
        counts = collections.Counter(row["component"] for row in run.rows)
        counts["output_schema"] = len(schema_run.rows)
        require(dict(counts) == EXPECTED_CALLS, "the complete original native call domain changed")
        inputs.recheck()
        recheck_producers()
        for image in images.values():
            image.recheck()
        require(current_sources() == manifest, "complete current business source changed during execution")
        report.update(status="PASS", actual_native_protocol_transactions_composed=True,
            current_producer_custody_rechecked=True, native_calls_by_component=dict(counts),
            original_16_transaction_case_bodies_unchanged=True,
            original_protocol_and_full_reply_oracle_unchanged=True,
            strict_actual_test_result_captured=True, exact_eight_image_selections=selections,
            original_memory_execution_limits_unchanged=True, complete_caller_buffers_retained=True,
            full_reply_business_count=len(business),
            full_reply_input_error_count=sum(row.get("refused_stage") == "input_schema" and
                                            row.get("full_RPC_bytes_equal") is True for row in protocol.requests),
            SDK_HTTP_early_refusal_assertions="identity and error/code only",
            business_adapter_exception_count=sum("business_adapter_exception" in row for row in protocol.requests))
    except BaseException as error:
        report.update(status="FAIL", error={"type": type(error).__name__, "message": str(error),
                                           "traceback": traceback.format_exc()})
        raise
    finally:
        report["elapsed_seconds"] = time.monotonic() - started
        if protocol is not None:
            report.update(protocol_requests=protocol.requests, actual_handshake=protocol.handshake,
                          protocol_refusals=protocol.refusals)
        report["component_observations"] = [] if run is None else run.rows
        report["schema_observations"] = [] if schema_run is None else schema_run.rows
        counts = collections.Counter(row["component"] for row in report["component_observations"])
        counts["output_schema"] = len(report["schema_observations"])
        report["native_calls_by_component"] = dict(counts)
        report["native_calls"] = sum(counts.values())
        (output / "REPORT.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
        print(json.dumps({key: report.get(key) for key in ("status", "native_calls", "native_calls_by_component",
            "elapsed_seconds", "strict_actual_test_result_captured", "ordinary_public_service_qualified",
            "cold_qualified", "error")}, sort_keys=True), flush=True)
    return report
