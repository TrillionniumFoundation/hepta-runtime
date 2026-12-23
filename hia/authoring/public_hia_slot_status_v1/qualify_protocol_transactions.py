#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compose actual HIA SDK/input, journal/ledger/result, output and MCP reply entries.

This is an explicit development composition. SQL/object transport and the inner
business envelope stay hosted. The ordinary dispatcher, audit owner, durable
worker and current-source cold selection are separate, unchanged gates.
"""
from __future__ import annotations
import argparse, ast, collections, hashlib, importlib.util, json, os
from pathlib import Path
import struct, sys, time, traceback
from types import SimpleNamespace

CATALOG_SHA = "96718468897a64b9518bb886ce846f23319c9f446d4f87f97e67d57607abe771"
SUPPORT_SHA = "ac84e6e0e2b22047f955d46cd240398fcdbcbadcb7fab143a8c57697c56ea544"
SDK_SHA = "3f54449c21ffa38b279ac991f3edfb2849c8ddf69014bb70dd7375d79ee2f3b1"
TRANSACTIONS_SHA = "1d1b67e331835b40f679b549c2dff676a07dc1376a63b59390f73d67915ee8c0"
RESULT_SHA = "ed379fcbc3311305c64417f37d5d151c7832a556dd37c504c7a145bef93ce0cd"
INPUT_SHA = "66fa2c5df718f761946660b7e2a35fa0b8438d9e8f78f760d780f2d45e85ae10"
REPLY_SOURCE_SHA = "296fb8b66990908845e8ca1d55937579ebf3077c14876b68c7abaf7305804781"
HTTP_SOURCE_SHA = "f7bcd2b38bd0bad55e643062cec3eca6601c1f853f7a2556d58a024930a0a891"
DISPATCH = 0xffffffeb
SKIP_API_CASE = "test_request_requires_all_three_fields_and_no_extra_authority"

def require(ok, message):
    if not ok:
        raise ValueError(message)

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def wire(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode()

def word(raw, offset=0):
    return struct.unpack_from("<Q", raw, offset)[0]

def imported(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module

class MCPRefused(Exception):
    def __init__(self, response, stage):
        self.response, self.stage = response, stage
        super().__init__(stage)

class Protocol:
    STATE = 27263040
    HTTP_WORK = STATE + 256
    HTTP_OUT = 16777728
    INPUT_OUT = 8389120
    INPUT_WORK = 33554432
    REPLY_OUT = 8389120
    REPLY_WORK = 64 + 262144 * 72 + (9 << 20)

    def __init__(self, run, sdk, output):
        self.run, self.sdk, self.output = run, sdk, output
        self.states = {False: bytes(self.HTTP_WORK), True: bytes(self.HTTP_WORK)}
        self.modern = False
        self.requests, self.handshake, self.refusals = [], [], []
        self.pending = None
        (output / "rpc-responses").mkdir(mode=0o700)

    def counts(self):
        return dict(collections.Counter(row["component"] for row in self.run.rows))

    def exchange(self, label, raw, modern):
        sdk_code, sdk, _ = self.run.call(label + "-sdk", raw, 160, image="sdk")
        initial = bytearray(self.states[modern])
        struct.pack_into("<Q", initial, self.STATE + 8, sdk_code)
        initial[self.STATE + 16:self.STATE + 176] = sdk
        code, out, state = self.run.call(label + "-http", raw, None, image="http_session",
            out_size=self.HTTP_OUT, work_size=self.HTTP_WORK, initial_work=bytes(initial))
        self.states[modern] = state
        return sdk, code, out

    def initialize(self):
        request = {"jsonrpc": "2.0", "id": "composed-initialize", "method": "initialize",
            "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                "clientInfo": {"name": "hia-composed-development", "version": "1"}}}
        sdk, code, out = self.exchange("protocol-initialize", wire(request), False)
        require(0 < code < self.HTTP_OUT and json.loads(out[:code])["result"]["protocolVersion"] == "2025-11-25"
            and word(self.states[False], self.STATE) == 1, "actual initialize handshake differs")
        self.handshake.append({"method": "initialize", "actual_sdk": pin(sdk), "response": pin(out[:code]),
            "session_phase": word(self.states[False], self.STATE)})
        sdk, code, out = self.exchange("protocol-initialized",
            wire({"jsonrpc": "2.0", "method": "notifications/initialized"}), False)
        require(code == 0, "actual initialized notification differs")
        self.handshake.append({"method": "notifications/initialized", "actual_sdk": pin(sdk), "return": code})

    def frame(self, record, payload, kind):
        identifier = record["id_wire"].encode()
        modern = record["modern"]
        source = (b'{"id":' + identifier + b',"kind":' + str(kind).encode()
            + b',"modern":' + (b"true" if modern else b"false") + b',"payload":' + payload + b',"uri":null}')
        label = "protocol-" + str(record["index"]) + "-reply"
        code, out, _ = self.run.call(label, source, None, image="mcp_reply",
            out_size=self.REPLY_OUT, work_size=self.REPLY_WORK)
        require(0 < code <= self.REPLY_OUT, "native MCP reply refused complete validated payload")
        actual = out[:code]
        prefix = b'{"jsonrpc":"2.0","id":' + identifier
        if kind == 3:
            expected = prefix + b',"error":' + payload + b'}\n'
        else:
            value = json.loads(payload)
            error = value["status"] in ("rejected", "unknown")
            expected = (prefix + b',"result":{"content":[{"type":"text","text":' + wire(payload.decode())
                + b'}],"isError":' + (b"true" if error else b"false") + b',"structuredContent":' + payload)
            if modern:
                expected += b',"resultType":"complete","_meta":{"io.modelcontextprotocol/serverInfo":{"name":"hepta-hia","version":"1"}}'
            expected += b'}}\n'
        require(actual == expected, "complete native MCP response bytes differ")
        path = self.output / "rpc-responses" / ("request-" + str(record["index"]) + ".json")
        require(not path.exists(), "MCP response already retained")
        path.write_bytes(actual)
        record.update(native_MCP_reply=True, full_RPC_bytes_equal=True,
            response={"path": str(path.relative_to(self.output)), **pin(actual)}, response_kind=kind)
        return json.loads(actual)

    def invoke(self, service, tool, arguments, journal, entry):
        require(self.pending is None, "prior business response lacks output qualification")
        index = len(self.requests)
        identifier = ("composed-请求-" + str(index)) if index % 2 else index + 1
        params = {"name": tool, "arguments": arguments}
        if self.modern:
            params["_meta"] = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {}}
        raw = wire({"jsonrpc": "2.0", "id": identifier, "method": "tools/call", "params": params})
        first = len(self.run.rows)
        record = {"index": index, "request": pin(raw), "id_wire": wire(identifier).decode(),
            "modern": self.modern, "first_native_observation": first, "hosted_SQL_object_transport": True,
            "hosted_inner_business_envelope": True, "native_MCP_reply": False}
        self.requests.append(record)
        sdk, code, descriptor = self.exchange("protocol-" + str(index), raw, self.modern)
        if code != DISPATCH:
            require(0 < code < self.HTTP_OUT, "HTTP refusal is not a complete response")
            response = json.loads(descriptor[:code])
            require(response["id"] == identifier and "error" in response, "HTTP refusal lost original identity")
            record.update(refused_stage="sdk_http", actual_HTTP_response=pin(descriptor[:code]),
                response_error=response["error"], journal_dispatched=False,
                native_observation_count=len(self.run.rows)-first)
            self.refusals.append(record)
            raise MCPRefused(response, "sdk_http")
        require(descriptor[:8] == b"HIAMSQ01" and word(descriptor, 8) == 2
            and word(descriptor, 32) == 16 and word(descriptor, 56) == int(self.modern)
            and word(sdk, 56) == 15, "actual SDK/session slot namespaces differ")
        at, extent = word(descriptor, 40), word(descriptor, 48)
        id_at, id_extent = word(descriptor, 16), word(descriptor, 24)
        require(at <= at + extent <= len(raw) and id_at <= id_at + id_extent <= len(raw),
            "actual session spans escape original request")
        actual_arguments = raw[at:at+extent]
        require(actual_arguments == self.sdk.span(raw, word(sdk, 48))
            and json.loads(actual_arguments) == arguments and raw[id_at:id_at+id_extent] == wire(identifier),
            "actual session changed original arguments or request ID bytes")
        initial = bytearray(self.INPUT_WORK)
        struct.pack_into("<Q", initial, 0, (1 << 32) + 12)
        initial[8:72] = CATALOG_SHA.encode()
        input_code, diagnostics, _ = self.run.call("protocol-" + str(index) + "-input",
            actual_arguments, None, image="input_schema", out_size=self.INPUT_OUT,
            work_size=self.INPUT_WORK, initial_work=bytes(initial))
        record.update(actual_sdk_descriptor=pin(sdk), actual_session_descriptor=pin(descriptor[:96]),
            exact_original_argument_spans=True, public_schema_ordinal=12, service_ordinal=16,
            SDK_ordinal=15, input_return=input_code)
        if input_code != 0:
            require(0 < input_code < self.INPUT_OUT, "input refusal lacks complete diagnostic JSON")
            diagnostic = diagnostics[:input_code]
            error = json.loads(diagnostic)
            require(error["code"] == -32602, "input schema error contract differs")
            response = self.frame(record, diagnostic, 3)
            record.update(refused_stage="input_schema", input_diagnostic=pin(diagnostic),
                response_error=error, journal_dispatched=False,
                native_observation_count=len(self.run.rows)-first)
            self.refusals.append(record)
            raise MCPRefused(response, "input_schema")
        before = self.counts()
        try:
            response = entry(service, tool, json.loads(actual_arguments), journal)
        except BaseException as error:
            record.update(journal_dispatched=True, business_adapter_exception={"type": type(error).__name__,
                "code": getattr(error, "code", None)}, native_observation_count=len(self.run.rows)-first)
            raise
        record.update(journal_dispatched=True, actual_business_response=pin(wire(response)),
            actual_business_status=response["status"], native_business_calls={
                k: v-before.get(k, 0) for k, v in self.counts().items() if v != before.get(k, 0)})
        self.pending = (record, wire(response))
        return response

    def finish(self, raw, output_row):
        require(self.pending is not None, "output schema has no originating actual SDK request")
        record, original = self.pending
        require(raw == original and output_row["return_word"] == 0,
            "native output schema lost actual business response")
        record.update(native_output_schema=True, native_output_observation=output_row["case"])
        self.frame(record, raw, 2)
        record["native_observation_count"] = len(self.run.rows)-record["first_native_observation"]
        self.pending = None

class OutputLink:
    def __init__(self, original, protocol):
        self.original, self.protocol = original, protocol
        self.rows = original.rows

    def call(self, label, raw, expected, **kwargs):
        self.original.call(label, raw, expected, **kwargs)
        self.protocol.finish(raw, self.rows[-1])

def compose_suite(base, result_owner, fixture, entry, journal, ledger, output, output_runner, protocol,
                  *, result_source):
    def wrapped_entry(service, tool, arguments, selected):
        return protocol.invoke(service, tool, arguments, selected, entry)

    def modern_case(self):
        protocol.modern = True
        try:
            self.completed("protocol-modern-completed")
            self.assertEqual(word(protocol.states[True], protocol.STATE), 2)
        finally:
            protocol.modern = False

    def refused_case(self):
        original = {"catalog_sha256": self.service.catalog_sha256,
            "request_key": "protocol-rejected", "target_slot": "live"}
        cases = [("missing-all", "hia_slot_status", {})]
        cases += [("missing-" + key, "hia_slot_status", {k: v for k, v in original.items() if k != key})
                  for key in original]
        cases += [("extra-authority", "hia_slot_status", {**original, "execution_authority_granted": True}),
            ("wrong-slot-type", "hia_slot_status", {**original, "target_slot": 3}),
            ("empty-request-key", "hia_slot_status", {**original, "request_key": ""}),
            ("malformed-catalog", "hia_slot_status", {**original, "catalog_sha256": "x"}),
            ("typed-arguments", "hia_slot_status", []),
            ("unknown-tool", "hia_slot_statusx", original)]
        def forbidden(*_args):
            raise AssertionError("refused protocol input reached the journal adapter")
        for label, tool, arguments in cases:
            with self.subTest(label=label):
                before = protocol.counts()
                changes = self.service.store.db.total_changes
                transaction = self.service.store.db.in_transaction
                domain = fixture.domain_rows(self.service.store)
                with self.assertRaises(MCPRefused) as refusal:
                    protocol.invoke(self.service, tool, arguments, journal, forbidden)
                after = protocol.counts()
                for component in ("agent_journal", "slot_ledger", "slot_result"):
                    self.assertEqual(after.get(component, 0), before.get(component, 0))
                self.assertEqual(self.service.store.db.total_changes, changes)
                self.assertEqual(self.service.store.db.in_transaction, transaction)
                self.assertEqual(fixture.domain_rows(self.service.store), domain)
                self.assertIn(refusal.exception.response["error"]["code"], (-32601, -32602))
                protocol.refusals[-1].update(case=label, original_SQL_changes_unchanged=True,
                    original_SQL_transaction_state_unchanged=True, domain_rows_unchanged=True,
                    no_journal_ledger_or_business_entry=True)

    original_names = [n for n in dir(fixture.SlotStatusCases) if n.startswith("test_")]
    require(len(original_names) == 17 and SKIP_API_CASE in original_names, "retained 17-case fixture domain differs")
    subset = type("ProtocolSlotCases", (fixture.SlotStatusCases,), {
        SKIP_API_CASE: None,
        "test_protocol_modern_slot_roundtrip": modern_case,
        "test_protocol_refuses_before_journal_and_SQL": refused_case})
    selected = SimpleNamespace(SlotStatusCases=subset)
    def retained_suite(_fixture, _entry, _journal, _ledger, _output, _schema):
        return base.transaction_suite(selected, wrapped_entry, journal, ledger, output, OutputLink(output_runner, protocol))
    raw = result_source
    require(type(raw) is bytes and 0 < len(raw) <= 8 << 20,
            "complete captured result transaction source required")
    require(pin(raw)["sha256"] == RESULT_SHA, "qualified result transaction wrapper differs")
    node = next(n for n in ast.parse(raw).body if isinstance(n, ast.FunctionDef) and n.name == "transaction_suite")
    original = "\n".join(raw.decode().splitlines()[node.lineno-1:node.end_lineno]) + "\n"
    removed = "    controlled_probes(caller, ledger, original_method)\n"
    require(original.count(removed) == 1, "retained direct-probe call differs")
    replacement = "    # Prior direct-probe qualification is retained separately; execute new composition only.\n"
    derived = original.replace(removed, replacement, 1)
    require(derived.replace(replacement, removed, 1) == original, "result transaction inverse differs")
    namespace = dict(vars(result_owner)); namespace["ORIGINAL_SUITE"] = retained_suite
    exec(compile(derived, str(result_owner.__file__) + ":composed-transactions", "exec"), namespace)
    result = namespace["transaction_suite"](fixture, entry, journal, ledger, output, output_runner)
    result["original_fixture_cases_selected"] = sorted(n for n in original_names if n != SKIP_API_CASE)
    result["original_fixture_case_excluded"] = {"name": SKIP_API_CASE,
        "reason": "Its direct API business-rejection envelope differs from the earlier MCP input-schema boundary. Ten actual MCP refusal cases instead require zero journal/ledger/result dispatch and unchanged SQL."}
    result["new_protocol_cases"] = ["test_protocol_modern_slot_roundtrip", "test_protocol_refuses_before_journal_and_SQL"]
    result["native_result_wrapper_derivation"] = {"original": pin(original.encode()), "derived": pin(derived.encode()),
        "whole_original_inverse_exact": True, "only_change": "omit already retained direct probes before new composition",
        "actual_receipt_capture_and_native_business_function_unchanged": True}
    return result

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config", type=Path, required=True); p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "isolated guarded interpreter required")
    require(not any(k.startswith("HEPTA_HIA_") for k in os.environ), "ambient selected image refused")
    config_raw = a.config.resolve(strict=True).read_bytes(); cfg = json.loads(config_raw)
    paths = {k: Path(v).resolve(strict=True) for k, v in cfg.items()}
    output = a.output.resolve(); output.mkdir(mode=0o700, parents=True, exist_ok=False)
    runtime, hepta = paths["runtime"], paths["hepta"]
    sys.path.insert(0, str(hepta))
    from tools.build_hia_json_preflight import current_sources
    from tools import qualify_hia_selfhost as compiler
    from hepta import hia_agent_journal_native as journal_module
    helper = runtime / "authoring/public_hia_slot_status_v1"
    transport = imported("_slot_composed_transport", helper / "qualify_native.py")
    loader, loader_proof = transport.admitted_loader(runtime, output)
    inputs = loader.Inputs(); inputs.read(a.config.resolve(strict=True)); own = inputs.read(Path(__file__).resolve())
    loaded = {}; captured_sources = {}
    for key, path, expected in (("support", helper / "qualify_output_schema.py", SUPPORT_SHA),
        ("sdk", helper / "qualify_sdk_native.py", SDK_SHA),
        ("base", helper / "qualify_slot_transactions.py", TRANSACTIONS_SHA),
        ("result", helper / "qualify_slot_result.py", RESULT_SHA),
        ("input", paths["input_caller"], INPUT_SHA)):
        raw = inputs.read(path); require(pin(raw)["sha256"] == expected, "qualified support differs: " + key)
        captured_sources[key] = raw
        loaded[key] = imported("_slot_composed_" + key, path)
    support, sdk, base, result_owner, input_owner = [loaded[k] for k in ("support", "sdk", "base", "result", "input")]
    Runner, runner_proof = base.derived_runner(inputs, helper / "qualify_sdk_native.py")
    entry, entry_proof = base.development_journal_entry(inputs, journal_module)
    fixture_path = hepta / "tests/test_hia_agent_slot_status.py"
    fixture_raw = inputs.read(fixture_path); fixture = imported("_slot_composed_original_cases", fixture_path)
    catalog = inputs.read(hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json")
    require(pin(catalog)["sha256"] == CATALOG_SHA, "complete tool catalog differs")
    bootstrap = transport.admit_bootstrap(inputs, paths["bootstrap"], inputs.read(hepta / "examples/hia_bootstrap/selfhost.hepta"))
    compiled_raw = inputs.read(paths["compiled"] / "REPORT.json"); compiled = json.loads(compiled_raw)
    require(compiled["status"] == "DEVELOPMENT_COMPONENT_COMPILED_UNEXECUTED" and compiled["errors"] == {}
        and compiled["source_manifest"] == current_sources(), "journal/ledger complete source differs")
    started = time.monotonic(); images = {}; run = None; schema_run = None; protocol = None; input_image = None
    report = {"schema": "hepta.runtime.development-composed-slot-protocol-transactions.v1", "status": "HOLD",
        "source_author": pin(own), "configuration": pin(config_raw), "original_fixture": pin(fixture_raw),
        "loader": loader_proof, "caller": runner_proof, "journal_adapter": entry_proof, "bootstrap": bootstrap,
        "complete_input_functions": 72, "complete_sdk_functions": 61, "complete_output_functions": 176,
        "controlled_SDK_or_session_descriptor": False, "controlled_input_or_output_schema_acknowledgement": False,
        "controlled_slot_result_or_ledger_receipt": False,
        "original_SQLite_connection_and_transactions": True, "hosted_SQL_and_object_transport": True,
        "hosted_inner_business_envelope": True, "native_MCP_reply_renderer": True,
        "original_dispatch_and_audit_owners_executed": False, "durable_worker_executed": False,
        "ordinary_public_service_qualified": False, "full_service_chain_qualified": False,
        "current_source_cold_qualification_inherited": False, "cold_qualified": False,
        "production_selector_changed": False, "old_stack_removed": False,
        "prior_17_case_319_call_gate_relabelled": False}
    try:
        for role, (source_sha, image_sha) in base.ROLE_PINS.items():
            row = compiled["images"][role]
            require(row["source_sha256"] == source_sha and row["image_sha256"] == image_sha, "selected component differs")
            images[role] = loader.Image(row, inputs)
        result_paths = {"runtime": runtime, "result_source": paths["result_source"], "result_compiled": paths["result_compiled"]}
        images["slot_result"], report["result_owner"] = result_owner.admit_result_image(loader, inputs, result_paths)
        images["sdk"] = sdk.SDKImage(inputs, support, paths["sdk_consumer"], paths["sdk_bridge"],
            paths["recursive_owner"], paths["sdk_projection"])
        report["sdk_producer"] = images["sdk"].proof
        http_raw = inputs.read(paths["http_compiled"] / "REPORT.json"); http = json.loads(http_raw)
        require(http["status"] == "B3_COMPILED_UNEXECUTED" and http["errors"] == {}
            and http["images"]["http_session"]["source_sha256"] == HTTP_SOURCE_SHA
            and http["images"]["http_session"]["image_sha256"] == "01f1c4bb4d0c15ac5fdabb2a2e70bcacf1fb9a1fce4ffe05ad9efd15216bfc31", "complete HTTP owner differs")
        images["http_session"] = loader.Image(http["images"]["http_session"], inputs)
        reply_raw = inputs.read(paths["reply_compiled"] / "REPORT.json"); reply = json.loads(reply_raw)
        require(reply["status"] == "DEVELOPMENT_COMPILED_UNEXECUTED"
            and reply["source"] == {"bytes": 170892, "sha256": REPLY_SOURCE_SHA}
            and reply["source_manifest"] == compiler.source_manifest()
            and reply["target_executed"] is False and reply["cold_qualified"] is False
            and reply["original_native_20_10_3_limits_unchanged"] is True, "complete reply source profile differs")
        images["mcp_reply"] = loader.Image(reply["image"], inputs)
        report["reply_compile_report"] = pin(reply_raw)
        root = output / "input-custody"; root.mkdir(mode=0o700)
        input_args = SimpleNamespace(compiler_root=hepta, output=root, consumer=paths["input_consumer"],
            chain=paths["chain"], packer=paths["packer"], bridge=paths["input_bridge"], projection=paths["input_projection"])
        input_image = input_owner.InputImage(input_args, support)
        images["input_schema"] = input_image; report["input_producer"] = input_image.proof
        images["output_schema"] = support.BridgeImage(inputs, paths["output_consumer"], paths["output_bridge"])
        report["output_producer"] = images["output_schema"].proof
        selections = {}
        for role, (source_sha, image_sha) in base.ROLE_PINS.items():
            row = compiled["images"][role]
            selected = {"schema": "hepta.runtime.development-slot-component-selection.v1", "role": role,
                "source_sha256": source_sha, "image_sha256": image_sha,
                "compile_receipt": pin(inputs.read(Path(row["compile_receipt"]))),
                "compiler_image_sha256": "515c38463d19e40c88f136b70386902d5dfc9b6cc7ca8ddd2f18bee7a702aa3a",
                "cold_qualified": False, "ordinary_installed_helper_manifest": False}
            raw = (json.dumps(selected, sort_keys=True, indent=2) + "\n").encode()
            path = output / (role + ".DEVELOPMENT_SELECTION.json"); path.write_bytes(raw)
            require(inputs.read(path) == raw, "development selection changed")
            selections[role] = {"manifest_sha256": pin(raw)["sha256"], "source_sha256": source_sha, "image_sha256": image_sha}
        run = Runner(images, output / "native-cases", support)
        journal = base.DevelopmentImage("agent_journal", run, selections["agent_journal"])
        ledger = base.DevelopmentImage("slot_ledger", run, selections["slot_ledger"])
        journal.bind_catalog(catalog)
        schema_run = support.Runner(images["output_schema"], output / "schema-cases")
        protocol = Protocol(run, sdk, output); protocol.initialize()
        result = compose_suite(base, result_owner, fixture, entry, journal, ledger, output, schema_run, protocol,
                               result_source=captured_sources["result"])
        report["transactions"] = result
        require(result["tests_run"] == 18 and result["success"] and not result["skipped"], "composed transaction cases failed")
        require(protocol.pending is None and len(protocol.refusals) == 10, "composed response/refusal count differs")
        require(all(r.get("native_output_schema") and r.get("native_MCP_reply")
            for r in protocol.requests if "actual_business_response" in r), "a successful business return bypassed native output/reply")
        inputs.recheck(); input_image.recheck_producers()
        for image in images.values():
            if hasattr(image, "recheck"): image.recheck()
        require(current_sources() == compiled["source_manifest"] and compiler.source_manifest() == reply["source_manifest"],
            "complete selected sources changed during composition")
        report.update(status="PASS",actual_sdk_input_native_transactions_output_reply_composed=True,
            retained_producer_inputs_rechecked=True, original_16_transaction_case_bodies_unchanged=True,
            original_memory_execution_limits_unchanged=True, complete_caller_buffers_retained=True,
            development_selections=selections)
    except BaseException as error:
        report.update(status="FAIL", error={"type": type(error).__name__, "message": str(error), "traceback": traceback.format_exc()})
        raise
    finally:
        report["elapsed_seconds"] = time.monotonic() - started
        if protocol is not None:
            report.update(protocol_requests=protocol.requests, actual_handshake=protocol.handshake, protocol_refusals=protocol.refusals)
        report["component_observations"] = [] if run is None else run.rows
        report["schema_observations"] = [] if schema_run is None else schema_run.rows
        counts = collections.Counter(r["component"] for r in report["component_observations"])
        counts["output_schema"] = len(report["schema_observations"])
        report["native_calls_by_component"] = dict(counts); report["native_calls"] = sum(counts.values())
        (output / "REPORT.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
        for image in images.values(): image.close()
        print(json.dumps({k: report.get(k) for k in ("status", "native_calls", "native_calls_by_component", "elapsed_seconds",
            "actual_sdk_input_native_transactions_output_reply_composed", "ordinary_public_service_qualified", "cold_qualified", "error")}, sort_keys=True), flush=True)

if __name__ == "__main__":
    main()
