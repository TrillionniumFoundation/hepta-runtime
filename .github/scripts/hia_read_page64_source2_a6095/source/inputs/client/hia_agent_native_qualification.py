"""Replayable qualification client for the HIA Agent tool contract.

The client contains no compiler, optimizer, machine encoder or native loader. It
can use the in-process worker API for domain tests, or an actual hepta-runtime
stdio MCP endpoint for transport qualification. The scripted scenarios are
integration tests; they are not a claim that an unseen model learned HIA, nor a
measurement of model training exposure or end-to-end optimization economics.
"""
from __future__ import annotations

import argparse
import base64
from copy import deepcopy
from hashlib import sha1, sha256
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time
from typing import Callable

if __package__:
    from .hia_agent_native_transport import MCPStdio, QualificationFailure
else:
    from hia_agent_native_transport import MCPStdio, QualificationFailure


ROOT = Path(__file__).resolve().parents[1]
CATALOG_PATH = ROOT / "docs" / "HIA_AGENT_NATIVE_TOOL_CATALOG.json"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def json_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def campaign_binding(campaign_id):
    """Bind a declared campaign to both request ownership and its global slot.

    Reusing an ID is an explicit request to observe the original call sequence.
    A fresh ID isolates both keys and publication; contexts alone do not isolate
    the worker's globally named adoption slots.
    """
    if not isinstance(campaign_id, str) or not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}", campaign_id):
        raise ValueError("campaign id must be 1..96 ASCII letters/digits/._-, starting with a letter or digit")
    namespace = "hia-qualification/" + campaign_id
    return {"id": campaign_id, "request_prefix": namespace + "/requests",
            "target_slot": namespace + "/slot"}


def add_program(*, optimized=False, increment=7, typ="u8", module="agent_qualification",
                redundant_additions=0):
    """A small independently specified wrapping function for runtime tests."""
    params = [{"name": "x", "type": typ}]

    def const(name, value):
        return {"op": "const", "args": [], "out": [{"name": name, "type": typ}],
                "attrs": {"value": value}}

    def add(left, right, name):
        return {"op": "int.add.wrap", "args": [left, right],
                "out": [{"name": name, "type": typ}], "attrs": {}}

    if optimized:
        operations = [const("increment", increment)]
    else:
        operations = [const("left", increment - 1), const("right", 1),
                      add("left", "right", "increment")]
    operations.append(add("x", "increment", "initial_answer" if redundant_additions else "answer"))
    if redundant_additions:
        operations.append(const("zero", 0))
        previous = "initial_answer"
        for index in range(redundant_additions):
            following = "answer" if index + 1 == redundant_additions else f"same_value_{index}"
            operations.append(add(previous, "zero", following))
            previous = following
    return {"schema": "hepta.hia.program.v1", "module": module, "functions": [{
        "name": "transform", "params": params, "returns": [typ], "effects": [],
        "entry": "entry", "blocks": [{"id": "entry", "params": params,
            "ops": operations, "term": {"op": "ret", "values": ["answer"]}}]}]}


def branch_program():
    """Two distinct branch targets make a block-layout plan observable."""
    params = [{"name": "choose", "type": "bool"}]
    return {"schema": "hepta.hia.program.v1", "module": "agent_layout", "functions": [{
        "name": "select_value", "params": params, "returns": ["u8"], "effects": [],
        "entry": "entry", "blocks": [
            {"id": "entry", "params": params, "ops": [], "term": {
                "op": "branch", "cond": "choose", "then": {"target": "yes", "args": []},
                "else": {"target": "no", "args": []}}},
            {"id": "yes", "params": [], "ops": [{"op": "const", "args": [],
                "out": [{"name": "yes_value", "type": "u8"}], "attrs": {"value": 19}}],
                "term": {"op": "ret", "values": ["yes_value"]}},
            {"id": "no", "params": [], "ops": [{"op": "const", "args": [],
                "out": [{"name": "no_value", "type": "u8"}], "attrs": {"value": 83}}],
                "term": {"op": "ret", "values": ["no_value"]}},
        ]}]}


def exhaustive_u8_workload(increment=7):
    return {"schema": "hepta.hia.agent.workload.v1", "cases": [
        {"function": "transform", "arguments": [x],
         "expected": {"status": "returned", "values": [(x + increment) & 255]}}
        for x in range(256)], "warmup_iterations": 0, "repetitions": 1}


class ToolClient:
    """Record and schema-check the exact application request and response."""

    def __init__(self, call: Callable, *, catalog_path=CATALOG_PATH, validate=True,
                 journal: Callable | None = None):
        self._call = call
        self.catalog = json.loads(Path(catalog_path).read_bytes())
        self.tools = {tool["name"]: tool for tool in self.catalog["tools"]}
        self.records = []
        self.validate = validate
        self.journal = journal

    def _journal(self, phase, sequence, record):
        if self.journal is not None:
            self.journal({"phase": phase, "sequence": sequence, **deepcopy(record)})

    def call(self, tool, arguments, *, expected_status="completed"):
        request = deepcopy(arguments)
        if self.validate:
            from jsonschema import Draft202012Validator
            Draft202012Validator(self.tools[tool]["inputSchema"]).validate(request)
        sequence = len(self.records) + 1
        attempt = {"tool": tool, "arguments": request}
        # A CLI journal fsyncs this exact intent before dispatch. If a response
        # is lost, recovery retains this key and body rather than making a new
        # candidate or spending a second execution budget.
        self._journal("intent", sequence, attempt)
        started = time.monotonic_ns()
        try:
            response = self._call(tool, deepcopy(request))
        except BaseException as exc:
            record = {**attempt, "elapsed_ns": str(time.monotonic_ns() - started),
                      "outcome": "unknown", "error_type": type(exc).__name__,
                      "error": str(exc)}
            self.records.append(record)
            self._journal("error", sequence, record)
            raise
        elapsed = time.monotonic_ns() - started
        self.records.append({"tool": tool, "arguments": request,
                             "response": deepcopy(response), "elapsed_ns": str(elapsed)})
        self._journal("response", sequence, self.records[-1])
        if self.validate:
            Draft202012Validator(self.tools[tool]["outputSchema"]).validate(response)
        if expected_status is not None and response["status"] != expected_status:
            raise QualificationFailure(f"{tool}: expected {expected_status}, got "
                                       + json.dumps(response, ensure_ascii=False))
        return response

    def result(self, tool, arguments):
        return self.call(tool, arguments)["result"]




class Session:
    """Tool-only conveniences: no local compiler or artifact store access."""

    def __init__(self, client, *, prefix="qualification"):
        self.client = client
        self.prefix = prefix
        self.sequence = 0
        self.discovery = client.result("hia_describe", {"section": "manifest"})
        self.catalog_sha256 = self.discovery["catalog_sha256"]
        self.manifest = self.read_json(self.discovery["manifest"])
        self.profiles = self.manifest["profiles"]
        self.context = None

    def key(self, label):
        self.sequence += 1
        return f"{self.prefix}/{self.sequence}/{label}"

    def arguments(self, *, mutable=True, context=True, **fields):
        args = {"catalog_sha256": self.catalog_sha256}
        if mutable:
            args["request_key"] = self.key("call")
        if context:
            args["context"] = self.context
        args.update(fields)
        return args

    def read(self, artifact, *, max_bytes=65536):
        output = bytearray()
        cursor = None
        while True:
            args = {"catalog_sha256": self.catalog_sha256, "artifact": artifact,
                    "max_bytes": max_bytes}
            if cursor is not None:
                args["cursor"] = cursor
            page = self.client.result("hia_read", args)
            if page["artifact"] != artifact:
                raise QualificationFailure("artifact page identity changed")
            output.extend(page["content"].encode("utf-8") if page["encoding"] == "utf8"
                          else base64.b64decode(page["content"], validate=True))
            cursor = page["next_cursor"]
            if cursor is None:
                break
            if len(output) > 8 * 1024 * 1024:
                raise QualificationFailure("artifact read exceeded declared maximum")
        if sha256(output).hexdigest() != artifact["sha256"]:
            raise QualificationFailure("artifact pages do not match the issued digest")
        return bytes(output)

    def read_json(self, artifact):
        return json.loads(self.read(artifact))

    def artifact(self, content):
        text = content if isinstance(content, str) else json_bytes(content).decode("utf-8")
        return self.client.result("hia_artifact", self.arguments(context=False,
            artifact_profile=self.profiles["artifact"],
            source={"kind": "utf8", "text": text}))["artifact"]

    def freeze(self, workload, *, baseline=None, objective=None, budget=None):
        if objective is None:
            objective = {"schema": "hepta.hia.agent.objective.v1", "metric": "artifact_bytes",
                "required_claims": ["core_admission", "encoding_check"],
                "allow_unchanged": True, "min_improvement_ratio": 0.0}
        cost = {"schema": "hepta.hia.agent.cost-policy.v1", "external_costs": {
            "model_tokens": None, "model_wall_ns": None, "discovery_wall_ns": None},
            "external_costs_complete": False, "expected_invocations": "0"}
        limits = {"max_candidates": 128, "max_model_tokens": 0,
            "max_total_wall_ms": 600000, "max_native_wall_ms": 10000,
            "max_memory_bytes": "536870912", "cost_policy": self.artifact(cost)}
        if budget:
            limits.update(budget)
        result = self.client.result("hia_context", self.arguments(context=False,
            compiler_profile=self.profiles["compiler"], target_profile=self.profiles["target"],
            baseline_program=baseline, workload=self.artifact(workload),
            objective=self.artifact(objective), budget=limits))
        self.context = result["context"]
        return result

    def import_program(self, document, *, format="core-json"):
        source = self.artifact(document)
        return self.client.result("hia_candidate", self.arguments(change={
            "kind": "import", "format": format, "source": source}))["candidate"]

    @property
    def backend(self):
        return self.discovery["backend_profiles"][0]

    def verify(self, candidate, *, base=None, subject=None, claims=None):
        if subject is None:
            subject = {"kind": "core"}
        if claims is None:
            claims = ["core_admission"]
        return self.client.result("hia_verify", self.arguments(candidate=candidate,
            base_program=base, validation_profile=self.profiles["validation"],
            subject=subject, claims=claims))

    def emit(self, candidate, *, receipts=(), codegen=None, kind="shared"):
        if codegen is None:
            codegen = {"kind": "canonical", "lowering_profile": self.profiles["lowering"]}
        return self.client.result("hia_emit", self.arguments(candidate=candidate,
            backend_profile=self.backend, output_kind=kind, codegen=codegen,
            verification_receipts=list(receipts)))

    def encoding(self, candidate, build):
        return self.verify(candidate, subject={"kind": "native_artifact",
            "backend_profile": self.backend, "native_artifact": build["native_artifact"],
            "build_receipt": build["build_receipt"]}, claims=["encoding_check"])

    def evaluate(self, baseline, candidate, *, receipts):
        return self.client.result("hia_evaluate", self.arguments(
            baseline_artifact=baseline["native_artifact"],
            candidate_artifact=candidate["native_artifact"],
            build_receipt=candidate["build_receipt"], verification_receipts=list(receipts)))


# Failure-only observation. These limits do not alter a context, native budget,
# acceptance predicate, or the successful scripted call sequence.
INCOMPLETE_DIAGNOSTIC_SCHEMA = "hepta.hia.agent.incomplete-evaluation-diagnostic.v1"
INCOMPLETE_EVALUATION_MAX_BYTES = 16 * 1024
INCOMPLETE_ARTIFACT_LIMITS = (
    ("measurements", 2 * 1024 * 1024),
    ("full_cost_ledger", 512 * 1024),
    ("evaluation_receipt", 64 * 1024),
)
INCOMPLETE_TOTAL_RAW_BYTES = sum(limit for _name, limit in INCOMPLETE_ARTIFACT_LIMITS)
INCOMPLETE_PAGE_BYTES = 65536
INCOMPLETE_MAX_PAGES = 64
INCOMPLETE_SERIALIZED_BYTES = 6 * 1024 * 1024


def _diagnostic_error(exc):
    try:
        raw = str(exc).encode("utf-8", "backslashreplace")
    except Exception:
        raw = b"exception text unavailable"
    return {"error_type": type(exc).__name__,
            "error": raw[:512].decode("utf-8", "ignore"),
            "error_text_truncated": len(raw) > 512}


def _diagnostic_pin(raw):
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest(),
            "git_blob": sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}


def _read_incomplete_original(session, ref, limit):
    record = {"issued_ref": deepcopy(ref), "status": "NOT_READ",
              "byte_limit": limit, "page_limit": INCOMPLETE_MAX_PAGES,
              "pages_requested": 0, "pages_received": 0,
              "accepted_prefix_bytes": 0, "accepted_prefix_sha256": None,
              "eof_observed": False, "issued_identity_matched": False,
              "body_retained": False, "raw_utf8": None, "pin": None}
    payload = bytearray()
    seen_cursors = set()
    cursor = None
    try:
        if (type(ref) is not dict or type(ref.get("sha256")) is not str
                or not re.fullmatch(r"[0-9a-f]{64}", ref["sha256"])):
            record["status"] = "REFERENCE_UNAVAILABLE"
            return record, 0
        for _page in range(INCOMPLETE_MAX_PAGES):
            remaining = limit - len(payload)
            if remaining <= 0:
                record["status"] = "BYTE_LIMIT"
                break
            maximum = min(INCOMPLETE_PAGE_BYTES, remaining)
            arguments = {"catalog_sha256": session.catalog_sha256,
                         "artifact": deepcopy(ref), "max_bytes": maximum}
            if cursor is not None:
                arguments["cursor"] = cursor
            record["pages_requested"] += 1
            page = session.client.result("hia_read", arguments)
            record["pages_received"] += 1
            if page["artifact"] != ref:
                raise QualificationFailure("diagnostic artifact page identity changed")
            if page["encoding"] == "utf8":
                chunk = page["content"].encode("utf-8")
            elif page["encoding"] == "base64":
                chunk = base64.b64decode(page["content"], validate=True)
            else:
                raise QualificationFailure("diagnostic page encoding is unknown")
            if len(chunk) > maximum:
                raise QualificationFailure("diagnostic page exceeds requested byte bound")
            payload.extend(chunk)
            following = page["next_cursor"]
            if following is None:
                record["eof_observed"] = True
                raw = bytes(payload)
                observed_pin = _diagnostic_pin(raw)
                if observed_pin["sha256"] != ref["sha256"]:
                    record["status"] = "IDENTITY_MISMATCH"
                    break
                record["issued_identity_matched"] = True
                record["raw_utf8"] = raw.decode("utf-8", "strict")
                record["pin"] = observed_pin
                record["body_retained"] = True
                record["status"] = "COMPLETE_ISSUED_ORIGINAL"
                break
            if (not chunk or type(following) is not str or not following
                    or following in seen_cursors):
                raise QualificationFailure("diagnostic cursor did not advance")
            seen_cursors.add(following)
            cursor = following
        else:
            record["status"] = "PAGE_LIMIT"
    except Exception as exc:
        record["status"] = "READ_FAILED"
        record.update(_diagnostic_error(exc))
    finally:
        record["accepted_prefix_bytes"] = len(payload)
        record["accepted_prefix_sha256"] = (sha256(payload).hexdigest()
                                              if record["pages_received"] else None)
    return record, len(payload)


def _capture_incomplete_evaluation(session, evaluation):
    diagnostic = {"schema": INCOMPLETE_DIAGNOSTIC_SCHEMA,
        "status": "NOT_CAPTURED", "original_assertion": "full u8 workload did not complete",
        "evaluation": None, "evaluation_pin": None,
        "evaluation_representation": "canonical-json-of-observed-evaluation-object",
        "originals": {}, "total_raw_byte_limit": INCOMPLETE_TOTAL_RAW_BYTES,
        "serialized_byte_limit": INCOMPLETE_SERIALIZED_BYTES,
        "qualification_pass_claimed": False,
        "time_scope": "unchanged transport or enclosing owner; page bounds do not cancel a synchronous call",
        "scope": "failure-only issued artifacts; no store scan, evaluation retry or native invocation"}
    encoded = json_bytes(evaluation)
    diagnostic["evaluation_pin"] = _diagnostic_pin(encoded)
    if len(encoded) > INCOMPLETE_EVALUATION_MAX_BYTES:
        diagnostic["status"] = "EVALUATION_BYTE_LIMIT"
        return diagnostic
    diagnostic["evaluation"] = deepcopy(evaluation)
    remaining = INCOMPLETE_TOTAL_RAW_BYTES
    for name, maximum in INCOMPLETE_ARTIFACT_LIMITS:
        record, accepted = _read_incomplete_original(
            session, evaluation.get(name), min(maximum, remaining))
        diagnostic["originals"][name] = record
        remaining -= accepted
    diagnostic["status"] = ("COMPLETE" if all(
        row["status"] == "COMPLETE_ISSUED_ORIGINAL"
        for row in diagnostic["originals"].values()) else "PARTIAL")
    if len(json_bytes(diagnostic)) + 1 > INCOMPLETE_SERIALIZED_BYTES:
        diagnostic["status"] = "SERIALIZED_BYTE_LIMIT"
        for record in diagnostic["originals"].values():
            record["raw_utf8"] = None
            record["body_retained"] = False
            record["read_status_before_omission"] = record["status"]
            record["status"] = "BODY_OMITTED_SERIALIZED_BYTE_LIMIT"
    return diagnostic



def _received_public_reference(value, *, artifact=False):
    keys = {"id", "sha256", "uri"} if artifact else {"id", "sha256"}
    return (type(value) is dict and set(value) == keys
            and type(value["id"]) is str
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,191}", value["id"]) is not None
            and type(value["sha256"]) is str
            and re.fullmatch(r"[0-9a-f]{64}", value["sha256"]) is not None
            and (not artifact or (type(value["uri"]) is str and re.fullmatch(
                r"hia://artifacts/[A-Za-z0-9][A-Za-z0-9._~-]{0,191}", value["uri"]) is not None)))


def _capture_received_evaluation(session, evaluation, identity):
    """Snapshot already received public protocol values; never issue a tool call."""
    diagnostic = {
        "schema": INCOMPLETE_DIAGNOSTIC_SCHEMA,
        "capture_mode": "already-received-evaluation-and-last-request.v1",
        "status": "NOT_CAPTURED",
        "original_assertion": "full u8 workload did not complete",
        "evaluation": None, "evaluation_raw_utf8": None, "evaluation_pin": None,
        "evaluation_representation": "canonical-json-of-observed-evaluation-object",
        "candidate_identity": None, "candidate_identity_pin": None,
        "request_record": None, "request_record_raw_utf8": None,
        "request_record_pin": None, "request_record_index": None,
        "request_identity_matched": False, "originals": {},
        "serialized_byte_limit": INCOMPLETE_SERIALIZED_BYTES,
        "qualification_pass_claimed": False,
        "scope": "received public result and identities only; no post-failure tool requests",
    }
    encoded = json_bytes(evaluation)
    diagnostic["evaluation_pin"] = _diagnostic_pin(encoded)
    if len(encoded) > INCOMPLETE_EVALUATION_MAX_BYTES:
        diagnostic["status"] = "EVALUATION_BYTE_LIMIT"
        return diagnostic
    # Do not serialize arbitrary session state, transport commands, credentials,
    # exception text, or host paths. Only the closed public evaluation shape is
    # eligible for retention; an unexpected shape retains its digest, not a body.
    reference_fields = ("baseline_artifact", "candidate_artifact", "evaluation_receipt",
                        "measurements", "full_cost_ledger")
    required = set(reference_fields) | {"report_complete", "planned_workload_complete",
                                      "termination_confirmed", "outcome", "adopted"}
    if (type(evaluation) is not dict or not required <= set(evaluation)
            or set(evaluation) - required - {"selfhost_execution_profile"}
            or any(not _received_public_reference(evaluation[name], artifact=True)
                   for name in reference_fields)
            or evaluation["report_complete"] is not True
            or evaluation["planned_workload_complete"] is not False
            or evaluation["termination_confirmed"] is not True
            or evaluation["adopted"] is not False
            or evaluation["outcome"] not in (
                "improved", "unchanged", "regressed", "incorrect",
                "budget_exceeded", "cancelled", "inconclusive")
            or ("selfhost_execution_profile" in evaluation
                and evaluation["selfhost_execution_profile"] not in (
                    "selfhost-scalar-shared-execution-v1", "selfhost-scalar-leaf-execution-v1"))):
        diagnostic["status"] = "NON_PUBLIC_EVALUATION_SHAPE"
        return diagnostic
    diagnostic["evaluation"] = deepcopy(evaluation)
    diagnostic["evaluation_raw_utf8"] = encoded.decode("utf-8")
    diagnostic["originals"] = {name: {
        "issued_ref": deepcopy(evaluation[name]), "status": "NOT_REQUESTED_AFTER_FAILURE",
        "body_retained": False, "raw_utf8": None, "pin": None,
    } for name, _maximum in INCOMPLETE_ARTIFACT_LIMITS}
    diagnostic["status"] = "RECEIVED_EVALUATION_WITHOUT_MATCHED_REQUEST"
    expected_identity = {"baseline_program", "candidate_program", "baseline_artifact",
                         "candidate_artifact", "build_receipt", "verification_receipts"}
    if (type(identity) is not dict or set(identity) != expected_identity
            or any(not _received_public_reference(identity[name])
                   for name in ("baseline_program", "candidate_program"))
            or any(not _received_public_reference(identity[name], artifact=True)
                   for name in ("baseline_artifact", "candidate_artifact", "build_receipt"))
            or type(identity["verification_receipts"]) is not list
            or not 1 <= len(identity["verification_receipts"]) <= 16
            or any(not _received_public_reference(ref, artifact=True)
                   for ref in identity["verification_receipts"])):
        return diagnostic
    identity_raw = json_bytes(identity)
    if len(identity_raw) > INCOMPLETE_EVALUATION_MAX_BYTES:
        return diagnostic
    diagnostic["candidate_identity"] = deepcopy(identity)
    diagnostic["candidate_identity_pin"] = _diagnostic_pin(identity_raw)
    records = getattr(session.client, "records", None)
    if type(records) is not list or not records:
        return diagnostic
    record = records[-1]
    if (type(record) is not dict
            or set(record) != {"tool", "arguments", "response", "elapsed_ns"}
            or record["tool"] != "hia_evaluate"
            or type(record["elapsed_ns"]) is not str
            or re.fullmatch(r"[0-9]{1,30}", record["elapsed_ns"]) is None):
        return diagnostic
    arguments, response = record["arguments"], record["response"]
    expected_arguments = {"catalog_sha256", "context", "request_key", "baseline_artifact",
                          "candidate_artifact", "build_receipt", "verification_receipts"}
    if (type(arguments) is not dict or set(arguments) != expected_arguments
            or type(arguments["catalog_sha256"]) is not str
            or re.fullmatch(r"[0-9a-f]{64}", arguments["catalog_sha256"]) is None
            or arguments["catalog_sha256"] != session.catalog_sha256
            or not _received_public_reference(arguments["context"])
            or arguments["context"] != session.context
            or type(arguments["request_key"]) is not str
            or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,191}", arguments["request_key"]) is None
            or type(response) is not dict
            or set(response) != {"contract_version", "request_id", "status", "result"}
            or response["contract_version"] != "hepta.hia.agent-native.v1"
            or response["status"] != "completed"
            or type(response["request_id"]) is not str
            or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,191}", response["request_id"]) is None
            or json_bytes(response["result"]) != encoded
            or any(arguments[name] != identity[name] for name in (
                "baseline_artifact", "candidate_artifact", "build_receipt", "verification_receipts"))
            or any(evaluation[name] != identity[name] for name in (
                "baseline_artifact", "candidate_artifact"))):
        return diagnostic
    record_raw = json_bytes(record)
    if len(record_raw) > INCOMPLETE_EVALUATION_MAX_BYTES:
        return diagnostic
    diagnostic.update(
        status="RECEIVED_EVALUATION_AND_REQUEST_RETAINED",
        request_record=deepcopy(record),
        request_record_raw_utf8=record_raw.decode("utf-8"),
        request_record_pin=_diagnostic_pin(record_raw),
        request_record_index=len(records) - 1,
        request_identity_matched=True)
    return diagnostic

def incomplete_evaluation_failure(session, evaluation, *, received_identity=None):
    failure = QualificationFailure("full u8 workload did not complete")
    try:
        # The automatic campaign path supplies already-received identities.
        # Explicit bounded artifact-reading controls remain a separate path.
        failure.hia_evaluation_diagnostic = (
            _capture_incomplete_evaluation(session, evaluation) if received_identity is None
            else _capture_received_evaluation(session, evaluation, received_identity))
    except Exception as exc:
        failure.hia_evaluation_diagnostic = {
            "schema": INCOMPLETE_DIAGNOSTIC_SCHEMA, "status": "CAPTURE_FAILED",
            "original_assertion": str(failure), "evaluation": None,
            "evaluation_pin": None, "originals": {},
            "qualification_pass_claimed": False,
            **(_diagnostic_error(exc) if received_identity is None
               else {"error_type": type(exc).__name__})}
    return failure


def scripted_loop(session, *, target_slot="qualification"):
    """Exercise the 11 tools on an explicit client-selected Core simplification."""
    if not isinstance(target_slot, str) or not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,191}", target_slot):
        raise ValueError("a bounded HIA target slot is required")
    objective = {"schema": "hepta.hia.agent.objective.v1", "metric": "artifact_bytes",
        "required_claims": ["core_admission", "behavior_equivalence", "encoding_check"],
        "allow_unchanged": True, "min_improvement_ratio": 0.0}
    session.freeze(exhaustive_u8_workload())
    # GNU ld's page layout can keep the full shared-file size unchanged when a
    # few instructions disappear. This explicit synthetic redundancy crosses a
    # page boundary, so the selected artifact_bytes metric measures real file
    # savings instead of silently substituting instruction/text size.
    baseline = session.import_program(add_program(redundant_additions=128))
    session.freeze(exhaustive_u8_workload(), baseline=baseline, objective=objective)
    candidate = session.import_program(add_program(optimized=True))
    view = session.client.result("hia_inspect", session.arguments(mutable=False,
        program=baseline, view="summary"))
    session.read_json(view["view_artifact"])
    baseline_check = session.verify(baseline)
    candidate_check = session.verify(candidate, base=baseline,
        claims=["core_admission", "behavior_equivalence"])
    if any(check["status"] != "proved" for check in candidate_check["checks"]):
        raise QualificationFailure("the complete scalar-u8 transformation domain was not proved")
    baseline_build = session.emit(baseline, receipts=[baseline_check["verification_receipt"]])
    candidate_build = session.emit(candidate, receipts=[candidate_check["verification_receipt"]])
    encoded = session.encoding(candidate, candidate_build)
    receipts = [candidate_check["verification_receipt"], encoded["verification_receipt"]]
    evaluation = session.evaluate(baseline_build, candidate_build, receipts=receipts)
    if not evaluation["planned_workload_complete"]:
        raise incomplete_evaluation_failure(session, evaluation, received_identity={
            "baseline_program": baseline, "candidate_program": candidate,
            "baseline_artifact": baseline_build["native_artifact"],
            "candidate_artifact": candidate_build["native_artifact"],
            "build_receipt": candidate_build["build_receipt"],
            "verification_receipts": receipts})
    if evaluation["outcome"] != "improved":
        raise QualificationFailure("explicit redundant arithmetic removal did not reduce artifact size")
    adoption = session.client.result("hia_adopt", session.arguments(target_slot=target_slot,
        expected_current={"generation": "0", "epoch": "0"},
        candidate_artifact=candidate_build["native_artifact"],
        evaluation_receipt=evaluation["evaluation_receipt"], verification_receipts=receipts))
    stale = session.client.call("hia_adopt", session.arguments(target_slot=target_slot,
        expected_current={"generation": "0", "epoch": "0"},
        candidate_artifact=candidate_build["native_artifact"],
        evaluation_receipt=evaluation["evaluation_receipt"], verification_receipts=receipts),
        expected_status="rejected")
    rollback = session.client.result("hia_rollback", session.arguments(target_slot=target_slot,
        expected_current=adoption["current"], retained_generation=adoption["previous"]["generation"],
        reason="qualification restores retained baseline"))
    return {"baseline": baseline, "candidate": candidate, "baseline_build": baseline_build,
        "candidate_build": candidate_build, "evaluation": evaluation,
        "adoption": adoption, "stale_adoption": stale, "rollback": rollback,
        "measurements": session.read_json(evaluation["measurements"]),
        "full_cost_ledger": session.read_json(evaluation["full_cost_ledger"])}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-root", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--campaign-id", required=True,
        help="Explicit campaign identity, bound to request keys and the adoption slot; reuse only to observe original requests")
    parser.add_argument("--mcp-command-json", help="Administrator-provided JSON argv for actual runtime")
    parser.add_argument("--cwd", type=Path, default=ROOT)
    args = parser.parse_args(argv)
    try:
        binding = campaign_binding(args.campaign_id)
    except ValueError as exc:
        parser.error(str(exc))
    started = time.monotonic_ns()
    transport = None
    temporary = None
    service = None
    client = None
    journal_stream = None
    report_stream = None
    report = {"schema": "hepta.hia.agent.qualification.v1", "status": "started",
              "campaign": binding,
              "client_source_sha256": sha256(Path(__file__).read_bytes()).hexdigest(),
              "calls": [], "formal_endpoint_qualified": False,
              "current_agent_tool_discovery_established": False}

    def save_report():
        if report_stream is not None:
            report_stream.seek(0)
            json.dump(report, report_stream, indent=2, ensure_ascii=False)
            report_stream.write("\n")
            report_stream.truncate()
            report_stream.flush()
            os.fsync(report_stream.fileno())

    def journal(event):
        journal_stream.write(json_bytes(event) + b"\n")
        journal_stream.flush()
        os.fsync(journal_stream.fileno())

    try:
        # Refuse existing evidence before starting a transport or opening the
        # service store. A replay uses the same campaign and a new output path.
        args.output.parent.mkdir(parents=True, exist_ok=True)
        report_stream = args.output.open("x", encoding="utf-8")
        os.fchmod(report_stream.fileno(), 0o600)
        journal_path = args.output.with_name(args.output.name + ".calls.jsonl")
        journal_stream = journal_path.open("xb")
        os.fchmod(journal_stream.fileno(), 0o600)
        report["call_journal"] = str(journal_path)
        save_report()
        if args.mcp_command_json:
            command = json.loads(args.mcp_command_json)
            if not isinstance(command, list) or not command or not all(isinstance(x, str) for x in command):
                parser.error("--mcp-command-json must be a nonempty JSON array of argv strings")
            transport = MCPStdio(command, cwd=args.cwd)
            listing = transport.list_tools()
            client = ToolClient(transport.call, journal=journal)
            mode = "actual_hepta_runtime_stdio_mcp"
            names = {tool["name"] for tool in listing}
            if not set(client.tools) <= names:
                raise QualificationFailure("runtime tools/list is missing HIA tools")
        else:
            from hepta.hia_agent_service import HIAAgentService
            if args.state_root is None:
                temporary = tempfile.TemporaryDirectory(prefix="hia-agent-qualification-")
                args.state_root = Path(temporary.name)
            service = HIAAgentService(args.state_root)
            client = ToolClient(service.call, journal=journal)
            listing = []
            mode = "in_process_domain_service"
        report["mode"] = mode
        session = Session(client, prefix=binding["request_prefix"])
        result = scripted_loop(session, target_slot=binding["target_slot"])
        report.update({"status": "passed", "mode": mode,
            "elapsed_ns": str(time.monotonic_ns() - started),
            "tool_names_observed": sorted({record["tool"] for record in client.records}),
            "tool_call_count": len(client.records), "catalog_sha256": session.catalog_sha256,
            "tools_list": listing, "scenario": result, "calls": client.records,
            "claims": {"scripted_integration_observed": True,
                "fresh_model_learning_test_performed": False,
                "model_training_exposure_known": False,
                "universal_backend_refinement_proved": False,
                "net_optimization_benefit_proved": False}})
        save_report()
        print(json.dumps({"status": "passed", "mode": mode,
                          "campaign": binding, "calls": len(client.records),
                          "output": str(args.output)}))
    except BaseException as exc:
        report.update(status="failed", error_type=type(exc).__name__, error=str(exc),
                      elapsed_ns=str(time.monotonic_ns() - started))
        raise
    finally:
        if client is not None:
            report["calls"] = client.records
            report["tool_call_count"] = len(client.records)
        if transport is not None:
            report["mcp_initialize"] = transport.initialized
            report["mcp_protocol_records"] = transport.protocol_records
        try:
            save_report()
        finally:
            if journal_stream is not None:
                journal_stream.close()
            if report_stream is not None:
                report_stream.close()
            if transport is not None:
                transport.close()
            if service is not None:
                service.close()
            if temporary is not None:
                temporary.cleanup()


if __name__ == "__main__":
    main()
