# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""ROOT-OWNED OFFLINE HARNESS, definitions only; SOURCE_ONLY_NOT_EXECUTED.
Requires real qualified native callbacks and original parameter patch lease.
All data below is a fixed 32-byte SYNTHETIC fixture, never a model/checkpoint.
No reference implementation may substitute for native callbacks.
"""
from __future__ import annotations
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import json
import os
import sys

from owner_metadata_v2 import OwnerRejected, wire
from paged_owner import PagedF32Owner
from native_owner_integration import (
    NativeControlledPagedF32Owner, LeasedNativeControl, NativeAnswer,
    VerifiedQuality, VerifiedQuiescentParent, FACT_ROLES, RECOVERY_ROLES, frozen,
)

PARENT = bytes.fromhex("0000803f00000040000080400000004100008041000000420000804200000043")
CANDIDATE = bytes.fromhex("0000803f00004040000080400000004100008041000000420000804200000043")
EDITS = [[1, 0x40000000, 0x40400000]]
PLANNED = (
    "native_commit_and_exact_replay", "strict_rejection_full_parent",
    "false_quality_receipt", "stale_head", "same_key_changed_request",
    "lost_real_COMMIT_response_and_database_reopen",
    "unknown_inverse_closed_scope_recovery", "noncanonical_native_return",
    "legacy_pending_stage_refused",
)

@dataclass(frozen=True)
class OfflineNativeEnvironment:
    backend: object
    parameter_lease: dict
    parameter_mode: str
    native_control: LeasedNativeControl
    root_binding: dict

class TracedBackend:
    def __init__(self, backend):
        self.backend, self.calls = backend, []
    def read(self, ref):
        return self.backend.read(ref)
    def put(self, data, kind, metadata):
        return self.backend.put(data, kind, metadata)
    def invoke(self, lease, function, arguments):
        result = self.backend.invoke(lease, function, arguments)
        self.calls.append(frozen({"kind": "invoke", "lease": lease, "function": function,
                                  "arguments": arguments, "result": result}))
        return result
    def scalar_batch(self, lease, arguments):
        result = self.backend.scalar_batch(lease, arguments)
        self.calls.append(frozen({"kind": "scalar_batch", "lease": lease,
                                  "arguments": arguments, "result": result}))
        return result

class TracedControl:
    def __init__(self, control):
        self.control, self.calls = control, []
        self.corrupt_next_transition = False
    @property
    def identity(self):
        return self.control.identity
    def transition(self, arguments):
        result = self.control.transition(arguments)
        self.calls.append(frozen(result.receipt))
        if self.corrupt_next_transition:
            self.corrupt_next_transition = False
            return NativeAnswer(True, result.receipt)  # Negative control after REAL call.
        return result
    def acceptance(self, arguments):
        result = self.control.acceptance(arguments)
        self.calls.append(frozen(result.receipt))
        return result

class OfflineFixtureIssuer:
    """Pinned synthetic records registered only by this root-owned harness.
    No Hepta metric issuer or authorization is implemented here.
    """
    def __init__(self, backend):
        self.backend, self.registered, self.calls = backend, {}, 0
    @property
    def identity(self):
        return {"schema": "hepta.wsp.offline-fixture-issuer.v1",
                "scope": "SYNTHETIC_FIXED_WORDS_ONLY_NO_HEPTA_QUALITY"}
    def register(self, owner, key, expected, positive):
        raw = wire({"schema": "hepta.wsp.offline-fixture-evidence.v1",
                    "case": key, "positive_fixture": positive, "model_quality": False})
        ref = self.backend.put(raw, "offline-only-wsp-fixture-evidence", {"scope": self.identity})
        binding = owner.evidence_binding(key, expected, ref)
        numbers = (104, 1, 100, 1, 1) if positive else (100, 0, 100, 0, 1)
        facts = tuple((role, self.backend.put(wire({
            "schema": "hepta.wsp.offline-fixture-fact.v1", "role": role,
            "binding_sha256": sha256(wire(binding)).hexdigest(), "numbers": list(numbers),
            "scope": "SYNTHETIC_ONLY", "actual_model_measurement": False}),
            "offline-only-wsp-fixture-fact", {"role": role})) for role in FACT_ROLES)
        self.registered[ref["sha256"]] = (raw, wire(binding), numbers, facts)
        return ref
    def verify(self, raw, reference, binding):
        self.calls += 1
        row = self.registered.get(reference["sha256"])
        if row is None or row[0] != raw or row[1] != wire(binding):
            raise OwnerRejected("E_FIXTURE_FALSE_EVIDENCE", "not an originally registered complete synthetic fixture")
        for _role, ref in row[3]:
            if sha256(self.backend.read(ref)).hexdigest() != ref["sha256"]:
                raise OwnerRejected("E_FIXTURE_FACT", "original complete fixture fact changed")
        return VerifiedQuality(row[1], row[2], row[3], None)

class OfflineClosedScopeIssuer:
    """Only the caught-exception/closed-owner scope of THIS sequential harness.
    Not a general Runtime process observer; not valid for a live intent owner.
    """
    def __init__(self, backend):
        self.backend, self.registered, self.calls = backend, {}, 0
    @property
    def identity(self):
        return {"schema": "hepta.wsp.offline-closed-scope-issuer.v1",
                "scope": "CAUGHT_METHOD_EXIT_THEN_ORIGINAL_CONNECTION_CLOSED_ONLY"}
    def register_after_closed_method(self, owner, key, closed_record):
        assert closed_record["method_exception_caught"] is True
        assert closed_record["original_owner_connection_closed"] is True
        assert closed_record["no_background_controller_in_fixture"] is True
        for call in closed_record["parameter_calls"]:
            assert call["result"].get("termination_confirmed") is True
        for call in closed_record["control_calls"]:
            assert call["invocation"].get("termination_confirmed") is True
        binding = owner.recovery_binding(key)
        active = self.backend.read(binding["active_parent"])
        assert active == PARENT
        facts = tuple((role, self.backend.put(wire({
            "schema": "hepta.wsp.offline-closed-scope-fact.v1", "role": role,
            "binding": binding, "closed_record": closed_record,
            "active_parent_sha256": sha256(active).hexdigest(),
            "general_runtime_observer": False}),
            "offline-only-wsp-recovery-fact", {"role": role})) for role in RECOVERY_ROLES)
        raw = wire({"schema": "hepta.wsp.offline-recovery-evidence.v1",
                    "key": key, "binding_sha256": sha256(wire(binding)).hexdigest()})
        ref = self.backend.put(raw, "offline-only-wsp-recovery-evidence", {})
        self.registered[ref["sha256"]] = (raw, wire(binding), facts)
        return ref
    def verify(self, raw, reference, binding):
        self.calls += 1
        row = self.registered.get(reference["sha256"])
        if row is None or row[0] != raw or row[1] != wire(binding):
            raise OwnerRejected("E_FIXTURE_RECOVERY", "closed fixture scope is not the original operation")
        return VerifiedQuiescentParent(row[1], row[2])

class LostCommitReply(RuntimeError):
    pass

class LoseActualCommitReturn:
    """Failure injection AFTER real SQLite COMMIT, never a simulated database."""
    def __init__(self, connection, key):
        self.connection, self.key, self.fired = connection, key, False
    def __getattr__(self, name):
        return getattr(self.connection, name)
    def execute(self, statement, parameters=()):
        result = self.connection.execute(statement, parameters)
        if statement == "COMMIT" and not self.fired:
            row = self.connection.execute("SELECT phase FROM operations WHERE request_key=?",
                                          (self.key,)).fetchone()
            if row is not None and row["phase"] == "complete":
                self.fired = True
                raise LostCommitReply("actual SQLite COMMIT succeeded; reply deliberately lost")
        return result

class LostInverseReturn(RuntimeError):
    pass

class LoseInverseOwner(NativeControlledPagedF32Owner):
    """Delegates original native _apply first, then drops one inverse return."""
    def __init__(self, *args, **kwargs):
        self.drop_next_apply = False
        super().__init__(*args, **kwargs)
    def _apply(self, mode, lease, before, edits):
        value = super()._apply(mode, lease, before, edits)
        if self.drop_next_apply:
            self.drop_next_apply = False
            raise LostInverseReturn("real private inverse completed; caller result deliberately lost")
        return value

def expect_error(code, function):
    try:
        function()
    except OwnerRejected as exc:
        assert exc.code == code, (code, exc.code)
        return {"code": exc.code, "message": str(exc)}
    raise AssertionError("expected rejection: " + code)

def run_suite(output_directory, environment: OfflineNativeEnvironment):
    """Root invokes only after source/AST/actual plan/native artifacts are frozen."""
    if not __debug__ or sys.flags.optimize != 0:
        raise RuntimeError("OFFLINE_HARNESS_REQUIRES_NONOPTIMIZED_ASSERTIONS")
    assert type(environment) is OfflineNativeEnvironment
    assert type(environment.native_control) is LeasedNativeControl
    assert environment.parameter_mode in ("scalar", "buffer")
    output = Path(output_directory)
    assert output.is_absolute() and not output.exists()
    output.mkdir(mode=0o700, parents=False)
    backend = TracedBackend(environment.backend)
    control = TracedControl(environment.native_control)
    issuer = OfflineFixtureIssuer(backend)
    recovery = OfflineClosedScopeIssuer(backend)
    records = []
    open_owners = []

    def fresh(name, owner_class=NativeControlledPagedF32Owner):
        path = output / (name + ".sqlite")
        assert not path.exists()
        owner = owner_class(path, backend, native_control=control, quality_issuer=issuer)
        open_owners.append(owner)
        ref = backend.put(PARENT, "offline-only-wsp-parent", {
            "fixture": name, "scope": "SYNTHETIC_32_BYTES_NO_MODEL"})
        binding = {"dtype": "f32le", "shape": [8], "initial_sha256": ref["sha256"],
                   "tensor_name": "__offline__.eight_words", "inference_representation": "flat_fixture",
                   "inference_equivalence_attested": False}
        head = owner.initialize(ref, binding)
        staged = owner.stage(name + "-stage", head, environment.parameter_lease,
                             EDITS, candidate_sha256=sha256(CANDIDATE).hexdigest(),
                             mode=environment.parameter_mode)
        assert staged["status"] == "staged"
        assert owner.read(owner.inspect()["artifact"]) == PARENT
        return path, owner, head, staged

    def stamp():
        return (len(backend.calls), len(control.calls), issuer.calls, recovery.calls)

    def done(name, details):
        records.append({"name": name, "passed": True, **details})

    report = {"schema": "hepta.wsp.native-owner-offline-suite.v1", "status": "started",
              "complete": False, "planned_cases": list(PLANNED),
              "root_binding": frozen(environment.root_binding),
              "native_control_binding": control.identity,
              "parameter_lease": frozen(environment.parameter_lease),
              "parameter_mode": environment.parameter_mode,
              "real_native_required": True, "synthetic_fixture_only": True,
              "production_applied": False, "Hepta_quality_gain": None}
    try:
        name = PLANNED[0]
        _path, owner, parent, stage = fresh(name)
        key, expected = name + "-decide", stage["head"]
        evidence = issuer.register(owner, key, expected, True)
        result = owner.decide(key, expected, evidence)
        assert result["status"] == "quality_accepted"
        assert result["native_control"]["native_intent_phase"] == 3
        assert owner.read(owner.inspect()["artifact"]) == CANDIDATE
        original = wire(result)
        observation = owner.observe_control(key)
        assert observation["native_terminal_phase"] == 4
        assert wire(json.loads(owner.db.execute("SELECT reply FROM operations WHERE request_key=?",
                                               (key,)).fetchone()["reply"])) == original
        before = stamp()
        assert wire(owner.decide(key, expected, evidence)) == original
        assert wire(owner.stage(name + "-stage", parent, environment.parameter_lease, EDITS,
            candidate_sha256=sha256(CANDIDATE).hexdigest(), mode=environment.parameter_mode)) == wire(stage)
        assert stamp() == before
        done(name, {"reply": result, "postcommit_observation": observation, "replay_callbacks_added": 0})

        name = PLANNED[1]
        _path, owner, _parent, stage = fresh(name)
        key, expected = name + "-decide", stage["head"]
        evidence = issuer.register(owner, key, expected, False)
        result = owner.decide(key, expected, evidence)
        assert result["status"] == "quality_rejected_rolled_back"
        assert result["native_control"]["native_intent_phase"] == 5
        assert owner.read(result["restored_artifact"]) == PARENT
        assert owner.read(owner.inspect()["artifact"]) == PARENT
        observation = owner.observe_control(key)
        assert observation["native_terminal_phase"] == 6
        done(name, {"reply": result, "postcommit_observation": observation,
                    "all_32_parent_bytes_equal": True})

        name = PLANNED[2]
        _path, owner, _parent, stage = fresh(name)
        false_ref = backend.put(wire({"accepted": True, "evidence_mask": 31,
                                     "evaluation_complete": True}), "offline-forged-receipt", {})
        before = (len(backend.calls), len(control.calls))
        rejection = expect_error("E_FIXTURE_FALSE_EVIDENCE",
                                 lambda: owner.decide(name + "-decide", stage["head"], false_ref))
        assert (len(backend.calls), len(control.calls)) == before
        assert wire(owner.inspect()) == wire(stage["head"])
        done(name, {"rejection": rejection, "caller_flags_produced_no_native_acceptance": True})

        name = PLANNED[3]
        _path, owner, parent, stage = fresh(name)
        before = stamp()
        rejection = expect_error("E_WSP_STALE", lambda: owner.stage(name + "-stale", parent,
            environment.parameter_lease, EDITS, candidate_sha256=sha256(CANDIDATE).hexdigest(),
            mode=environment.parameter_mode))
        assert stamp() == before
        done(name, {"rejection": rejection})

        name = PLANNED[4]
        _path, owner, parent, stage = fresh(name)
        before = stamp()
        rejection = expect_error("E_WSP_REQUEST_CONFLICT", lambda: owner.stage(name + "-stage", parent,
            environment.parameter_lease, [[1, 0x40000000, 0x40800000]],
            candidate_sha256=sha256(CANDIDATE).hexdigest(), mode=environment.parameter_mode))
        assert stamp() == before
        done(name, {"rejection": rejection})

        name = PLANNED[5]
        path, owner, parent, stage = fresh(name)
        key, expected = name + "-decide", stage["head"]
        evidence = issuer.register(owner, key, expected, True)
        proxy = LoseActualCommitReturn(owner.db, key)
        owner.db = proxy
        try:
            owner.decide(key, expected, evidence)
        except LostCommitReply:
            pass
        else:
            raise AssertionError("actual COMMIT reply loss injection did not fire")
        assert proxy.fired
        stored = owner.db.execute("SELECT phase,reply FROM operations WHERE request_key=?", (key,)).fetchone()
        assert stored["phase"] == "complete"
        expected_reply = json.loads(stored["reply"])
        assert owner.read(owner.inspect()["artifact"]) == CANDIDATE
        owner.close()
        open_owners.remove(owner)
        before = stamp()
        # Real database reopen; no native or evidence callbacks even available.
        reopened = NativeControlledPagedF32Owner(path, backend)
        open_owners.append(reopened)
        replay = reopened.decide(key, expected, evidence)
        assert wire(replay) == wire(expected_reply)
        assert stamp() == before
        done(name, {"real_COMMIT_then_exception": True, "replayed_reply": replay,
                    "database_connection_reopened": True, "replay_callbacks_added": 0})

        name = PLANNED[6]
        path, owner, _parent, stage = fresh(name, LoseInverseOwner)
        key, expected = name + "-decide", stage["head"]
        evidence = issuer.register(owner, key, expected, False)
        start_parameter, start_control = len(backend.calls), len(control.calls)
        owner.drop_next_apply = True
        try:
            owner.decide(key, expected, evidence)
        except LostInverseReturn:
            pass
        else:
            raise AssertionError("inverse return loss did not fire")
        assert owner.db.execute("SELECT phase FROM operations WHERE request_key=?", (key,)).fetchone()["phase"] == "unknown"
        reserved = owner.inspect()
        assert reserved["reservation"] == key and owner.read(reserved["artifact"]) == PARENT
        before = stamp()
        expect_error("E_WSP_UNKNOWN", lambda: owner.decide(key, expected, evidence))
        expect_error("E_WSP_BUSY", lambda: owner.stage(name + "-new-key", reserved,
            environment.parameter_lease, EDITS, candidate_sha256=sha256(CANDIDATE).hexdigest(),
            mode=environment.parameter_mode))
        expect_error("E_WSP_RECOVERY_OBSERVER_MISSING", lambda: owner.recover_original(key, evidence))
        assert stamp() == before
        closed = {"method_exception_caught": True, "original_owner_connection_closed": True,
                  "no_background_controller_in_fixture": True,
                  "parameter_calls": frozen(backend.calls[start_parameter:]),
                  "control_calls": frozen(control.calls[start_control:]),
                  "scope": "this sequential test method only, not a Runtime crash observer"}
        owner.close()
        open_owners.remove(owner)
        reopened = NativeControlledPagedF32Owner(path, backend, native_control=control,
                                                recovery_issuer=recovery)
        open_owners.append(reopened)
        before_false_recovery = (len(backend.calls), len(control.calls))
        reserved_before = wire(reopened.inspect())
        expect_error("E_FIXTURE_RECOVERY", lambda: reopened.recover_original(key, evidence))
        assert wire(reopened.inspect()) == reserved_before
        assert (len(backend.calls), len(control.calls)) == before_false_recovery
        recovery_ref = recovery.register_after_closed_method(reopened, key, closed)
        patch_calls = len(backend.calls)
        result = reopened.recover_original(key, recovery_ref)
        assert result["status"] == "original_unknown_quiescent_parent_recovered"
        assert result["native_inverse_replayed"] is False
        assert len(backend.calls) == patch_calls
        assert reopened.read(reopened.inspect()["artifact"]) == PARENT
        observation = reopened.observe_control(key)
        assert observation["native_terminal_phase"] == 6
        before = stamp()
        assert wire(reopened.recover_original(key, recovery_ref)) == wire(result)
        assert stamp() == before
        done(name, {"reply": result, "postcommit_observation": observation,
                    "no_new_key_or_inverse_replay": True})

        name = PLANNED[7]
        path = output / (name + ".sqlite")
        owner = NativeControlledPagedF32Owner(path, backend, native_control=control)
        open_owners.append(owner)
        ref = backend.put(PARENT, "offline-only-native-return-parent", {})
        parent = owner.initialize(ref, {"dtype": "f32le", "shape": [8],
            "initial_sha256": ref["sha256"], "tensor_name": "__offline__.native_return",
            "inference_representation": "flat_fixture", "inference_equivalence_attested": False})
        control.corrupt_next_transition = True
        try:
            owner.stage(name, parent, environment.parameter_lease, EDITS,
                candidate_sha256=sha256(CANDIDATE).hexdigest(), mode=environment.parameter_mode)
        except RuntimeError as exc:
            assert str(exc) == "NATIVE_TRANSITION_DID_NOT_MATCH_FROZEN_CONTRACT"
        else:
            raise AssertionError("bool native return was accepted")
        assert owner.inspect()["reservation"] == name
        assert owner.read(owner.inspect()["artifact"]) == PARENT
        done(name, {"bool_not_accepted_as_int": True, "original_reservation_retained": True})

        name = PLANNED[8]
        path = output / (name + ".sqlite")
        legacy = PagedF32Owner(path, backend, quality_validator=lambda _raw: {})
        ref = backend.put(PARENT, "offline-only-legacy-parent", {})
        parent = legacy.initialize(ref, {"dtype": "f32le", "shape": [8],
            "initial_sha256": ref["sha256"], "tensor_name": "__offline__.legacy",
            "inference_representation": "flat_fixture", "inference_equivalence_attested": False})
        stage = legacy.stage(name + "-stage", parent, environment.parameter_lease, EDITS,
            candidate_sha256=sha256(CANDIDATE).hexdigest(), mode=environment.parameter_mode)
        legacy.close()
        owner = NativeControlledPagedF32Owner(path, backend, native_control=control, quality_issuer=issuer)
        open_owners.append(owner)
        false_ref = backend.put(b"{}", "offline-only-legacy-decision", {})
        before = stamp()
        rejection = expect_error("E_WSP_NATIVE_BINDING",
                                 lambda: owner.decide(name + "-decide", stage["head"], false_ref))
        assert stamp() == before
        done(name, {"rejection": rejection})

        assert tuple(row["name"] for row in records) == PLANNED
        report.update(status="COMPLETE_OFFLINE_NATIVE_OWNER_CONTROLS", complete=True)
    except BaseException as exc:
        report.update(status="FAILED_PARTIAL_NO_INTEGRATION_CLAIM",
                      error={"type": type(exc).__name__, "message": str(exc)})
        raise
    finally:
        for owner in open_owners:
            owner.close()
        report.update(cases=records, cases_completed=len(records),
                      parameter_calls=backend.calls, control_calls=control.calls,
                      fixture_quality_issuer_calls=issuer.calls,
                      fixture_recovery_issuer_calls=recovery.calls)
        with (output / "RESULT.json").open("xb") as stream:
            stream.write(json.dumps(report, sort_keys=True, indent=2, allow_nan=False).encode() + b"\n")
            stream.flush()
            os.fsync(stream.fileno())
    return report
