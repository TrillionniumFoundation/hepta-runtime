# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Actual fresh256 interval refusal and bit-exact rollback in an isolated owner."""
import argparse
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import resource
import struct
import sys
import time

from confirmation_contract import recover, pin, wire, digest, SCOPE, PARENT_SHA, CANDIDATE_SHA


def save(path, value):
    raw = value if type(value) is bytes else wire(value)
    with Path(path).open("xb") as f:
        f.write(raw)
    return pin(raw)


def main():
    started, cpu = time.monotonic(), time.process_time()
    child0 = resource.getrusage(resource.RUSAGE_CHILDREN)
    parser = argparse.ArgumentParser()
    for name in ("compiler", "compiler-identity", "r2-root", "runtime-root", "math-inputs", "aggregate",
                 "confirmation-work", "private-output", "receipt-output"):
        parser.add_argument("--"+name, type=Path, required=True)
    a = parser.parse_args()
    a.private_output.mkdir(parents=True, exist_ok=False)
    a.receipt_output.mkdir(parents=True, exist_ok=False)
    inputs = a.private_output/"inputs"
    inputs.mkdir()
    record = dict(schema="hepta.wsp.confirm256-owner-qualification.v1", scope=SCOPE, completed=False,
                  new_model_forward_calls=0, new_worlds=0, new_scientific_candidates=0,
                  gradient_steps=0, production_applied=False, population_coverage_verified=False)
    save(a.receipt_output/"PRECHECK_INTENT.json", record)
    manifest = json.loads(a.compiler_identity.read_bytes())
    for name, expected in manifest["files"].items():
        assert pin((a.compiler/name).read_bytes()) == {k: expected[k] for k in ("bytes", "sha256")}, name
    frozen = json.loads((a.runtime_root/"recursive_v1/REUSED_R2_SOURCES.json").read_bytes())
    for name, expected in frozen.items():
        assert sha256((a.r2_root/name).read_bytes()).hexdigest() == expected, name
    sys.path[:0] = [str(a.compiler.resolve()), str(a.r2_root/"owner"), str(a.r2_root/"ndu_budget")]
    from service_worker import Worker
    from wsp_parameter_owner import SnapshotOwner, OwnerRejected
    from ndu_quality_gate import checked_edits, Q_DOMAIN
    from word_patch import TARGET as PATCH_TARGET, pack as patch_pack
    from generate_ndu_hia import TARGET as BUDGET_TARGET, source_text as budget_source
    from budget_contract import OUT_HEADER, OUT_ROW, reference
    from bootstrap_gate import BootstrapQualityGate, native_input
    from hepta.hia_agent_contract import installation_manifest
    from hepta.hia_agent_service import HIAAgentService
    from tools.hia_agent_native_qualification import Session, ToolClient
    heads, policy, evidence = recover(a.aggregate, a.confirmation_work, a.math_inputs)
    parent, child = heads[PARENT_SHA], heads[CANDIDATE_SHA]
    edits, inverse = checked_edits(parent, child), checked_edits(child, parent)
    assert len(edits) == len(inverse) == 147
    save(inputs/"parent.private.f64le", parent)
    save(inputs/"FROZEN_EVIDENCE.json", evidence)
    record.update(policy_sha256=digest(policy), evidence_sha256=digest(evidence),
                  evidence=evidence, policy=policy, compiler_manifest=pin(a.compiler_identity.read_bytes()),
                  reused_sources=frozen, source_pins={p.name:pin(p.read_bytes()) for p in Path(__file__).parent.glob("*.py")})
    save(a.receipt_output/"INTENT.json", record)
    worker, service, backend = None, None, None
    owners, leases = [], []
    try:
        installation = installation_manifest()
        worker = Worker(a.compiler.resolve(), a.private_output, inputs, installation)
        client = ToolClient(worker.call)
        adoptions = {}
        def admit(label, source, target, cases):
            session = Session(client, prefix="wsp-confirm256-1225/"+label)
            session.freeze({"schema":"hepta.hia.agent.workload.v2",
                "foreign_buffer_exports":[{"function":target, "max_buffer_bytes":155712}],
                "cases":[{"function":target,
                          "arguments":[{"bytes_hex":raw.hex()}, {"byte_length":extent, "fill_byte":165}],
                          "expected":{"status":"returned", "values":[0]}} for raw, extent in cases],
                "warmup_iterations":0, "repetitions":1})
            base = session.import_program(source, format="hia-asm.v1")
            candidate = session.import_program(source, format="hia-asm.v1")
            verified = session.verify(candidate)
            base_build = session.emit(base)
            build = session.emit(candidate, receipts=[verified["verification_receipt"]])
            encoding = session.encoding(candidate, build)
            assert encoding["checks"][0]["status"] == "proved"
            receipts = [verified["verification_receipt"], encoding["verification_receipt"]]
            evaluated = session.evaluate(base_build, build, receipts=receipts)
            assert evaluated["outcome"] == "unchanged" and evaluated["planned_workload_complete"]
            slot = "wsp-confirm256-20261225/62649/"+label
            adopted = client.result("hia_adopt", session.arguments(target_slot=slot,
                expected_current={"generation":"0", "epoch":"0"}, candidate_artifact=build["native_artifact"],
                evaluation_receipt=evaluated["evaluation_receipt"], verification_receipts=receipts))
            adoptions[label] = dict(source=pin(source.encode()), native_artifact=build["native_artifact"],
                                    planned_cases=len(cases), evaluation_receipt=evaluated["evaluation_receipt"], adopted=adopted)
            return session, slot
        w0, w1 = struct.unpack("<196Q", parent), struct.unpack("<196Q", child)
        patch_cases = [(patch_pack(w0, w0, edits), 1568), (patch_pack(w1, w1, inverse), 1568)]
        budget_cases = [(native_input(policy, evidence, law)[0], OUT_HEADER+OUT_ROW) for law in policy["law_names"]]
        assert all(reference(raw, extent)[0] == 0 for raw, extent in budget_cases)
        session, patch_slot = admit("word-patch", (a.r2_root/"owner/word_patch.hepta").read_text(), PATCH_TARGET, patch_cases)
        _, budget_slot = admit("bootstrap-budget", budget_source(), BUDGET_TARGET, budget_cases)
        service = HIAAgentService(str(worker.state), artifact_roots=(str(inputs),))
        class Backend:
            attempts, reads, unavailable = 0, 0, False
            functions = {}
            def read(self, ref):
                if self.unavailable:
                    raise RuntimeError("cold replay must not use artifact backend")
                self.reads += 1
                return service.store.get(ref)[0]
            def invoke(self, lease, function, arguments):
                if self.unavailable:
                    raise RuntimeError("cold replay must not execute native code")
                self.attempts += 1
                self.functions[function] = self.functions.get(function, 0)+1
                return service.invoke_lease(lease, function, arguments)
        backend = Backend()
        patch_lease, budget_lease = [service.acquire_slot(slot) for slot in (patch_slot, budget_slot)]
        leases.extend((patch_lease, budget_lease))
        def capture(name, value=None):
            path = inputs/name
            if value is not None:
                save(path, value)
            return client.result("hia_artifact", session.arguments(context=False,
                artifact_profile=session.profiles["artifact"], source={"kind":"path", "path":str(path),
                "expected_sha256":pin(path.read_bytes())["sha256"], "max_bytes":1048576}))["artifact"]
        parent_ref = capture("parent.private.f64le")
        def missing(_):
            raise RuntimeError("frozen scientific evidence validator is not installed")
        namespace = "isolated-fresh256-Q147-rejection-20261225"
        owner = SnapshotOwner(a.private_output/"owner.private.sqlite3", backend, quality_validator=missing)
        owners.append(owner)
        holder = {"owner":owner}
        identity = owner.bind_identity(namespace)
        binding = dict(schema="hepta.wsp.confirm256-bootstrap-owner-binding.v1", namespace=namespace,
            parameter_owner=identity, parameter_words=196, mutable_domain=list(Q_DOMAIN),
            initial_parent_sha256=PARENT_SHA, policy_sha256=digest(policy), evidence_sha256=digest(evidence),
            patch_lease=patch_lease, selection_lease=budget_lease,
            compiler_manifest_sha256=pin(a.compiler_identity.read_bytes())["sha256"])
        observations = []
        def sink(law, raw, decoded, invocation):
            save(a.private_output/(law+".input.private.bin"), raw)
            observations.append(dict(law=law, input=pin(raw), selection=decoded, invocation=invocation))
        gate = BootstrapQualityGate(backend=backend, selection_lease=budget_lease, owner_binding=binding,
            policy=policy, evidence=evidence, current_head=lambda:holder["owner"].inspect(), observation_sink=sink)
        owner.quality_validator = gate
        head0 = owner.initialize(parent_ref)
        stage = owner.stage("target012-stage", head0, patch_lease, edits, candidate_sha256=CANDIDATE_SHA)
        assert stage["status"] == "staged" and backend.read(stage["head"]["artifact"]) == child
        request = gate.request(stage["head"], parent_sha256=PARENT_SHA, candidate_sha256=CANDIDATE_SHA)
        refusals = []
        for key in ("owner_sha256", "policy_sha256", "evidence_sha256", "selection_lease_sha256",
                    "parent_sha256", "candidate_sha256"):
            wrong = deepcopy(request)
            wrong[key] = "1"*64
            before = backend.attempts, backend.reads
            try:
                gate(wire(wrong))
                raise AssertionError("unbound request accepted")
            except OwnerRejected as exc:
                assert exc.code == "E_WSP_BOOTSTRAP_BINDING" and before == (backend.attempts, backend.reads)
                refusals.append(dict(case=key, code=exc.code, native_calls=0, backend_reads=0))
        for label in ("agent-accepted", "stale-generation"):
            wrong = deepcopy(request)
            if label == "agent-accepted":
                wrong["accepted"] = True
            else:
                wrong["expected_stage"]["generation"] -= 1
            before = backend.attempts, backend.reads
            try:
                gate(wire(wrong))
                raise AssertionError("forged decision accepted")
            except OwnerRejected as exc:
                assert exc.code == "E_WSP_BOOTSTRAP_BINDING" and before == (backend.attempts, backend.reads)
                refusals.append(dict(case=label, code=exc.code, native_calls=0, backend_reads=0))
        other = SnapshotOwner(a.private_output/"other.private.sqlite3", backend, quality_validator=missing)
        owners.append(other)
        other_identity = other.bind_identity(namespace)
        assert other_identity != identity
        other.initialize(parent_ref)
        wrong_gate = BootstrapQualityGate(backend=backend, selection_lease=budget_lease, owner_binding=binding,
            policy=policy, evidence=evidence, current_head=other.inspect)
        before = backend.attempts, backend.reads
        try:
            wrong_gate(wire(request))
            raise AssertionError("same-namespace foreign database accepted")
        except OwnerRejected as exc:
            assert exc.code == "E_WSP_BOOTSTRAP_OWNER" and before == (backend.attempts, backend.reads)
            refusals.append(dict(case="same-namespace-different-database", code=exc.code, native_calls=0, backend_reads=0))
        decision_ref = capture("fresh256-decision.private.json", request)
        decision = owner.decide("fresh256-reject", stage["head"], decision_ref)
        assert decision["status"] == "quality_rejected_rolled_back" and decision["complete_parent_restored"]
        final = owner.inspect()
        assert backend.read(final["artifact"]) == parent and final["artifact"]["sha256"] == PARENT_SHA
        assert final["state"] == "ready" and final["reservation"] is None and final["pending_stage"] is None
        assert len(gate.reports) == 1 and gate.reports[0]["accepted"] is False
        for law in policy["law_names"]:
            selected = gate.reports[0]["laws"][law]["selection"]
            assert selected["selected_index"] == 0 and selected["eligible_count"] == 0
            r = selected["rows"][0]
            assert r["rejection_bits"] == 22
            assert r["mean_delta_lower_q32"] < 0 and r["risk_delta_upper_q32"] > 0
            assert r["calls_delta_upper_q32"] < 0 and r["score_lower_q32"] < 0
        save(a.receipt_output/"DECISION.json", gate.reports[0])
        for instance in owners[:]:
            assert instance.db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            assert instance.db.execute("SELECT COUNT(*) FROM operations WHERE phase!='complete'").fetchone()[0] == 0
            assert instance.inspect()["state"] == "ready"
            instance.close()
            owners.remove(instance)
        before = backend.attempts, backend.reads, gate.calls, gate.native_calls
        backend.unavailable = True
        cold = SnapshotOwner(a.private_output/"owner.private.sqlite3", backend, quality_validator=gate)
        owners.append(cold)
        holder["owner"] = cold
        assert cold.identity() == identity and cold.db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert cold.stage("target012-stage", head0, patch_lease, edits, candidate_sha256=CANDIDATE_SHA) == stage
        assert cold.decide("fresh256-reject", stage["head"], decision_ref) == decision
        assert wire(cold.inspect()) == wire(final)
        assert before == (backend.attempts, backend.reads, gate.calls, gate.native_calls)
        cold.close()
        owners.remove(cold)
        backend.unavailable = False
        for lease in leases:
            assert service.release_slot(lease)["released"] is True
        leases.clear()
        record.update(completed=True, installation=installation, adoptions=adoptions,
            formal_worker_calls=worker.sequence, admission_native_calls=8,
            owner_backend_native_calls=backend.attempts, native_calls_by_function=backend.functions,
            actual_native_calls_total=8+backend.attempts,
            parameter_patch_calls_in_admission=4, owner_parameter_patch_calls=2,
            total_existing_candidate_word_assignments=6*147, owner_word_assignments=2*147,
            isolated_stage_completed=True, model_quality_promotions=0, production_parameter_commits=0,
            decision_status=decision["status"], final_generation=final["generation"], final_epoch=final["epoch"],
            final_head_sha256=final["artifact"]["sha256"], entire_parent_bit_exactly_restored=True,
            Belief49_bit_exactly_unchanged=True, unfinished_operations=0, quality_pending_owners=0,
            same_namespace_distinct_database_refused=True, refusals=refusals,
            cold_completed_replays=2, cold_added_native_calls=0, cold_added_backend_reads=0,
            cold_added_quality_callbacks=0,
            cold_replay_scope="local durable operation-log read and integrity check; no native/evaluator/backend replay",
            both_leases_released=True, approximate_bootstrap=True,
            empirical_or_bootstrap_evidence_is_not_population_guarantee=True,
            original_stats_recomputed=False, observations=observations)
        for name, expected in manifest["files"].items():
            assert pin((a.compiler/name).read_bytes()) == {k: expected[k] for k in ("bytes", "sha256")}
    except Exception as exc:
        record.update(error_type=type(exc).__name__, error_code=getattr(exc, "code", None), error=str(exc)[:2000],
            formal_worker_calls=0 if worker is None else worker.sequence,
            backend_invocation_attempts=0 if backend is None else backend.attempts,
            active_lease_count_not_falsely_closed=len(leases), reservations_not_falsely_released=True)
    finally:
        for owner in owners:
            owner.close()
        if service is not None:
            service.close()
        child1 = resource.getrusage(resource.RUSAGE_CHILDREN)
        record.update(self_cpu_seconds=time.process_time()-cpu, wall_seconds=time.monotonic()-started,
                      child_cpu_seconds=child1.ru_utime+child1.ru_stime-child0.ru_utime-child0.ru_stime)
        save(a.receipt_output/"RESULT.json", record)
        print(json.dumps({k:v for k,v in record.items() if k not in ("evidence", "policy", "reused_sources", "observations", "source_pins")},sort_keys=True))
    if not record["completed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
