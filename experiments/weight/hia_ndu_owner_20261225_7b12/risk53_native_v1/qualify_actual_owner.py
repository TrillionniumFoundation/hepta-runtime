# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Actual first-world evidence in a real, unchanged, isolated parameter owner."""
import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import resource
import sys
import time

from risk_contract import PROFILE_SHA, MODES, canonical, pin
from generate_risk_hia import source_text
from prepare_evidence import read, load


def save(path, value):
    raw = value if type(value) is bytes else canonical(value)
    with Path(path).open("xb") as f:
        f.write(raw)
    return pin(raw)


def main():
    start, cpu = time.monotonic(), time.process_time()
    child0 = resource.getrusage(resource.RUSAGE_CHILDREN)
    parser = argparse.ArgumentParser()
    for name in ("prepared-bundle", "preparation-receipt", "lease-context", "lease-receipt", "r2-root",
                 "runtime-root", "parent-head", "private-output", "receipt-output"):
        parser.add_argument("--"+name, required=True, type=Path)
    a = parser.parse_args()
    a.private_output.mkdir(parents=True, exist_ok=False)
    a.receipt_output.mkdir(parents=True, exist_ok=False)
    result = dict(schema="hepta.risk53.actual-owner-qualification.v1", completed=False,
                  new_Actor_calls=0, new_teacher_DPs=0, new_worlds=0, new_weights=0, gradient_steps=0,
                  production_applied=False, quality_improvement_claim=False)
    save(a.receipt_output/"INTENT.json", result)
    prep, prep_pin = load(a.preparation_receipt)
    assert prep["completed"] is True
    bundle, bundle_pin = load(a.prepared_bundle, prep["bundle"])
    assert pin(canonical(bundle)) == prep["canonical_bundle"] and bundle["profile_sha256"] == PROFILE_SHA
    context, context_pin = load(a.lease_context)
    admitted, admitted_pin = load(a.lease_receipt)
    assert admitted["completed"] is True and admitted["lease_released"] is True
    assert context["source"] == admitted["source"] == pin(source_text().encode())
    assert context["native_artifact"] == admitted["native_artifact"]
    assert context["profile_sha256"] == admitted["profile_sha256"] == PROFILE_SHA
    compiler, identity_path = Path(context["compiler"]), Path(context["compiler_identity"])
    identity = json.loads(read(identity_path))
    assert pin(read(identity_path)) == admitted["compiler_manifest"]
    for name, expected in identity["files"].items():
        read(compiler/name, expected)
    dependencies = json.loads((a.runtime_root/"recursive_v1/REUSED_R2_SOURCES.json").read_bytes())
    for name, expected in dependencies.items():
        assert hashlib.sha256((a.r2_root/name).read_bytes()).hexdigest() == expected
    sys.path[:0] = [str(compiler), str(a.r2_root/"owner")]
    from wsp_parameter_owner import SnapshotOwner, OwnerRejected, wire
    from hepta.hia_agent_service import HIAAgentService
    from risk_observer import Risk53Observer, digest
    parent = read(a.parent_head, bundle["sources"]["readout"])
    service = HIAAgentService(context["state_root"], artifact_roots=(context["artifact_root"],))
    lease, observer, owners = None, None, []
    try:
        class Backend:
            attempts, reads = 0, 0
            def read(self, ref):
                self.reads += 1
                return service.store.get(ref)[0]
            def invoke(self, lease, function, arguments):
                self.attempts += 1
                return service.invoke_lease(lease, function, arguments)
        backend = Backend()
        lease = service.acquire_slot(context["slot"])
        assert lease["artifact"] == context["native_artifact"]
        parent_ref = service.store.put(parent, "risk53-owner-readout", dict(source=bundle["sources"]["parent"]))
        def no_admission(_):
            raise OwnerRejected("E_RISK53_NO_QUALITY_ADMISSION", "the read-only numerical observer cannot approve a weight edit")
        namespace = "isolated-risk53-readonly-old177-development000"
        owner = SnapshotOwner(a.private_output/"owner.private.sqlite3", backend, quality_validator=no_admission)
        owners.append(owner)
        owner_identity = owner.bind_identity(namespace)
        head = owner.initialize(parent_ref)
        binding = dict(schema="hepta.wsp.risk53-owner-binding.v1", parameter_owner=owner_identity,
            profile_sha256=PROFILE_SHA, bundle_sha256=digest(bundle), native_lease=lease,
            readout_sha256=bundle["sources"]["readout"]["sha256"],
            model_source_sha256=bundle["sources"]["parent"]["sha256"],
            scientific_protocol_sha256=bundle["sources"]["protocol"]["sha256"])
        def sink(mode, start, raw, reply, decoded):
            save(a.private_output/(mode+"-%d.input.private.bin" % start), raw)
            save(a.private_output/(mode+"-%d.invocation.private.json" % start), reply)
        kwargs = dict(backend=backend, lease=lease, binding=binding, bundle=bundle,
                      current_head=owner.inspect, sink=sink)
        observer = Risk53Observer(**kwargs)
        refusals = []
        request = observer.request(head, "expected_next_absolute")
        for name in ("owner_sha256", "bundle_sha256", "profile_sha256", "stale-head", "partial-rows", "agent-accepted", "Vtilde"):
            changed = deepcopy(request)
            if name == "stale-head":
                changed["expected_head"]["generation"] += 1
            elif name == "partial-rows":
                changed["rows"] = [0]
            elif name == "agent-accepted":
                changed["accepted"] = True
            elif name == "Vtilde":
                changed["mode"] = "Vtilde_continuation_only_cost"
            else:
                changed[name] = "1"*64
            before = backend.attempts, backend.reads
            try:
                observer.observe(wire(changed))
                raise AssertionError("unbound observation request was accepted")
            except OwnerRejected as exc:
                assert exc.code == ("E_RISK53_MODE" if name == "Vtilde" else "E_RISK53_REQUEST")
                assert before == (backend.attempts, backend.reads)
                refusals.append(dict(case=name, code=exc.code, native_calls=0, backend_reads=0))
        other = SnapshotOwner(a.private_output/"other-owner.private.sqlite3", backend, quality_validator=no_admission)
        owners.append(other)
        other_identity = other.bind_identity(namespace)
        assert other_identity != owner_identity
        other.initialize(parent_ref)
        foreign = Risk53Observer(**{**kwargs, "current_head":other.inspect})
        before = backend.attempts, backend.reads
        try:
            foreign.observe(wire(request))
            raise AssertionError("foreign database admitted bound model observation")
        except OwnerRejected as exc:
            assert exc.code == "E_RISK53_OWNER" and before == (backend.attempts, backend.reads)
            refusals.append(dict(case="same-namespace-foreign-database", code=exc.code, native_calls=0, backend_reads=0))
        damaged = deepcopy(bundle)
        damaged["rows"].pop()
        before = backend.attempts, backend.reads
        try:
            Risk53Observer(**{**kwargs, "bundle":damaged})
            raise AssertionError("truncated evidence accepted")
        except OwnerRejected as exc:
            assert exc.code == "E_RISK53_BINDING" and before == (backend.attempts, backend.reads)
            refusals.append(dict(case="truncated-bundle", code=exc.code, native_calls=0, backend_reads=0))
        for mode in MODES:
            report = observer.observe(wire(observer.request(owner.inspect(), mode)))
            save(a.receipt_output/(mode+".json"), report)
            assert report["rows"] == len(bundle["rows"])
            assert report["certified_actions"]+report["unresolved_actions"] == report["rows"]
        assert wire(owner.inspect()) == wire(head) and backend.read(head["artifact"]) == parent
        for instance in owners:
            assert instance.db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            assert instance.db.execute("SELECT COUNT(*) FROM operations").fetchone()[0] == 0
            assert instance.inspect()["state"] == "ready" and instance.inspect()["reservation"] is None
        released = service.release_slot(lease)
        assert released["released"] is True
        lease = None
        result.update(completed=True, preparation_receipt=prep_pin, bundle=bundle_pin,
            lease_context=context_pin, prior_official_admission=admitted_pin,
            native_artifact=context["native_artifact"], source=pin(source_text().encode()),
            profile_sha256=PROFILE_SHA, sources=bundle["sources"],
            native_attempts=observer.native_attempts, native_completed=observer.native_completed,
            reports=observer.reports, pre_execution_refusals=refusals,
            initial_and_final_head_sha256=pin(parent)["sha256"], entire_readout_unchanged=True,
            physical_owner_bindings_verified=True, lease_released=True,
            parameter_stage_operations=0, quality_admission_operations=0, native_parameter_word_assignments=0,
            incomplete_owner_operations=0, finite_first_world_scope_only=True)
    except Exception as exc:
        result.update(error_type=type(exc).__name__, error_code=getattr(exc, "code", None), error=str(exc)[:2000],
            native_attempts=0 if observer is None else observer.native_attempts,
            native_completed=0 if observer is None else observer.native_completed)
    finally:
        if lease is not None and (observer is None or observer.native_attempts == observer.native_completed):
            result["lease_released_after_error"] = service.release_slot(lease)["released"]
        elif lease is not None:
            result["unknown_native_invocation_keeps_lease"] = True
        for instance in owners:
            instance.close()
        service.close()
        child1 = resource.getrusage(resource.RUSAGE_CHILDREN)
        result.update(self_cpu_seconds=time.process_time()-cpu, wall_seconds=time.monotonic()-start,
                      child_cpu_seconds=child1.ru_utime+child1.ru_stime-child0.ru_utime-child0.ru_stime)
        save(a.receipt_output/"RESULT.json", result)
        print(json.dumps({k:v for k,v in result.items() if k not in ("sources", "reports", "pre_execution_refusals")},sort_keys=True))
    if not result["completed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
