# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Admitted HIA full-path recursion inside real existing owner transactions."""
import argparse
from copy import deepcopy
from fractions import Fraction as F
from hashlib import sha256
import json
from pathlib import Path
import resource
import struct
import sys
import time

from recursive_contract import canonical, digest, pack, reference, output_extent
from frozen_paths import pin, utility_contract, unit_control
from generate_recursive_hia import TARGET, source_text


def save(path, value):
    raw = value if type(value) is bytes else canonical(value) + b"\n"
    with path.open("xb") as stream:
        stream.write(raw)
    return pin(raw)


def main():
    parser = argparse.ArgumentParser()
    for key in ("compiler", "compiler-identity", "owner-source-root", "math-root", "archive", "prepared-bundle", "output"):
        parser.add_argument("--" + key, type=Path, required=True)
    args = parser.parse_args()
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, exist_ok=False)
    own = Path(__file__).resolve().parent
    dependencies = json.loads((own / "REUSED_R2_SOURCES.json").read_bytes())
    def verify_dependencies():
        for name, expected in dependencies.items():
            if sha256((args.owner_source_root / name).read_bytes()).hexdigest() != expected:
                raise ValueError("reused R2 dependency differs: " + name)
    verify_dependencies()
    sys.path[:0] = [str(args.owner_source_root / "owner"), str(args.owner_source_root / "ndu_budget")]
    from wsp_parameter_owner import SnapshotOwner, OwnerRejected, wire
    from word_patch import TARGET as PATCH_TARGET, pack as patch_pack
    from service_worker import Worker
    from ndu_quality_gate import NduQualityGate, Q_DOMAIN, checked_edits
    from qualify_ndu_owner import study_inputs, make_policy, PARENT_SHA, CANDIDATE_SHA
    from budget_contract import pack as budget_pack, OUT_HEADER as B_HEADER, OUT_ROW as B_ROW
    from generate_ndu_hia import TARGET as B_TARGET, source_text as budget_source
    from recursive_owner_adapter import RecursiveOwnerAdapter
    compiler_identity = json.loads(args.compiler_identity.read_bytes())
    def verify_compiler():
        for name, expected in compiler_identity["files"].items():
            if pin((args.compiler / name).read_bytes()) != {k:expected[k] for k in ("bytes", "sha256")}:
                raise ValueError("frozen compiler source changed: " + name)
    verify_compiler()
    sys.path.insert(0, str(args.compiler.resolve()))
    from hepta.hia_agent_contract import installation_manifest
    from hepta.hia_agent_service import HIAAgentService
    from tools.hia_agent_native_qualification import Session, ToolClient
    installation = installation_manifest()
    parent, child, edits, evidence = study_inputs(args.math_root, args.archive)
    policy = make_policy()
    profile = json.loads((own / "FROZEN_RECURSIVE_PROFILE.json").read_bytes())
    prepared = json.loads((args.prepared_bundle / "RESULT.json").read_bytes())
    bundle_raw = (args.prepared_bundle / "BUNDLE.private.json").read_bytes()
    bundle = json.loads(bundle_raw)
    assert prepared["completed"] is True and prepared["bundle"] == pin(bundle_raw)
    assert digest(bundle) == prepared["bundle_sha256"] and bundle["profile_sha256"] == digest(profile)
    assert set(bundle["models"]) == {PARENT_SHA, CANDIDATE_SHA}
    inputs = args.output / "inputs"
    inputs.mkdir()
    save(inputs / "parent.private.f64le", parent)
    save(inputs / "candidate.private.f64le", child)
    save(inputs / "RECURSIVE_BUNDLE.private.json", bundle)
    save(inputs / "PRIMARY_EVIDENCE.private.json", evidence)
    sources = {str(p.relative_to(own)):pin(p.read_bytes()) for p in list(own.glob("*.py")) + list((own / "native").glob("*.py"))}
    save(args.output / "PROTOCOL.json", {"schema":"hepta.wsp.recursive-owner-qualification.v1",
        "compiler_manifest":pin(args.compiler_identity.read_bytes()), "installation":installation,
        "reused_R2_sources":dependencies, "sources":sources, "profile_sha256":digest(profile),
        "bundle_sha256":digest(bundle), "parent":pin(parent), "candidate":pin(child),
        "primary_gate_unchanged":True, "recursive_numerical_values_advisory":True,
        "native_path_and_unit_control_calls_per_decision":16, "new_scientific_candidates":0,
        "new_worlds":0, "model_forwards":0, "gradient_steps":0,
        "production_applied":False, "private_raw_artifacts_not_for_Git":True})
    started, cpu = time.monotonic_ns(), time.process_time_ns()
    children = resource.getrusage(resource.RUSAGE_CHILDREN)
    worker, backend, service = None, None, None
    open_owners = []
    try:
        words0, words1 = struct.unpack("<196Q", parent), struct.unpack("<196Q", child)
        inverse = checked_edits(child, parent)
        patch_cases = [(patch_pack(words0, words0, []), 1568),
                       (patch_pack(words0, words0, edits), 1568), (patch_pack(words1, words1, inverse), 1568)]
        budget_cases = []
        for before, after in ((PARENT_SHA, CANDIDATE_SHA), (CANDIDATE_SHA, PARENT_SHA)):
            for law in policy["law_names"]:
                row = {**evidence["models"][after]["laws"][law], "sha256":after, "edit_cost":["0", "0"], "flags":7}
                raw = budget_pack(policy["numeric_policy"], evidence["models"][before]["laws"][law], [row],
                    policy_sha256=digest(policy), evidence_sha256=digest(evidence), parent_sha256=before,
                    law_sha256=digest({"law":law, "dataset":evidence["dataset"]}))
                budget_cases.append((raw, B_HEADER + B_ROW))
        recursive_cases = []
        for model in bundle["models"].values():
            for group in model["laws"].values():
                for item in group["paths"]:
                    for path in (item["path"], unit_control(item["path"])):
                        raw = pack(path, binding_sha256=digest({"scope":"native admission", "bundle":digest(bundle)}))
                        extent = output_extent(len(path["events"]))
                        assert reference(raw, extent)[0] == 0
                        recursive_cases.append((raw, extent))
        assert len(recursive_cases) == 16
        worker = Worker(args.compiler.resolve(), args.output, inputs, installation)
        client, adoptions = ToolClient(worker.call), {}
        def admit(label, source, target, cases):
            session = Session(client, prefix="wsp-recursive-owner-1225/" + label)
            session.freeze({"schema":"hepta.hia.agent.workload.v2",
                "foreign_buffer_exports":[{"function":target, "max_buffer_bytes":155712}],
                "cases":[{"function":target, "arguments":[{"bytes_hex":raw.hex()}, {"byte_length":extent, "fill_byte":165}],
                          "expected":{"status":"returned", "values":[0]}} for raw, extent in cases],
                "warmup_iterations":0, "repetitions":1})
            baseline = session.import_program(source, format="hia-asm.v1")
            candidate = session.import_program(source, format="hia-asm.v1")
            admitted = session.verify(candidate)
            base_build = session.emit(baseline)
            build = session.emit(candidate, receipts=[admitted["verification_receipt"]])
            encoded = session.encoding(candidate, build)
            assert encoded["checks"][0]["status"] == "proved"
            receipts = [admitted["verification_receipt"], encoded["verification_receipt"]]
            evaluated = session.evaluate(base_build, build, receipts=receipts)
            assert evaluated["outcome"] == "unchanged" and evaluated["planned_workload_complete"]
            slot = "wsp-recursive-owner-20261225/62649/" + label
            adopted = client.result("hia_adopt", session.arguments(target_slot=slot,
                expected_current={"generation":"0", "epoch":"0"}, candidate_artifact=build["native_artifact"],
                evaluation_receipt=evaluated["evaluation_receipt"], verification_receipts=receipts))
            adoptions[label] = {"adopted":adopted, "evaluated":evaluated, "source":pin(source.encode()),
                               "planned_workload_cases":len(cases), "native_artifact":build["native_artifact"]}
            return session, slot
        session, patch_slot = admit("word-patch", (args.owner_source_root / "owner/word_patch.hepta").read_text(), PATCH_TARGET, patch_cases)
        _, budget_slot = admit("risk-budget", budget_source(), B_TARGET, budget_cases)
        _, recursive_slot = admit("recursive-path", source_text(), TARGET, recursive_cases)
        service = HIAAgentService(str(worker.state), artifact_roots=(str(inputs),))
        class Backend:
            attempts, reads, unavailable = 0, 0, False
            functions = {}
            def read(self, ref):
                if self.unavailable:
                    raise RuntimeError("artifact backend unavailable for cold replay control")
                self.reads += 1
                return service.store.get(ref)[0]
            def invoke(self, lease, function, arguments):
                if self.unavailable:
                    raise RuntimeError("native backend unavailable for cold replay control")
                self.attempts += 1
                self.functions[function] = self.functions.get(function, 0) + 1
                return service.invoke_lease(lease, function, arguments)
        backend = Backend()
        patch_lease, budget_lease, recursive_lease = [service.acquire_slot(slot) for slot in (patch_slot, budget_slot, recursive_slot)]
        def capture(name, value=None):
            path = inputs / name
            if value is not None:
                save(path, value)
            return client.result("hia_artifact", session.arguments(context=False,
                artifact_profile=session.profiles["artifact"], source={"kind":"path", "path":str(path),
                "expected_sha256":pin(path.read_bytes())["sha256"], "max_bytes":1048576}))["artifact"]
        parent_ref = capture("parent.private.f64le")
        def missing(_):
            raise RuntimeError("quality gate is not installed")
        namespace = "isolated-20261225-Q147-recursive-dev000"
        owner = SnapshotOwner(args.output / "owner.private.sqlite3", backend, quality_validator=missing)
        open_owners.append(owner)
        holder = {"owner":owner}
        identity = owner.bind_identity(namespace)
        primary_binding = {"schema":"hepta.wsp.ndu-owner-binding.v1", "namespace":namespace,
            "parameter_owner":identity, "parameter_words":196, "mutable_domain":list(Q_DOMAIN),
            "initial_parent_sha256":PARENT_SHA, "policy_sha256":digest(policy), "evidence_sha256":digest(evidence),
            "patch_lease":patch_lease, "selection_lease":budget_lease,
            "compiler_manifest_sha256":pin(args.compiler_identity.read_bytes())["sha256"]}
        primary = NduQualityGate(backend=backend, selection_lease=budget_lease, owner_binding=primary_binding,
            policy=policy, evidence=evidence, current_head=lambda:holder["owner"].inspect())
        binding = {"schema":"hepta.wsp.recursive-owner-binding.v1", "parameter_owner":identity,
            "primary_owner_sha256":primary.owner_sha256, "recursive_lease":recursive_lease,
            "profile_sha256":digest(profile), "bundle_sha256":digest(bundle),
            "utility_contract_sha256":digest(utility_contract(profile))}
        observations = []
        def sink(raw, receipt, invocation):
            save(args.output / ("recursive-%03d.input.private.bin" % len(observations)), raw)
            observations.append({"receipt":receipt, "invocation":invocation})
        adapter_kwargs = dict(backend=backend, recursive_lease=recursive_lease, owner_binding=binding,
            profile=profile, bundle=bundle, primary_gate=primary, current_head=lambda:holder["owner"].inspect(), observation_sink=sink)
        adapter = RecursiveOwnerAdapter(**adapter_kwargs)
        owner.quality_validator = adapter
        head0 = owner.initialize(parent_ref)
        stage = owner.stage("Q147-stage", head0, patch_lease, edits, candidate_sha256=CANDIDATE_SHA)
        assert stage["status"] == "staged" and backend.read(stage["head"]["artifact"]) == child
        request = adapter.request(stage["head"], parent_sha256=PARENT_SHA, candidate_sha256=CANDIDATE_SHA)
        refusals = []
        for key in ("owner_sha256", "profile_sha256", "bundle_sha256", "utility_contract_sha256", "recursive_lease_sha256"):
            wrong = deepcopy(request); wrong[key] = "1" * 64
            before = backend.attempts, backend.reads
            try:
                adapter(wire(wrong)); raise AssertionError("unbound request admitted")
            except OwnerRejected as error:
                assert error.code == "E_WSP_RECURSIVE_BINDING" and before == (backend.attempts, backend.reads)
                refusals.append({"case":key, "code":error.code, "native_calls":0, "backend_reads":0})
        wrong = deepcopy(request); wrong["accepted"] = True
        before = backend.attempts, backend.reads
        try:
            adapter(wire(wrong)); raise AssertionError("Agent acceptance boolean admitted")
        except OwnerRejected as error:
            assert error.code == "E_WSP_RECURSIVE_BINDING" and before == (backend.attempts, backend.reads)
            refusals.append({"case":"agent-accepted", "code":error.code, "native_calls":0, "backend_reads":0})
        for name in ("missing-terminal-support", "unknown-preference", "changed-objective", "missing-last-path", "double-fee-terminal"):
            bad = deepcopy(bundle)
            group = bad["models"][PARENT_SHA]["laws"]["learned"]
            item = group["paths"][0]
            if name == "missing-terminal-support": del item["terminal_support"]
            elif name == "unknown-preference": item["path"]["events"][0]["preference_digest"] = "1" * 64
            elif name == "changed-objective": item["path"]["objective_digest"] = "1" * 64
            elif name == "missing-last-path": group["paths"].pop(); group["path_count"] -= 1
            else: item["path"]["terminal_q32"] -= abs(item["path"]["events"][0]["instant_q32"])
            bad_binding = {**binding, "bundle_sha256":digest(bad)}
            before = backend.attempts, backend.reads
            try:
                RecursiveOwnerAdapter(**{**adapter_kwargs, "bundle":bad, "owner_binding":bad_binding})
                raise AssertionError("malformed source evidence admitted")
            except OwnerRejected as error:
                assert error.code == "E_WSP_RECURSIVE_EVIDENCE" and before == (backend.attempts, backend.reads)
                refusals.append({"case":name, "code":error.code, "native_calls":0, "backend_reads":0})
        # Same namespace, same two weights and same native leases; persistent DB identity differs.
        other = SnapshotOwner(args.output / "other-owner.private.sqlite3", backend, quality_validator=missing)
        open_owners.append(other)
        other_id = other.bind_identity(namespace)
        assert other_id != identity
        other0 = other.initialize(parent_ref)
        other_stage = other.stage("Q147-stage", other0, patch_lease, edits, candidate_sha256=CANDIDATE_SHA)
        wrong_adapter = RecursiveOwnerAdapter(**{**adapter_kwargs, "current_head":other.inspect})
        wrong_request = wrong_adapter.request(other_stage["head"], parent_sha256=PARENT_SHA, candidate_sha256=CANDIDATE_SHA)
        before = backend.attempts, backend.reads
        try:
            wrong_adapter(wire(wrong_request)); raise AssertionError("cross-owner recursive evidence admitted")
        except OwnerRejected as error:
            assert error.code == "E_WSP_RECURSIVE_OWNER" and before == (backend.attempts, backend.reads)
            refusals.append({"case":"same-binding-distinct-real-database", "code":error.code, "native_calls":0, "backend_reads":0})
        other_primary_binding = {**primary_binding, "parameter_owner":other_id}
        other_primary = NduQualityGate(backend=backend, selection_lease=budget_lease,
            owner_binding=other_primary_binding, policy=policy, evidence=evidence, current_head=other.inspect)
        other_binding = {**binding, "parameter_owner":other_id, "primary_owner_sha256":other_primary.owner_sha256}
        other_adapter = RecursiveOwnerAdapter(**{**adapter_kwargs, "owner_binding":other_binding,
            "primary_gate":other_primary, "current_head":other.inspect})
        other.quality_validator = other_adapter
        other_request = other_adapter.request(other_stage["head"], parent_sha256=PARENT_SHA, candidate_sha256=CANDIDATE_SHA)
        other_ref = capture("other-decision.private.json", other_request)
        other_accepted = other.decide("Q147-accept", other_stage["head"], other_ref)
        assert other_accepted["status"] == "quality_accepted"
        forward_ref = capture("forward-decision.private.json", request)
        accepted = owner.decide("Q147-accept", stage["head"], forward_ref)
        assert accepted["status"] == "quality_accepted" and backend.read(accepted["head"]["artifact"]) == child
        reverse = owner.stage("E6-reverse", accepted["head"], patch_lease, inverse, candidate_sha256=PARENT_SHA)
        reverse_request = adapter.request(reverse["head"], parent_sha256=CANDIDATE_SHA, candidate_sha256=PARENT_SHA)
        reverse_ref = capture("reverse-decision.private.json", reverse_request)
        rejected = owner.decide("E6-reject", reverse["head"], reverse_ref)
        assert rejected["status"] == "quality_rejected_rolled_back" and rejected["complete_parent_restored"]
        assert backend.read(rejected["head"]["artifact"]) == child
        assert [r["accepted"] for r in adapter.reports] == [True, False]
        for report in adapter.reports + other_adapter.reports:
            assert report["accepted"] == report["primary_quality_decision"]["accepted"]
            assert report["recursive_values_change_primary_decision"] is False
        final_head = owner.inspect()
        for instance in (owner, other):
            assert instance.db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            assert instance.db.execute("SELECT COUNT(*) FROM operations WHERE phase!='complete'").fetchone()[0] == 0
            assert instance.inspect()["state"] == "ready" and instance.inspect()["reservation"] is None
            instance.close(); open_owners.remove(instance)
        before_replay = backend.attempts, backend.reads, adapter.calls, adapter.native_calls, primary.calls
        backend.unavailable = True
        cold = SnapshotOwner(args.output / "owner.private.sqlite3", backend, quality_validator=adapter)
        open_owners.append(cold); holder["owner"] = cold
        assert cold.identity() == identity and cold.db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert cold.stage("Q147-stage", head0, patch_lease, edits, candidate_sha256=CANDIDATE_SHA) == stage
        assert cold.decide("Q147-accept", stage["head"], forward_ref) == accepted
        assert cold.stage("E6-reverse", accepted["head"], patch_lease, inverse, candidate_sha256=PARENT_SHA) == reverse
        assert cold.decide("E6-reject", reverse["head"], reverse_ref) == rejected
        assert wire(cold.inspect()) == wire(final_head)
        assert before_replay == (backend.attempts, backend.reads, adapter.calls, adapter.native_calls, primary.calls)
        try:
            cold.decide("Q147-accept", stage["head"], reverse_ref)
            raise AssertionError("completed operation rebound to another full path request")
        except OwnerRejected as error:
            assert error.code == "E_WSP_REQUEST_CONFLICT"
        cold.close(); open_owners.remove(cold)
        backend.unavailable = False
        releases = [service.release_slot(lease) for lease in (patch_lease, budget_lease, recursive_lease)]
        assert all(x["released"] is True for x in releases)
        service.close(); service = None
        verify_compiler(); verify_dependencies()
        assert installation_manifest() == installation
        for name, expected in sources.items():
            assert pin((own / name).read_bytes()) == expected
        save(args.output / "TRANSACTIONS.private.json", {"adoptions":adoptions, "binding":binding,
            "stage":stage, "accepted":accepted, "reverse":reverse, "rejected":rejected,
            "observations":observations, "reports":adapter.reports, "other_reports":other_adapter.reports,
            "other_binding":other_binding, "other_stage":other_stage, "other_accepted":other_accepted, "releases":releases})
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        result = {"schema":"hepta.wsp.recursive-owner-qualification-result.v1", "completed":True,
            "scope":profile["scope"], "parent":pin(parent), "candidate":pin(child),
            "profile_sha256":digest(profile), "utility_contract_sha256":digest(utility_contract(profile)),
            "bundle_sha256":digest(bundle), "compiler_manifest":pin(args.compiler_identity.read_bytes()),
            "formal_worker_calls":worker.sequence, "backend_native_calls":backend.attempts,
            "native_calls_by_function":backend.functions, "recursive_native_calls":len(observations),
            "primary_acceptance_results":[r["accepted"] for r in adapter.reports],
            "primary_ranking_and_acceptance_unchanged":True,
            "recursive_delta_raw_q32":adapter.reports[0]["advisory_recursive_delta_raw_q32"],
            "recursive_delta_scope":"fixed first development world only; advisory, no quality improvement claim",
            "complete_full_path_receipts":all(len(r["receipt"]["values_q32"]) == 8 for r in observations),
            "original_Rust_evidence_framing":True, "Rust_binary_executed":False,
            "refusals":refusals, "cold_completed_replays":4, "cold_added_native_calls":0,
            "cold_added_backend_reads":0, "cold_added_quality_calls":0,
            "cold_replay_scope":"reads and integrity-checks local durable log; does not rerun native or evaluator",
            "distinct_database_identities":identity["id"] != other_id["id"],
            "unfinished_operations":0, "quality_pending_owners":0, "all_three_leases_released":True,
            "final_generation":final_head["generation"], "final_epoch":final_head["epoch"],
            "final_head_sha256":final_head["artifact"]["sha256"], "bit_exact_target_restored":True,
            "new_scientific_candidates":0, "existing_parameter_patch_invocations":backend.functions[PATCH_TARGET],
            "parameter_word_assignments":147 * backend.functions[PATCH_TARGET],
            "new_worlds":0, "model_forwards":0, "gradient_steps":0,
            "production_applied":False, "population_coverage_verified":False,
            "general_stochastic_FBSDE_claim":False, "quality_improvement_claim":False,
            "cost":{"wall_ns":time.monotonic_ns() - started, "self_cpu_ns":time.process_time_ns() - cpu,
                "child_cpu_ns":round(1e9 * ((after.ru_utime - children.ru_utime) + (after.ru_stime - children.ru_stime))),
                "peak_rss_kib":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}}
        save(args.output / "RESULT.json", result)
        print(json.dumps(result, sort_keys=True))
    except BaseException as error:
        save(args.output / "FAILED.json", {"completed":False, "error":type(error).__name__ + ": " + str(error),
             "formal_worker_calls":worker.sequence if worker else 0,
             "backend_native_calls":backend.attempts if backend else 0,
             "reservations_not_falsely_released":True})
        raise
    finally:
        for instance in open_owners:
            instance.close()
        if service is not None:
            service.close()


if __name__ == "__main__":
    main()
