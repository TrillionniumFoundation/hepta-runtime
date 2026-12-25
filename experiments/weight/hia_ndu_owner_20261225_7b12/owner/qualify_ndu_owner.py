# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Actual Q147 candidate: HIA admission, NDU, durable accept and rollback.

Inputs are authorized local private historical evidence, never republished by
this program. No fresh model evaluation or candidate optimization occurs here.
"""
from __future__ import annotations
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import resource
import struct
import sys
import time
from wsp_parameter_owner import SnapshotOwner, OwnerRejected, wire
from word_patch import TARGET as PATCH_TARGET, pack as patch_pack
from service_worker import Worker
from ndu_quality_gate import NduQualityGate, Q_DOMAIN, SCOPE, checked_edits
from budget_contract import digest, pack, reference, OUT_HEADER, OUT_ROW
from generate_ndu_hia import TARGET as NDU_TARGET, source_text

PARENT_SHA = "f51f30195db1ed5d3fe5cc9903889ae67948ae2c33e58be3a71048ff49ee0033"
CANDIDATE_SHA = "77a540587db8bd91398e10c8cbf82a6931eb6fc63052a4b20f1c0ac8e7b60cb0"
MODEL_SHA = "979cd9504a2a403534e9262c1bfb0c105a71fa9a801a7203d488a8b6745f4b93"
EXACT_SHA = "9c1c6116513a585e990fc78e67ad019913df6877afe8323a21ed104402dd812b"
STATS_SHA = "88fc218718a5ad894434b678a7107afedb93a04573796663d9db3a83481835d8"

def pin(raw):
    return {"bytes":len(raw), "sha256":hashlib.sha256(raw).hexdigest()}

def save(path, value):
    raw = value if type(value) is bytes else wire(value) + b"\n"
    with path.open("xb") as stream:
        stream.write(raw)
    return pin(raw)

def verify_pin(path, expected):
    raw = path.read_bytes()
    got = pin(raw)
    if any(got[k] != expected[k] for k in got):
        raise AssertionError("frozen input identity mismatch: " + str(path))
    return raw

def study_inputs(math_root, archive):
    """Rebind exact statistics to original protocol, data, code and model."""
    inputs = math_root / "inputs"
    parent = (inputs / "parent_head196.f64le").read_bytes()
    child = (inputs / "target012_head196.f64le").read_bytes()
    assert pin(parent)["sha256"] == PARENT_SHA and pin(child)["sha256"] == CANDIDATE_SHA
    parent_model_raw = (inputs / "e6.json.gz").read_bytes()
    child_model_raw = (inputs / "target012.json.gz").read_bytes()
    assert pin(child_model_raw)["sha256"] == MODEL_SHA
    parent_model = json.loads(gzip.decompress(parent_model_raw))
    child_model = json.loads(gzip.decompress(child_model_raw))
    for model, raw in ((parent_model, parent), (child_model, child)):
        assert len(model["network"]["w2"]) == 4 and all(len(row) == 48 for row in model["network"]["w2"])
        words = [x for row in model["network"]["w2"] for x in row] + model["network"]["b2"]
        assert struct.pack("<196d", *words) == raw
    restore = json.loads(wire(child_model))
    restore["network"]["w2"] = parent_model["network"]["w2"]
    restore["network"]["b2"] = parent_model["network"]["b2"]
    assert wire(restore) == wire(parent_model)
    edits = checked_edits(parent, child)
    assert len(edits) == 147 and [e[0] for e in edits] == list(Q_DOMAIN)
    patch_json = json.loads((inputs / "word_patch147.json").read_bytes())
    expected = [[e["word"], int.from_bytes(bytes.fromhex(e["before"]), "little"),
                 int.from_bytes(bytes.fromhex(e["after"]), "little")] for e in patch_json]
    assert expected == edits
    root = archive / "runs/qp_actual_v3"
    stats_raw = (root / "STATISTICS_RESULT.json").read_bytes()
    assert pin(stats_raw)["sha256"] == STATS_SHA
    stats = json.loads(stats_raw)
    protocol_raw = (archive / "code/QP_PROTOCOL_V3.json").read_bytes()
    assert pin(protocol_raw)["sha256"] == stats["protocol_sha256"]
    protocol = json.loads(protocol_raw)
    assert protocol["confirmation_worlds_read"] == 0 and protocol["production_adoption"] is False
    assert stats["completed"] is True and stats["descriptive_development_only"] is True
    assert stats["confirmation_claim"] is False and stats["production_adoption"] is False
    assert stats["development_selected"] == "target_012" and "target_012" in stats["full_Actor_qualified"]
    gate = stats["candidate_gates"]["target_012"]
    for name in ("all_cached_actions_equal", "full_Actor_all_state_mean_safety",
                 "both_laws_pooled_risk_and_calls_nonincrease_vs_E6", "both_laws_positive_mean_vs_E6"):
        assert gate[name] is True
    assert all(n == 0 for n in gate["bad_counts"].values())
    dataset = verify_pin(archive / "resource/DATASET.json", protocol["dataset"])
    source_pins = {name:pin(verify_pin(archive / "code" / name, expected))
                   for name, expected in protocol["code_files"].items()}
    exact_raw = verify_pin(root / "EXACT_POOLED_AND_MEANS.json.gz", stats["exact_quantities"])
    assert pin(exact_raw)["sha256"] == EXACT_SHA
    exact = json.loads(gzip.decompress(exact_raw))
    models = {}
    for name, head, model_raw in (("e6", parent, parent_model_raw), ("target_012", child, child_model_raw)):
        laws = {}
        for law in ("learned", "independent"):
            measures = exact[law][name]
            laws[law] = {field:[measures[source], measures[source]] for field, source in
                         (("mean","mean"), ("cvar","pooled_CVaR95_loss"), ("calls","calls"))}
        models[pin(head)["sha256"]] = {"name":name, "head":pin(head), "checkpoint":pin(model_raw), "laws":laws}
    evidence = {"schema":"hepta.wsp.finite-study-evidence.v1", "scope":SCOPE,
                "numeric_scope":"exact finite-study rational statistics; no population confidence interval",
                "risk_definition":"pooled loss-CVaR95 of the uniform 177-world mixture",
                "full_Actor_development_qualified":True, "dataset":pin(dataset),
                "world_count":177, "state_count":76984, "models":models,
                "historical_protocol":pin(protocol_raw), "historical_statistics":pin(stats_raw),
                "exact_statistics":pin(exact_raw), "evaluation_sources":source_pins,
                "data_boundary":protocol["data_boundary"], "production_adoption":False}
    return parent, child, edits, evidence

def make_policy():
    return {"schema":"hepta.wsp.ndu-research-policy.v1", "scope":SCOPE,
            "law_names":["learned", "independent"], "production_adoption":False,
            "compute_price":{"kind":"research_hypothesis", "edit_cost":"0", "production_price_known":False},
            "price_choice":"gamma=1/4,c=1/100,k=0 shared with the new scientific protocol; not fit to select this historical candidate",
            "numeric_policy":{"required_flags":7, "gamma":[1,4], "call_price":[1,100],
                              "epsilon":"0", "mean_delta_floor":"0", "risk_delta_ceiling":"0",
                              "calls_delta_ceiling":"0", "edit_cost_ceiling":"0"}}

def main():
    parser = argparse.ArgumentParser()
    for name in ("compiler", "compiler-identity", "math-root", "archive", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, exist_ok=False)
    started, cpu = time.monotonic(), time.process_time()
    compiler_identity = json.loads(args.compiler_identity.read_bytes())
    def check_compiler():
        for relative, expected in compiler_identity["files"].items():
            verify_pin(args.compiler / relative, expected)
    check_compiler()
    sys.path.insert(0, str(args.compiler.resolve()))
    from hepta.hia_agent_contract import installation_manifest
    from hepta.hia_agent_service import HIAAgentService
    from tools.hia_agent_native_qualification import Session, ToolClient
    installation = installation_manifest()
    parent, child, edits, evidence = study_inputs(args.math_root, args.archive)
    policy = make_policy()
    inputs = args.output / "inputs"
    inputs.mkdir()
    save(inputs / "parent.private.f64le", parent)
    save(inputs / "candidate.private.f64le", child)
    save(inputs / "EVIDENCE.private.json", evidence)
    save(inputs / "POLICY.json", policy)
    own = Path(__file__).resolve().parent
    source_pins = {str(p.relative_to(own.parent)):pin(p.read_bytes()) for folder in (own, own.parent / "ndu_budget")
                   for p in folder.iterdir() if p.suffix in (".py", ".hepta")}
    save(args.output / "PROTOCOL.json", {"schema":"hepta.wsp.ndu-owner-qualification.v1",
        "compiler":compiler_identity["provenance"], "compiler_manifest":pin(args.compiler_identity.read_bytes()),
        "sources":source_pins, "installation":installation, "parent":pin(parent), "candidate":pin(child),
        "policy_sha256":digest(policy), "evidence_sha256":digest(evidence), "scope":SCOPE,
        "new_scientific_candidates":0, "new_worlds":0, "model_forward_calls":0, "gradient_steps":0,
        "historical_candidate_materialized":True, "production_applied":False,
        "completion_replay_scope":"reads and integrity-checks durable local SQLite; does not rerun native code or evaluator"})
    words0, words1 = struct.unpack("<196Q", parent), struct.unpack("<196Q", child)
    inverse = [[i, new, old] for i, old, new in edits]
    patch_cases = [(patch_pack(words0, words0, []), 1568),
                   (patch_pack(words0, words0, edits), 1568), (patch_pack(words1, words1, inverse), 1568)]
    ndu_cases = []
    for before, after in ((PARENT_SHA, CANDIDATE_SHA), (CANDIDATE_SHA, PARENT_SHA)):
        for law in policy["law_names"]:
            row = {**evidence["models"][after]["laws"][law], "sha256":after, "edit_cost":["0","0"], "flags":7}
            raw = pack(policy["numeric_policy"], evidence["models"][before]["laws"][law], [row],
                       policy_sha256=digest(policy), evidence_sha256=digest(evidence), parent_sha256=before,
                       law_sha256=digest({"law":law,"dataset":evidence["dataset"]}))
            assert reference(raw, OUT_HEADER + OUT_ROW)[0] == 0
            ndu_cases.append((raw, OUT_HEADER + OUT_ROW))
    worker = Worker(args.compiler.resolve(), args.output, inputs, installation)
    tool_client = ToolClient(worker.call)
    adoptions = {}
    def admit(label, source, target, cases):
        session = Session(tool_client, prefix="wsp-ndu-owner-1225/" + label)
        session.freeze({"schema":"hepta.hia.agent.workload.v2",
            "foreign_buffer_exports":[{"function":target, "max_buffer_bytes":155712}],
            "cases":[{"function":target, "arguments":[{"bytes_hex":raw.hex()}, {"byte_length":extent,"fill_byte":165}],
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
        slot = "wsp-ndu-owner-20261225/62649/" + label
        adopted = session.client.result("hia_adopt", session.arguments(target_slot=slot,
            expected_current={"generation":"0","epoch":"0"}, candidate_artifact=build["native_artifact"],
            evaluation_receipt=evaluated["evaluation_receipt"], verification_receipts=receipts))
        adoptions[label] = {"adopted":adopted, "evaluated":evaluated, "source":pin(source.encode()),
                            "planned_workload_cases":len(cases), "native_artifact":build["native_artifact"]}
        return session, slot
    patch_session, patch_slot = admit("word-patch", (own / "word_patch.hepta").read_text(), PATCH_TARGET, patch_cases)
    _, selection_slot = admit("ndu-budget", source_text(), NDU_TARGET, ndu_cases)
    service = HIAAgentService(str(worker.state), artifact_roots=(str(inputs),))
    class Backend:
        attempts = 0
        reads = 0
        unavailable = False
        functions = {}
        def read(self, ref):
            if self.unavailable:
                raise RuntimeError("artifact service unavailable for completed replay control")
            self.reads += 1
            return service.store.get(ref)[0]
        def invoke(self, lease, function, arguments):
            if self.unavailable:
                raise RuntimeError("native service unavailable for completed replay control")
            self.attempts += 1
            self.functions[function] = self.functions.get(function, 0) + 1
            return service.invoke_lease(lease, function, arguments)
    backend = Backend()
    patch_lease, selection_lease = service.acquire_slot(patch_slot), service.acquire_slot(selection_slot)
    def missing_gate(_):
        raise RuntimeError("quality gate has not been installed")
    owner = SnapshotOwner(args.output / "owner.private.sqlite3", backend, quality_validator=missing_gate)
    namespace = "isolated-20261225-Q147-dev177"
    parameter_owner = owner.bind_identity(namespace)
    binding = {"schema":"hepta.wsp.ndu-owner-binding.v1", "namespace":"isolated-20261225-Q147-dev177",
               "parameter_owner":parameter_owner,
               "parameter_words":196, "mutable_domain":list(Q_DOMAIN), "initial_parent_sha256":PARENT_SHA,
               "policy_sha256":digest(policy), "evidence_sha256":digest(evidence),
               "patch_lease":patch_lease, "selection_lease":selection_lease,
               "compiler_manifest_sha256":pin(args.compiler_identity.read_bytes())["sha256"]}
    save(inputs / "OWNER_BINDING.private.json", binding)
    def capture(name, value=None):
        path = inputs / name
        if value is not None:
            save(path, value)
        return patch_session.client.result("hia_artifact", patch_session.arguments(context=False,
            artifact_profile=patch_session.profiles["artifact"], source={"kind":"path", "path":str(path),
            "expected_sha256":pin(path.read_bytes())["sha256"], "max_bytes":1048576}))["artifact"]
    parent_ref = capture("parent.private.f64le")
    owner_holder = {"owner":owner}
    observations = []
    def sink(law, raw, decoded, invocation):
        index = len(observations)
        save(args.output / ("ndu-%02d-%s.input.private.bin" % (index, law)), raw)
        observations.append({"law":law, "decoded":decoded, "invocation":invocation})
    gate = NduQualityGate(backend=backend, selection_lease=selection_lease, owner_binding=binding,
                         policy=policy, evidence=evidence, current_head=lambda:owner_holder["owner"].inspect(),
                         observation_sink=sink)
    owner.quality_validator = gate
    head0 = owner.initialize(parent_ref)
    assert wire(head0["owner_identity"]) == wire(parameter_owner) == wire(owner.identity())
    assert owner.bind_identity(namespace) == parameter_owner
    try:
        owner.bind_identity("different-namespace")
        raise AssertionError("existing owner namespace rebound")
    except OwnerRejected as exc:
        assert exc.code == "E_WSP_OWNER_REBIND"
    legacy = SnapshotOwner(args.output / "unbound-legacy.private.sqlite3", backend, quality_validator=missing_gate)
    legacy.initialize(parent_ref)
    try:
        legacy.bind_identity(namespace)
        raise AssertionError("initialized legacy owner silently received new authority")
    except OwnerRejected as exc:
        assert exc.code == "E_WSP_OWNER_LATE_BIND"
    legacy.close()
    domain_cases = []
    for word in (144, 191, 195):
        damaged = list(words1)
        damaged[word] ^= 1
        try:
            checked_edits(parent, struct.pack("<196Q", *damaged))
            raise AssertionError("protected Belief word admitted")
        except OwnerRejected as exc:
            assert exc.code == "E_WSP_DOMAIN"
            domain_cases.append({"word":word, "code":exc.code, "passed":True})
    stage = owner.stage("Q147-stage", head0, patch_lease, edits, candidate_sha256=CANDIDATE_SHA)
    assert stage["status"] == "staged" and backend.read(stage["head"]["artifact"]) == child
    # A second real parameter database intentionally shares namespace, code
    # leases, parent and candidate. Only its persisted owner identity differs.
    other = SnapshotOwner(args.output / "other-owner.private.sqlite3", backend, quality_validator=missing_gate)
    other_identity = other.bind_identity(namespace)
    assert other_identity["id"] != parameter_owner["id"]
    other_head0 = other.initialize(parent_ref)
    other_stage = other.stage("Q147-stage", other_head0, patch_lease, edits, candidate_sha256=CANDIDATE_SHA)
    assert other_stage["status"] == "staged" and backend.read(other_stage["head"]["artifact"]) == child
    misrouted_gate = NduQualityGate(backend=backend, selection_lease=selection_lease, owner_binding=binding,
        policy=policy, evidence=evidence, current_head=other.inspect)
    forged = misrouted_gate.request(other_stage["head"], parent_sha256=PARENT_SHA, candidate_sha256=CANDIDATE_SHA)
    before_cross = backend.attempts, backend.reads
    try:
        misrouted_gate(wire(forged))
        raise AssertionError("same binding admitted another parameter database")
    except OwnerRejected as exc:
        assert exc.code == "E_WSP_NDU_OWNER" and before_cross == (backend.attempts, backend.reads)
    other_binding = {**binding, "parameter_owner":other_identity}
    other_gate = NduQualityGate(backend=backend, selection_lease=selection_lease, owner_binding=other_binding,
        policy=policy, evidence=evidence, current_head=other.inspect, observation_sink=sink)
    other.quality_validator = other_gate
    other_request = other_gate.request(other_stage["head"], parent_sha256=PARENT_SHA, candidate_sha256=CANDIDATE_SHA)
    other_ref = capture("other-forward-decision.private.json", other_request)
    other_accepted = other.decide("Q147-accept", other_stage["head"], other_ref)
    assert other_accepted["status"] == "quality_accepted"
    assert other.db.execute("SELECT COUNT(*) FROM operations WHERE phase!='complete'").fetchone()[0] == 0
    assert other.db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    other.close()
    forward_request = gate.request(stage["head"], parent_sha256=PARENT_SHA, candidate_sha256=CANDIDATE_SHA)
    binding_cases = []
    changes = [("wrong-owner", "owner_sha256", "1" * 64), ("wrong-policy", "policy_sha256", "1" * 64),
               ("wrong-evidence", "evidence_sha256", "1" * 64),
               ("wrong-code-lease", "selection_lease_sha256", "1" * 64),
               ("agent-boolean", "accepted", True)]
    for label, key, value in changes:
        wrong = json.loads(wire(forward_request))
        wrong[key] = value
        before = backend.attempts, backend.reads
        head_before = owner.inspect()
        try:
            gate(wire(wrong))
            raise AssertionError("unbound Agent decision admitted")
        except OwnerRejected as exc:
            assert exc.code == "E_WSP_NDU_BINDING"
            assert before == (backend.attempts, backend.reads) and wire(head_before) == wire(owner.inspect())
            binding_cases.append({"case":label, "code":exc.code, "native_invocations":0, "passed":True})
    forward_ref = capture("forward-decision.private.json", forward_request)
    accepted = owner.decide("Q147-accept", stage["head"], forward_ref)
    assert accepted["status"] == "quality_accepted" and backend.read(accepted["head"]["artifact"]) == child
    counts_before = backend.attempts, backend.reads
    try:
        owner.stage("stale-parent-rejected", head0, patch_lease, edits, candidate_sha256=CANDIDATE_SHA)
        raise AssertionError("stale owner stage admitted")
    except OwnerRejected as exc:
        assert exc.code == "E_WSP_STALE" and counts_before == (backend.attempts, backend.reads)
    reverse_stage = owner.stage("actual-E6-reverse-stage", accepted["head"], patch_lease,
                                checked_edits(child, parent), candidate_sha256=PARENT_SHA)
    assert reverse_stage["status"] == "staged" and backend.read(reverse_stage["head"]["artifact"]) == parent
    reverse_request = gate.request(reverse_stage["head"], parent_sha256=CANDIDATE_SHA, candidate_sha256=PARENT_SHA)
    reverse_ref = capture("reverse-decision.private.json", reverse_request)
    rejected = owner.decide("actual-E6-reverse-reject", reverse_stage["head"], reverse_ref)
    assert rejected["status"] == "quality_rejected_rolled_back" and rejected["complete_parent_restored"]
    assert backend.read(rejected["head"]["artifact"]) == child
    assert rejected["invocation"]["generation"] == reverse_stage["code_lease"]["generation"] == patch_lease["generation"]
    assert [r["accepted"] for r in gate.reports] == [True, False]
    for report in gate.reports:
        for law in policy["law_names"]:
            assert report["laws"][law]["selection"]["selected_index"] == int(report["accepted"])
    final_head = owner.inspect()
    assert owner.db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert owner.db.execute("SELECT COUNT(*) FROM operations WHERE phase!='complete'").fetchone()[0] == 0
    owner.close()
    before_replay = backend.attempts, backend.reads, gate.calls, gate.native_calls
    backend.unavailable = True
    cold = SnapshotOwner(args.output / "owner.private.sqlite3", backend, quality_validator=gate)
    owner_holder["owner"] = cold
    assert cold.identity() == parameter_owner and cold.bind_identity(namespace) == parameter_owner
    assert cold.db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert cold.stage("Q147-stage", head0, patch_lease, edits, candidate_sha256=CANDIDATE_SHA) == stage
    assert cold.decide("Q147-accept", stage["head"], forward_ref) == accepted
    assert cold.decide("actual-E6-reverse-reject", reverse_stage["head"], reverse_ref) == rejected
    assert wire(cold.inspect()) == wire(final_head)
    assert before_replay == (backend.attempts, backend.reads, gate.calls, gate.native_calls)
    try:
        cold.decide("Q147-accept", stage["head"], reverse_ref)
        raise AssertionError("completed key rebound to other evidence")
    except OwnerRejected as exc:
        assert exc.code == "E_WSP_REQUEST_CONFLICT"
    cold.close()
    cold_other = SnapshotOwner(args.output / "other-owner.private.sqlite3", backend, quality_validator=missing_gate)
    assert cold_other.identity() == other_identity
    assert cold_other.decide("Q147-accept", other_stage["head"], other_ref) == other_accepted
    try:
        cold_other.decide("Q147-accept", stage["head"], forward_ref)
        raise AssertionError("same completed key accepted another database's decision")
    except OwnerRejected as exc:
        assert exc.code == "E_WSP_REQUEST_CONFLICT"
    assert before_replay == (backend.attempts, backend.reads, gate.calls, gate.native_calls)
    cold_other.close()
    backend.unavailable = False
    releases = [service.release_slot(patch_lease), service.release_slot(selection_lease)]
    assert all(row["released"] is True for row in releases)
    service.close()
    check_compiler()
    assert installation_manifest() == installation
    for relative, expected in source_pins.items():
        verify_pin(own.parent / relative, expected)
    save(args.output / "TRANSACTIONS.private.json", {"adoptions":adoptions, "binding":binding,
        "stage":stage, "accepted":accepted, "reverse_stage":reverse_stage, "rejected":rejected,
        "observations":observations, "quality_reports":gate.reports, "releases":releases,
        "other_binding":other_binding, "other_stage":other_stage, "other_accepted":other_accepted,
        "other_quality_reports":other_gate.reports})
    result = {"schema":"hepta.wsp.ndu-owner-qualification.result.v1", "completed":True,
        "scope":SCOPE, "parent":pin(parent), "candidate":pin(child), "final_head_sha256":final_head["artifact"]["sha256"],
        "compiler":compiler_identity["provenance"], "compiler_manifest":pin(args.compiler_identity.read_bytes()),
        "source_pins":source_pins, "policy_sha256":digest(policy), "evidence_sha256":digest(evidence),
        "parameter_words":196, "modified_words_per_transaction":147, "protected_Belief_words":49,
        "positive_nonzero_candidate_accepted":True, "actual_reverse_candidate_rejected":True,
        "complete_selected_parent_restored":True, "same_patch_lease_at_stage_and_inverse":True,
        "parameter_generations":[head0["generation"],stage["head"]["generation"],reverse_stage["head"]["generation"],final_head["generation"]],
        "domain_negative_cases":domain_cases, "binding_negative_cases":binding_cases,
        "stale_head_rejected_without_execution":True, "completed_key_conflict_rejected":True,
        "persistent_owner_identity":True, "owner_ids_distinct_with_same_namespace_and_leases":True,
        "cross_database_same_binding_refused_before_native_or_backend_read":True,
        "cross_database_completed_key_refused":True, "late_identity_binding_refused":True,
        "namespace_rebinding_refused":True, "second_owner_incomplete_operations":0,
        "durable_log_integrity_checked":True, "incomplete_owner_operations":0,
        "cold_completed_replays":4, "cold_replay_native_invocations":0, "cold_replay_backend_reads":0,
        "cold_replay_quality_calls":0, "cold_replay_durable_log_reads":True,
        "official_worker_tool_calls":worker.sequence, "qualification_workload_cases":{"patch":3,"ndu":4},
        "owner_native_invocations":backend.attempts, "native_invocations_by_function":backend.functions,
        "successful_quality_decisions":len(gate.reports)+len(other_gate.reports), "quality_reports":gate.reports,
        "second_owner_quality_reports":other_gate.reports,
        "new_scientific_candidates":0, "existing_candidate_materializations":4,
        "new_worlds":0, "model_forward_calls":0, "gradient_steps":0, "production_applied":False,
        "population_confirmation_completed":False, "production_compute_price_known":False,
        "native_controller_self_hosted":False, "current_implementation":"native HIA arithmetic and edit kernels; trusted Python owner and evidence checker",
        "wall_seconds":time.monotonic()-started, "cpu_seconds":time.process_time()-cpu,
        "children_cpu_seconds":resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime + resource.getrusage(resource.RUSAGE_CHILDREN).ru_stime}
    save(args.output / "RESULT.json", result)
    print(json.dumps({k:result[k] for k in ("completed", "scope", "owner_native_invocations", "official_worker_tool_calls", "wall_seconds")}, sort_keys=True))

if __name__ == "__main__":
    main()
