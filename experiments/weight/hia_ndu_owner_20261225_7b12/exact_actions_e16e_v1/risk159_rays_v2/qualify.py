import argparse
import ast
from copy import deepcopy
from fractions import Fraction
import hashlib
import json
import os
from pathlib import Path
import resource
import struct
import sys
import time

ROOT = Path(__file__).resolve().parent
SOURCE_PINS = {
    "revision2/owner/wsp_parameter_owner.py": "9e8001d43edfc295c1f8bcec65e4c6bfea86ed0d1c02d6eb552242e6fffa1dcf",
    "revision2/owner/word_patch.py": "6e08bb380f9a80b3be473ba3c8069eb3b270394e5c1afef182f5de45cc82d62a",
    "revision2/owner/word_patch.hepta": "91605d01e9ecd2cadb718ebb8ad87711b1e9a790155bb531384329c222dc379f",
    "revision2/owner/service_worker.py": "595e29c1a90da7ec5ac999087202faf7cffbdb9a2fcee7ad18d17944830e0c8c",
    "risk159_owner_v1/admitted_runtime.py": "d26dfd9a549a7282bdf713ec332bf44df8a688abb1b47286a02b43729bc16ebe",
    "risk159_owner_v1/parameter_contract.py": "e6e088ff78ed62b54ffbceeeb91db3bf7774c1370d96bb2d406c32557b520a46",
    "risk159_owner_v1/profile_owner.py": "ddc308138dab987a4186b431849c341cf2240ef8065351185684bc85fb84c0c0"}

def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()

def fingerprint(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())

def save(path, value):
    raw = value if type(value) is bytes else encode(value)
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return fingerprint(raw)

def reference(raw):
    scores = []
    for action in range(6):
        offset = 4 + 129 * action
        numerator = int.from_bytes(raw[offset + 1:offset + 65], "little")
        denominator = int.from_bytes(raw[offset + 65:offset + 129], "little")
        scores.append(Fraction(-numerator if raw[offset] else numerator, denominator))
    legal = [action for action in range(6) if raw[3] & (1 << action)]
    maximum = max(scores[action] for action in legal)
    return min(action for action in legal if scores[action] == maximum), sum(1 << action for action in legal if scores[action] == maximum)

def admit(runtime, label, source, target, cases):
    from tools.hia_agent_native_qualification import Session
    session = Session(runtime.client, prefix="wsp-risk159-rays-v2/" + label)
    session.freeze(dict(schema="hepta.hia.agent.workload.v2", foreign_buffer_exports=[dict(function=target, max_buffer_bytes=155712)],
        cases=[dict(function=target, arguments=[dict(bytes_hex=raw.hex()), dict(byte_length=extent, fill_byte=165)],
                    expected=dict(status="returned", values=[0])) for raw, extent in cases], warmup_iterations=0, repetitions=1),
        budget=dict(max_candidates=2, max_total_wall_ms=40000, max_native_wall_ms=5000))
    baseline, candidate = session.import_program(source, format="hia-asm.v1"), session.import_program(source, format="hia-asm.v1")
    verified = session.verify(candidate)
    baseline_build, candidate_build = session.emit(baseline), session.emit(candidate, receipts=[verified["verification_receipt"]])
    encoded = session.encoding(candidate, candidate_build)
    assert encoded["checks"][0]["status"] == "proved"
    receipts = [verified["verification_receipt"], encoded["verification_receipt"]]
    runtime.admission_may_be_in_flight = True
    evaluated = session.evaluate(baseline_build, candidate_build, receipts=receipts)
    runtime.admission_may_be_in_flight = False
    assert evaluated["outcome"] == "unchanged" and evaluated["planned_workload_complete"], evaluated["outcome"]
    runtime.admission_native_completed += 2 * len(cases)
    slot = "risk159-rays-v2/" + label
    adopted = runtime.client.result("hia_adopt", session.arguments(target_slot=slot, expected_current=dict(generation="0", epoch="0"),
        candidate_artifact=candidate_build["native_artifact"], evaluation_receipt=evaluated["evaluation_receipt"], verification_receipts=receipts))
    runtime.adoptions[label] = dict(source=fingerprint(source.encode()), native_artifact=candidate_build["native_artifact"], adopted=adopted)
    runtime.session = session
    return slot

def main(options):
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CPU, (45, 50))
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    started = time.monotonic()
    options.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    inputs = options.output / "inputs"
    inputs.mkdir()
    record = dict(schema="hepta.wsp.risk159.rays-qualification.v2", completed=False, transactions=[], refusals=[], boundaries=[],
                  production_adoption=False, actual_edit_cost=None, score_after_actual_edit_cost=None, new_worlds=0,
                  new_model_forwards=0, new_fits=0, PMF_recomputations=0, finite_development_only=True)
    save(options.output / "COMMAND.private.json", dict(argv=sys.argv, output=str(options.output)))
    runtime, owners, private = None, [], dict()
    try:
        compiler = options.runtime / "compiler_62649"
        identity_raw = (options.runtime / "COMPILER_62649_OWNER_IDENTITY.json").read_bytes()
        assert fingerprint(identity_raw)["sha256"] == "5e64a355013d655fb050c4d5f8baa42bb2a96fbec06364e88f58a2ab401d1370"
        identity = json.loads(identity_raw)
        for relative, expected in identity["files"].items():
            assert fingerprint((compiler / relative).read_bytes()) == {name: expected[name] for name in ("bytes", "sha256")}
        for relative, expected in SOURCE_PINS.items():
            assert fingerprint((options.runtime / relative).read_bytes())["sha256"] == expected, relative
        for name, expected in (("exact_action.hia", "f2cd154032c3b67992a9e9dc4bf9546b60819634033d326e026670e76ed32784"),
                               ("exact_gate.py", "89b97370218f370e1d044780e0aa94d9f56fe02f502e0785b2d222e871f7d994")):
            assert fingerprint((ROOT.parent / name).read_bytes())["sha256"] == expected
        sys.path[:0] = [str(compiler), str(options.runtime / "revision2/owner"), str(options.runtime / "risk159_owner_v1"), str(ROOT.parent)]
        from admitted_runtime import Runtime
        from evidence import CONTROL_SHA, FrozenEvidence, NEGATIVES, PARENT_BYTES, PARENT_SHA, comparisons, read, wire
        from profile_owner import FixedRisk159Owner
        from ray_owner import RayOwner, predicates
        from word_patch import TARGET as PATCH_TARGET, pack as patch_pack
        from exact_gate import TARGET as EXACT_TARGET
        profile = json.loads(read(options.runtime / "risk159_owner_v1/parameter_freeze_v1/CONTROL_PROFILE.json", CONTROL_SHA))
        evidence = FrozenEvidence(options, profile)
        example = "teacher_support_direct__both_budgets"
        edits = evidence.edits(example)
        patch_cases = [(patch_pack([0] * 159, [0] * 159, edits), 1272)]
        tiny = Fraction(1, 1 << 57)
        boundaries = [("equality", Fraction(0), Fraction(0), Fraction(0)), ("tiny_improvement", tiny, Fraction(0), Fraction(0)),
                      ("tiny_risk_violation", tiny * 8, tiny, Fraction(0)), ("tiny_calls_violation", tiny * 8, Fraction(0), tiny)]
        exact_cases = [(raw, 258) for boundary, mean, risk, calls in boundaries[:1] for raw, required in predicates(mean, risk, calls, mean - risk / 4 - calls / 100)]
        record.update(evidence_sha256=evidence.identity, control_profile_sha256=CONTROL_SHA, evidence_anchors=evidence.body["anchors"],
                      compiler_source_files_verified=len(identity["files"]), reused_source_pins=SOURCE_PINS)
        save(options.output / "INTENT.private.json", record)
        save(options.output / "EVIDENCE.private.json", evidence.body)
        if options.reuse_admission:
            from hepta.hia_agent_service import HIAAgentService
            retained = json.loads(read(options.reuse_admission / "RESULT.private.json", options.reuse_result_sha))
            assert retained["summary"]["error_type"] == "CPUEnvelopeExceeded" and "failure" not in retained
            for name in ("evidence.py", "ray_owner.py"):
                assert fingerprint((ROOT / name).read_bytes()) == retained["summary"]["source_pins"][name]
            class RetainedRuntime(Runtime):
                def capture(self, name, value):
                    raw = value if type(value) is bytes else wire(value)
                    self.save(self.inputs / name, raw)
                    return self.service.store.put(raw, "wsp-owner-input")
            runtime = RetainedRuntime(compiler, options.output, inputs, save)
            runtime.service = HIAAgentService(str(options.reuse_admission / "hia-state"), artifact_roots=(str(inputs),))
            runtime.adoptions = retained["adoptions"]
            for label, source in (("word-patch", options.runtime / "revision2/owner/word_patch.hepta"), ("exact-quality", ROOT.parent / "exact_action.hia")):
                adopted = runtime.adoptions[label]
                assert fingerprint(source.read_bytes()) == adopted["source"]
                lease = runtime.service.acquire_slot(adopted["adopted"]["target_slot"])
                runtime.leases.append(lease)
                assert lease["artifact"] == adopted["native_artifact"] and lease["generation"] == "1"
            patch_lease, selection_lease = runtime.leases
            record.update(reused_formal_admission=True, fresh_official_service_leases=2, current_compiler_emissions=0)
        else:
            runtime = Runtime(compiler, options.output, inputs, save)
            patch_slot = admit(runtime, "word-patch", (options.runtime / "revision2/owner/word_patch.hepta").read_text(), PATCH_TARGET, patch_cases)
            exact_slot = admit(runtime, "exact-quality", (ROOT.parent / "exact_action.hia").read_text(), EXACT_TARGET, exact_cases)
            patch_lease, selection_lease = runtime.open_service((patch_slot, exact_slot))
        parent = runtime.capture("parent.private.f64le", PARENT_BYTES)
        def create(name):
            owner = RayOwner(options.output / (name + ".private.sqlite3"), runtime, evidence=evidence, profile=profile,
                             patch_lease=patch_lease, selection_lease=selection_lease)
            owners.append(owner)
            return owner
        def refused(name, operation, code):
            before = runtime.attempts, runtime.reads
            try:
                operation()
            except Exception as error:
                assert getattr(error, "code", str(error)) == code, (name, type(error).__name__, str(error))
            else:
                raise AssertionError("expected refusal " + name)
            assert (runtime.attempts, runtime.reads) == before
            record["refusals"].append(dict(case=name, code=code, native_calls=0, backend_reads=0))
        observer = create("boundary")
        initial = observer.initialize(parent)
        for boundary, mean, risk, calls in boundaries:
            outputs = []
            for raw, required in predicates(mean, risk, calls, mean - risk / 4 - calls / 100):
                selection = observer.select(raw)
                assert (selection["selected"], selection["ties"]) == reference(raw)
                outputs.append(selection["selected"] == required)
            assert all(outputs) == (boundary == "tiny_improvement")
            record["boundaries"].append(dict(case=boundary, nonregression=outputs[0], strict_unpriced_score=outputs[1]))
        other = create("foreign")
        foreign = other.initialize(parent)
        arguments = dict(candidate_label=example, candidate_sha256=evidence.body["candidates"][example]["parameters"]["sha256"], control_profile_sha256=CONTROL_SHA)
        refused("foreign_owner", lambda: observer.stage("bad", foreign, patch_lease, edits, **arguments), "E_RAY_OWNER")
        refused("incomplete_word_domain", lambda: observer.stage("bad", initial, patch_lease, edits[:-1], **arguments), "E_RAY_WORD_PLAN")
        refused("changed_profile", lambda: observer.stage("bad", initial, patch_lease, edits, **dict(arguments, control_profile_sha256="0" * 64)), "E_RAY_PROFILE")
        refused("unregistered_candidate", lambda: observer.stage("bad", initial, patch_lease, edits, **dict(arguments, candidate_sha256="0" * 64)), "E_RAY_CANDIDATE")
        original = FixedRisk159Owner(options.output / "original-allowlist.private.sqlite3", runtime, quality_validator=lambda raw: None, control_profile=profile)
        owners.append(original)
        old_head = original.initialize(parent)
        refused("original_allowlist_unchanged", lambda: original.stage("bad", old_head, patch_lease, edits,
                candidate_sha256=arguments["candidate_sha256"], control_profile_sha256=CONTROL_SHA), "E_RISK159_CANDIDATE")
        evidence.body["policy"]["production_adoption"] = True
        refused("mutated_evidence", observer.inspect, "E_RAY_EVIDENCE_CHANGED")
        evidence.body["policy"]["production_adoption"] = False
        transaction_labels = list(evidence.body["candidates"]) if options.all_labels else [example, *NEGATIVES]
        record.update(transaction_plan=transaction_labels, all_verified_frozen_labels=len(evidence.body["candidates"]))
        for label in transaction_labels:
            owner = create(label)
            initial = owner.initialize(parent)
            staged = owner.stage("stage", initial, patch_lease, evidence.edits(label), candidate_label=label,
                                 candidate_sha256=evidence.body["candidates"][label]["parameters"]["sha256"], control_profile_sha256=CONTROL_SHA)
            assert staged["status"] == "staged" and runtime.read(staged["head"]["artifact"]) == evidence.parameters[label]
            request = owner.request(staged["head"], label)
            refused(label + ":agent_boolean", lambda: owner.evaluate(wire(dict(request, accepted=True))), "E_RAY_DECISION_BINDING")
            decision_ref = runtime.capture(label + ".decision.private.json", request)
            decided = owner.decide("decide", staged["head"], decision_ref)
            observed = owner.observations[-1]
            for comparison, row in zip(comparisons(evidence.body, label), observed["rows"], strict=True):
                for (raw, required), selection in zip(predicates(*comparison[2:]), row["selections"], strict=True):
                    assert (selection["selected"], selection["ties"]) == reference(raw)
            expected_acceptance = all(mean >= 0 and risk <= 0 and calls <= 0 and score > 0 for law, baseline, mean, risk, calls, score in comparisons(evidence.body, label))
            assert observed["accepted"] == expected_acceptance
            assert decided["status"] == ("quality_accepted" if expected_acceptance else "quality_rejected_rolled_back")
            assert runtime.read(decided["head"]["artifact"]) == (evidence.parameters[label] if expected_acceptance else PARENT_BYTES)
            if label == example:
                assert expected_acceptance and evidence.body["candidates"][label]["changed_words"] == 159
            if label in NEGATIVES:
                assert not expected_acceptance and decided["complete_parent_restored"] is True
            private[label] = dict(binding=owner.binding, quality=observed, stage=staged, decision=decided)
            owner.close()
            owners.remove(owner)
            reopened = create(label)
            before = runtime.attempts, runtime.reads
            runtime.unavailable = True
            try:
                assert reopened.decide("decide", staged["head"], decision_ref) == decided
            finally:
                runtime.unavailable = False
            assert (runtime.attempts, runtime.reads) == before and not reopened.observations
            record["transactions"].append(dict(label=label, parameter_sha256=request["candidate_sha256"], status=decided["status"],
                domain_words=159, changed_words=evidence.body["candidates"][label]["changed_words"], cold_replay_without_quality_or_native=True,
                exact_candidate_or_parent_bytes=True, comparisons=[{name: row[name] for name in ("law", "baseline", "accepted", "conservative_deltas")} for row in observed["rows"]]))
        assert next(row for row in private[NEGATIVES[1]]["quality"]["rows"] if row["law"] == "learned" and row["baseline"] == "zero159")["accepted"] is False
        for source in ROOT.glob("*.py"):
            assert not any(isinstance(node, ast.Name) and len(node.id) == 1 for node in ast.walk(ast.parse(source.read_bytes())))
        record.update(completed=True, functional_checks_completed=True)
    except Exception as error:
        private["failure"] = dict(error_type=type(error).__name__, message=str(error))
        record["error_type"] = type(error).__name__
    finally:
        for owner in owners:
            owner.close()
        if runtime is not None:
            if runtime.service is not None:
                runtime.release_all()
            record.update(native_invocations=runtime.attempts, native_functions=runtime.functions, admission_native_calls=runtime.admission_native_completed,
                          formal_worker_calls=runtime.worker.sequence, isolated_leases_released=not runtime.leases)
            record["admitted_code"] = {name: dict(source=details["source"], native_sha256=details["native_artifact"]["sha256"]) for name, details in runtime.adoptions.items()}
            private["adoptions"] = runtime.adoptions
            runtime.close()
        usage, children = resource.getrusage(resource.RUSAGE_SELF), resource.getrusage(resource.RUSAGE_CHILDREN)
        record.update(cpu_seconds=usage.ru_utime + usage.ru_stime + children.ru_utime + children.ru_stime, wall_seconds=time.monotonic() - started,
                      source_pins={source.name: fingerprint(source.read_bytes()) for source in ROOT.glob("*.py")})
        record.update(resource_gate_passed=record["cpu_seconds"] < 60, resource_cpu_limit_seconds=60)
        if record["cpu_seconds"] >= 60:
            record.update(completed=False, error_type="CPUEnvelopeExceeded")
        private.update(summary=record, output=str(options.output))
        save(options.output / "RESULT.private.json", private)
        evidence_directory = ROOT / "private_evidence"
        evidence_directory.mkdir(mode=0o700, exist_ok=True)
        with (evidence_directory / "ATTEMPTS.private.jsonl").open("ab") as stream:
            stream.write(encode(dict(exit=0 if record["completed"] else 1, output=str(options.output), cpu_seconds=record["cpu_seconds"],
                                     failure=private.get("failure"), source_pins=record["source_pins"])) + b"\n")
        if record["completed"]:
            save(ROOT / "QUALIFICATION_SUMMARY.json", record)
        print(json.dumps({name: record[name] for name in ("completed", "cpu_seconds", "wall_seconds", "native_invocations", "error_type") if name in record}))
    return 0 if record["completed"] else 1

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for argument in ("runtime", "rays", "evaluation", "original-evaluation", "review", "fit-archive", "output"):
        parser.add_argument("--" + argument, type=Path, required=True)
    parser.add_argument("--reuse-admission", type=Path)
    parser.add_argument("--reuse-result-sha")
    parser.add_argument("--all-labels", action="store_true")
    raise SystemExit(main(parser.parse_args()))
