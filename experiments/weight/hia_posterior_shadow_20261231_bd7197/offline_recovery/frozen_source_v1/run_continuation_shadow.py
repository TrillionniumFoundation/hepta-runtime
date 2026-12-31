# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One explicit continuation-origin shadow; original numerical workflow unchanged."""
import argparse
from datetime import datetime, timezone
from fractions import Fraction
import gzip
import importlib.util
import json
import math
import os
from pathlib import Path
import platform
import resource
import signal
import struct
import sys
import time
import traceback
import zipfile

import continuation_shadow_contract as C

sys.dont_write_bytecode = True


def alarm(_signum, _frame):
    raise TimeoutError("The fixed 120-second scientific deadline expired")


class EventLog:
    def __init__(self, path):
        self.stream = Path(path).open("x")

    def __call__(self, value):
        value = dict(monotonic_seconds=time.monotonic(), **value)
        self.stream.write(json.dumps(value, separators=(",", ":"), allow_nan=False) + "\n")
        self.stream.flush()
        os.fsync(self.stream.fileno())

    def close(self):
        self.stream.close()


def imported_oracle(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def field_head_pass(np, owner, rows, phase, role, expected_sha, reference_scores,
                    counters, headlog, check_deadline):
    scores, correct, maximum_error = [], [], Fraction()
    phase_key = owner.owner_id + "/" + phase
    counters["per_phase"].setdefault(phase_key, dict(attempted=0, returned=0, qualified=0))
    counts = counters["per_phase"][phase_key]
    rep = owner.binding["representation"]
    for index, row in enumerate(rows):
        check_deadline()
        C.need(C.digest(owner.target.data()) == expected_sha and owner.target.intact(),
               "Actual native target changed between head readouts")
        record = dict(owner_id=owner.owner_id, owner_generation=owner.generation,
                      target_address=str(owner.target.address), phase=phase, representation=rep,
                      row_id=row["row_id"], row_index=index, scenario=row["scenario"],
                      pair=row["pair"], mirror=row["mirror"], field_sha256=expected_sha,
                      saved_role=role, status="attempted")
        counters["head_attempts"] += 1
        counts["attempted"] += 1
        try:
            # Every call views the same actual target, including after native stage.
            field = owner.target.field_view(np)
            design = np.asarray(row["features"][rep] + row["joint"], dtype=np.float64)
            record["design_f64le_sha256"] = C.digest(design.astype("<f8", copy=False).tobytes())
            counters["output_dot_products_attempted"] += 2
            outputs = design @ field.astype(np.float64).T
            counters["output_dot_products_returned"] += 2
            value = float(outputs[1] - outputs[0])
            counters["head_returns"] += 1
            counts["returned"] += 1
            saved = float(row["scores"][role])
            C.need(math.isfinite(value), "A native-target head returned nonfinite output")
            exact, bound = C.exact_readout(field, design)
            local_error, saved_error = abs(Fraction.from_float(value) - exact), abs(Fraction.from_float(saved) - exact)
            record.update(score_hex=value.hex(), score_f64le_hex=struct.pack("<d", value).hex(),
                          saved_score_hex=saved.hex(), exact_score=str(exact), bound_exact=str(bound),
                          actual_error_exact=str(local_error), saved_error_exact=str(saved_error),
                          actual_inside=local_error <= bound, saved_inside=saved_error <= bound,
                          decision_agrees=(value > 0) == (saved > 0), label=row["label"])
            C.need(record["actual_inside"] and record["saved_inside"] and record["decision_agrees"],
                   "Stored-feature head enclosure or saved decision failed")
            if reference_scores is not None:
                record["parent_score_bytes_restored"] = struct.pack("<d", value) == struct.pack("<d", reference_scores[index])
                C.need(record["parent_score_bytes_restored"], "Restored target did not reproduce local parent score bytes")
            C.need(C.digest(owner.target.data()) == expected_sha and owner.target.intact(),
                   "Head consumption changed actual target bytes")
            maximum_error = max(maximum_error, local_error, saved_error)
            scores.append(value)
            correct.append(int((1 if value > 0 else -1) == row["label"]))
            record["correct"], record["status"] = correct[-1], "qualified"
            counters["head_qualified"] += 1
            counts["qualified"] += 1
        except Exception as error:
            record.update(status="failed", error=type(error).__name__ + ": " + str(error))
            raise
        finally:
            headlog.write((json.dumps(record, separators=(",", ":"), allow_nan=False) + "\n").encode())
    return scores, correct, str(maximum_error)


def run(args):
    start = time.monotonic()
    hard_deadline, work_deadline = start + 120., start + 100.
    signal.signal(signal.SIGALRM, alarm)
    signal.setitimer(signal.ITIMER_REAL, 120.)
    out = Path(args.output_directory).resolve()
    C.need(not (out.parent / (out.name + ".zip")).exists()
           and not (out.parent / (out.name + ".artifact.json")).exists(),
           "The once-only output archive/receipt must not already exist")
    out.mkdir(parents=True, exist_ok=False)
    event = EventLog(out / "NATIVE_RECEIPTS.jsonl")
    counts = dict(head_attempts=0, head_returns=0, head_qualified=0,
                  output_dot_products_attempted=0, output_dot_products_returned=0, per_phase={})
    report = dict(schema="hepta.posterior-continuation-shadow.result.v1", status="preparing", shadow_pass=False,
                  utc=datetime.now(timezone.utc).isoformat(), run_id=None, counts=counts,
                  native_counts=dict(field_attempts=0, field_returns=0, ndu_attempts=0, ndu_returns=0),
                  core_state_forward_calls=0, generator_calls=0, new_seed_pairs=0,
                  new_candidates=0, lp_calls=0, training_steps=0, native_compiles=0,
                  vm_fallback_calls=0, production_adoptions=0, old_qualification_calls_recounted=0,
                  owners={}, comparisons=[], law_scope="Posthoc artificial saved-pair law, not a scene mixture or trading NDU",
                  limits=dict(cpu_count=1, address_space_bytes=536870912, scientific_seconds=120,
                              stop_new_work_seconds=100, outer_process_seconds=180, artifact_bytes=33554432),
                  full_core_state_error_enclosure=False, crash_safe=False, atomic=False,
                  caller_contract="Serialized exclusive access; stable, valid, live, nonalias borrows")
    native, manifest, payloads, source_before = None, None, None, None
    owners, correct_by_rep = [], {}
    failure = None

    def deadline(restoration=False):
        if time.monotonic() >= (hard_deadline if restoration else work_deadline):
            raise TimeoutError("Fixed restore/finalization reserve reached" if not restoration else "Scientific deadline reached")

    try:
        C.need(args.execute_once, "Explicit once-only execution flag required")
        C.need(platform.system() == "Linux" and platform.machine() in ("x86_64", "AMD64")
               and sys.byteorder == "little" and struct.calcsize("P") == 8,
               "Qualified LP64 Linux x86-64 little-endian process required")
        freeze_raw = Path(args.freeze).read_bytes()
        C.need(C.sha_string(args.freeze_sha256) and C.digest(freeze_raw) == args.freeze_sha256,
               "Exact separately reviewed shadow source/input freeze required")
        freeze = C.strict_json(freeze_raw)
        source_before = C.source_identity()
        C.need(freeze["schema"] == "hepta.posterior-continuation-shadow.source-input-freeze.v1"
               and freeze["source_files"] == source_before
               and freeze["input_manifest_sha256"] == C.digest(Path(args.inputs).read_bytes())
               and freeze["decision_rule_sha256"] == C.RULE_SHA
               and freeze["protocol_sha256"] == C.PROTOCOL_SHA,
               "Actual shadow source/input identity changed after freeze")
        manifest, payloads, meta = C.load_inputs(args.inputs)
        C.need(freeze["inputs"] == manifest and freeze["metadata_checks_passed"] is True
               and meta["input_manifest_sha256"] == freeze["input_manifest_sha256"],
               "Frozen manifest differs from actual complete input set")
        report.update(run_id=manifest["run_id"], source_input_freeze_sha256=args.freeze_sha256,
                      execution_provider=manifest["execution_provider"],
                      observed_hostname=platform.node(), original_fresh_provider=meta["original_fresh_provider"],
                      input_manifest_sha256=freeze["input_manifest_sha256"],
                      input_sha256={k: v["sha256"] for k, v in manifest["assets"].items()},
                      original_task_gates=meta["original_task_gates"],
                      all_original_task_gates=meta["all_original_task_gates"],
                      composite_numeric_qualification=True,
                      origin_kind=meta["origin_kind"],
                      physical_continuation=meta["physical_continuation"],
                      cumulative_accounting=meta["cumulative_accounting"],
                      original_failed_execution_preserved=True)
        C.create(out / "SOURCE_INPUT_FREEZE.json", freeze_raw)
        C.create(out / "INPUTS.json", Path(args.inputs).read_bytes())
        for name in C.OWN_FILES:
            C.create(out / "sources" / name, (C.HERE / name).read_bytes())
        for role in C.EVIDENCE_ROLES:
            C.create(out / "input_evidence" / (role + C.evidence_suffix(role)), payloads[role])
        deadline()
        # No NumPy or original model import occurred before resource/identity gates.
        import numpy as np
        C.need(np.__version__ == "2.3.5", "Exact NumPy 2.3.5 readout environment required")
        report["versions"] = dict(python=platform.python_version(), numpy=np.__version__)
        selected = C.load_fields(np, payloads)
        rows = C.saved_rows(payloads["fresh_episodes"])
        report["saved_rows_loaded"] = len(rows)
        for role in ("field_library", "ndu_library"):
            blob = payloads[role]
            C.need(blob[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<H", blob, 18)[0] == 62,
                   "Qualified shared library must be ELF64 little-endian AMD64")
            C.create(out / "pinned_native" / (role + ".so"), blob)
            os.chmod(out / "pinned_native" / (role + ".so"), 0o444)
        for role in ("q16_oracle_source", "exact_oracle_source"):
            C.create(out / "pinned_native" / (role + ".py"), payloads[role])
        q16 = imported_oracle(out / "pinned_native/q16_oracle_source.py", "shadow_pinned_q16")
        exact = imported_oracle(out / "pinned_native/exact_oracle_source.py", "shadow_pinned_exact")
        from original.shadow_native import OfflineNative, IsolatedOwner
        native = OfflineNative(out / "pinned_native/field_library.so", out / "pinned_native/ndu_library.so", event)
        report["native_counts"] = native.counts
        binding = dict(shadow_protocol_sha256=C.PROTOCOL_SHA, shadow_source_input_freeze_sha256=args.freeze_sha256,
                       fresh_source_freeze_sha256=meta["fresh_source_freeze_sha256"],
                       fresh_protocol_sha256=C.FRESH_PROTOCOL_SHA,
                       fresh_raw_record_sha256=manifest["assets"]["fresh_episodes"]["sha256"],
                       science_execution_id=meta["science_execution_id"])
        report["status"] = "consuming_saved_rows"
        with gzip.open(out / "HEAD_READOUTS.jsonl.gz", "xb") as headlog:
            for rep in C.REPRESENTATIONS:
                deadline()
                parent_role, child_role = rep + "_parent", rep + "_nonnegative_residual"
                owner = IsolatedOwner(manifest["run_id"] + "/" + rep, selected[parent_role], selected[child_role], native,
                                      dict(binding, representation=rep,
                                           parent_field_sha256=C.ARRAYS[parent_role][2], candidate_field_sha256=C.ARRAYS[child_role][2]))
                owners.append(owner)
                parent_scores, parent_correct, parent_error = field_head_pass(
                    np, owner, rows, "parent", parent_role, C.ARRAYS[parent_role][2], None, counts, headlog, deadline)
                staged_complete = False
                try:
                    deadline()
                    owner.stage()
                    _, child_correct, child_error = field_head_pass(
                        np, owner, rows, "staged", child_role, C.ARRAYS[child_role][2], None, counts, headlog, deadline)
                    staged_complete = True
                finally:
                    # Never treat generation 0 as proof of unchanged bytes after an unconfirmed call.
                    if owner.generation == "1":
                        deadline(restoration=True)
                        owner.restore()
                    if staged_complete:
                        C.need(owner.restore_confirmed, "Staged field restoration was not confirmed")
                        field_head_pass(np, owner, rows, "restored", parent_role, C.ARRAYS[parent_role][2],
                                        parent_scores, counts, headlog, lambda: deadline(restoration=True))
                C.need(owner.restore_confirmed and owner.generation == "2", "Normal qualification must restore parent")
                correct_by_rep[rep] = dict(parent=parent_correct, candidate=child_correct,
                                          maximum_parent_readout_error_exact=parent_error,
                                          maximum_candidate_readout_error_exact=child_error)
        deadline()
        report["status"] = "comparing_posthoc_stored_laws"
        laws = []
        for rep, owner in zip(C.REPRESENTATIONS, owners):
            family_counts = {role: [[sum(correct_by_rep[rep][role][256*g+2*j:256*g+2*j+2])
                                    for j in range(128)] for g in range(6)] for role in ("parent", "candidate")}
            for g, family in enumerate((*C.FAMILIES, "six_family_same_index_combination")):
                deadline()
                pair = {}
                for role in ("parent", "candidate"):
                    c = family_counts[role][g] if g < 6 else [sum(group[j] for group in family_counts[role]) for j in range(128)]
                    pair[role] = C.make_law(c, 2 if g < 6 else 12)
                if g < 6:
                    difference = sum(pair["candidate"]["correct_counts"]) - sum(pair["parent"]["correct_counts"])
                    required = 13 if family in ("static_iid", "static_long_shift") else -5
                    original = meta["summaries"][family]["comparisons"][rep + "_nonnegative_residual__vs__" + rep + "_parent"]
                    C.need(difference == original["repairs"] - original["regressions"]
                           and (difference >= required) == meta["original_task_gates"][rep][family],
                           "Target-backed replay did not preserve original task gates")
                law_binding = dict(owner.binding, law_name=family, probability="1/128", atoms=128,
                                   parent_consumption_generation="0", candidate_consumption_generation="1",
                                   current_restored_generation=owner.generation,
                                   parent_law_sha256=pair["parent"]["f64le_sha256"],
                                   candidate_law_sha256=pair["candidate"]["f64le_sha256"])
                law = dict(representation=rep, family=family, binding=law_binding, **pair)
                C.create(out / "laws" / (rep + "_" + family + ".json"), C.json_bytes(law))
                laws.append(law)
                raw_laws = bytes.fromhex(pair["parent"]["f64le_hex"] + pair["candidate"]["f64le_hex"])
                oracle = q16.reference(raw_laws)
                order = exact.compare_exact(pair["parent"]["values"], pair["candidate"]["values"])
                receipt = native.quality_call(raw_laws, law_binding)
                C.need(int(receipt["packed_u64"]) == oracle["packed"] and receipt["status"] == oracle["status"],
                       "All native packed Q16 bits must match the fixed host integer oracle")
                C.need(receipt["status"] == 0 or order == (1 if receipt["status"] == 1 else -1),
                       "Conservative native direction disagrees with exact stored-law oracle")
                comparison = dict(representation=rep, family=family, native=receipt,
                                  host_q16_oracle=oracle, exact_stored_binary64_law_order=order,
                                  baseline_f64_diagnostic=exact.evaluate_f64(pair["parent"]["values"]),
                                  candidate_f64_diagnostic=exact.evaluate_f64(pair["candidate"]["values"]),
                                  no_sign_claim_about_ideal_rational_law=True)
                report["comparisons"].append(comparison)
        C.create(out / "SHADOW_LAWS.json", C.json_bytes(laws))
        C.need(counts["head_attempts"] == counts["head_returns"] == counts["head_qualified"] == 9216
               and counts["output_dot_products_attempted"] == counts["output_dot_products_returned"] == 18432
               and native.counts == dict(field_attempts=4, field_returns=4, ndu_attempts=14, ndu_returns=14),
               "Complete qualification has an unexpected actual work count")
        C.need(all(o.restore_confirmed and o.target.data() == o.parent and o.target.intact() for o in owners),
               "A parent target no longer has confirmed exact bytes")
        C.need(C.source_identity() == source_before, "Shadow source changed during execution")
        C.need(C.digest(Path(args.inputs).read_bytes()) == freeze["input_manifest_sha256"]
               and C.digest(Path(args.freeze).read_bytes()) == args.freeze_sha256,
               "The actual input/freeze manifest bytes changed during shadow")
        for name, descriptor in manifest["assets"].items():
            C.need(C.digest(C.read_asset(descriptor)) == C.digest(payloads[name]), "Input changed during shadow")
        improvements = {v["representation"]: v["native"]["status"] == 1 for v in report["comparisons"]
                        if v["family"] == "six_family_same_index_combination"}
        report.update(status="completed", all_identity_numeric_target_checks_passed=True,
                      composite_q16_clear_improvement=improvements,
                      shadow_pass=bool(meta["all_original_task_gates"] and all(improvements.values())),
                      source_unchanged=True, inputs_unchanged=True)
    except BaseException as error:
        failure = error
        report.update(status="failed", shadow_pass=False, error=type(error).__name__ + ": " + str(error),
                      all_identity_numeric_target_checks_passed=False)
        C.create(out / "FAILURE.txt", traceback.format_exc().encode())
    finally:
        # No retry, new native call or synthetic count during final sealing.
        signal.setitimer(signal.ITIMER_REAL, 0.)
        for owner in owners:
            report["owners"][owner.owner_id] = dict(generation=owner.generation,
                target_address=str(owner.target.address), current_sha256=C.digest(owner.target.data()),
                expected_parent_sha256=C.digest(owner.parent), parent_bytes_exact=owner.target.data() == owner.parent,
                canaries_intact=owner.target.intact(), restore_confirmed=owner.restore_confirmed,
                native_receipts=owner.receipts, unconfirmed_transition=owner.pending_phase,
                unknown_native_outcome=owner.pending_phase is not None,
                observed_byte_state=("parent" if owner.target.data() == owner.parent else
                                     "candidate" if owner.target.data() == owner.candidate else "other"))
        report["elapsed_seconds"] = time.monotonic() - start
        report["maximum_rss_bytes"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024
        report["resource_state"] = dict(affinity_count=len(os.sched_getaffinity(0)),
                                         address_space_limit=list(resource.getrlimit(resource.RLIMIT_AS)))
        event.close()
        # Stored ZIP has a predictable bound. Never retain a pass label when
        # the output contract is already impossible before RESULT is sealed.
        existing_bytes = sum(p.stat().st_size for p in out.rglob("*") if p.is_file())
        estimated_stored_zip_bound = existing_bytes + len(C.json_bytes(report)) + 65536
        report["artifact_stored_zip_bound_bytes"] = estimated_stored_zip_bound
        if estimated_stored_zip_bound > C.MAX_FILE:
            report.update(status="failed", shadow_pass=False,
                          error="Artifact output exceeds the predeclared 32 MiB bound")
            failure = RuntimeError(report["error"])
        C.create(out / "RESULT.json", C.json_bytes(report))
        archive = out.parent / (out.name + ".zip")
        with zipfile.ZipFile(archive, "x", zipfile.ZIP_STORED, allowZip64=False) as z:
            for path in sorted(out.rglob("*")):
                if path.is_file():
                    z.write(path, str(path.relative_to(out)))
        artifact = dict(path=str(archive), bytes=archive.stat().st_size,
                        sha256=C.digest(archive.read_bytes()), within_32MiB=archive.stat().st_size <= C.MAX_FILE)
        C.create(out.parent / (out.name + ".artifact.json"), C.json_bytes(artifact))
        print(json.dumps(dict(status=report["status"], shadow_pass=report["shadow_pass"],
                              actual_counts=counts, native_counts=report["native_counts"], artifact=artifact),
                         separators=(",", ":"), allow_nan=False), flush=True)
    return 1 if failure is not None or not artifact["within_32MiB"] else 0


if __name__ == "__main__":
    if sys.flags.optimize:
        raise RuntimeError("Qualification requires ordinary Python without optimization")
    for name in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS", "NUMEXPR_NUM_THREADS"):
        os.environ[name] = "1"
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    resource.setrlimit(resource.RLIMIT_AS, (536870912, 536870912))
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--execute-once", action="store_true")
    for name in ("inputs", "freeze", "freeze-sha256", "output-directory"):
        parser.add_argument("--" + name, required=True)
    raise SystemExit(run(parser.parse_args()))
