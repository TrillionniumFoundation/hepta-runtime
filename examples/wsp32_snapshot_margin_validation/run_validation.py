"""One current-platform WSP30 snapshot validation of the unchanged WSP26 model.

No prepare_world, optimizer, training, parameter edit, candidate selection or
replacement of WSP28/WSP29 identities is performed. Actual model execution is
separate from cached affine arithmetic and is subject to a fixed call budget.
"""
from pathlib import Path
from fractions import Fraction as F
import argparse
import copy
import datetime
import gzip
import os
import sys
import time
import numpy as np
import scipy
from common import bound, canonical, compare_profile, module, parse, prepare_profile_modules, regular, sha, write
import snapshot_io
import gate_rows
import complete_forward
import profile_runtime

HERE = Path(__file__).resolve().parent


def sources(args, protocol):
    for name, expected in protocol["source_sha256"].items():
        bound(HERE / name, expected)
    for name in ("common", "snapshot_io", "gate_rows", "complete_forward", "profile_runtime"):
        if Path(sys.modules[name].__file__).resolve() != HERE / (name + ".py"):
            raise ValueError("local scientific module shadowing")
    if (list(sys.version_info[:3]) != protocol["python_version"] or np.__version__ != protocol["numpy"]
            or scipy.__version__ != protocol["scipy"] or sys.byteorder != "little"):
        raise ValueError("declared numerical package/runtime differs")
    if len(os.sched_getaffinity(0)) != 1:
        raise ValueError("one scientific CPU affinity required")
    root, kernel_root = args.research_root.resolve(strict=True), args.wsp28_root.resolve(strict=True)
    kernel = parse(bound(kernel_root / "PROTOCOL_FROZEN.json", protocol["wsp28_kernel_protocol_sha256"]))
    old = parse(bound(kernel_root / "INTEGRATION_PROTOCOL_FROZEN.json", protocol["wsp28_integration_protocol_sha256"]))
    for name, expected in {**kernel["source_sha256"], **old["source_sha256"]}.items():
        bound(kernel_root / name, expected)
    bound(kernel_root / "evidence/qualification.json", old["qualification_sha256"])
    for name, expected in protocol["source_binding"]["research_files"].items():
        bound(root / name, expected)
    historical = root / "fit53_historical/value_edit"
    for name, expected in protocol["source_binding"]["historical_files"].items():
        bound(historical / name, expected)
    contract = module("contract", kernel_root / "contract.py")
    api = module("api", kernel_root / "api.py")
    reference = module("reference", kernel_root / "reference.py")
    target = api.bind_target(args.target, kernel)
    bound(target / "affine_margin.so", kernel["native_image_sha256"])
    sys.path.insert(0, str(root / "guard_weight_compile"))
    import run_compile as compile_ref
    if Path(compile_ref.__file__).resolve() != (root / "guard_weight_compile/run_compile.py").resolve():
        raise ValueError("research module shadowing")
    follow, audit = compile_ref.follow, compile_ref.audit
    ctx = audit.p.load_context(historical / "vendor/frozen_joint")
    ActualPolicy = compile_ref.actual_policy_class(ctx)
    return root, historical, kernel, old, contract, api, reference, target, follow, ctx, ActualPolicy


def candidate_binding(candidate, base, ctx, protocol):
    if sha(canonical(candidate).encode()) != protocol["candidate"]["candidate_canonical_sha256"]:
        raise ValueError("candidate canonical identity differs")
    theta, updated = ctx.head(base), ctx.head(candidate)
    if theta.shape != (4, 49) or updated.shape != (4, 49) or not np.isfinite(updated).all():
        raise ValueError("candidate head schema differs")
    outside = copy.deepcopy(candidate)
    outside["network"]["w2"] = base["network"]["w2"]
    outside["network"]["b2"] = base["network"]["b2"]
    if (canonical(outside) != canonical(base)
            or not np.array_equal(theta[3].view(np.uint64), updated[3].view(np.uint64))):
        raise ValueError("candidate changed non-Q content or Belief binary64 words")
    delta = tuple(F(float(new)) - F(float(old)) for old, new in zip(
        theta[:3].ravel(), updated[:3].ravel(), strict=True))
    identity = dict(actual_delta_linf_exact=str(max(map(abs, delta))),
        actual_delta_squared_exact=str(sum((d*d for d in delta), F(0))),
        changed_words=int(np.count_nonzero(theta.view(np.uint64) != updated.view(np.uint64))))
    if any(identity[k] != protocol["candidate"][k] for k in identity):
        raise ValueError("candidate support/norm identity differs")
    if (max(map(abs, delta)) > F(protocol["search_box"])
            or sum((d*d for d in delta), F(0)) > F(protocol["frobenius_cap"])**2):
        raise ValueError("actual stored-word box/norm gate failed")
    identity.update(non_Q_canonical_content_unchanged=True, belief_binary64_words_unchanged=True,
                    rounded_float_delta_used=False,
                    actual_delta_rule="Fraction(new stored word)-Fraction(old stored word)",
                    outside_Q_restored_canonical_sha256=sha(canonical(outside).encode()))
    return theta, updated, delta, identity


def runtime_gate(args, protocol, public_ref, private_ref, name):
    public, private = profile_runtime.profile()
    report = compare_profile(public, private, public_ref, private_ref)
    write(args.private_output / ("RUNTIME_" + name + ".json"), dict(public=public, private=private))
    write(args.output / ("PROFILE_" + name + ".json"), report)
    if not report["all_declared_profile_gates_pass"]:
        raise ValueError("declared current-platform profile differs: " + name)
    return report


def execute(args, protocol, progress, saved):
    start = time.perf_counter()
    (root, historical, kernel, old, contract, api, reference, target,
     follow, ctx, ActualPolicy) = sources(args, protocol)
    progress["stage"] = "bind_previously_observed_snapshot"
    content, observation, transport = snapshot_io.archive(args.snapshot, protocol)
    if sorted(os.sched_getaffinity(0)) != transport["scientific_cpu_affinity"]:
        raise ValueError("scientific CPU affinity differs from snapshot")
    reference_public = parse(content["run/NUMERIC_PROFILE.json"])
    reference_private = parse(content["private/RUNTIME_PROFILE.json"])
    prepare_profile_modules(reference_public)
    progress["stage"] = "pre_execution_numeric_profile"
    before_profile = runtime_gate(args, protocol, reference_public, reference_private, "BEFORE")
    base_path = historical / "inputs/fit_53_A.json.gz"
    base_bytes = regular(base_path)
    base = parse(gzip.decompress(base_bytes))
    if sha(canonical(base).encode()) != protocol["baseline_canonical_sha256"]:
        raise ValueError("mother A canonical identity differs")
    candidate_bytes = bound(args.incumbent, protocol["candidate"]["private_checkpoint_gzip_sha256"])
    candidate = parse(gzip.decompress(candidate_bytes))
    theta, updated, delta, candidate_identity = candidate_binding(candidate, base, ctx, protocol)
    schedules = {x["public"]["id"]: x["public"] for x in parse(
        (root / "fresh_law_audit/FRESH_SCHEDULES.json").read_bytes())}
    previous = parse((root / "robust_law_followup/RESULTS.json").read_bytes())["worlds"]
    if [x["world_id"] for x in previous] != protocol["world_ids"]:
        raise ValueError("old world order differs")
    progress["stage"] = "load_snapshot_arrays_and_exact_finite_graphs"
    worlds = snapshot_io.worlds(content, protocol, follow, ctx, schedules, previous)
    if sum(len(w["states"]) for w in worlds) != protocol["budgets"]["candidate_predict_calls"]:
        raise ValueError("snapshot state/forward budget differs")
    groups, problem = gate_rows.assemble(worlds, theta[:3], updated[:3], delta, protocol, contract.MARGIN_SCALE)
    write(args.output / "PROBLEM.json", problem)
    progress["stage"] = "native_current_snapshot_rows"
    native = api.NativeAffineMargin(target)
    native_reports = {}
    for name in ("Q", "terminal"):
        native_reports[name] = gate_rows.validate_group(name, groups[name], native, api, contract,
            reference, progress, saved["rows"])
        write(args.output / ("NATIVE_" + name + ".json"), native_reports[name])
    progress["stage"] = "original_candidate_predict_and_explicit_hidden_audit"
    validation, actual_scores = complete_forward.validate(candidate, worlds, ActualPolicy, ctx,
        follow, protocol, progress, saved)
    discrepancy = complete_forward.actual_affine_discrepancy(groups["Q"], actual_scores)
    write(args.output / "COMPLETE_FORWARD.json", validation)
    progress["stage"] = "post_execution_numeric_profile"
    after_profile = runtime_gate(args, protocol, reference_public, reference_private, "AFTER")
    if regular(base_path) != base_bytes or regular(args.incumbent) != candidate_bytes:
        raise ValueError("an input checkpoint changed")
    bound(args.snapshot, protocol["snapshot"]["archive_sha256"])
    bound(target / "affine_margin.so", kernel["native_image_sha256"])
    if (progress["candidate_predict_calls_completed"] != protocol["budgets"]["candidate_predict_calls"]
            or progress["hidden_audit_calls_completed"] != protocol["budgets"]["hidden_audit_calls"]
            or progress["native_calls_completed"] > protocol["budgets"]["native_calls_max"]):
        raise ValueError("declared execution counts differ")
    return dict(schema="wsp32-current-snapshot-validation-result-v1", status="completed",
        protocol_sha256=sha(args.protocol.read_bytes()), snapshot_archive_sha256=protocol["snapshot"]["archive_sha256"],
        candidate_identity=candidate_identity, current_affine_identity=problem,
        former_affine_identity=old["affine_identity"], original_H_identity_still_differs=True,
        native_rows=native_reports, complete_candidate_forward=validation,
        same_snapshot_machine_vs_affine_observation=discrepancy,
        numeric_profile_before=before_profile, numeric_profile_after=after_profile,
        all_declared_gates_pass=bool(all(x["all_native_gates_pass"] for x in native_reports.values())
                                    and validation["all_execution_gates_pass"]),
        progress=dict(progress), inputs_unchanged=True, parameter_edits=0, optimizer_calls=0,
        original_prepare_world_calls=0, original_wsp28_failure_unchanged=True,
        frozen_wsp28_or_wsp29_hashes_replaced=False, cross_platform_error_bound_proved=False,
        new_holdout=False, new_candidate_generation=False, production_adoption=False,
        global_optimality=False, full_model_native=False,
        scope="same candidate, previously exposed old1004 worlds, separately fixed current-platform snapshot",
        wall_seconds=time.perf_counter() - start)



def save_private(args, saved, protocol):
    if saved["rows"]:
        raw = ("\n".join(canonical(x) for x in saved["rows"]) + "\n").encode()
        with (args.private_output / "ROW_AUDIT.jsonl.gz").open("xb") as stream:
            stream.write(gzip.compress(raw, mtime=0))
    if saved["coordinates"]:
        with (args.private_output / "CANDIDATE_FORWARD.npz").open("xb") as stream:
            np.savez_compressed(stream,
                world_state=np.asarray(saved["coordinates"], dtype="<i8").reshape(-1, 2),
                scores=np.asarray(saved["scores"], dtype="<f8").reshape(-1, 6),
                hidden_audit=np.asarray(saved["hidden_audit"], dtype="<f8").reshape(-1, 49))
    files = {p.name: dict(bytes=p.stat().st_size, sha256=sha(p.read_bytes()))
             for p in sorted(args.private_output.iterdir()) if p.is_file()}
    if not set(files) <= set(protocol["private_outputs"]) - {"MANIFEST.json"}:
        raise ValueError("unexpected private output name")
    write(args.private_output / "MANIFEST.json",
          dict(schema="wsp32-private-output-manifest-v1", files=files,
               partial_forward_rows_retained=len(saved["coordinates"]),
               private_row_records=len(saved["rows"]),
               no_checkpoint_parameter_serialization=True))
    return sha((args.private_output / "MANIFEST.json").read_bytes())


def main():
    ap = argparse.ArgumentParser()
    for name in ("research-root", "wsp28-root", "snapshot", "incumbent", "target",
                 "output", "private-output"):
        ap.add_argument("--" + name, type=Path, required=True)
    ap.add_argument("--protocol", type=Path, default=HERE / "PROTOCOL_FROZEN.json")
    args = ap.parse_args()
    args.protocol = args.protocol.resolve(strict=True)
    protocol = parse(regular(args.protocol))
    if protocol["schema"] != "wsp32-frozen-current-snapshot-validation-v1":
        raise ValueError("unsupported frozen protocol")
    for name in ("research_root", "wsp28_root", "snapshot", "incumbent", "target"):
        supplied = getattr(args, name)
        if not supplied.is_absolute():
            raise ValueError("absolute bound input paths required")
        setattr(args, name, supplied.resolve(strict=True))
    args.output = args.output.resolve()
    args.private_output = args.private_output.resolve()
    if (args.output == args.private_output or args.output in args.private_output.parents
            or args.private_output in args.output.parents):
        raise ValueError("public/private outputs must be disjoint")
    for output in (args.output, args.private_output):
        for source in (HERE, args.research_root, args.wsp28_root, args.target):
            if output == source or source in output.parents:
                raise ValueError("output must not overlap frozen sources/target")
    os.umask(0o077)
    args.output.mkdir(parents=True, exist_ok=False)
    args.private_output.mkdir(parents=True, exist_ok=False)
    progress = dict(stage="bind_sources", native_calls_started=0, native_calls_completed=0,
        candidate_predict_calls_started=0, candidate_predict_calls_completed=0,
        hidden_audit_calls_started=0, hidden_audit_calls_completed=0,
        original_prepare_world_calls=0, optimizer_calls=0, parameter_edits=0)
    saved = dict(rows=[], coordinates=[], scores=[], hidden_audit=[])
    write(args.output / "RUN_STARTED.json",
          dict(schema="wsp32-current-snapshot-start-v1",
               utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
               protocol_sha256=sha(args.protocol.read_bytes()), budgets=protocol["budgets"],
               original_failed_wsp28_retried=False, current_separate_protocol=True,
               new_candidate=False, new_holdout=False, production_adoption=False))
    exit_code = 0
    try:
        result = execute(args, protocol, progress, saved)
        write(args.output / "RESULTS.json", result)
        status = ("completed_all_declared_gates_pass" if result["all_declared_gates_pass"]
                  else "completed_with_rejection")
    except Exception as error:
        exit_code = 2
        status = "failed"
        write(args.output / "FAILURE.json",
              dict(schema="wsp32-current-snapshot-failure-v1",
                   exception=type(error).__name__, message=str(error), progress=dict(progress),
                   no_retry_performed=True, no_parameter_edit_performed=True,
                   original_wsp28_failure_unchanged=True, production_adoption=False))
    private_manifest_sha = save_private(args, saved, protocol)
    files = {p.name: dict(bytes=p.stat().st_size, sha256=sha(p.read_bytes()))
             for p in sorted(args.output.iterdir()) if p.is_file()}
    if not set(files) <= set(protocol["public_outputs"]) - {"MANIFEST.json", "COMPLETE.json"}:
        raise ValueError("unexpected public output name")
    write(args.output / "MANIFEST.json",
          dict(schema="wsp32-public-output-manifest-v1", files=files,
               private_manifest_sha256=private_manifest_sha,
               checkpoint_tensors_or_per_state_arrays=False))
    write(args.output / "COMPLETE.json",
          dict(status=status, progress=progress, private_manifest_sha256=private_manifest_sha,
               public_manifest_sha256=sha((args.output / "MANIFEST.json").read_bytes()),
               original_wsp28_failure_unchanged=True))
    print(canonical(dict(status=status, progress=progress)))
    raise SystemExit(exit_code)


if __name__ == "__main__":
    main()
