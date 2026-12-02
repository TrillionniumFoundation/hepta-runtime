"""Independent factor-space comparison and a later, separately sealed held stage."""
import argparse
import io
import json
from pathlib import Path
import tarfile
import time

from common import P, helper, load_reference, private_directory, read, save, sha, verified


def native_selection(work, seed):
    seal = json.loads(read(work / "NATIVE_SELECTION_SEAL.json"))
    if (set(seal["selected"]) != {str(s) for s in P["seeds"]}
            or set(seal["results"]) != {str(s) for s in P["seeds"]}
            or seal["protocol_sha256"] != sha(read(work / "EXECUTION_PROTOCOL.json"))):
        raise ValueError("complete native cohort seal is required")
    payload = read(work / str(seed) / "native" / "selected.f32")
    if len(payload) != 96 * 256 * 4 or sha(payload) != seal["selected"][str(seed)]:
        raise ValueError("sealed native selection changed")
    report_bytes = read(work / str(seed) / "native" / "RESULT.json")
    if sha(report_bytes) != seal["results"][str(seed)]:
        raise ValueError("sealed native result changed")
    report = json.loads(report_bytes)
    for name, expected in report["artifacts"].items():
        if sha(read(work / str(seed) / "native" / name)) != expected:
            raise ValueError("native artifact no longer matches its seal")
    return payload, report


def basis_data(np, work, seed):
    payload = read(work / str(seed) / "input" / "basis.npz")
    if sha(payload) != P["member_sha256"][str(seed)]["basis"]:
        raise ValueError("basis changed after native compilation")
    with np.load(io.BytesIO(payload), allow_pickle=False) as data:
        return {name: data[name] for name in data.files}


def compare(inputs, work, seed):
    np, core, objective, radius = load_reference(inputs)
    qc = helper()
    native_bytes, native_report = native_selection(work, seed)
    data = basis_data(np, work, seed)
    x, text, parent, dev = (data[k].astype(np.float64) for k in ("train", "text", "W0", "dev"))
    labels, dev_labels = data["train_y"], data["dev_y"]
    directory = work / str(seed) / "reference"
    private_directory(directory)
    begin = time.perf_counter()
    delta, mathematics = objective.compile_head(x, text, labels, parent)
    compile_seconds = time.perf_counter() - begin
    started_selection = time.perf_counter()
    candidates = [("keep", parent.astype(np.float32))]
    rounding = []
    for scale in (0.25, 0.5, 1.0):
        candidate, record = radius.represented_candidate(parent, delta, scale)
        candidates.append((f"scale{scale:g}", candidate))
        rounding.append(record)
    reference, decision = core.choose(dev, text, dev_labels, parent, candidates)
    selection_seconds = time.perf_counter() - started_selection
    reference_bytes = reference.astype("<f4").tobytes()
    if not radius.admitted(reference, parent):
        raise ValueError("recomputed reference violates the original exact radius")
    with (directory / "selected.f32").open("xb") as stream:
        stream.write(reference_bytes)

    # A second, independent factor-chain calculation checks the Gram-space native derivative.
    independent_gradient = qc.gradient(x, text, labels, parent)
    left, _, right = np.linalg.svd(independent_gradient, full_matrices=False)
    reference_basis = np.einsum("ir,rj->rij", left[:, :16], right[:16]).reshape(16, -1)
    native = work / str(seed) / "native"
    native_basis = np.fromfile(native / "directions.f64", dtype="<f8").reshape(16, -1)
    ng, rg = native_basis @ native_basis.T, reference_basis @ reference_basis.T
    overlap = native_basis @ reference_basis.T
    projector_squared = np.sum(ng * ng) + np.sum(rg * rg) - 2 * np.sum(overlap * overlap)
    values = {
        "gradient_relative_l2": qc.relative(
            np.fromfile(native / "gradient.f64", dtype="<f8").reshape(96, 256), independent_gradient),
        "rank16_projector_frobenius": float(np.sqrt(max(0.0, projector_squared))),
        "native_basis_max_orthogonality_error": float(np.max(np.abs(ng - np.eye(16)))),
        "raw_delta_relative_l2": qc.relative(
            np.fromfile(native / "delta.f64", dtype="<f8").reshape(96, 256), delta),
    }
    record = native_report["compilation"]
    observed, scores, norms = [], [], []
    parent_bytes = parent.astype("<f4").tobytes()
    for index in range(4):
        payload = read(native / f"candidate-{index}.f32")
        if not qc.exact_radius(parent_bytes, payload):
            raise ValueError("stored native candidate violates the exact radius")
        if sha(payload) != record["selection"]["candidates"][index]["candidate_sha256"]:
            raise ValueError("native candidate record does not bind its actual bytes")
        candidate = np.frombuffer(payload, dtype="<f4").astype(np.float64).reshape(96, 256)
        z = qc.score(dev, text, candidate)
        scores.append(z)
        norms.append(float(np.linalg.norm(candidate - parent)))
        observed.append(qc.measure(z, dev_labels))
    metric_error = 0.0
    norm_error = 0.0
    for index in range(4):
        candidate = record["selection"]["candidates"][index]
        for group in ("new", "old", "all"):
            for name in ("nll", "top1", "n"):
                metric_error = max(metric_error, abs(observed[index][group][name] - candidate["metrics"][group][name]))
        norm_error = max(norm_error, abs(norms[index] - candidate["norm"]))
        if qc.gates(observed[index], observed[0]) != (candidate["retention_pass"], candidate["quality_pass"]):
            raise ValueError("original dev gates differ between native and independent evaluation")
    winner = min([i for i in range(4) if qc.gates(observed[i], observed[0])[0]],
                 key=lambda i: (observed[i]["new"]["nll"], norms[i], i))
    if winner != record["selection"]["index"]:
        raise ValueError("independently selected native winner differs")
    if (native_bytes != read(native / f"candidate-{winner}.f32")
            or sha(native_bytes) != record["candidate_sha256"]
            or sha(native_bytes) != record["selection"]["candidates"][winner]["candidate_sha256"]
            or not qc.exact_radius(parent_bytes, native_bytes)):
        raise ValueError("selected native bytes are not the admitted scored winner")
    native_scores = np.fromfile(native / "selected-dev.scores.f64", dtype="<f8").reshape(1147, 72)
    bytes_equal = native_bytes == reference_bytes
    reference_scores = scores[winner] if bytes_equal else qc.score(dev, text, reference.astype(np.float64))
    values.update(
        native_dev_metric_max_abs=float(metric_error),
        represented_norm_abs=float(norm_error),
        native_dev_score_max_abs=float(np.max(np.abs(native_scores - scores[winner]))),
        recomputed_v4_selected_dev_score_max_abs=float(np.max(np.abs(native_scores - reference_scores))),
        recomputed_v4_choice_equal=winner == decision["index"],
        recomputed_v4_argmax_equal=bool(np.array_equal(native_scores.argmax(1), reference_scores.argmax(1))),
        recomputed_v4_f32_bytes_equal=bytes_equal,
    )
    numeric_keys = [key for key in P["tolerance"] if key != "baseline_parent_metric_abs"]
    passed = (all(values[key] <= P["tolerance"][key] for key in numeric_keys)
              and values["recomputed_v4_choice_equal"] and values["recomputed_v4_argmax_equal"])
    result = dict(seed=seed, numerical_pass=passed, errors=values,
        native_selected_sha256=sha(native_bytes), reference_selected_sha256=sha(reference_bytes),
        reference_selection=decision, reference_rounding=rounding, reference_math=mathematics,
        reference_compile_seconds=compile_seconds, reference_selection_seconds=selection_seconds,
        scope="New frozen-source Python V4 execution, not recovered historical V4 raw evidence",
        completed_cost={"train_score_contexts": 3, "analytic_gradients": 2, "exact_jvps": 16,
                        "svd": 2, "eigh": 1, "dev_score_contexts": 9 + int(not bytes_equal),
                        "held_score_contexts": 0, "optimizer_updates": 0, "encoder_forwards": 0},
        held_loaded=False, production_promotion=False)
    save(directory / "RESULT.json", result)
    return passed


def evaluate_held(inputs, work, seed):
    np, core, _, _ = load_reference(inputs)
    qc = helper()
    native_bytes, native_report = native_selection(work, seed)
    reference_seal = json.loads(read(work / "REFERENCE_SELECTION_SEAL.json"))
    if (set(reference_seal["selected"]) != {str(s) for s in P["seeds"]}
            or set(reference_seal["results"]) != {str(s) for s in P["seeds"]}
            or reference_seal["native_selection_seal_sha256"] != sha(read(work / "NATIVE_SELECTION_SEAL.json"))):
        raise ValueError("complete reference cohort seal is required")
    reference_bytes = read(work / str(seed) / "reference" / "selected.f32")
    reference_result_bytes = read(work / str(seed) / "reference" / "RESULT.json")
    if (sha(reference_bytes) != reference_seal["selected"][str(seed)]
            or sha(reference_result_bytes) != reference_seal["results"][str(seed)]):
        raise ValueError("reference choice changed before held evaluation")
    reference_result = json.loads(reference_result_bytes)
    if not reference_result["numerical_pass"]:
        raise ValueError("reference qualification failed")
    pin = P["archives"][str(seed)]
    archive_bytes = verified(inputs / pin["file"], pin)
    with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:") as archive:
        members = [member for member in archive.getmembers() if member.name == "held.npz"]
        if len(members) != 1 or not members[0].isfile() or members[0].size > 4 * 1024 * 1024:
            raise ValueError("original held member profile differs")
        payload = archive.extractfile(members[0]).read()
    if sha(payload) != P["member_sha256"][str(seed)]["held"]:
        raise ValueError("complete original held bytes differ")
    with np.load(io.BytesIO(payload), allow_pickle=False) as data:
        held = {name: data[name] for name in data.files}
    basis = basis_data(np, work, seed)
    if (held["held"].shape != (1311, 96) or held["text"].shape != (72, 96)
            or held["held_y"].shape != (1311,)
            or held["W0"].astype("<f4").tobytes() != basis["W0"].astype("<f4").tobytes()
            or not np.array_equal(held["text"], basis["text"])):
        raise ValueError("held is not bound to the original feature/head/text profile")
    x, text, parent = (held[k].astype(np.float64) for k in ("held", "text", "W0"))
    labels = held["held_y"]
    parent_metrics = qc.measure(qc.score(x, text, parent), labels)
    native = np.frombuffer(native_bytes, dtype="<f4").astype(np.float64).reshape(96, 256)
    native_metrics = qc.measure(qc.score(x, text, native), labels)
    equal = native_bytes == reference_bytes
    reference_metrics = (native_metrics if equal else qc.measure(qc.score(x, text,
        np.frombuffer(reference_bytes, dtype="<f4").astype(np.float64).reshape(96, 256)), labels))
    baseline = json.loads(read(inputs / "reference_source" / "RESULTS_V2.json"))["rows"][f"{seed}/bp_full_function"]
    bp_selection = json.loads(read(inputs / "reference_source" / "SELECTION_V2.json"))["parents"][str(seed)]["methods"]["bp_full_function"]
    bp_choice = bp_selection["candidates"][bp_selection["index"]]
    if (qc.gates(baseline["metrics"], parent_metrics)[1] != baseline["held_pass"]
            or qc.gates(bp_choice["metrics"], bp_selection["parent"])[1] != baseline["dev_pass"]
            or baseline["joint_pass"] != (baseline["held_pass"] and baseline["dev_pass"])):
        raise ValueError("historical BP quality gate is inconsistent")
    if bp_selection["actual_updates"] != 128:
        raise ValueError("historical baseline is not the original 128-step arm")
    baseline_error = max(abs(parent_metrics[group][name] - baseline["parent"][group][name])
                         for group in ("new", "old", "all") for name in ("nll", "top1", "n"))
    if baseline_error > P["tolerance"]["baseline_parent_metric_abs"]:
        raise ValueError("historical BP baseline uses a different parent or held function")
    native_choice = native_report["compilation"]["selection"]
    nd = native_choice["candidates"][native_choice["index"]]["quality_pass"]
    rd = reference_result["reference_selection"]
    rp = rd["candidates"][rd["index"]]["quality_pass"]
    rows = {}
    for name, metrics, dev_pass in (("native", native_metrics, nd), ("recomputed_python", reference_metrics, rp)):
        held_pass = qc.gates(metrics, parent_metrics)[1]
        rows[name] = dict(metrics=metrics, dev_pass=bool(dev_pass), held_pass=bool(held_pass),
                          joint_pass=bool(dev_pass and held_pass))
    rows["historical_bp128"] = baseline
    result = dict(seed=seed, parent=parent_metrics, rows=rows,
        native_selected_sha256=sha(native_bytes), reference_selected_sha256=sha(reference_bytes),
        baseline_parent_metric_error=baseline_error, historical_held_already_known=True,
        held_head_score_contexts=2 + int(not equal), new_optimizer_updates=0,
        native_held_transaction=False, parameter_write=False, full_encoder_evaluated=False,
        new_blind_test=False, production_promotion=False)
    directory = work / str(seed) / "held"
    private_directory(directory)
    save(directory / "RESULT.json", result)
    return True


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("stage", choices=("reference", "held"))
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--seed", type=int, choices=P["seeds"], required=True)
    args = parser.parse_args()
    operation = compare if args.stage == "reference" else evaluate_held
    raise SystemExit(0 if operation(args.inputs, args.work, args.seed) else 1)
