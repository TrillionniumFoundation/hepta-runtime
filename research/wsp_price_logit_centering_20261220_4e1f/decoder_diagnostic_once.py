"""Frozen saved-logit diagnostic. Stdlib only; no model or checkpoint writes."""
from pathlib import Path
import argparse, collections, hashlib, json, math, os, resource, signal, struct, sys, time, traceback

EVENT = "wsp4e1f-price-saved-logit-centering-20261221-v1"
ARMS = ("raw_saved_logits", "old32_laplace_prior", "centered_uniform", "centered_old32_prior")

def need(value, reason):
    if not value:
        raise ValueError(reason)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def encoded(value):
    return (json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode()

def save(path, value):
    raw = encoded(value)
    with path.open("xb") as f:
        f.write(raw)
    return {"path": str(path.name), "bytes": len(raw), "sha256": sha(raw)}

def pinned(root, pin):
    path = root / pin["path"]
    need(path.is_file() and not path.is_symlink(), "REGULAR_INPUT")
    raw = path.read_bytes()
    need(len(raw) == pin["bytes"] and sha(raw) == pin["sha256"], "INPUT_PIN:" + pin["path"])
    return raw

def lower(kind, bounds):
    old = resource.getrlimit(kind)
    need(all(o == resource.RLIM_INFINITY or n <= o for n, o in zip(bounds, old)), "NO_LIMIT_RAISE")
    resource.setrlimit(kind, bounds)

def first_argmax(xs):
    return max(range(len(xs)), key=xs.__getitem__)

def softmax(logits):
    top = max(logits)
    exps = [math.exp(x - top) for x in logits]
    den = math.fsum(exps)
    lse = top + math.log(den)
    return [x / den for x in exps], lse

def metrics(logit_rows, targets, counts):
    n = len(targets)
    confusion = [[0] * 7 for _ in range(7)]
    pred_counts = [0] * 7
    ce, brier, entropy, confidence, margins, per_row = [], [], [], [], [], []
    for logits, y in zip(logit_rows, targets):
        counts["softmax_rows_started"] += 1
        q, lse = softmax(logits)
        pred = first_argmax(logits)
        order = sorted(range(7), key=lambda j: (-logits[j], j))
        gap = logits[order[0]] - logits[order[1]]
        loss = lse - logits[y]
        bs = math.fsum((q[j] - (1 if j == y else 0)) ** 2 for j in range(7))
        en = -math.fsum(x * math.log(x) for x in q if x)
        confusion[y][pred] += 1
        pred_counts[pred] += 1
        ce.append(loss); brier.append(bs); entropy.append(en); confidence.append(q[pred]); margins.append(gap)
        per_row.append({"predicted_class": pred, "correct": pred == y, "cross_entropy": loss,
                        "Brier_sum_7_classes": bs, "top_two_logit_margin": gap,
                        "probabilities": q, "logits": logits})
        counts["softmax_rows_completed"] += 1
    correct = sum(confusion[j][j] for j in range(7))
    recall = [confusion[j][j] / sum(confusion[j]) if sum(confusion[j]) else None for j in range(7)]
    macro = math.fsum(x for x in recall if x is not None) / sum(x is not None for x in recall)
    return {"rows": n, "correct": correct, "accuracy": correct / n,
            "cross_entropy": math.fsum(ce) / n, "Brier_sum_7_classes": math.fsum(brier) / n,
            "mean_entropy": math.fsum(entropy) / n, "mean_top1_probability": math.fsum(confidence) / n,
            "minimum_top_two_logit_margin": min(margins), "maximum_top_two_logit_margin": max(margins),
            "predicted_class_counts": pred_counts, "target_by_prediction_confusion": confusion,
            "per_class_recall": recall, "macro_recall_over_present_classes": macro}, per_row

def token_structure(rows, raw_inputs):
    seqs, records, marker_tuples, mask_tuples, qtypes = [], [], [], [], []
    for row in rows:
        arrays = {}
        for name, pin in row["token_inputs"].items():
            raw = raw_inputs[pin["path"]]
            arrays[name] = list(raw) if name == "input_marker_mask" else list(struct.unpack("<" + "q" * (len(raw) // 8), raw))
        ids, mask = arrays["input_input_ids"], arrays["input_attention_mask"]
        positions, active = arrays["input_marker_pos"], arrays["input_marker_mask"]
        need(len(ids) == len(mask) and len(positions) == len(active) == 7, "TOKEN_SHAPES")
        need(all(v in (0, 1) for v in mask + active), "MASK_BOOLEAN_VALUES")
        need(positions == sorted(set(positions)) and all(0 <= j < len(ids) for j in positions), "MARKERS_IN_RANGE_ORDERED")
        need(all(mask[j] == 1 for j in positions), "MARKERS_ACTIVE")
        active_ids = [v for v, m in zip(ids, mask) if m]
        need(bool(active_ids), "NONEMPTY_INPUT")
        seqs.append(active_ids)
        marker_tuples.append(tuple(positions)); mask_tuples.append(tuple(active)); qtypes.append(tuple(arrays["input_qtype"]))
        final_id = active_ids[-1]
        candidates = [j for j in range(positions[-1] + 1, len(ids)) if mask[j] and ids[j] == final_id]
        inferred_end = candidates[0] if candidates else None
        spans = [tuple(ids[positions[j] : positions[j + 1]]) for j in range(6)]
        if inferred_end is not None:
            spans.append(tuple(ids[positions[-1] : inferred_end]))
        records.append({"index": row["index"], "captured_slots": len(ids), "active_tokens": sum(mask),
                        "mask_is_contiguous_ones": mask == [1] * len(mask), "captured_slots_equal_512": len(ids) == 512,
                        "marker_positions": positions, "marker_token_ids": [ids[j] for j in positions],
                        "first_token_id": active_ids[0], "final_token_id": final_id,
                        "first_final_token_id_after_last_marker": inferred_end,
                        "inferred_option_span_lengths": [len(x) for x in spans],
                        "inferred_distinct_option_spans": len(set(spans)),
                        "inferred_state_tokens_before_final_separator": len(ids) - inferred_end - 2 if inferred_end is not None else None,
                        "active_sequence_sha256": sha(struct.pack("<" + "q" * len(active_ids), *active_ids))})
    prefix = 0
    while prefix < min(map(len, seqs)) and len({s[prefix] for s in seqs}) == 1:
        prefix += 1
    suffix = 0
    while suffix < min(map(len, seqs)) and len({s[-1 - suffix] for s in seqs}) == 1:
        suffix += 1
    by_seq = collections.defaultdict(list)
    for r in records:
        by_seq[r["active_sequence_sha256"]].append(r["index"])
    return {"rows": len(rows), "unique_active_sequences": len(by_seq), "duplicate_index_groups": [v for v in by_seq.values() if len(v) > 1],
            "length_histogram": dict(sorted(collections.Counter(len(s) for s in seqs).items())),
            "common_prefix_tokens": prefix, "common_suffix_tokens": suffix,
            "marker_position_patterns": [list(x) for x in sorted(set(marker_tuples))],
            "marker_mask_patterns": [list(x) for x in sorted(set(mask_tuples))],
            "qtype_patterns": [list(x) for x in sorted(set(qtypes))],
            "rows_with_512_captured_slots": sum(x["captured_slots_equal_512"] for x in records), "per_row": records,
            "interpretation": "Token structure only. No vocabulary/tokenizer decode or raw state was available. A candidate head end is the first occurrence of the final token ID after the last marker; its meaning is inferred from reviewed build_sequence, not independently decoded. Captured length alone does not recover original truncation statistics. No finance field presence, causality or semantic sufficiency inferred."}

def main(protocol_path, expected):
    started = time.monotonic()
    root = Path(protocol_path).resolve().parent
    raw = Path(protocol_path).read_bytes()
    need(sha(raw) == expected, "PROTOCOL_PIN")
    p = json.loads(raw)
    need(p["event_key"] == EVENT and p["status"] == "FROZEN_ONCE", "FROZEN_EVENT")
    need(sys.flags.isolated and sys.dont_write_bytecode, "ISOLATED_NO_BYTECODE")
    need(sha(Path(__file__).read_bytes()) == p["source_sha256"], "SOURCE_PIN")
    need(str(Path(sys.executable).resolve()) == p["python"]["path"] and sha(Path(sys.executable).read_bytes()) == p["python"]["sha256"], "INTERPRETER_PIN")
    lower(resource.RLIMIT_CPU, (20, 21)); lower(resource.RLIMIT_AS, (536870912, 536870912))
    lower(resource.RLIMIT_FSIZE, (4194304, 4194304)); lower(resource.RLIMIT_CORE, (0, 0))
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    os.nice(15)
    def timeout(_s, _f):
        raise TimeoutError("FIXED_45_SECOND_WALL")
    signal.signal(signal.SIGALRM, timeout); signal.alarm(45)
    out = root / "run"; out.mkdir(mode=0o700, exist_ok=False)
    save(out / "RUN_STARTED.json", {"event_key": EVENT, "protocol_sha256": expected, "pid": os.getpid(), "automatic_retry": False})
    counts = {"model_loads": 0, "model_forwards": 0, "encoder": 0, "gradient_steps": 0, "SVD": 0, "checkpoint_writes": 0,
              "new_decoder_arms": 2, "fixed_comparator_arms": 2, "softmax_rows_started": 0, "softmax_rows_completed": 0}
    result = {"accepted": False, "event_key": EVENT, "protocol_sha256": expected, "scope": p["scope"]}
    try:
        raw_inputs = {pin["path"]: pinned(root, pin) for pin in p["inputs"]}
        rows = p["rows"]
        old = [r for r in rows if r["cohort"] == "old32"]
        other = [r for r in rows if r["cohort"] == "other480"]
        need(len(old) == 32 and len(other) == 480 and len(rows) == 512, "EXACT_COHORT_COUNTS")
        decoded = {}
        for row in rows:
            receipt = json.loads(raw_inputs[row["receipt"]["path"]])
            need(receipt["kind"] == "PRICE" and receipt["input_id"] == row["input_id"] and receipt["row_id"] == row["row_id"], "ROW_IDENTITY")
            target = receipt["target_class"]
            need(type(target) is int and 0 <= target < 7, "TARGET_CLASS")
            s = list(struct.unpack("<7f", raw_inputs[row["logits"]["path"]]))
            need(all(math.isfinite(v) for v in s), "FINITE_LOGITS")
            decoded[(row["cohort"], row["index"])] = (s, target)
        old_s = [decoded[(r["cohort"], r["index"])][0] for r in old]
        class_counts = [0] * 7
        for row in old:
            class_counts[decoded[(row["cohort"], row["index"])][1]] += 1
        means = [math.fsum(s[j] for s in old_s) / 32 for j in range(7)]
        prior = [(n + 1) / 39 for n in class_counts]
        logprior = [math.log(x) for x in prior]
        prior_argmax = first_argmax(prior)
        result["fit_old32_only"] = {"mean_logits": means, "class_counts": class_counts, "Laplace_prior": prior,
                                    "mean_logit_range": max(means) - min(means), "prior_argmax": prior_argmax,
                                    "hyperparameter_searches": 0, "temperature": 1.0, "Laplace_pseudocount": 1}
        all_records = []
        cohort_results = {}
        for cohort, subset in (("old32", old), ("other480", other)):
            target = [decoded[(cohort, r["index"])][1] for r in subset]
            raw_s = [decoded[(cohort, r["index"])][0] for r in subset]
            centered = [[s[j] - means[j] for j in range(7)] for s in raw_s]
            all_logits = {"raw_saved_logits": raw_s, "old32_laplace_prior": [list(logprior) for _ in subset],
                          "centered_uniform": centered,
                          "centered_old32_prior": [[v[j] + logprior[j] for j in range(7)] for v in centered]}
            results, details = {}, {}
            for arm in ARMS:
                results[arm], details[arm] = metrics(all_logits[arm], target, counts)
            signed_prior_margins = [min(s[prior_argmax] - s[j] for j in range(7) if j != prior_argmax) for s in all_logits["centered_old32_prior"]]
            shifts = [[v[j] - math.fsum(v) / 7 for j in range(7)] for v in centered]
            pairings = {}
            for arm in ("centered_uniform", "centered_old32_prior"):
                for comparator in ("raw_saved_logits", "old32_laplace_prior"):
                    wins = losses = changed = 0
                    for a, b in zip(details[arm], details[comparator]):
                        wins += int(a["correct"] and not b["correct"])
                        losses += int(b["correct"] and not a["correct"])
                        changed += int(a["predicted_class"] != b["predicted_class"])
                    pairings[arm + "__vs__" + comparator] = {"correct_only_edit": wins, "correct_only_comparator": losses, "changed_predictions": changed,
                        "paired_mean_CE_difference": results[arm]["cross_entropy"] - results[comparator]["cross_entropy"], "descriptive_no_fresh_holdout_significance_claim": True}
            cohort_results[cohort] = {"metrics": results, "paired_comparisons": pairings,
                "remaining_score_signal": {"maximum_absolute_centered_logit": max(abs(x) for row in centered for x in row),
                    "maximum_centered_row_option_range": max(max(row) - min(row) for row in centered),
                    "rms_centered_logits_after_removing_common_row_shift": math.sqrt(math.fsum(x * x for row in shifts for x in row) / (7 * len(subset))),
                    "minimum_signed_margin_for_prior_argmax_after_centering": min(signed_prior_margins),
                    "rows_with_strictly_positive_prior_argmax_margin": sum(x > 0 for x in signed_prior_margins)},
                "evaluation_status": "Fit data, exposed" if cohort == "old32" else "Already exposed historical diagnostic cohort; not a fresh test set"}
            for k, row in enumerate(subset):
                all_records.append({"cohort": cohort, "index": row["index"], "row_id": row["row_id"], "target_class": target[k], "arms": {arm: details[arm][k] for arm in ARMS}})
        result["cohorts"] = cohort_results
        result["token_structure"] = token_structure(old, raw_inputs)
        save(out / "PER_ROW_DECODERS.private.json", all_records)
        need(counts["softmax_rows_started"] == counts["softmax_rows_completed"] == 2048, "FIXED_SOFTMAX_COUNT")
        result["accepted"] = True
    except BaseException as error:
        result.update(accepted=False, error={"type": type(error).__name__, "message": str(error), "traceback": traceback.format_exc()})
    finally:
        try:
            for pin in p["inputs"]:
                pinned(root, pin)
            need(sha(Path(__file__).read_bytes()) == p["source_sha256"] and sha(Path(protocol_path).read_bytes()) == expected, "FINAL_SOURCE_PROTOCOL")
            need(sha(Path(sys.executable).read_bytes()) == p["python"]["sha256"], "FINAL_INTERPRETER")
            need(not any(name in sys.modules for name in ("torch", "numpy", "transformers", "safetensors")), "STDLIB_ONLY")
            result["terminal_identity_checks_passed"] = True
        except BaseException as error:
            result.update(accepted=False, terminal_identity_error=repr(error))
        files = [f for f in out.iterdir() if f.is_file()]
        result["output_pins_before_final_result"] = [{"path": f.name, "bytes": f.stat().st_size, "sha256": sha(f.read_bytes())} for f in sorted(files)]
        elapsed, cpu = time.monotonic() - started, time.process_time()
        result.update(CPU_seconds_whole_process=cpu, wall_seconds_main=elapsed,
                      maximum_RSS_bytes=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024,
                      counts=counts, costs_exclude_final_result_serialization=True,
                      ACT_or_trading_quality_or_production_admission=False)
        if cpu > 20 or elapsed > 45 or result["maximum_RSS_bytes"] > 536870912:
            result.update(accepted=False, resource_acceptance_failed=True)
        save(out / "RESULT.json", result)
        signal.alarm(0)
        print(json.dumps({"accepted": result["accepted"], "CPU_seconds": cpu, "wall_seconds": elapsed, "counts": counts}, ensure_ascii=False))
    return 0 if result["accepted"] else 1

if __name__ == "__main__":
    a = argparse.ArgumentParser(); a.add_argument("protocol"); a.add_argument("sha256"); x = a.parse_args()
    raise SystemExit(main(x.protocol, x.sha256))
