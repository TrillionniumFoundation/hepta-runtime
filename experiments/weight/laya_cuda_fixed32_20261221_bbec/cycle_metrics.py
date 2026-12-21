"""Descriptive paired metrics from 64 saved F32 outputs; no model or fitting.
One of the original 32 exposed PRICE rows remains the statistical unit.
There is no ACT correctness target or random permutation significance test.
"""
import math
import struct
from cycle_layout import INVERSE, ORDER, need

def floats(raw):
    need(type(raw) is bytes and len(raw) % 4 == 0, "F32_METRIC_BYTES")
    values = tuple(x[0] for x in struct.iter_unpack("<f", raw))
    need(all(math.isfinite(x) for x in values), "FINITE_METRICS")
    return values

def canonical_options(values, width):
    need(len(values) == 7 * width, "SEVEN_OPTION_METRIC")
    return tuple(x for c in range(7) for x in values[INVERSE[c]*width:(INVERSE[c]+1)*width])

def original_slot_prediction(logits_by_slot, arm):
    need(arm in ("NOOP", "CYCLE") and len(logits_by_slot) == 7, "ORIGINAL_SLOT_PREDICTION")
    slot = max(range(7), key=lambda i: logits_by_slot[i])
    return slot, slot if arm == "NOOP" else ORDER[slot]

def classification(logits, target, prediction):
    maximum = max(logits)
    need(0 <= prediction < 7 and logits[prediction] == maximum, "CANONICAL_MAXIMUM_CLASS")
    exp = [math.exp(x-maximum) for x in logits]
    normalizer = math.fsum(exp)
    probs = [x/normalizer for x in exp]
    ranks = sorted(logits, reverse=True)
    return {"prediction_canonical": prediction, "correct": prediction == target,
            "cross_entropy_F64_from_saved_F32_logits": maximum-logits[target]+math.log(normalizer),
            "brier_sum_classes": math.fsum((p-int(i==target))**2 for i,p in enumerate(probs)),
            "top1_top2_margin": ranks[0]-ranks[1], "probabilities_F64": probs,
            "exact_maximum_tie_classes_canonical": [i for i,x in enumerate(logits) if x == maximum],
            "tie_break": "LOWEST_ORIGINAL_SLOT_THEN_MAP_TO_CANONICAL"}

def diff(a, b):
    need(len(a) == len(b) and len(a) > 0, "PAIRED_METRIC_SHAPE")
    d = [x-y for x,y in zip(a,b)]
    return {"maximum_absolute": max(abs(x) for x in d),
            "squared_l2": math.fsum(x*x for x in d), "elements": len(d)}

def centered_options(values, width):
    means = [math.fsum(values[c*width+j] for c in range(7))/7 for j in range(width)]
    return tuple(values[c*width+j]-means[j] for c in range(7) for j in range(width))

def summarize(rows):
    need(len(rows) == 64, "EXACT_METRIC_ROWS")
    noop, cycle = rows[:32], rows[32:]
    per_row = []
    correct = {"NOOP": 0, "CYCLE": 0}
    hist = {"NOOP": [0]*7, "CYCLE": [0]*7}
    ce = {"NOOP": [], "CYCLE": []}
    brier = {"NOOP": [], "CYCLE": []}
    switches = fixed = broken = 0
    for i,(a,b) in enumerate(zip(noop,cycle)):
        need(a["kind"] == "NOOP" and b["kind"] == "CYCLE"
             and a["row_id"] == b["row_id"] and a["input_id"] == b["input_id"]
             and a["target_class"] == b["target_class"], "PAIRED_CANONICAL_IDENTITY")
        left = floats(a["tensors"]["price_logits"])
        right_slot = floats(b["tensors"]["price_logits"])
        right = canonical_options(right_slot,1)
        left_prediction = original_slot_prediction(left,"NOOP")
        right_prediction = original_slot_prediction(right_slot,"CYCLE")
        metrics = {"NOOP": classification(left,a["target_class"],left_prediction[1]),
                   "CYCLE": classification(right,a["target_class"],right_prediction[1])}
        for arm,result in metrics.items():
            correct[arm] += int(result["correct"])
            hist[arm][result["prediction_canonical"]] += 1
            ce[arm].append(result["cross_entropy_F64_from_saved_F32_logits"])
            brier[arm].append(result["brier_sum_classes"])
        switches += int(metrics["NOOP"]["prediction_canonical"] != metrics["CYCLE"]["prediction_canonical"])
        fixed += int(not metrics["NOOP"]["correct"] and metrics["CYCLE"]["correct"])
        broken += int(metrics["NOOP"]["correct"] and not metrics["CYCLE"]["correct"])
        contrasts = {}
        for name,width in (("price_logits",1),("scorer1_input",768),("scorer3_input",768)):
            x = floats(a["tensors"][name]); slot = floats(b["tensors"][name])
            canonical = canonical_options(slot,width); xc = centered_options(x,width)
            contrasts[name] = {"canonical_alignment": diff(canonical,x),
                "same_slot_alignment": diff(slot,x),
                "centered_canonical_alignment": diff(centered_options(canonical,width),xc),
                "centered_same_slot_alignment": diff(centered_options(slot,width),xc)}
        act_a = floats(a["tensors"]["act_input"]); act_b = floats(b["tensors"]["act_input"])
        per_row.append({"old32_index": i, "row_id": a["row_id"], "input_id": a["input_id"],
            "target_class_canonical": a["target_class"], "raw_classification": metrics,
            "original_slot_predictions": {"NOOP": left_prediction[0], "CYCLE": right_prediction[0]},
            "alignment_contrasts": contrasts, "pooled_cls_drift": diff(act_b[:768],act_a[:768]),
            "price_four_statistics_drift": diff(act_b[768:],act_a[768:]),
            "action_logits_drift": diff(floats(b["tensors"]["action_logits"]),floats(a["tensors"]["action_logits"])),
            "ACT_truth": None, "ACT_accuracy": None, "ACT_cost": None})
    aggregate = {"samples": 32, "new_holdout": False, "data_scope": "EXPOSED_OLD32_TRAINING_ROWS",
        "option_order_slot_to_canonical": list(ORDER), "canonical_to_slot_inverse": list(INVERSE),
        "raw_correct": correct, "raw_prediction_histograms": hist,
        "mean_cross_entropy_F64": {arm: math.fsum(v)/32 for arm,v in ce.items()},
        "mean_brier_sum_classes": {arm: math.fsum(v)/32 for arm,v in brier.items()},
        "canonical_prediction_changes": switches, "wrong_to_correct": fixed, "correct_to_wrong": broken,
        "action_max_absolute_logit_change": max(x["action_logits_drift"]["maximum_absolute"] for x in per_row),
        "ACT_truth": None, "ACT_accuracy": None, "ACT_cost": None,
        "calibrator_or_prior_refits": 0, "metric_F64_softmax_evaluations": 64,
        "confidence_intervals": None, "p_values": None,
        "interpretation": "One fixed option-order perturbation; position/context sensitivity, not proof of state information, alpha selection, a weight edit, or trading permission."}
    for name in ("price_logits","scorer1_input","scorer3_input"):
        aggregate[name+"_alignment_sums"] = {kind: math.fsum(row["alignment_contrasts"][name][kind]["squared_l2"] for row in per_row)
            for kind in ("canonical_alignment","same_slot_alignment","centered_canonical_alignment","centered_same_slot_alignment")}
    return {"schema": "wsp.price.option-cycle.descriptive-metrics.v1", "aggregate": aggregate, "rows": per_row}
