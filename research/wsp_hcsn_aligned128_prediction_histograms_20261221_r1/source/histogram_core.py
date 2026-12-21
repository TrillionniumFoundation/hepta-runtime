"""Count every saved class ID once; no argmax, label comparison or model call."""
from bounded_support import need

ROWS, ARMS, CLASSES = 1495, 128, 10


def analyze(payload, roster, counters):
    need(len(payload) == ROWS * ARMS and len(roster) == ARMS, "fixed payload and roster size")
    histograms = [[0] * CLASSES for _ in range(ARMS)]
    for row in range(ROWS):
        for mask in range(ARMS):
            prediction = payload[row * ARMS + mask]
            counters["prediction_class_ids_decode_attempts"] += 1
            need(0 <= prediction < CLASSES, "saved prediction is one of ten class IDs")
            counters["prediction_class_range_checks"] += 1
            histograms[mask][prediction] += 1
            counters["histogram_increments"] += 1
    table, constant_masks = [], []
    unique_distribution = [0] * (CLASSES + 1)
    for mask in range(ARMS):
        counts = histograms[mask]
        need(sum(counts) == ROWS and all(type(x) is int and 0 <= x <= ROWS for x in counts),
             "one prediction per original row in each mask")
        counters["histogram_cells_validated"] += CLASSES
        classes = [c for c in range(CLASSES) if counts[c] > 0]
        unique_count = len(classes)
        need(1 <= unique_count <= CLASSES, "nonempty complete prediction stream")
        unique_distribution[unique_count] += 1
        constant = unique_count == 1
        if constant:
            constant_masks.append(mask)
        table.append({**roster[mask],"rows":ROWS,"prediction_counts":counts,
                      "unique_class_count":unique_count,"classes_present_zero_based":classes,
                      "constant_prediction":constant,
                      "constant_class_zero_based":classes[0] if constant else None})
        counters["arm_histograms_completed"] += 1
    blocks = []
    names = ["raw_W_raw_b", "teacher_W_raw_b", "raw_W_teacher_b", "teacher_W_teacher_b"]
    for block, name in enumerate(names):
        selected = table[32 * block:32 * (block + 1)]
        constant_classes = [x["constant_class_zero_based"] for x in selected if x["constant_prediction"]]
        same_constant = len(constant_classes) == 32 and len(set(constant_classes)) == 1
        blocks.append({"head_group":name,"first_mask":32 * block,"last_mask":32 * block+31,
                       "body_combinations":32,"constant_prediction_masks":[x["mask"] for x in selected if x["constant_prediction"]],
                       "all32_constant_same_class":same_constant,
                       "common_constant_class_zero_based":constant_classes[0] if same_constant else None})
        counters["predeclared_head_group_summaries"] += 1
    need(counters["prediction_class_range_checks"] == 191360 and
         counters["histogram_increments"] == 191360 and counters["histogram_cells_validated"] == 1280
         and counters["arm_histograms_completed"] == 128 and counters["predeclared_head_group_summaries"] == 4,
         "complete prespecified accounting")
    return {"rows":ROWS,"arms":ARMS,"classes":CLASSES,"prediction_ids_consumed":191360,
            "all128_mask_table":table,"constant_masks":constant_masks,
            "unique_class_count_distribution":[{"unique_classes":k,"arms":unique_distribution[k]} for k in range(1,11)],
            "four_head_groups":blocks,"correct_counts_recomputed":False,"accuracy_computed":False,
            "new_holdout":False,"candidate_selection":False,"quality_admission":False,
            "scope":"Describes retained original predictions only. Constant over1495 exposed rows is not a global feature-box or physical-mechanism proof."}
