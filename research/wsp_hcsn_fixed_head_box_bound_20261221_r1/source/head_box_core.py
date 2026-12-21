"""Exact ideal-real affine-head bounds on a fixed box; no model evaluation."""
from fractions import Fraction
from bounded_support import need

B = Fraction(2, 1)
COMBINATIONS = [("raw_W_raw_b", "raw", "raw"),
                ("raw_W_teacher_b", "raw", "aligned_teacher"),
                ("teacher_W_raw_b", "aligned_teacher", "raw"),
                ("teacher_W_teacher_b", "aligned_teacher", "aligned_teacher")]


def fraction_record(x):
    return {"numerator": str(x.numerator), "denominator": str(x.denominator)}


def analyze(heads, counters):
    results = []
    for name, weight_role, bias_role in COMBINATIONS:
        W, b = heads[weight_role]["W"], heads[bias_role]["b"]
        need(len(W) == 8 and all(len(row) == 10 for row in W) and len(b) == 10,
             "fixed 8 by 10 readout plus ten offsets")
        lower, pairs = {}, []
        for j in range(10):
            for k in range(10):
                if j == k:
                    continue
                counters["ordered_pair_bound_attempts"] += 1
                distance = Fraction(0)
                for i in range(8):
                    distance += abs(W[i][j] - W[i][k])
                    counters["absolute_weight_difference_terms"] += 1
                bias_difference = b[j] - b[k]
                value = bias_difference - B * distance
                lower[(j, k)] = value
                pairs.append({"winner_class_zero_based": j, "competitor_class_zero_based": k,
                              "bias_difference": fraction_record(bias_difference),
                              "weight_column_L1_distance": fraction_record(distance),
                              "exact_box_margin_lower_bound": fraction_record(value)})
                counters["ordered_pair_bounds_completed"] += 1
        strict, first_index, class_bounds = [], [], []
        for j in range(10):
            all_strict = all(lower[(j, k)] > 0 for k in range(10) if j != k)
            first_wins = all(lower[(j, k)] > 0 if k < j else lower[(j, k)] >= 0
                             for k in range(10) if j != k)
            if all_strict:
                strict.append(j)
            if first_wins:
                first_index.append(j)
            class_bounds.append({"class_zero_based": j,
                                 "minimum_pairwise_lower_bound": fraction_record(min(lower[(j, k)] for k in range(10) if j != k)),
                                 "strict_unique_winner_everywhere_on_box": all_strict,
                                 "first_index_winner_everywhere_on_box": first_wins})
            counters["class_domain_certificates_evaluated"] += 1
        need(len(strict) <= 1 and len(first_index) <= 1, "at most one all-box winner")
        results.append({"name": name, "weight_source": weight_role, "bias_source": bias_role,
                        "ordered_pair_count": len(pairs), "all_pair_bounds": pairs,
                        "class_certificates": class_bounds, "strict_unique_winners": strict,
                        "first_index_tie_rule_winners": first_index})
        counters["head_combinations_completed"] += 1
    need(counters["ordered_pair_bounds_completed"] == 360 and
         counters["absolute_weight_difference_terms"] == 2880 and
         counters["class_domain_certificates_evaluated"] == 40,
         "all fixed combinations and pairs retained")
    return {"box_dimension": 8, "feature_absolute_bound": fraction_record(B),
            "formula": "L_jk=b_j-b_k-2*sum_i(abs(W_ij-W_ik))",
            "domain": "Every real feature vector in [-2,2]^8; stored finite binary64 parameters interpreted exactly as dyadic reals.",
            "exact_arithmetic": "Python integer and Fraction; no binary64 evaluation of logits or bounds.",
            "combinations": results,
            "conditional_scope": "No feature-box membership of any actual trajectory is established by this event. No F64 execution, MXCSR, model-quality, label-frequency or physical-mechanism certificate is inferred.",
            "negative_scope": "Failure of a box certificate does not exclude constant predictions on a smaller reachable feature subset."}
