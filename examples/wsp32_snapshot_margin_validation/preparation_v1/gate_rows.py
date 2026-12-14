"""Fixed current-snapshot comparisons and bounded native interval validation."""
from fractions import Fraction as F
import hashlib
import numpy as np
from common import canonical, sha

EDITABLE = (1, 2, 3)


def tie_pass(target, competitor, gap):
    return gap > 0 if target > competitor else gap >= 0


def terminal_threshold(strict, scale):
    # This is a conservative positive grid threshold, not a machine-error bound.
    return F(1, scale) if strict else F(0)


def assemble(worlds, theta, updated, delta, protocol, scale):
    groups = {"Q": [], "terminal": []}
    matrices, rhs_values, metas = [], [], []
    strict_count = 0
    for wi, world in enumerate(worlds):
        for si, (h, scores, ids, target) in enumerate(zip(
                world["H"], world["base_scores"], world["action_map"], world["target"], strict=True)):
            target = int(target)
            if target not in ids:
                raise ValueError("fixed target is not legal")
            exact_h = [F(float(x)) for x in h]
            def score(action, head):
                if action in EDITABLE:
                    return sum((x * F(float(y)) for x, y in zip(exact_h, head[action - 1], strict=True)), F(0))
                return F(float(scores[action]))
            for competitor in ids:
                if competitor == target:
                    continue
                meta = dict(world=wi, state=si, target=target, competitor=competitor,
                            strict=target > competitor)
                if target not in EDITABLE and competitor not in EDITABLE:
                    gap = F(float(scores[target])) - F(float(scores[competitor]))
                    groups["terminal"].append(dict(meta=meta, coefficients=(), delta=(), rhs=gap,
                        gap=gap, threshold=terminal_threshold(meta["strict"], scale),
                        semantic_pass=tie_pass(target, competitor, gap)))
                    continue
                a = np.zeros(147, dtype=np.float64)
                if competitor in EDITABLE:
                    a[(competitor - 1) * 49:competitor * 49] += h
                if target in EDITABLE:
                    a[(target - 1) * 49:target * 49] -= h
                coefficients = tuple(F(float(x)) for x in a)
                rhs = score(target, theta) - score(competitor, theta)
                gap = rhs - sum((x * d for x, d in zip(coefficients, delta, strict=True)), F(0))
                if gap != score(target, updated) - score(competitor, updated):
                    raise ValueError("actual stored-word affine delta identity failed")
                threshold = F(protocol["required_margin"])
                groups["Q"].append(dict(meta=meta, coefficients=coefficients, delta=tuple(delta),
                    rhs=rhs, gap=gap, threshold=threshold, semantic_pass=gap >= threshold))
                matrices.append(a);rhs_values.append(str(rhs));metas.append(meta)
                strict_count += meta["strict"]
    identity = dict(editable_comparisons=len(groups["Q"]), fixed_terminal_comparisons=len(groups["terminal"]),
        strict_tie_comparisons=int(strict_count), weak_tie_comparisons=len(groups["Q"]) - int(strict_count),
        exact_row_width=147, A_sha256=sha(np.asarray(matrices, dtype="<f8").tobytes()),
        exact_rhs_sha256=sha(canonical(rhs_values).encode()), row_metadata_sha256=sha(canonical(metas).encode()),
        actual_stored_word_direct_affine_checks=len(groups["Q"]),
        current_snapshot_replaces_no_old_protocol_identity=True)
    for key, value in protocol["comparison_structure"].items():
        if identity[key] != value:
            raise ValueError("fixed comparison structure differs: " + key)
    return groups, identity


def validate_group(name, specs, native, api, contract, reference, progress, private_rows):
    counts = dict(rows=len(specs), native_calls=0, host_domain_refusals=0, native_refusals=0,
                  semantic_acceptances=0, requested_margin_acceptances=0, native_acceptances=0,
                  conservative_rejections=0, false_acceptances=0, oracle_mismatches=0,
                  enclosure_failures=0, width_bound_failures=0, exact_ties=0,
                  positive_subgrid_strict_terminal_rows=0)
    input_digest, output_digest = hashlib.sha256(), hashlib.sha256()
    minimum = minimum_lower = None
    max_width = max_conservatism = F(0)
    failures = []
    for index, spec in enumerate(specs):
        gap, threshold, meta = spec["gap"], spec["threshold"], spec["meta"]
        minimum = gap if minimum is None else min(minimum, gap)
        counts["semantic_acceptances"] += bool(spec["semantic_pass"])
        counts["requested_margin_acceptances"] += gap >= threshold
        counts["exact_ties"] += gap == 0
        counts["positive_subgrid_strict_terminal_rows"] += bool(
            name == "terminal" and meta["strict"] and 0 < gap < F(1, contract.MARGIN_SCALE))
        record = dict(group=name, index=index, **meta, exact_margin=str(gap), requested_margin=str(threshold))
        try:
            packet = api.encode_row(api.point_row(spec["coefficients"], spec["delta"], spec["rhs"], threshold))
        except (ValueError, TypeError, OverflowError) as error:
            counts["host_domain_refusals"] += 1
            record.update(status="host_domain_refusal", exception=type(error).__name__)
            private_rows.append(record)
            if len(failures) < 20:
                failures.append(dict(index=index, **meta, kind="host_domain_refusal"))
            continue
        input_digest.update(index.to_bytes(8, "little") + packet)
        progress["native_calls_started"] += 1
        status, output = native.raw(packet)
        progress["native_calls_completed"] += 1
        counts["native_calls"] += 1
        output_digest.update(index.to_bytes(8, "little") + status.to_bytes(8, "little") + output)
        if status != contract.OUTPUT_BYTES:
            counts["native_refusals"] += 1
            if output != b"\xa5" * contract.OUTPUT_BYTES:
                raise ValueError("native refusal changed output")
            record.update(status="native_refusal", native_status=status)
            private_rows.append(record)
            if len(failures) < 20:
                failures.append(dict(index=index, **meta, kind="native_refusal"))
            continue
        result = api.decode_output(output)
        oracle = reference.bounds(api.decode_valid_packet(packet))
        width = result["upper"] - result["lower"]
        width_bound = F(len(spec["coefficients"]) * 17, 16 * contract.COEFFICIENT_SCALE) + F(1, contract.MARGIN_SCALE)
        enclosed = result["lower"] <= gap <= result["upper"]
        counts["oracle_mismatches"] += result != oracle
        counts["enclosure_failures"] += not enclosed
        counts["width_bound_failures"] += width > width_bound
        counts["native_acceptances"] += result["accepted"]
        counts["false_acceptances"] += result["accepted"] and not spec["semantic_pass"]
        counts["conservative_rejections"] += spec["semantic_pass"] and not result["accepted"]
        minimum_lower = result["lower"] if minimum_lower is None else min(minimum_lower, result["lower"])
        max_width = max(max_width, width);max_conservatism = max(max_conservatism, gap - result["lower"])
        record.update(status="native_output", native_lower=str(result["lower"]), native_upper=str(result["upper"]),
                      accepted=result["accepted"], packet_sha256=sha(packet))
        private_rows.append(record)
        if (result != oracle or not enclosed or width > width_bound or not result["accepted"]) and len(failures) < 20:
            failures.append(dict(index=index, **meta, kind="oracle_enclosure_width_or_gate_failure",
                                 accepted=result["accepted"], oracle_equal=result == oracle, enclosed=enclosed))
    passed = (counts["native_calls"] == len(specs) and counts["native_acceptances"] == len(specs)
              and all(counts[k] == 0 for k in ("host_domain_refusals", "native_refusals", "false_acceptances",
                  "oracle_mismatches", "enclosure_failures", "width_bound_failures")))
    return dict(group=name, **counts, all_native_gates_pass=passed,
        exact_minimum=None if minimum is None else str(minimum),
        native_lower_minimum=None if minimum_lower is None else str(minimum_lower),
        maximum_interval_width=str(max_width), maximum_lower_conservatism=str(max_conservatism),
        packet_stream_sha256=input_digest.hexdigest(), output_stream_sha256=output_digest.hexdigest(),
        failure_examples=failures, per_row_numeric_details_private=True,
        n_zero_terminal_rows=name == "terminal", quantization_grid_is_not_platform_error_bound=True)
