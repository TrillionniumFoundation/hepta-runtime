"""32 predetermined expectations; construction/import does not evaluate the target."""
from fractions import Fraction
from io_support import need

VECTORS = (
 {"id":"r01_positive_half_minsub_even_zero","op":"round","dyadic":[1,-1075],"expected":"0000000000000000"},
 {"id":"r02_negative_half_minsub_even_zero","op":"round","dyadic":[-1,-1075],"expected":"8000000000000000"},
 {"id":"r03_positive_three_half_minsub_even_two","op":"round","dyadic":[3,-1075],"expected":"0000000000000002"},
 {"id":"r04_negative_three_half_minsub_even_two","op":"round","dyadic":[-3,-1075],"expected":"8000000000000002"},
 {"id":"r05_one_upper_midpoint_even","op":"round","dyadic":[9007199254740993,-53],"expected":"3ff0000000000000"},
 {"id":"r06_one_odd_midpoint_to_even","op":"round","dyadic":[9007199254740995,-53],"expected":"3ff0000000000002"},
 {"id":"r07_negative_one_lower_midpoint_even","op":"round","dyadic":[-9007199254740993,-53],"expected":"bff0000000000000"},
 {"id":"r08_negative_odd_midpoint_to_even","op":"round","dyadic":[-9007199254740995,-53],"expected":"bff0000000000002"},
 {"id":"r09_one_lower_spacing_midpoint","op":"round","dyadic":[18014398509481983,-54],"expected":"3ff0000000000000"},
 {"id":"r10_negative_one_upper_spacing_midpoint","op":"round","dyadic":[-18014398509481983,-54],"expected":"bff0000000000000"},
 {"id":"r11_two_lower_spacing_midpoint","op":"round","dyadic":[18014398509481983,-53],"expected":"4000000000000000"},
 {"id":"r12_negative_two_upper_spacing_midpoint","op":"round","dyadic":[-18014398509481983,-53],"expected":"c000000000000000"},
 {"id":"r13_subnormal_to_min_normal_midpoint","op":"round","dyadic":[9007199254740991,-1075],"expected":"0010000000000000"},
 {"id":"r14_subnormal_odd_midpoint_below_min_normal","op":"round","dyadic":[9007199254740989,-1075],"expected":"000ffffffffffffe"},
 {"id":"a01_opposite_zero_signs","op":"add","words":["0000000000000000","8000000000000000"],"expected":"0000000000000000"},
 {"id":"a02_two_negative_zeros","op":"add","words":["8000000000000000","8000000000000000"],"expected":"8000000000000000"},
 {"id":"a03_exact_cancellation","op":"add","words":["3ff0000000000000","bff0000000000000"],"expected":"0000000000000000"},
 {"id":"a04_even_add_midpoint","op":"add","words":["3ff0000000000000","3ca0000000000000"],"expected":"3ff0000000000000"},
 {"id":"a05_odd_add_midpoint","op":"add","words":["3ff0000000000001","3ca0000000000000"],"expected":"3ff0000000000002"},
 {"id":"a06_two_min_subnormals","op":"add","words":["0000000000000001","0000000000000001"],"expected":"0000000000000002"},
 {"id":"m01_negative_zero_times_negative_one","op":"multiply","words":["8000000000000000","bff0000000000000"],"expected":"0000000000000000"},
 {"id":"m02_positive_zero_times_negative_one","op":"multiply","words":["0000000000000000","bff0000000000000"],"expected":"8000000000000000"},
 {"id":"m03_half_min_subnormal","op":"multiply","words":["0000000000000001","3fe0000000000000"],"expected":"0000000000000000"},
 {"id":"m04_negative_half_min_subnormal","op":"multiply","words":["8000000000000001","3fe0000000000000"],"expected":"8000000000000000"},
 {"id":"m05_odd_subnormal_multiply_tie","op":"multiply","words":["0000000000000003","3fe0000000000000"],"expected":"0000000000000002"},
 {"id":"m06_half_min_normal","op":"multiply","words":["0010000000000000","3fe0000000000000"],"expected":"0008000000000000"},
 {"id":"c01_closed_numeric_zero","op":"ceil","dyadic":[0,0],"closed":True,"expected":"0000000000000000"},
 {"id":"c02_strict_numeric_zero","op":"ceil","dyadic":[0,0],"closed":False,"expected":"0000000000000001"},
 {"id":"c03_negative_half_subnormal_closed","op":"ceil","dyadic":[-1,-1075],"closed":True,"expected":"0000000000000000"},
 {"id":"c04_strict_negative_minsub","op":"ceil","dyadic":[-1,-1074],"closed":False,"expected":"0000000000000000"},
 {"id":"i01_even_lower_cut_across_power_of_two","op":"inverse_add","words":["3ff0000000000000","3c90000000000000"],"expected":"3fefffffffffffff"},
 {"id":"i02_odd_strict_lower_cut","op":"inverse_add","words":["3ff0000000000001","3ca0000000000000"],"expected":"3ff0000000000001"},
)


def run_vectors(arithmetic, emit):
    need(len(VECTORS) == 32 and len({v["id"] for v in VECTORS}) == 32, "fixed32 vector identities")
    passed, failed = 0, []
    for ordinal, vector in enumerate(VECTORS):
        observed, error = None, None
        before = arithmetic.total
        try:
            op = vector["op"]
            if "dyadic" in vector:
                n, e = vector["dyadic"]
                exact = Fraction(n << e, 1) if e >= 0 else Fraction(n, 1 << -e)
                if op == "round":
                    observed = arithmetic.rounded(exact)
                else:
                    need(op == "ceil", "fixed dyadic vector operation")
                    observed = arithmetic.ceil64(exact, vector["closed"])
            else:
                left, right = [int(w,16) for w in vector["words"]]
                need(op in ("add","multiply","inverse_add"), "fixed two-word vector operation")
                observed = getattr(arithmetic,op)(left,right)
            ok = observed == int(vector["expected"],16)
        except Exception as exc:
            error = type(exc).__name__ + ": " + str(exc)[:1024]
            ok = False
        record = {"ordinal":ordinal,"vector":vector,"observed_word":None if observed is None else f"{observed:016x}",
                  "passed":ok,"error":error,"api_operations_before":before,"api_operations_after":arithmetic.total}
        emit(record)
        if ok:
            passed += 1
        else:
            failed.append(ordinal)
    need(arithmetic.total <= 106, "derived fixed32 vector operation upper bound")
    return {"fixed_vectors":32,"passed":passed,"failed_ordinals":failed,
            "all_passed":passed==32,"api_operations":arithmetic.total,"counts":dict(arithmetic.counts),
            "max_numerator_bits":arithmetic.max_numerator_bits,"max_denominator_bits":arithmetic.max_denominator_bits,
            "expectations_from_target_under_test":False,"source_qualification_exhaustive":False}
