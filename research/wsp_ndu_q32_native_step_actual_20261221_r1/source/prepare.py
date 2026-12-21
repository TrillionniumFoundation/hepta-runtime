"""Generate one fixed HIA step and independent integer-oracle workload.

Preparation only: this script does not import Hepta, execute the generated Core,
build native code, invoke a model, or change a production runtime.
"""
from pathlib import Path
import hashlib
import json

ROOT = Path(__file__).resolve().parents[1]
SCALE = 1 << 32
SIGN = 1 << 63
MASK = (1 << 64) - 1


def save(name, value):
    path = ROOT / name
    path.parent.mkdir(parents=True, exist_ok=True)
    data = (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()
    if path.exists():
        if path.read_bytes() != data:
            raise ValueError("Existing preparation file differs: " + name)
    else:
        with path.open("xb") as stream:
            stream.write(data)
    return {"path": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def param(name, kind="u64"):
    return {"name": name, "type": kind}


def operation(name, args, output, kind="u64", attrs=None):
    return {"op": name, "args": args, "out": [param(output, kind)], "attrs": attrs or {}}


def program():
    inputs = [param(n) for n in ("instant", "discount", "future", "lower", "upper")]
    entry = []
    constants = {"zero": 0, "one": 1, "scale": SCALE, "half": SCALE // 2,
                 "sign": SIGN, "mask32": SCALE - 1, "shift": 32}
    for name, value in constants.items():
        entry.append(operation("const", [], name, attrs={"value": value}))
    for raw, biased in (("instant", "instant_biased"), ("future", "future_biased"),
                        ("lower", "lower_biased"), ("upper", "upper_biased")):
        entry.append(operation("bit.xor", [raw, "sign"], biased))
    tests = [("compare.le", ["discount", "scale"], "discount_valid"),
             ("compare.lt", ["lower_biased", "upper_biased"], "bounds_valid"),
             ("compare.ge", ["instant_biased", "lower_biased"], "instant_above"),
             ("compare.le", ["instant_biased", "upper_biased"], "instant_below"),
             ("compare.ge", ["future_biased", "lower_biased"], "future_above"),
             ("compare.le", ["future_biased", "upper_biased"], "future_below")]
    for op, args, name in tests:
        entry.append(operation(op, args, name, "bool"))
    accumulated = tests[0][2]
    for index, (_, _, test) in enumerate(tests[1:], 1):
        next_name = "valid_" + str(index)
        entry.append(operation("bool.and", [accumulated, test], next_name, "bool"))
        accumulated = next_name
    carried = ["instant", "discount", "future", "lower", "upper", "lower_biased",
               "upper_biased", *constants]
    names = {name: "step_" + name for name in carried}
    compute = []

    def add(op, args, name, kind="u64"):
        compute.append(operation(op, [names.get(a, a) for a in args], name, kind))

    add("compare.ge", ["future", "sign"], "future_negative", "bool")
    add("int.sub.wrap", ["zero", "future"], "future_negated")
    add("select", ["future_negative", "future_negated", "future"], "magnitude")
    add("int.shr.checked", ["magnitude", "shift"], "high32")
    add("bit.and", ["magnitude", "mask32"], "low32")
    add("int.mul.checked", ["discount", "high32"], "high_product")
    add("int.mul.checked", ["discount", "low32"], "low_product")
    add("int.shr.checked", ["low_product", "shift"], "low_quotient")
    add("int.add.checked", ["high_product", "low_quotient"], "quotient")
    add("bit.and", ["low_product", "mask32"], "remainder")
    add("compare.gt", ["remainder", "half"], "past_half", "bool")
    add("compare.eq", ["remainder", "half"], "at_half", "bool")
    add("bit.and", ["quotient", "one"], "parity")
    add("compare.eq", ["parity", "one"], "odd", "bool")
    add("bool.and", ["at_half", "odd"], "odd_tie", "bool")
    add("bool.or", ["past_half", "odd_tie"], "round_up", "bool")
    add("select", ["round_up", "one", "zero"], "increment")
    add("int.add.checked", ["quotient", "increment"], "rounded_magnitude")
    add("int.sub.wrap", ["zero", "rounded_magnitude"], "negative_continuation")
    add("select", ["future_negative", "negative_continuation", "rounded_magnitude"], "continuation")
    add("int.add.wrap", ["instant", "continuation"], "sum_word")
    add("compare.ge", ["instant", "sign"], "instant_negative", "bool")
    add("compare.ge", ["continuation", "sign"], "continuation_negative", "bool")
    add("compare.ge", ["sum_word", "sign"], "sum_negative", "bool")
    add("compare.eq", ["instant_negative", "continuation_negative"], "same_sign", "bool")
    add("compare.ne", ["instant_negative", "sum_negative"], "changed_sign", "bool")
    add("bool.and", ["same_sign", "changed_sign"], "signed_overflow", "bool")
    add("select", ["instant_negative", "lower", "upper"], "overflow_projection")
    add("bit.xor", ["sum_word", "sign"], "sum_biased")
    add("compare.lt", ["sum_biased", "lower_biased"], "below_lower", "bool")
    add("compare.gt", ["sum_biased", "upper_biased"], "above_upper", "bool")
    add("select", ["below_lower", "lower", "sum_word"], "lower_projected")
    add("select", ["above_upper", "upper", "lower_projected"], "within_projection")
    add("select", ["signed_overflow", "overflow_projection", "within_projection"], "utility_word")
    blocks = [
        {"id": "entry", "params": inputs, "ops": entry,
         "term": {"op": "branch", "cond": accumulated,
                  "then": {"target": "compute", "args": carried},
                  "else": {"target": "invalid", "args": []}}},
        {"id": "compute", "params": [param(names[n]) for n in carried], "ops": compute,
         "term": {"op": "ret", "values": ["utility_word"]}},
        {"id": "invalid", "params": [], "ops": [], "term": {"op": "trap", "code": "bounds"}},
    ]
    return {"schema": "hepta.hia.program.v1", "module": "ndu_q32_native_step",
            "exports": ["ndu_q32_step"], "functions": [{"name": "ndu_q32_step", "params": inputs,
                "returns": ["u64"], "effects": ["trap"], "entry": "entry", "blocks": blocks}]}


def integer_oracle(instant, discount, future, lower, upper):
    """Mirror the product's i128 mathematical operation, not the limb algorithm."""
    if not (-SIGN <= lower < upper < SIGN and lower <= instant <= upper
            and lower <= future <= upper and 0 <= discount <= SCALE):
        return {"status": "trapped"}
    exact_product = discount * future
    quotient, remainder = divmod(abs(exact_product), SCALE)
    if remainder > SCALE // 2 or (remainder == SCALE // 2 and quotient % 2):
        quotient += 1
    continuation = -quotient if exact_product < 0 else quotient
    result = min(upper, max(lower, instant + continuation))
    return {"status": "returned", "values": [result & MASK]}


def workload():
    rows = []
    signed_edges = [-SIGN, -SIGN + 1, -SCALE, -1, 0, 1, SCALE, SIGN - 1]
    discounts = [0, 1, SCALE // 2 - 1, SCALE // 2, SCALE // 2 + 1, SCALE - 1, SCALE]
    for instant in signed_edges:
        for future in signed_edges:
            for discount in discounts:
                rows.append(("full_range", (instant, discount, future, -SIGN, SIGN - 1)))
    for lower, upper in [(-10, 10), (-10, -1), (1, 10), (-SIGN, -SIGN + 10), (SIGN - 11, SIGN - 1)]:
        for instant, future in [(lower, lower), (lower, upper), (upper, lower), (upper, upper)]:
            for discount in [SCALE // 2, SCALE]:
                rows.append(("projection", (instant, discount, future, lower, upper)))
    invalid = [(0, SCALE + 1, 0, -1, 1), (0, MASK, 0, -1, 1),
               (0, 0, 0, 0, 0), (0, 0, 0, 1, -1),
               (-2, 0, 0, -1, 1), (2, 0, 0, -1, 1),
               (0, 0, -2, -1, 1), (0, 0, 2, -1, 1)]
    rows.extend(("invalid", row) for row in invalid)
    cases = [{"function": "ndu_q32_step", "arguments": [v & MASK for v in values],
              "expected": integer_oracle(*values)} for _, values in rows]
    return {"schema": "hepta.hia.agent.workload.v1", "cases": cases,
            "warmup_iterations": 0, "repetitions": 1}, [
                {"index": i, "group": group, "signed_values": list(values)}
                for i, (group, values) in enumerate(rows)]


def main():
    core = program()
    work, cases = workload()
    identities = [save("ndu_q32_step.hia.json", core), save("WORKLOAD.json", work),
                  save("CASE_DESCRIPTIONS.json", cases)]
    identities.append(save("OBJECTIVE.json", {"schema": "hepta.hia.agent.objective.v1",
        "metric": "artifact_bytes", "required_claims": ["core_admission", "encoding_check"],
        "allow_unchanged": True, "min_improvement_ratio": 0, "require_net_benefit": False}))
    identities.append(save("COST_POLICY.json", {"schema": "hepta.hia.agent.cost-policy.v1",
        "expected_invocations": "496", "external_costs_complete": False,
        "external_costs": {"model_tokens": None, "model_wall_ns": None, "discovery_wall_ns": None}}))
    save("PREPARATION_SUMMARY.json", {"status": "PREPARATION_ONLY", "files": identities,
        "function_count": 1, "block_count": 3,
        "operation_count": sum(len(b["ops"]) for b in core["functions"][0]["blocks"]),
        "case_count": len(work["cases"]), "normal_cases": 488, "expected_traps": 8,
        "compiled": False, "native_executed": False, "production_changed": False})


if __name__ == "__main__":
    main()
