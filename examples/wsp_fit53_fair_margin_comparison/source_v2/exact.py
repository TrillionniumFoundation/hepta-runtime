"""Independent stdlib Fraction endpoint certificates and exact dyadic means."""
from fractions import Fraction as F
import math
import struct
from common import Refusal, integer

SCALE_BITS = 1074

def finite(value):
    if isinstance(value, bool):
        raise Refusal("bool is not a numerical word")
    result = float(value)
    if not math.isfinite(result):
        raise Refusal("nonfinite binary64 word")
    return result

def fraction_text(value):
    if not isinstance(value, str) or len(value) > 8192:
        raise Refusal("fraction string extent")
    result = F(value)
    if result.numerator.bit_length() > 16384 or result.denominator.bit_length() > 16384:
        raise Refusal("fraction bit extent")
    if str(result) != value:
        raise Refusal("fraction must be reduced canonical text")
    return result

def pack_words(values):
    words = [finite(x) for x in values]
    return struct.pack("<" + "d" * len(words), *words)

def unpack_words(raw, count):
    integer(count, 0, 1000000, "word count")
    if len(raw) != count * 8:
        raise Refusal("word bytes")
    values = list(struct.unpack("<" + "d" * count, raw))
    if any(not math.isfinite(x) for x in values):
        raise Refusal("nonfinite stored word")
    return values

class DyadicSum:
    """Every binary64 equals integer*2^-1074; no floating running mean."""
    def __init__(self, width):
        self.width = integer(width, 1, 147, "dyadic width")
        self.totals = [0] * width
        self.count = 0
    def add(self, vector):
        values = list(vector)
        if len(values) != self.width:
            raise Refusal("dyadic vector width")
        converted = []
        for value in values:
            numerator, denominator = finite(value).as_integer_ratio()
            exponent = denominator.bit_length() - 1
            if denominator != 1 << exponent or exponent > SCALE_BITS:
                raise Refusal("binary64 dyadic denominator")
            converted.append(numerator << (SCALE_BITS - exponent))
        # Convert the full vector before mutating; the worker commits only complete steps.
        self.totals = [a + b for a, b in zip(self.totals, converted, strict=True)]
        self.count += 1
    def mean(self):
        if self.count == 0:
            raise Refusal("empty average")
        denominator = self.count << SCALE_BITS
        return [F(x, denominator) for x in self.totals]
    def record(self):
        return {"scale_bits": SCALE_BITS, "count": self.count,
                "totals": [str(x) for x in self.totals]}

def mean_from_record(record, width, expected_count):
    if set(record) != {"scale_bits", "count", "totals"} or record["scale_bits"] != SCALE_BITS:
        raise Refusal("dyadic record schema")
    count = integer(record["count"], 1, 16384, "dyadic count")
    if count != expected_count or len(record["totals"]) != width:
        raise Refusal("dyadic record extent")
    totals = []
    for value in record["totals"]:
        if not isinstance(value, str) or len(value) > 8192:
            raise Refusal("dyadic integer extent")
        number = int(value)
        if str(number) != value or number.bit_length() > 4096:
            raise Refusal("dyadic canonical integer")
        totals.append(number)
    return [F(x, count << SCALE_BITS) for x in totals]

def project_words(values, radius):
    if radius < 0 or F(float(radius)) != radius:
        raise Refusal("box boundary must be exact binary64")
    values = [finite(x) for x in values]
    r = float(radius)
    return [min(r, max(-r, x)) for x in values]

def actual_delta(before, after):
    if len(before) != len(after):
        raise Refusal("actual delta extent")
    return [F(finite(y)) - F(finite(x)) for x, y in zip(before, after, strict=True)]

def sparse_rows(A):
    rows = []
    width = None
    for row in A:
        row = [finite(x) for x in row]
        width = len(row) if width is None else width
        if len(row) != width or not width:
            raise Refusal("matrix extent")
        rows.append(tuple((j, F(x)) for j, x in enumerate(row) if x != 0.0))
    if width is None:
        raise Refusal("empty real problem")
    return rows, width

def margins(rows, rhs, delta):
    return [b - sum((a * delta[j] for j, a in row), F(0))
            for row, b in zip(rows, rhs, strict=True)]

def valid_simplex(p, count):
    if len(p) != count + 1 or any(not isinstance(x, F) or x < 0 for x in p) or sum(p, F(0)) != 1:
        raise Refusal("exact simplex, including final cap, required")
    return p

def lp_simplex(marginals, count):
    fallback = [F(0)] * count + [F(1)]
    if marginals is None:
        return fallback, "trivial_cap_missing_marginals"
    try:
        if len(marginals) != count:
            raise Refusal("marginal extent")
        values = [max(F(0), -F(finite(x))) for x in marginals]
    except (ValueError, TypeError, OverflowError):
        return fallback, "trivial_cap_invalid_marginals"
    total = sum(values, F(0))
    if total == 0:
        return fallback, "trivial_cap_zero_mass"
    return valid_simplex([x / total for x in values] + [F(0)], count), "exact_normalized_this_run_marginals"

def count_simplex(counts, completed_steps, row_count):
    if len(counts) != row_count + 1:
        raise Refusal("active-count extent")
    for c in counts:
        integer(c, 0, 16384, "active count")
    integer(completed_steps, 1, 16384, "completed projected steps")
    if sum(counts) != completed_steps:
        raise Refusal("active counts do not sum to completed steps")
    return valid_simplex([F(c, completed_steps) for c in counts], row_count)

def upper(rows, rhs, width, radius, p):
    valid_simplex(p, len(rows))
    q = [F(0)] * width
    weighted_b = p[-1]
    for weight, row, b in zip(p[:-1], rows, rhs, strict=True):
        weighted_b += weight * b
        if weight:
            for j, a in row:
                q[j] += weight * a
    norm = sum(map(abs, q), F(0))
    return min(F(1), weighted_b + radius * norm), {
        "cap_mass": str(p[-1]), "weighted_rhs_including_cap": str(weighted_b),
        "residual_l1": str(norm), "residual_correction": str(radius * norm),
        "nonzero_row_multipliers": sum(x != 0 for x in p[:-1]),
        "simplex_sum": "1", "residual_term_retained": True
    }

def certify(rows, rhs, width, radius, delta, p, required):
    if len(rows) != len(rhs) or radius < 0 or required <= 0:
        raise Refusal("certificate problem")
    U, dual = upper(rows, rhs, width, radius, p)
    report = {"radius": str(radius), "upper": str(U), "dual": dual,
              "required_margin": str(required), "candidate_available": delta is not None,
              "original_nonnegative_t_primal_valid": False, "signed_margin": None,
              "exact_maxmin_gap": None, "original_primal_dual_gap": None}
    if delta is not None:
        if len(delta) != width or any(not isinstance(x, F) for x in delta):
            raise Refusal("exact candidate extent")
        linf = max(map(abs, delta))
        violation = max(F(0), linf - radius)
        report.update(linf=str(linf), l2_squared=str(sum((x*x for x in delta), F(0))),
                      box_violation=str(violation), box_pass=violation == 0)
        slacks = margins(rows, rhs, delta)
        least = min(slacks)
        report.update(minimum_editable_margin=str(least),
                      required_margin_violation=str(max(F(0), required - least)),
                      required_margin_violating_rows=sum(x < required for x in slacks))
        if violation == 0:
            L = min(F(1), least)
            if L > U:
                raise AssertionError("exact primal exceeds exact weak dual")
            report.update(signed_margin=str(L), exact_maxmin_gap=str(U-L),
                          original_nonnegative_t_primal_valid=L >= 0,
                          original_primal_dual_gap=str(U-L) if L >= 0 else None,
                          required_margin_proved=L >= required)
    report["required_margin_impossible_proved"] = U < required
    report["nonnegative_t_infeasible_proved"] = U < 0
    report["scope"] = "Stored-word real affine fixed-policy box only; no full-forward/NDU claim."
    return report

def perturbation_bound(rows, error):
    return max(sum((abs(a) * abs(error[j]) for j, a in row), F(0)) for row in rows)

def conditional_projected_bound(rows, rhs, b64, R, eta, K):
    integer(K, 1, 16384, "bound actual K")
    if F(float(eta)) != eta or max(len(row) for row in rows) > 98:
        raise Refusal("claimed structural convergence bound domain")
    if any(abs(a) > 1 for row in rows for _, a in row):
        raise Refusal("coefficient bound")
    u, nu = F(1, 1 << 53), F(1, 1 << 1074)
    gamma = lambda n: n*u/(1-n*u)
    epsilon = max(abs(F(finite(bf))-b) + gamma(294)*(abs(F(finite(bf))) + R*sum((abs(a) for _, a in row), F(0))) + 294*nu/(1-294*u)
                  for row, b, bf in zip(rows, rhs, b64, strict=True))
    e = gamma(2)*(R+eta) + 2*nu/(1-2*u)
    zeta, diameter = 13*e, 26*R
    ideal = 147*R*R/(2*eta*K) + 98*eta/2
    machine = ideal + 2*epsilon + diameter*zeta/eta + zeta*zeta/(2*eta)
    return {
        "actual_complete_steps": K, "ideal_bound": str(ideal),
        "oracle_uniform_error_bound": str(epsilon),
        "conditional_stored_iterate_average_bound": str(machine),
        "machine_arithmetic_assumptions_verified_by_this_harness": False,
        "status": "CONDITIONAL_ONLY_NOT_A_MACHINE_CONVERGENCE_CERTIFICATE"
    }

def first_tie_pass(target, competitor, gap):
    integer(target,0,5,"target action")
    integer(competitor,0,5,"competitor action")
    if target==competitor or not isinstance(gap,F):
        raise Refusal("first-tie comparison domain")
    return gap>0 if target>competitor else gap>=0
