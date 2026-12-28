"""Bind externally validated simultaneous bounds to the exact frozen comparison."""
import argparse
from fractions import Fraction
import hashlib
import json
from pathlib import Path
import re
from quality_gate import FIELDS, gate_arguments, reference, save

DIRECTIONS = {"mean": "candidate_minus_parent", "risk": "parent_minus_candidate",
              "calls": "parent_minus_candidate", "j": "candidate_minus_parent"}
IDENTITIES = ("comparison_id", "parent_sha256", "candidate_sha256",
              "selection_sha256", "holdout_sha256", "family_sha256")
HEX64 = re.compile("[0-9a-f]{64}")

def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate JSON field: " + key)
            result[key] = value
        return result
    def bad(value):
        raise ValueError("nonstandard JSON number: " + value)
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=bad)

def rational(value):
    if not isinstance(value, str) or len(value) > 4096:
        raise ValueError("bounds and margins must be bounded exact rational strings")
    if "e" in value.lower():
        exp = re.fullmatch(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)[eE]([+-]?[0-9]{1,4})", value)
        if exp is None or abs(int(exp.group(1))) > 1100:
            raise ValueError("decimal exponent exceeds transport bound")
    result = Fraction(value)
    if result.numerator.bit_length() > 16384 or result.denominator.bit_length() > 16384:
        raise ValueError("rational exceeds transport bound")
    return result

def compile_packet(contract_raw, evidence_raw, *, expected_evidence_sha256):
    evidence_sha = hashlib.sha256(evidence_raw).hexdigest()
    if not HEX64.fullmatch(expected_evidence_sha256) or evidence_sha != expected_evidence_sha256:
        raise ValueError("evidence identity mismatch")
    contract, evidence = strict_json(contract_raw), strict_json(evidence_raw)
    if contract.get("schema") != "hepta.wsp.holdout-quality-contract.v1":
        raise ValueError("wrong contract schema")
    if evidence.get("schema") != "hepta.wsp.simultaneous-lower-bounds.v1":
        raise ValueError("point estimates and TRAIN evidence are not holdout lower bounds")
    contract_sha = hashlib.sha256(contract_raw).hexdigest()
    if evidence.get("contract_sha256") != contract_sha:
        raise ValueError("bounds do not refer to this frozen contract")
    for name in IDENTITIES:
        value = contract.get(name)
        if not isinstance(value, str) or not value or evidence.get(name) != value:
            raise ValueError("comparison binding mismatch: " + name)
        if name.endswith("sha256") and not HEX64.fullmatch(value):
            raise ValueError("invalid digest: " + name)
    if contract.get("directions") != DIRECTIONS or evidence.get("directions") != DIRECTIONS:
        raise ValueError("metric directions must use the registered improvement convention")
    method = contract.get("bound_method_id")
    if not isinstance(method, str) or not 1 <= len(method) <= 256 or evidence.get("bound_method_id") != method:
        raise ValueError("bound method must match the frozen contract")
    for name in ("candidate_frozen_unix_ns", "holdout_started_unix_ns"):
        if type(contract.get(name)) is not int or contract[name] < 0:
            raise ValueError("invalid chronology field: " + name)
        if evidence.get(name) != contract[name]:
            raise ValueError("holdout chronology does not match the contract")
    if contract["holdout_started_unix_ns"] <= contract["candidate_frozen_unix_ns"]:
        raise ValueError("holdout must start after the candidate is frozen")
    if contract.get("statistical_unit") != evidence.get("statistical_unit"):
        raise ValueError("statistical unit changed")
    if not isinstance(contract.get("statistical_unit"), str) or not contract["statistical_unit"]:
        raise ValueError("statistical unit is missing")
    family = evidence.get("simultaneous_family_size")
    if (type(family) is not int or type(contract.get("simultaneous_family_size")) is not int
            or family < 4 or family != contract["simultaneous_family_size"]):
        raise ValueError("the complete simultaneous family must match the frozen contract")
    max_alpha = rational(contract.get("maximum_familywise_alpha"))
    alpha = rational(evidence.get("familywise_alpha"))
    if not 0 < alpha <= max_alpha < 1:
        raise ValueError("error probability exceeds the frozen allowance")
    lower = evidence.get("improvement_lower_bounds")
    if not isinstance(lower, dict) or set(lower) != set(FIELDS):
        raise ValueError("exactly four named bounds are required")
    values = {name: rational(lower[name]) for name in FIELDS}
    margin = rational(contract.get("minimum_j_improvement"))
    arguments = gate_arguments(values, margin, 2)
    mask = reference(arguments)
    return {"schema": "hepta.wsp.quality-native-arguments.v1", "contract_sha256": contract_sha,
            "evidence_sha256": evidence_sha, "identities": {k: contract[k] for k in IDENTITIES},
            "arguments": arguments, "argument_hex": [f"{word:016x}" for word in arguments],
            "expected_mask": mask, "numeric_gate_passes": mask == 0,
            "external_statistical_validity_verified": False,
            "native_execution": False, "deployment_authorized": False,
            "rounding": "each lower bound toward -infinity; minimum J toward +infinity"}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--contract", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--expected-evidence-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    packet = compile_packet(args.contract.read_bytes(), args.evidence.read_bytes(),
                            expected_evidence_sha256=args.expected_evidence_sha256)
    print(json.dumps(save(args.output, packet)))

if __name__ == "__main__":
    main()
