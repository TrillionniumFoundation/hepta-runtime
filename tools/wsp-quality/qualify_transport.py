"""Recheck the recovered transport implementation against frozen HIA cases."""
import copy
from fractions import Fraction
import hashlib
import json
from pathlib import Path
import random
import time
from quality_gate import (FAILURES, SIGN, as_float, bits, canonical, core_program,
                          directed_bits, gate_arguments, reference, save, semantic_accept)
from quality_packet import DIRECTIONS, compile_packet

def main():
    root = Path(__file__).resolve().parent
    started, cpu = time.monotonic(), time.process_time()
    raw = (root / "WORKLOAD.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == "eb82d8d5ed9ccd371a28d8010aa7643ab2d486bd0e000ba2043f75a97bb3b568"
    workload = json.loads(raw)
    for case in workload["cases"]:
        value = reference(case["arguments"])
        assert case["expected"]["values"] == [value]
        assert (value == 0) == semantic_accept(case["arguments"])
    rng = random.Random(202612260129)
    values = [Fraction(0), Fraction(1, 10), Fraction(-1, 10),
              Fraction(1, 10**500), Fraction(-1, 10**500),
              Fraction(1, 2**1074), Fraction(-1, 2**1074),
              Fraction(2**53+1), Fraction(-(2**53+1))]
    for _ in range(1024):
        values.append(Fraction(rng.randint(-10**60, 10**60), 10**rng.randint(1, 360)))
    for exact in values:
        low = Fraction.from_float(as_float(directed_bits(exact, "lower")))
        high = Fraction.from_float(as_float(directed_bits(exact, "upper")))
        assert low <= exact <= high
    assert bits(float(Fraction(-1, 10**500))) == SIGN
    assert directed_bits(Fraction(-1, 10**500), "lower") == SIGN + 1

    contract = {"schema": "hepta.wsp.holdout-quality-contract.v1",
        "comparison_id": "synthetic_transport_fixture", "parent_sha256": "1"*64,
        "candidate_sha256": "2"*64, "selection_sha256": "3"*64, "holdout_sha256": "4"*64,
        "family_sha256": "6"*64, "bound_method_id": "synthetic-bound-transport-fixture-v1",
        "directions": DIRECTIONS, "candidate_frozen_unix_ns": 1, "holdout_started_unix_ns": 2,
        "statistical_unit": "paired_world_block", "maximum_familywise_alpha": "1/20",
        "minimum_j_improvement": "0", "simultaneous_family_size": 12}
    evidence = {"schema": "hepta.wsp.simultaneous-lower-bounds.v1",
        **{k:v for k,v in contract.items() if k not in
           ("schema", "maximum_familywise_alpha", "minimum_j_improvement")},
        "familywise_alpha": "1/20", "simultaneous_family_size": 12,
        "improvement_lower_bounds": {"mean":"1/10", "risk":"0", "calls":"1/2", "j":"1/10"}}
    def run(c, e):
        c_raw = canonical(c); e = copy.deepcopy(e)
        e["contract_sha256"] = hashlib.sha256(c_raw).hexdigest()
        e_raw = canonical(e)
        return compile_packet(c_raw, e_raw, expected_evidence_sha256=hashlib.sha256(e_raw).hexdigest())
    assert run(contract,evidence)["expected_mask"] == 0
    assert run(contract,evidence)["deployment_authorized"] is False
    e=copy.deepcopy(evidence); e["improvement_lower_bounds"]["mean"]="-1/"+"1"+"0"*500
    assert run(contract,e)["expected_mask"] == FAILURES["mean_decline"]
    c=copy.deepcopy(contract); c["minimum_j_improvement"]="1/10"
    assert run(c,evidence)["expected_mask"] & FAILURES["insufficient_j"]
    rejected=[]
    for field,value in [
        ("candidate_sha256","5"*64), ("family_sha256","7"*64), ("bound_method_id","different"), ("schema","hepta.wsp.train-point-estimates.v1"),
        ("familywise_alpha","1/10"), ("simultaneous_family_size",11), ("directions",{**DIRECTIONS,"risk":"candidate_minus_parent"}),
        ("statistical_unit","row"), ("holdout_started_unix_ns",1)]:
        e=copy.deepcopy(evidence); e[field]=value
        try: run(contract,e)
        except ValueError: rejected.append(field)
        else: raise AssertionError("incorrectly accepted "+field)
    e=copy.deepcopy(evidence); del e["improvement_lower_bounds"]["risk"]
    try: run(contract,e)
    except ValueError: rejected.append("missing_metric")
    else: raise AssertionError("missing metric admitted")
    e=copy.deepcopy(evidence); e["improvement_lower_bounds"]["mean"]="1e9999999999"
    try: run(contract,e)
    except ValueError: rejected.append("unbounded_exponent")
    else: raise AssertionError("unbounded exponent admitted")
    duplicate=b'{"schema":"one","schema":"two"}'
    try: compile_packet(canonical(contract),duplicate,expected_evidence_sha256=hashlib.sha256(duplicate).hexdigest())
    except ValueError: rejected.append("duplicate_keys")
    else: raise AssertionError("duplicate admitted")
    result={"schema":"hepta.wsp.recovered-transport-qualification.v1","passed":True,
        "frozen_cases_checked":len(workload["cases"]), "rational_rounding_cases":len(values),
        "negative_underflow_rejected":True, "packet_positive_cases":3,
        "packet_rejected_cases":rejected, "native_execution":False,
        "core_ops":len(core_program()["functions"][0]["blocks"][0]["ops"]),
        "source_recovery_note":"Host code recovered after executor reset; frozen Core and workload identities unchanged.",
        "cpu_seconds":time.process_time()-cpu,"wall_seconds":time.monotonic()-started}
    result["source_pins"]={name:hashlib.sha256((root/name).read_bytes()).hexdigest() for name in
        ["quality_gate.py","quality_packet.py","qualify_transport.py","QUALITY_GATE.core.json","WORKLOAD.json"]}
    save(root/"RECOVERED_TRANSPORT_RESULT.json",result)
    print(json.dumps(result))

if __name__ == "__main__":
    main()
