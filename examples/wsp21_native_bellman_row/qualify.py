"""Frozen contract qualification of the executed integer Bellman row kernel."""
from __future__ import annotations
import argparse
from fractions import Fraction as F
import json
from pathlib import Path
import platform
import random
import struct
import time

from api import Branch, NativeBellmanRow, Row, decode_valid_packet, encode_row, sha
import contract as c
from reference import extremum, rounded_native_reference, row_bounds, vertex_extremum

HERE = Path(__file__).resolve().parent


def fixtures(seed, count):
    rows = [
        ("terminal_interval", Row(F(-16), F(16), (), F(0))),
        ("terminal_exact_zero_accept", Row(F(0), F(0), (), F(0))),
        ("terminal_unchanged_no_proposal", Row(F(1), F(1), (), F(0), proposal_changed=False)),
        ("terminal_nondyadic_zero_margin_conservatively_rejected", Row(F(1,3), F(1,3), (), F(1,3))),
        ("maximum_positive_row", Row(F(16), F(16), (Branch(F(1), F(1), F(16), F(16), F(0), F(0)),), F(32))),
        ("maximum_negative_row", Row(F(-16), F(-16), (Branch(F(1), F(1), F(-16), F(-16), F(16), F(16)),), F(-48))),
        ("maximum_outcome_capacity", Row(F(-16), F(16), tuple(
            Branch(F(0), F(1), F(-16), F(16), F(0), F(16)) for _ in range(16)), F(0))),
        ("maximum_fixed_mass_ties", Row(F(0), F(0), tuple(
            Branch(F(1,16), F(1,16), F(-16), F(16), F(0), F(16)) for _ in range(16)), F(0))),
    ]
    rng = random.Random(seed)
    for case in range(count):
        n = 1 + case % c.MAX_OUTCOMES
        weights = [rng.randrange(1, 98) for _ in range(n)]
        total = sum(weights)
        branches = []
        for weight in weights:
            point = F(weight, total)
            lower = max(F(0), point - F(rng.randrange(9), 37))
            upper = min(F(1), point + F(rng.randrange(9), 41))
            center, radius = F(rng.randrange(-120, 121), 11), F(rng.randrange(11), 17)
            fee = F(rng.randrange(31), 13)
            branches.append(Branch(lower, upper, center-radius, center+radius,
                                   fee, fee + F(rng.randrange(10), 19)))
        reward = F(rng.randrange(-30, 31), 7)
        rows.append(("fixed_random_" + str(case), Row(reward-F(1,13), reward+F(1,17),
            tuple(branches), F(rng.randrange(-130,131),13), F(rng.randrange(10),23), bool(rng.getrandbits(1)))))
    return rows


def accepted_checks(native, protocol):
    records, vertex_comparisons = [], 0
    extra_refusals = 0
    max_lower_slack = max_upper_slack = F(0)
    for name, source in fixtures(protocol["qualification"]["seed"], protocol["qualification"]["random_rows"]):
        packet = encode_row(source)
        quantized = decode_valid_packet(packet)
        actual = native.apply(packet)
        expected = rounded_native_reference(quantized)
        if actual != expected:
            raise AssertionError("native result differs from Fraction reference: " + name)
        old_lower, old_upper = row_bounds(source)
        if not actual["lower"] <= old_lower <= old_upper <= actual["upper"]:
            raise AssertionError("native outward result failed source-domain containment: " + name)
        n = len(source.branches)
        bound = F(1, c.VALUE_SCALE) if n == 0 else F(4, c.VALUE_SCALE) + F(48*n, c.PROBABILITY_SCALE)
        lower_slack, upper_slack = old_lower-actual["lower"], actual["upper"]-old_upper
        if lower_slack > bound or upper_slack > bound:
            raise AssertionError("derived single-row quantization bound failed: " + name)
        max_lower_slack, max_upper_slack = max(max_lower_slack, lower_slack), max(max_upper_slack, upper_slack)
        old_accept = source.proposal_changed and old_lower - source.baseline_upper >= source.margin
        if actual["accepted"] and not old_accept:
            raise AssertionError("outward native gate introduced a false acceptance: " + name)
        extra_refusals += int(old_accept and not actual["accepted"])
        if 1 <= n <= 5:
            for maximize in (False, True):
                if extremum(source, maximize) != vertex_extremum(source, maximize):
                    raise AssertionError("source Fraction LP differs from vertex enumeration: " + name)
                if extremum(quantized, maximize) != vertex_extremum(quantized, maximize):
                    raise AssertionError("quantized Fraction LP differs from vertex enumeration: " + name)
                vertex_comparisons += 2
        records.append(dict(case=name, outcomes=n, packet_sha256=sha(packet),
            fraction_reference_exact=True, original_domain_enclosed=True,
            original_gate_accept=old_accept, native_gate_accept=actual["accepted"],
            lower_widening_exact=str(lower_slack), upper_widening_exact=str(upper_slack)))
    return dict(native_calls=len(records), vertex_comparisons=vertex_comparisons,
        false_acceptances=0, additional_conservative_rejections=extra_refusals,
        maximum_lower_widening_exact=str(max_lower_slack),
        maximum_upper_widening_exact=str(max_upper_slack), cases=records)


def replace_word(packet, index, value):
    result = bytearray(packet)
    struct.pack_into("<Q", result, index*8, value)
    return bytes(result)


def refusal_checks(native):
    valid = encode_row(Row(F(0), F(0), tuple(
        Branch(F(0), F(1), F(-1), F(1), F(0), F(1)) for _ in range(2)), F(0)))
    cases = []
    for extent in (0, 1, 63, c.MAX_INPUT_BYTES+8):
        cases.append(("input_extent_"+str(extent), bytes(extent), 48, c.INVALID_EXTENT))
    cases.append(("partial_record_after_valid_header",valid[:65],48,c.INVALID_EXTENT))
    cases.append(("partial_last_record",valid[:-1],48,c.INVALID_EXTENT))
    for extent in (0, 47, 49):
        cases.append(("output_extent_"+str(extent), valid, extent, c.INVALID_EXTENT))
    cases.extend([
        ("magic", replace_word(valid,0,c.MAGIC^1),48,c.INVALID_MAGIC),
        ("too_many_outcomes", replace_word(valid,1,17),48,c.INVALID_COUNT),
        ("uint64_count_no_offset_overflow", replace_word(valid,1,(1<<64)-1),48,c.INVALID_COUNT),
        ("declared_count_extent_mismatch", replace_word(valid,1,1),48,c.INVALID_EXTENT),
        ("reward_reversed", replace_word(valid,2,c.VALUE_BIAS+1),48,c.INVALID_HEADER),
        ("reward_upper_out_of_range", replace_word(valid,3,2*c.VALUE_BIAS+1),48,c.INVALID_HEADER),
        ("reward_uint64_max", replace_word(valid,2,(1<<64)-1),48,c.INVALID_HEADER),
        ("baseline_upper_out_of_range", replace_word(valid,4,5*c.VALUE_BIAS+1),48,c.INVALID_HEADER),
        ("margin_out_of_range", replace_word(valid,5,c.VALUE_BIAS+1),48,c.INVALID_HEADER),
        ("changed_flag", replace_word(valid,6,2),48,c.INVALID_HEADER),
        ("reserved_field", replace_word(valid,7,1),48,c.INVALID_HEADER),
    ])
    last = 8+6
    cases.extend([
        ("late_probability_reversed", replace_word(valid,last,c.PROBABILITY_SCALE+1),48,c.INVALID_PROBABILITY),
        ("late_probability_upper_range", replace_word(valid,last+1,c.PROBABILITY_SCALE+1),48,c.INVALID_PROBABILITY),
        ("late_probability_uint64_max", replace_word(valid,last+1,(1<<64)-1),48,c.INVALID_PROBABILITY),
        ("late_value_reversed", replace_word(valid,last+2,2*c.VALUE_BIAS),48,c.INVALID_VALUE),
        ("late_value_upper_range", replace_word(valid,last+3,2*c.VALUE_BIAS+1),48,c.INVALID_VALUE),
        ("late_value_uint64_max", replace_word(valid,last+3,(1<<64)-1),48,c.INVALID_VALUE),
        ("late_fee_reversed", replace_word(valid,last+4,c.VALUE_BIAS),48,c.INVALID_FEE),
        ("late_fee_upper_range", replace_word(valid,last+5,c.VALUE_BIAS+1),48,c.INVALID_FEE),
        ("late_fee_uint64_max", replace_word(valid,last+5,(1<<64)-1),48,c.INVALID_FEE),
        ("simplex_lower_mass_too_large", replace_word(replace_word(valid,8,c.PROBABILITY_SCALE),last,c.PROBABILITY_SCALE),48,c.INFEASIBLE_SIMPLEX),
        ("simplex_upper_mass_too_small", replace_word(replace_word(valid,9,c.PROBABILITY_SCALE//4),last+1,c.PROBABILITY_SCALE//4),48,c.INFEASIBLE_SIMPLEX),
    ])
    records = []
    for name, data, output_size, expected in cases:
        status, output = native.raw(data, output_size)
        if status != expected or output != b"\xa5" * output_size:
            raise AssertionError("native fail-closed contract differs: " + name)
        records.append(dict(case=name,status=status,input_unchanged=True,output_unchanged=True))
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target",required=True,type=Path)
    parser.add_argument("--report",type=Path,default=HERE/"evidence/qualification.json")
    args=parser.parse_args()
    if args.report.exists():
        raise ValueError("qualification receipt already exists")
    raw=(HERE/"PROTOCOL_FROZEN.json").read_bytes();protocol=json.loads(raw)
    for name,digest in protocol["source_sha256"].items():
        if sha((HERE/name).read_bytes())!=digest:
            raise ValueError("frozen engineering source changed: "+name)
    if protocol["integer_contract"]!=c.HIA_CONSTANTS:
        raise ValueError("frozen integer domain changed")
    build_raw=(args.target/"build.json").read_bytes()
    if sha(build_raw)!=protocol["build_receipt_sha256"] or json.loads(build_raw)["build"]["artifact_sha256"]!=protocol["native_image_sha256"]:
        raise ValueError("target build differs from the frozen executable identity")
    start=time.perf_counter();native=NativeBellmanRow(args.target)
    accepted=accepted_checks(native,protocol);refused=refusal_checks(native)
    result=dict(schema="wsp21-native-integer-row-qualification-v1",status="pass",
        protocol_sha256=sha(raw),source_sha256=protocol["source_sha256"],
        build_receipt_sha256=sha((args.target/"build.json").read_bytes()),
        native_image_sha256=native.receipt["build"]["artifact_sha256"],
        acceptance=accepted,refusal_count=len(refused),refusals=refused,
        elapsed_seconds=time.perf_counter()-start,
        environment=dict(python=platform.python_version(),machine=platform.machine()),
        claims=dict(actual_hia_integer_execution=True,no_floating_point_kernel=True,
            fraction_exact_comparison=True,small_row_vertex_crosscheck=True,
            supplied_domain_enclosure=True,arbitrary_precision_native=False,
            whole_dag_native=False,actual_environment_containment=False,
            global_ndu_optimization=False,production_adoption=False))
    args.report.parent.mkdir(parents=True,exist_ok=True)
    with args.report.open('x') as f:json.dump(result,f,sort_keys=True,indent=2);f.write('\n')
    print(json.dumps(dict(status='pass',accepted_row_calls=accepted['native_calls'],
        vertex_comparisons=accepted['vertex_comparisons'],refusals=len(refused),
        false_acceptances=0,conservative_rejections=accepted['additional_conservative_rejections']),sort_keys=True))


if __name__=="__main__":
    main()
