"""Freeze, execute and independently check the native HIA budget selector."""
from pathlib import Path
from fractions import Fraction as F
import argparse
import hashlib
import json
import random
import resource
import struct
import time

from budget_contract import (canonical, digest, exact, pack, reference, decode, SCALE,
                             HEADER, ROW, OUT_HEADER, OUT_ROW, MAX_Q)
from native_kernel import NativeKernel, pin


def save(path, value):
    data = value if type(value) is bytes else canonical(value) + b"\n"
    with path.open("xb") as stream:
        stream.write(data)
    return pin(data)


def policy(**changes):
    result = {"scope":"offline_numerical_qualification", "required_flags":7,
              "gamma":[1, 2], "call_price":[1, 160], "epsilon":"0",
              "mean_delta_floor":"-2", "risk_delta_ceiling":"2",
              "calls_delta_ceiling":"8", "edit_cost_ceiling":"1"}
    result.update(changes)
    return result


def scalar(x):
    return [str(x), str(x)]


def candidate(name, mean="1/10", cvar="1", calls="1", edit_cost="0", flags=15):
    return {"sha256":digest({"synthetic_case":name}), "mean":scalar(mean), "cvar":scalar(cvar),
            "calls":scalar(calls), "edit_cost":scalar(edit_cost), "flags":flags}


def build_case(name, p, baseline, candidates):
    parent = digest({"synthetic_parent":name})
    evidence = digest({"synthetic_evidence":name})
    law = digest({"synthetic_law":name})
    raw = pack(p, baseline, candidates, policy_sha256=digest(p), evidence_sha256=evidence,
               parent_sha256=parent, law_sha256=law)
    return {"name":name, "raw":raw, "extent":OUT_HEADER + OUT_ROW * len(candidates),
            "policy":p, "baseline":baseline, "candidates":candidates}


def cases():
    base = {"mean":scalar(0), "cvar":scalar(1), "calls":scalar(2)}
    result = []
    result.append(build_case("positive_and_negative_delta_ceil", policy(), base,
                  [candidate("a", cvar="1/2"), candidate("b", mean="1/5", cvar="3/2"),
                   candidate("c", mean="1/10", cvar="1/2", calls="3")]))
    result.append(build_case("equal_score_first_frozen_candidate", policy(), base,
                  [candidate("tie_a"), candidate("tie_b")]))
    result.append(build_case("unknown_cost_and_identity_do_not_pass", policy(), base,
                  [candidate("no_cost", mean="1", flags=5), candidate("no_identity", mean="1", flags=3),
                   candidate("complete", mean="1/10", flags=7)]))
    result.append(build_case("required_coverage_not_inferred", policy(required_flags=15), base,
                  [candidate("no_coverage", mean="1", flags=7), candidate("covered", flags=15)]))
    result.append(build_case("all_hard_budget_reasons", policy(mean_delta_floor="0", risk_delta_ceiling="0",
                  calls_delta_ceiling="0", edit_cost_ceiling="0"), base,
                  [candidate("violations", mean="-1", cvar="2", calls="3", edit_cost="1/2")]))
    result.append(build_case("positive_exact_gain_below_quantum_abstains", policy(gamma=[0,1],call_price=[0,1]),
                  base, [candidate("subquantum", mean=str(F(1, 2 * SCALE)), calls="2")]))
    result.append(build_case("negative_penalty_rounds_up", policy(gamma=[1,2],call_price=[0,1]), base,
                  [candidate("negative_risk", mean="0", cvar=str(F(1) - F(1,SCALE)), calls="2")]))
    result.append(build_case("largest_admitted_integer_products", policy(gamma=[65535,1],call_price=[65535,1],
                  mean_delta_floor="-256", risk_delta_ceiling="256", calls_delta_ceiling="256",
                  edit_cost_ceiling="256"),
                  {"mean":scalar(-256), "cvar":scalar(256), "calls":scalar(256)},
                  [candidate("max_product", mean="256", cvar="-256", calls="0", edit_cost="256")]))
    rng = random.Random(0x7B122512)
    for batch in range(16):
        p = policy(gamma=[rng.randrange(65536), rng.randrange(1,65536)],
                   call_price=[rng.randrange(65536), rng.randrange(1,65536)],
                   epsilon=str(F(rng.randrange(5), 100000)), required_flags=7 if batch & 1 else 15)
        b = {"mean":["-1/7","1/9"], "cvar":["3/4","7/8"], "calls":["2","5/2"]}
        items = []
        for i in range(128):
            row = {"sha256":digest({"batch":batch,"candidate":i}), "flags":rng.randrange(16)}
            for field, numerator_range in (("mean",(-3000,3001)),("cvar",(-1000,4001)),
                                           ("calls",(0,9001)),("edit_cost",(0,1001))):
                pair = sorted(F(rng.randrange(*numerator_range), 1000) for _ in range(2))
                row[field] = [str(x) for x in pair]
            items.append(row)
        result.append(build_case(f"rational_random_{batch:02d}", p, b, items))
    original = result[0]
    raw = original["raw"]
    mutations = [("bad_magic",0,0), ("bad_version",8,2), ("empty_candidates",16,0),
                 ("too_many_candidates",16,129), ("bad_stride",24,64), ("bad_scale",40,64),
                 ("caller_drops_mandatory_flags",48,0), ("reserved_header",56,1),
                 ("coefficient_overflow",64,65536), ("zero_denominator",72,0),
                 ("negative_epsilon",96,(1<<64)-1), ("parent_interval_reversed",128,MAX_Q),
                 ("parent_calls_negative",160,(1<<64)-1), ("negative_cost_cap",304,(1<<64)-1),
                 ("reserved_final_header",312,1),
                 ("last_row_bad_number",HEADER+2*ROW+32,MAX_Q+1),
                 ("last_row_negative_calls",HEADER+2*ROW+64,(1<<64)-1),
                 ("last_row_reverse_interval",HEADER+2*ROW+32,MAX_Q),
                 ("last_row_bad_flags",HEADER+2*ROW+96,16),
                 ("last_row_bad_ordinal",HEADER+2*ROW+104,1),
                 ("last_row_reserved",HEADER+2*ROW+112,1)]
    for name, offset, replacement in mutations:
        changed = bytearray(raw)
        struct.pack_into("<Q", changed, offset, replacement)
        result.append({"name":name,"raw":bytes(changed),"extent":original["extent"]})
    for name, start in (("zero_policy_identity",176),("zero_evidence_identity",208),
                        ("zero_parent_identity",240),("zero_law_identity",272),
                        ("zero_candidate_identity",HEADER)):
        changed=bytearray(raw);changed[start:start+32]=b"\0"*32
        result.append({"name":name,"raw":bytes(changed),"extent":original["extent"]})
    changed=bytearray(raw);changed[HEADER:HEADER+32]=changed[240:272]
    result.append({"name":"candidate_is_parent","raw":bytes(changed),"extent":original["extent"]})
    for name, source, ordinal in (("duplicate_identity_adjacent",original,1),
                                  ("duplicate_identity_nonadjacent",original,2),
                                  ("duplicate_identity_last_of_128",result[8],127)):
        changed=bytearray(source["raw"])
        offset=HEADER+ROW*ordinal
        changed[offset:offset+32]=changed[HEADER:HEADER+32]
        result.append({"name":name,"raw":bytes(changed),"extent":source["extent"],
                       "must_return":1000+ordinal})
    result.extend([{"name":"short_header","raw":raw[:319],"extent":original["extent"]},
                   {"name":"short_body","raw":raw[:-1],"extent":original["extent"]},
                   {"name":"wrong_output_extent","raw":raw,"extent":original["extent"]-1}])
    return result


def exact_bound_checks(case, decoded):
    p, baseline, rows = case["policy"], case["baseline"], case["candidates"]
    gamma, price = F(*p["gamma"]), F(*p["call_price"])
    for candidate_row, observed in zip(rows, decoded["rows"]):
        dm = exact(candidate_row["mean"][0]) - exact(baseline["mean"][1])
        dr = exact(candidate_row["cvar"][1]) - exact(baseline["cvar"][0])
        dc = exact(candidate_row["calls"][1]) - exact(baseline["calls"][0])
        bound = dm - gamma*dr - price*dc - exact(candidate_row["edit_cost"][1])
        assert F(observed["score_lower_q32"],SCALE) <= bound
        assert F(observed["mean_delta_lower_q32"],SCALE) <= dm
        assert F(observed["risk_delta_upper_q32"],SCALE) >= dr
        assert F(observed["calls_delta_upper_q32"],SCALE) >= dc
        if observed["rejection_bits"] == 0:
            assert bound > exact(p["epsilon"])
            assert dm >= exact(p["mean_delta_floor"])
            assert dr <= exact(p["risk_delta_ceiling"])
            assert dc <= exact(p["calls_delta_ceiling"])
            assert exact(candidate_row["edit_cost"][1]) <= exact(p["edit_cost_ceiling"])
            assert candidate_row["flags"] & p["required_flags"] == p["required_flags"]
    return len(rows)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--compiler",type=Path,required=True)
    parser.add_argument("--compiler-identity",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args();args.output.mkdir(parents=True,exist_ok=False)
    start,cpu=time.monotonic(),time.process_time()
    items=cases();plans=[]
    for i,case in enumerate(items):
        code,expected=reference(case["raw"],case["extent"])
        assert code == case.get("must_return",code)
        save(args.output/f"{i:02d}.input.bin",case["raw"])
        save(args.output/f"{i:02d}.expected.bin",expected)
        plans.append({"name":case["name"],"input":pin(case["raw"]),"expected":pin(expected),
                      "return_code":code,"output_extent":case["extent"]})
    source_pins={p.name:pin(p.read_bytes()) for p in Path(__file__).parent.glob("*.py")}
    save(args.output/"PROTOCOL_BEFORE_NATIVE.json",{"schema":"hepta.wsp.ndu-budget-qualification.v1",
         "compiler_manifest":pin(args.compiler_identity.read_bytes()),"sources":source_pins,
         "cases":plans,"model_forwards":0,"gradient_steps":0,"production_changes":0,
         "scope":"HIA integer selection arithmetic and immutable-input/output behavior"})
    kernel=NativeKernel(args.compiler,args.compiler_identity,args.output/"native")
    results=[];bound_checks=0
    try:
        for i,(case,plan) in enumerate(zip(items,plans)):
            status,actual=kernel.invoke(case["raw"],case["extent"])
            save(args.output/f"{i:02d}.native.bin",actual)
            assert status==plan["return_code"],(case["name"],status,plan["return_code"])
            assert pin(actual)==plan["expected"],(case["name"],"native/reference mismatch")
            row={"name":case["name"],"passed":True,"return_code":status,"output":pin(actual),
                 "input_readonly_unchanged":True,"canaries_unchanged":True}
            if status==0:
                decoded=decode(actual)
                bound_checks+=exact_bound_checks(case,decoded)
                row.update({"selected_index":decoded["selected_index"],"eligible_count":decoded["eligible_count"]})
                if case["name"]=="equal_score_first_frozen_candidate":assert decoded["selected_index"]==1
                if case["name"]=="unknown_cost_and_identity_do_not_pass":assert decoded["selected_index"]==3
                if case["name"]=="required_coverage_not_inferred":assert decoded["selected_index"]==2
                if case["name"] in ("positive_exact_gain_below_quantum_abstains","negative_penalty_rounds_up"):
                    assert decoded["selected_index"]==0
            else:
                assert actual==b"\xa5"*case["extent"]
            results.append(row)
        # Host quantization must refuse oversized values before 64-bit masking.
        b={"mean":scalar(0),"cvar":scalar(1),"calls":scalar(2)}
        try:
            build_case("oversized_host_value",policy(),b,[candidate("oversized",mean=str(1<<100))])
        except ValueError:
            oversized_refused=True
        else:
            raise AssertionError("host quantization wrapped an out-of-range exact observation")
        kernel.verify_sources()
        result={"schema":"hepta.wsp.ndu-budget-qualification.result.v1","passed":True,
                "source_pins":source_pins,"native_identity":kernel.build_identity,
                "native_calls":kernel.calls,"exact_rational_bound_rows":bound_checks,
                "malformed_unchanged_calls":sum(x["return_code"]!=0 for x in results),
                "oversized_host_quantization_refused":oversized_refused,"cases":results,
                "native_cpu_ns":kernel.native_cpu_ns,"native_wall_ns":kernel.native_wall_ns,
                "cpu_seconds":time.process_time()-cpu,"wall_seconds":time.monotonic()-start,
                "children_cpu_seconds":resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime+resource.getrusage(resource.RUSAGE_CHILDREN).ru_stime,
                "model_forwards":0,"gradient_steps":0,"production_changes":0}
        save(args.output/"RESULT.json",result)
        print(json.dumps({k:v for k,v in result.items() if k not in ("cases","source_pins")},sort_keys=True))
    except BaseException as error:
        save(args.output/"FAILED.json",{"type":type(error).__name__,"message":str(error),
             "completed_cases":results,"native_calls":kernel.calls})
        raise
    finally:
        kernel.close()


if __name__=="__main__":
    main()
