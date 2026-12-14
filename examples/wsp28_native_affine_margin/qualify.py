"""Small frozen oracle qualification; never reads a real checkpoint."""
from __future__ import annotations
import argparse
import ctypes
from fractions import Fraction as F
import json
from pathlib import Path
import platform
import random
import struct
import time
from api import (Row,Term,NativeAffineMargin,encode_row,decode_valid_packet,
                 point_row,sha,bind_target)
import contract as c
import reference

HERE=Path(__file__).resolve().parent

def fixtures(seed,point_count,interval_count):
    zero=F(0)
    plus=Term(F(1),F(1),F(1,16),F(1,16))
    minus=Term(F(-1),F(-1),F(1,16),F(1,16))
    wide=Term(F(-1),F(1),F(-1,16),F(1,16))
    rows=[
        ("empty_zero_equal",Row(zero,zero,(),zero)),
        ("empty_minimum_equal",Row(F(-16),F(-16),(),F(-16))),
        ("empty_maximum_equal",Row(F(16),F(16),(),F(16))),
        ("empty_wide",Row(F(-16),F(16),(),zero)),
        ("positive_product",Row(zero,zero,(plus,),zero)),
        ("negative_product",Row(zero,zero,(minus,),zero)),
        ("both_negative",Row(zero,zero,(Term(F(-1),F(-1),F(-1,16),F(-1,16)),),zero)),
        ("crossing_zero_product",Row(zero,zero,(wide,),zero)),
        ("maximum_negative_result",Row(F(-16),F(-16),(plus,)*147,F(-16))),
        ("maximum_positive_result",Row(F(16),F(16),(minus,)*147,F(16))),
        ("maximum_wide_row",Row(F(-16),F(16),(wide,)*147,zero)),
        ("cancellation_147",Row(zero,zero,tuple(plus if i%2 else minus for i in range(147)),zero)),
        ("nondyadic_equal_conservative",Row(F(1,3),F(1,3),(),F(1,3))),
    ]
    rng=random.Random(seed)
    sizes=(0,1,2,3,4,7,49,98,147)
    for k in range(point_count):
        n=sizes[k%len(sizes)]
        coefficients=[F(rng.randrange(-100,101),137) for _ in range(n)]
        delta=[F(rng.randrange(-37,38),16*41) for _ in range(n)]
        rhs=F(rng.randrange(-64,65),7)
        value=rhs-sum((a*d for a,d in zip(coefficients,delta)),F(0))
        margin=value if k%3==0 and -16<=value<=16 else F(0)
        rows.append(("point_"+str(k),point_row(coefficients,delta,rhs,margin)))
    for k in range(interval_count):
        terms=[]
        for _ in range(1+k%4):
            a,b=sorted((F(rng.randrange(-19,20),19),F(rng.randrange(-19,20),19)))
            d,e=sorted((F(rng.randrange(-23,24),16*23),F(rng.randrange(-23,24),16*23)))
            terms.append(Term(a,b,d,e))
        b=F(rng.randrange(-100,101),11)
        rows.append(("interval_"+str(k),Row(b-F(1,17),b+F(1,13),tuple(terms),F(0))))
    return rows

def accepted_checks(native,protocol):
    cases=[];extra=vertices=0;maximum_width=F(0)
    q=protocol["qualification"]
    for name,source in fixtures(q["seed"],q["point_rows"],q["interval_rows"]):
        packet=encode_row(source);quantized=decode_valid_packet(packet)
        actual=native.apply(packet);expected=reference.bounds(quantized);original=reference.bounds(source)
        if actual!=expected:
            raise AssertionError("HIA differs from Fraction interval oracle: "+name)
        if not actual["lower"]<=original["lower"]<=original["upper"]<=actual["upper"]:
            raise AssertionError("outward interval does not contain source: "+name)
        if actual["accepted"] and not original["accepted"]:
            raise AssertionError("false native margin acceptance: "+name)
        point=source.rhs_lower==source.rhs_upper and all(
            t.coefficient_lower==t.coefficient_upper and t.delta_lower==t.delta_upper for t in source.terms)
        width=actual["upper"]-actual["lower"]
        width_bound=F(len(source.terms)*17,16*c.COEFFICIENT_SCALE)+F(1,c.MARGIN_SCALE)
        if point and width>width_bound:
            raise AssertionError("minimal outward point width exceeds proven bound: "+name)
        if len(source.terms)<=4:
            for row in (source,quantized):
                if reference.bounds(row)!=reference.vertex_bounds(row):
                    raise AssertionError("interval sum differs from global vertex enumeration: "+name)
                vertices+=1
        extra+=int(original["accepted"] and not actual["accepted"])
        maximum_width=max(maximum_width,width)
        cases.append(dict(case=name,terms=len(source.terms),packet_sha256=sha(packet),
            native_fraction_oracle_exact=True,source_contained=True,
            source_accept=original["accepted"],native_accept=actual["accepted"],
            minimal_point_encoding=point,interval_width_exact=str(width),
            point_width_bound_exact=str(width_bound) if point else None))
    return dict(native_calls=len(cases),global_vertex_comparisons=vertices,
        false_acceptances=0,additional_conservative_rejections=extra,
        maximum_interval_width_exact=str(maximum_width),cases=cases)

def replace_word(packet,index,value):
    raw=bytearray(packet);struct.pack_into("<Q",raw,8*index,value&c.MASK);return bytes(raw)

def refusal_checks(native):
    t=Term(F(-1,2),F(1,2),F(-1,32),F(1,32))
    valid=encode_row(Row(F(0),F(0),(t,t),F(0)))
    cases=[("input_extent_"+str(n),bytes(n),24,c.INVALID_EXTENT) for n in (0,1,47)]
    cases.append(("abi_input_extent",bytes(c.MAX_INPUT_BYTES+1),24,c.ABI_EXTENT))
    cases.append(("abi_output_extent",valid,c.MAX_INPUT_BYTES+1,c.ABI_EXTENT))
    cases += [("output_extent_"+str(n),valid,n,c.INVALID_EXTENT) for n in (0,23,25,32)]
    cases += [("partial_record",valid[:-1],24,c.INVALID_EXTENT),
              ("extra_record_bytes",valid+b"\0"*8,24,c.INVALID_EXTENT)]
    changes=[
        ("magic",0,c.MAGIC^1,c.INVALID_MAGIC),
        ("count_148",1,148,c.INVALID_COUNT),
        ("count_uint64_max",1,c.MASK,c.INVALID_COUNT),
        ("count_extent_mismatch",1,1,c.INVALID_EXTENT),
        ("reserved",5,1,c.INVALID_HEADER),
        ("rhs_low_range",2,-c.RHS_BOUND-1,c.INVALID_RHS),
        ("rhs_high_range",3,c.RHS_BOUND+1,c.INVALID_RHS),
        ("rhs_reversed",2,1,c.INVALID_RHS),
        ("rhs_int64_min",2,1<<63,c.INVALID_RHS),
        ("margin_low_range",4,-c.RHS_BOUND-1,c.INVALID_MARGIN),
        ("margin_high_range",4,c.RHS_BOUND+1,c.INVALID_MARGIN),
        ("margin_int64_min",4,1<<63,c.INVALID_MARGIN),
        ("late_coefficient_low_range",10,-c.COEFFICIENT_BOUND-1,c.INVALID_COEFFICIENT),
        ("late_coefficient_high_range",11,c.COEFFICIENT_BOUND+1,c.INVALID_COEFFICIENT),
        ("late_coefficient_reversed",10,c.COEFFICIENT_BOUND,c.INVALID_COEFFICIENT),
        ("late_coefficient_int64_min",10,1<<63,c.INVALID_COEFFICIENT),
        ("late_delta_low_range",12,-c.DELTA_BOUND-1,c.INVALID_DELTA),
        ("late_delta_high_range",13,c.DELTA_BOUND+1,c.INVALID_DELTA),
        ("late_delta_reversed",12,c.DELTA_BOUND,c.INVALID_DELTA),
        ("late_delta_int64_min",12,1<<63,c.INVALID_DELTA),
    ]
    cases += [(name,replace_word(valid,i,value),24,status) for name,i,value,status in changes]
    longest=encode_row(Row(F(0),F(0),(t,)*147,F(0)))
    cases.append(("last_of_147_bad",replace_word(longest,6+4*146+3,c.DELTA_BOUND+1),24,c.INVALID_DELTA))
    result=[]
    for name,packet,size,expected in cases:
        status,output=native.raw(packet,size)
        if status!=expected or output!=b"\xa5"*size:
            raise AssertionError("fail-closed output contract differs: "+name)
        result.append(dict(case=name,status=status,input_unchanged=True,output_unchanged=True))
    for offset in (0,8,len(valid)-1):
        buffer=ctypes.create_string_buffer(valid+b"\xa5"*24,len(valid)+24)
        before=buffer.raw
        status=int(native.fn(buffer,len(valid),ctypes.byref(buffer,offset),24))
        if status!=c.ABI_ALIAS or buffer.raw!=before:
            raise AssertionError("native borrowed-wrapper alias refusal differs")
        result.append(dict(case="abi_alias_"+str(offset),status=status,
            input_unchanged=True,output_unchanged=True,allocated_valid_buffer=True))
    return result

def host_refusals():
    rows=[
        Row(F(0),F(0),(Term(F(-2),F(0),F(0),F(0)),),F(0)),
        Row(F(0),F(0),(Term(F(0),F(0),F(0),F(1)),),F(0)),
        Row(F(-17),F(0),(),F(0)),Row(F(0),F(0),(),F(17)),
        Row(F(1),F(0),(),F(0)),Row(F(0),F(0),(),0),
        Row(F(0),F(0),(Term(F(0),F(0),F(0),F(0)),)*148,F(0))]
    count=0
    for row in rows:
        try:encode_row(row)
        except (ValueError,TypeError):count+=1
        else:raise AssertionError("host domain refusal missing")
    return count

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target",required=True,type=Path)
    parser.add_argument("--report",type=Path,default=HERE/"evidence/qualification.json")
    args=parser.parse_args()
    if args.report.exists():raise ValueError("qualification output already exists")
    raw=(HERE/"PROTOCOL_FROZEN.json").read_bytes();protocol=json.loads(raw)
    for name,digest in protocol["source_sha256"].items():
        if sha((HERE/name).read_bytes())!=digest:raise ValueError("frozen source changed: "+name)
    if protocol["integer_contract"]!=c.HIA_CONSTANTS:raise ValueError("integer contract changed")
    target=bind_target(args.target,protocol)
    start=time.perf_counter();native=NativeAffineMargin(target)
    accepted=accepted_checks(native,protocol);refused=refusal_checks(native);host=host_refusals()
    report=dict(schema="wsp28-native-affine-margin-qualification-v1",status="pass",
        protocol_sha256=sha(raw),source_sha256=protocol["source_sha256"],
        build_receipt_sha256=sha((target/"build.json").read_bytes()),
        native_image_sha256=native.receipt["build"]["artifact_sha256"],
        acceptance=accepted,native_refusal_count=len(refused),refusals=refused,
        host_refusal_count=host,elapsed_seconds=time.perf_counter()-start,
        environment=dict(python=platform.python_version(),machine=platform.machine()),
        claims=dict(actual_native_hia_execution=True,integer_only_kernel=True,
            fraction_oracle_exact=True,complete_input_validation_before_output=True,
            nonoverlapping_buffers_provided_by_host_api=True,native_borrowed_wrapper_alias_refusal=True,
            arbitrary_pointer_provenance_verification=False,
            real_checkpoint_reads=0,real_model_forward_calls=0,real_lp_calls=0,
            full_model_native=False,global_optimality=False,production_adoption=False))
    args.report.parent.mkdir(parents=True,exist_ok=True)
    with args.report.open("x") as f:json.dump(report,f,indent=2,sort_keys=True);f.write("\n")
    print(json.dumps(dict(status="pass",native_valid_calls=accepted["native_calls"],
        native_refusals=len(refused),host_refusals=host,
        vertex_comparisons=accepted["global_vertex_comparisons"],
        false_acceptances=0,conservative_rejections=accepted["additional_conservative_rejections"])))

if __name__=="__main__":main()

