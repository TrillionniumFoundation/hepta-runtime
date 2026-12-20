"""Fixed synthetic qualification cases. Definitions only; nothing runs on import.

The eventual driver must call each name exactly once in CASE_ORDER. p02..p04
consume the actual preceding output after its full independent-reference
comparison. Artificial warm states are explicitly functional fixtures; they
are not authenticated owner continuations or new model candidates.
"""
import hashlib
import struct
from dual_layout import *
from dual_codec import make_input, encode_words, parse_output

MAX_FINITE=0x7fefffffffffffff
NEG_ONE=ONE|SIGN
NEG_HALF=HALF|SIGN
QNAN=0x7ff8000000000000
CASE_ORDER=(
 "p01_chain_start","p02_chain_second","p03_chain_next_sweep","p04_chain_end",
 "p05_dimension147_norm147","p06_subnormal_terms","p07_redundant_zero_warm",
 "p08_zero_contradiction_after_prefix","p09_dot_overflow_after_prefix",
 "p10_lambda_overflow_warm","p11_maximum_wire_extent","p12_release_lambda",
 "p13_signed_zeros","p14_x_overflow_after_staging",
 "r01_bad_magic","r02_bad_dimension","r03_zero_block","r04_cross_sweep",
 "r05_finished_schedule","r06_completed_counter","r07_binding_bit",
 "r08_initial_previous_digest","r09_last_v_nonfinite","r10_last_x_nonfinite",
 "r11_last_lambda_negative","r12_initial_negative_zero_lambda","r13_initial_x_changed",
 "r14_last_coefficient_nan","r15_missing_unit","r16_right_side_nan",
 "r17_short_input","r18_short_output",
)
EXPECTED_RETURN={
 **{name:0 for name in CASE_ORDER[:14]},
 "p08_zero_contradiction_after_prefix":10,
 "p09_dot_overflow_after_prefix":11,"p10_lambda_overflow_warm":11,
 "p14_x_overflow_after_staging":11,
 "r01_bad_magic":1,"r02_bad_dimension":1,"r03_zero_block":2,"r04_cross_sweep":2,
 "r05_finished_schedule":2,"r06_completed_counter":6,"r07_binding_bit":3,
 "r08_initial_previous_digest":6,"r09_last_v_nonfinite":4,"r10_last_x_nonfinite":4,
 "r11_last_lambda_negative":4,"r12_initial_negative_zero_lambda":6,"r13_initial_x_changed":6,
 "r14_last_coefficient_nan":5,"r15_missing_unit":5,"r16_right_side_nan":5,
 "r17_short_input":2,"r18_short_output":2,
}
def digest(raw):
    return hashlib.sha256(raw).hexdigest()
def unit_row(d,j=0,sign=0,rhs=0):
    row=[0]*(d+1);row[j]=ONE|sign;row[-1]=rhs;return row
def bindings(v,all_rows,block,initial,previous,label):
    all_digest=hashlib.sha256()
    for row in all_rows:all_digest.update(encode_words(row))
    full=all_digest.hexdigest()
    return dict(zip(BINDING_ROLES,(
        digest(b"synthetic-exact-dyadic-problem\0"+bytes.fromhex(full)),
        digest(("fixed-functional-case\0"+label).encode()),full,
        digest(encode_words(v)),digest(initial),
        digest(previous) if previous is not None else "0"*64,
        digest(encode_words([w for row in block for w in row])),
        digest(b"synthetic-isolated-owner-no-production"),
    )))
def pack(d,m,first,sweep,K,v,x,lam,block,all_rows,label,previous=None):
    initial=encode_words(v+[0]*m)
    bound=bindings(v,all_rows,block,initial,previous,label)
    wire,header,olen=make_input(d=d,m=m,first=first,sweep=sweep,sweeps=K,
        v=v,x=x,lambdas=lam,rows=block,bindings=bound)
    return {"input":wire,"expected_header":header,"output_bytes":olen,
            "synthetic_warm_state":False}
def base():
    d=49;v=[0]*d;row=unit_row(d,rhs=NEG_ONE)
    return pack(d,1,0,0,1,v,v,[0],[row],[row],"base")
def build_case(name,previous_outputs):
    if name not in CASE_ORDER:
        raise ValueError("case outside frozen order")
    if name in CASE_ORDER[:4]:
        d=49;v=[0]*d;all_rows=[unit_row(d,rhs=NEG_ONE),unit_row(d,sign=SIGN,rhs=0)]
        index=CASE_ORDER.index(name);first=index%2;sweep=index//2
        if index==0:x=v;lam=[0,0];previous=None
        else:
            previous=previous_outputs[CASE_ORDER[index-1]]
            decoded=parse_output(previous)
            if (decoded["header"]["status"]!=0 or decoded["header"]["next_first_row"]!=first
                or decoded["header"]["next_sweep"]!=sweep):
                raise ValueError("actual predecessor completed state required")
            x=decoded["x"];lam=decoded["lambda"]
        return pack(d,2,first,sweep,2,v,x,lam,[all_rows[first]],all_rows,"chain",previous)
    if name=="p05_dimension147_norm147":
        d=147;v=[ONE if i%2==0 else NEG_ONE for i in range(d)];row=[ONE]*d+[HALF]
        return pack(d,1,0,0,1,v,v,[0],[row],[row],name)
    if name=="p06_subnormal_terms":
        d=49;v=[1]*d;row=[0]*(d+1);row[0]=ONE;row[1]=1;row[2]=SIGN|1;row[-1]=SIGN|1
        return pack(d,1,0,0,1,v,v,[0],[row],[row],name)
    if name in {"p07_redundant_zero_warm","p10_lambda_overflow_warm","p12_release_lambda",
                "p14_x_overflow_after_staging"}:
        d=49;v=[0]*d;x=[0]*d;lam=[0,ONE];row=unit_row(d)
        if name=="p07_redundant_zero_warm":row=[SIGN]*d+[SIGN]
        elif name=="p10_lambda_overflow_warm":x[0]=MAX_FINITE;lam[1]=MAX_FINITE
        elif name=="p12_release_lambda":row[-1]=ONE
        else:
            x[0]=MAX_FINITE|SIGN;x[1]=MAX_FINITE;lam[1]=MAX_FINITE;row[1]=HALF
        previous=b"explicit-synthetic-warm-state\0"+encode_words(x+lam)
        result=pack(d,2,1,0,1,v,x,lam,[row],[unit_row(d),row],name,previous)
        result["synthetic_warm_state"]=True
        return result
    if name=="p08_zero_contradiction_after_prefix":
        d=49;v=[0]*d;rows=[unit_row(d,rhs=NEG_ONE),[0]*d+[NEG_ONE]]
        return pack(d,2,0,0,1,v,v,[0,0],rows,rows,name)
    if name=="p09_dot_overflow_after_prefix":
        d=49;v=[MAX_FINITE,MAX_FINITE]+[0]*(d-2)
        row=unit_row(d);row[1]=ONE
        rows=[unit_row(d,j=2),row]
        return pack(d,2,0,0,1,v,v,[0,0],rows,rows,name)
    if name=="p11_maximum_wire_extent":
        d=147;m=MAX_ROWS;v=[0]*d;row=unit_row(d,rhs=NEG_ONE);block=[row]*MAX_BLOCK_ROWS
        return pack(d,m,0,0,1,v,v,[0]*m,block,(row for _ in range(m)),name)
    if name=="p13_signed_zeros":
        d=49;v=[SIGN]*d;row=[SIGN]*(d+1);row[0]=ONE
        return pack(d,1,0,0,1,v,v,[0],[row],[row],name)
    result=base();wire=bytearray(result["input"])
    def put(offset,word):
        struct.pack_into("<Q",wire,offset,word)
    if name=="r01_bad_magic":put(0,0)
    elif name=="r02_bad_dimension":put(16,148)
    elif name=="r03_zero_block":put(32,0)
    elif name=="r04_cross_sweep":put(32,2)
    elif name=="r05_finished_schedule":put(48,1)
    elif name=="r06_completed_counter":put(64,1)
    elif name=="r07_binding_bit":wire[128]^=1
    elif name=="r08_initial_previous_digest":wire[288]=1
    elif name=="r09_last_v_nonfinite":put(HEADER_BYTES+48*8,QNAN)
    elif name=="r10_last_x_nonfinite":put(HEADER_BYTES+(49+48)*8,QNAN)
    elif name=="r11_last_lambda_negative":put(HEADER_BYTES+98*8,NEG_ONE)
    elif name=="r12_initial_negative_zero_lambda":put(HEADER_BYTES+98*8,SIGN)
    elif name=="r13_initial_x_changed":put(HEADER_BYTES+49*8,ONE)
    elif name=="r14_last_coefficient_nan":put(HEADER_BYTES+(99+48)*8,QNAN)
    elif name=="r15_missing_unit":
        for i in range(49):put(HEADER_BYTES+(99+i)*8,HALF)
    elif name=="r16_right_side_nan":put(HEADER_BYTES+(99+49)*8,QNAN)
    elif name=="r17_short_input":wire=wire[:-1]
    elif name=="r18_short_output":result["output_bytes"]-=8
    else:raise AssertionError("complete case switch")
    result["input"]=bytes(wire)
    # The one binding-mismatch case intentionally keeps the original expected header.
    # Other invalid headers are themselves frozen so their own semantic gate is tested.
    if name!="r07_binding_bit":result["expected_header"]=bytes(wire[:HEADER_BYTES])
    return result

