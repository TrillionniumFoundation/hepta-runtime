"""Frozen synthetic gate: two valid batches and12 refusals; no checkpoint input."""
import hashlib
import struct
from belief_layout import *
from belief_codec import pack_head, pack_probe, expected_output_bytes

PROBE_POSITIVE = (
    0, 1, 0x0010000000000000, 0x3ca0000000000000,
    0x3fd62e42fefa39ee, 0x3fd62e42fefa39ef, 0x3fd62e42fefa39f0,
    0x3fe62e42fefa39ef, ONE, TWO, 0x4034000000000000,
    CLIP_700-1, CLIP_700, CLIP_700+1, 0x7fefffffffffffff,
    0x3fd0000000000000,
)
PROBE_WORDS=tuple(w|s for w in PROBE_POSITIVE for s in (0,SIGN))

def bindings(label):
    return {r:hashlib.sha256(("synthetic-b49-chain-v1:"+label+":"+r).encode()).hexdigest()
            for r in BINDING_ROLES}

def hidden_row(entries):
    row=[0]*48+[ONE]
    for i,value in entries:
        if not 0<=i<48:
            raise ValueError("fixed synthetic hidden index")
        row[i]=value
    return tuple(row)

def valid_bases():
    weights=[0]*49
    for i,value in ((0,0x7f7fffff),(1,0xff7fffff),(2,1),
                    (3,0x3f800000),(4,0xbf800000),(5,0x3f000000),(48,0x3e800000)):
        weights[i]=value
    rows=[
        hidden_row([]),hidden_row([(0,ONE)]),hidden_row([(1,ONE)]),
        hidden_row([(0,ONE),(1,ONE)]),hidden_row([(3,ONE)]),
        hidden_row([(3,ONE|SIGN)]),hidden_row([(3,ONE),(4,ONE)]),
        hidden_row([(2,1)]),hidden_row([(5,HALF)]),
        hidden_row([(5,HALF|SIGN)]),hidden_row([(0,1),(1,1)]),
        hidden_row([(3,SIGN),(4,0)]),
    ]
    probe,pe=pack_probe(PROBE_WORDS,bindings("probe32"))
    head,he=pack_head(weights,rows,bindings("head12"),len(rows))
    return {"probe":(probe,pe),"head":(head,he),"weights":tuple(weights),"hidden":tuple(rows)}

def _replace_word(data,offset,value):
    out=bytearray(data);struct.pack_into("<Q",out,offset,value);return bytes(out)

def _fixture(name,kind,wire,expected,out_bytes,status):
    return {"name":name,"entry":"hia_saved_b49_sigmoid_chain_v1" if kind=="head" else "hia_b49_sigmoid_probe_v1",
            "wire":wire,"expected":expected,"output_bytes":out_bytes,"expected_status":status,
            "output_must_remain_fill_on_refusal":status!=0}

def fixed_cases():
    v=valid_bases();h,he=v["head"];p,pe=v["probe"]
    ho,po=expected_output_bytes(12),expected_output_bytes(32)
    out=[_fixture("valid_probe32","probe",p,pe,po,0),
         _fixture("valid_head12","head",h,he,ho,0)]
    def head_changed(name,offset,value,status):
        wire=_replace_word(h,offset,value)
        return _fixture(name,"head",wire,wire[:HEADER_BYTES],ho,status)
    out += [
        head_changed("bad_magic",0,HEAD_MAGIC^1,1),
        head_changed("zero_rows",16,0,2),
        head_changed("excess_rows",16,MAX_HEAD_ROWS+1,2),
        _fixture("wrong_expected_binding","head",h,_replace_word(he,64,struct.unpack_from("<Q",he,64)[0]^1),ho,3),
        head_changed("F32_upper_bits",HEADER_BYTES,1<<32,4),
        head_changed("nonfinite_last_parameter",HEADER_BYTES+48*8,0x7fc00000,4),
        head_changed("last_row_hidden_above_one",HEADER_BYTES+WEIGHT_BYTES+11*HEAD_ROW_BYTES,ONE+1,5),
        head_changed("last_augmented_bias_wrong",HEADER_BYTES+WEIGHT_BYTES+11*HEAD_ROW_BYTES+48*8,0,5),
        _fixture("truncated_input","head",h[:-1],he,ho,2),
        _fixture("short_output","head",h,he,ho-8,2),
        _fixture("short_expected_header","head",h,he[:-1],ho,2),
        _fixture("nonfinite_last_probe","probe",_replace_word(p,HEADER_BYTES+31*8,0x7ff8000000000001),pe,po,6),
    ]
    assert len(out)==14 and sum(x["expected_status"]==0 for x in out)==2
    return out,v

GATE_COUNTS={
    "native_target_calls":14,"valid_calls":2,"refusals":12,
    "native_B49_rows":12,"native_sigmoid_rows_including_probes":44,
    "integer_IEEE_reference_B49_rows":12,"integer_IEEE_reference_sigmoid_rows":44,
    "independent_transcendental_enclosures":44,
    "fixed_true_sigmoid_oracle_series_degree":33,"fixed_true_sigmoid_oracle_squarings":11,
    "new_candidates":0,"actual_checkpoint_rows":0,"H_body_or_Actor_or_DP_or_training":0,
    "new_assembly_calls":1,"top_level_emit_calls":1,"total_retained_compiler_emit_calls":2,
}

