"""Frozen synthetic boundary examples, unexecuted by the author. Not historical evidence."""
from exact_q32 import encode_interval,rational,signed_q32_word,u64,encode_bindings,BINDINGS
ACCEPT=(
 ("zero","0","0",0,0),
 ("positive_quantum","1/4294967296","1/4294967296",1,1),
 ("negative_quantum","-1/4294967296","-1/4294967296",-1,-1),
 ("positive_third","1/3","1/3",1431655765,1431655766),
 ("negative_third","-1/3","-1/3",-1431655766,-1431655765),
 ("positive_half_quantum","1/8589934592","1/8589934592",0,1),
 ("negative_half_quantum","-1/8589934592","-1/8589934592",-1,0),
 ("straddles_zero","-1/8589934592","1/8589934592",-1,1),
 ("positive_gate_edge","8388608","8388608",36028797018963968,36028797018963968),
 ("negative_gate_edge","-8388608","-8388608",-36028797018963968,-36028797018963968),
 ("inside_positive_edge","72057594037927935/8589934592","72057594037927935/8589934592",
  36028797018963967,36028797018963968),
 ("inside_negative_edge","-72057594037927935/8589934592","-72057594037927935/8589934592",
  -36028797018963968,-36028797018963967),
 ("entire_signed_domain","-8388608","8388608",-36028797018963968,36028797018963968),
 ("full_unsigned32_integer_part","4294967295/4294967296","4294967295/4294967296",
  4294967295,4294967295),
 ("below_Q32_resolution","1/18446744073709551616","1/18446744073709551616",0,1),
)
REJECT_INTERVAL=(
 ("inverted_before_rounding","1/8589934592","0"),
 ("positive_outward_overflow","72057594037927937/8589934592","72057594037927937/8589934592"),
 ("negative_outward_overflow","-72057594037927937/8589934592","-72057594037927937/8589934592"),
)
REJECT_RATIONAL=(
 ("bool_is_not_endpoint",True),("integer_is_not_endpoint",1),("binary64_is_not_endpoint",0.5),
 ("NaN_text","NaN"),("infinity_text","Infinity"),("scientific_notation","1e-3"),
 ("unreduced_fraction","2/2"),("noncanonical_zero_fraction","0/1"),("negative_zero","-0"),
 ("explicit_plus","+1"),("leading_zero","01"),("zero_denominator","1/0"),
 ("negative_denominator","1/-2"),("whitespace"," 1"),("empty",""),
)
def run_examples():
    """Future separate qualification only; caller must explicitly invoke once."""
    passed=[]
    def yes(name,ok):
        if not ok:raise ValueError(name)
        passed.append(name)
    def rejects(name,fn,*args):
        refused=False
        try:fn(*args)
        except ValueError:refused=True
        yes(name,refused)
    for name,a,b,lo,hi in ACCEPT:
        x=encode_interval(a,b)
        yes(name,(x.lower_q32,x.upper_q32)==(lo,hi) and len(x.wire)==16)
    for name,a,b in REJECT_INTERVAL:rejects(name,encode_interval,a,b)
    for name,x in REJECT_RATIONAL:rejects(name,rational,x)
    for name,literal in (("binary64_NaN","nan"),("binary64_positive_infinity","inf"),("binary64_negative_infinity","-inf")):
        rejects(name,rational,float(literal))
    yes("signed_negative_one_complete_word",signed_q32_word(-1).hex()=="ffffffffffffffff")
    yes("u64_max_exact",u64(18446744073709551615).hex()=="ffffffffffffffff")
    rejects("u64_positive_overflow_not_modulo",u64,18446744073709551616)
    rejects("u64_negative_not_modulo",u64,-1)
    rejects("u64_bool_refused",u64,True)
    rejects("signed_positive_out_of_gate_range",signed_q32_word,36028797018963969)
    rejects("signed_negative_out_of_gate_range",signed_q32_word,-36028797018963969)
    # These bytes test framing only. They are deliberately not an authority object.
    bindings={k:"01"*32 for k in BINDINGS}
    yes("exact24_binding_extent",len(encode_bindings(bindings))==768)
    omitted=dict(bindings);omitted.pop("owner_context")
    rejects("missing_binding_refused",encode_bindings,omitted)
    extra=dict(bindings,unexpected="01"*32)
    rejects("extra_binding_refused",encode_bindings,extra)
    zero=dict(bindings);zero["owner_context"]="00"*32
    rejects("zero_identity_refused",encode_bindings,zero)
    upper=dict(bindings);upper["owner_context"]="AB"*32
    rejects("noncanonical_identity_refused",encode_bindings,upper)
    if len(passed)!=48:raise ValueError("fixed48 boundary-example count")
    return {"status":"PASS_48_EXACT_Q32_BOUNDARY_EXAMPLES","cases":48,"passed":passed,
      "historical_evidence_reads":0,"H_calls":0,"native_calls":0,"model_DP_training_calls":0,
      "scope":"synthetic arithmetic/framing qualification only; not an authority or real-evidence result"}
