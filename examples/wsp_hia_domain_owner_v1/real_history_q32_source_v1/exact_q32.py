"""Exact outward Q32 framing. No float, modulo packing, IO, import-time examples or native calls."""
from dataclasses import dataclass
from fractions import Fraction
import re,struct
Q=1<<32
M=1<<55
U64_MAX=(1<<64)-1
MAX_RATIONAL_CHARS=16384
MAX_RATIONAL_BITS=32768
CANONICAL=re.compile(r"(?:0|-?[1-9][0-9]*)(?:/[1-9][0-9]*)?\Z",re.ASCII)
BINDINGS=(
 "transaction","protocol","goal_recipe","data_manifest","model_schema",
 "allowed_support","parent_artifact","parent_canonical","parent_payload",
 "candidate_artifact","candidate_canonical","candidate_payload","plan",
 "forward_patch","inverse_patch","verifier_manifest","owner_context",
 "feature_pipeline","numerical_profile","fixed_law_actual_actions",
 "ndu_objective_schema","native192_certificate","native192_authority",
 "qualified_kernel_bundle")
GROUPS=("iid/learned","iid/independent","ood/learned","ood/independent")
METRICS=("primary_delta","lower_CVaR_delta","ES0_delta")

def require(ok,message):
    if not ok:raise ValueError(message)

def rational(text):
    """Only bounded canonical exact-rational strings; bool/int/float/NaN are not endpoints."""
    require(type(text) is str and 0<len(text)<=MAX_RATIONAL_CHARS,"bounded rational text")
    require(CANONICAL.fullmatch(text) is not None,"canonical rational grammar")
    parts=text.split("/")
    require(all(len(p.lstrip("-"))<=10000 for p in parts),"bounded rational integer digits")
    try:q=Fraction(text)
    except (ValueError,ZeroDivisionError,OverflowError) as exc:raise ValueError("invalid exact rational") from exc
    require(str(q)==text,"reduced canonical rational required")
    require(q.numerator.bit_length()<=MAX_RATIONAL_BITS and
            q.denominator.bit_length()<=MAX_RATIONAL_BITS,"bounded exact rational bits")
    return q

def u64(value):
    require(type(value) is int and 0<=value<=U64_MAX,"complete in-range unsigned64")
    return struct.pack("<Q",value)

def signed_q32_word(value):
    """The signed range is checked before two's-complement serialization."""
    require(type(value) is int and -M<=value<=M,"gate signed Q32 endpoint range")
    raw=struct.pack("<q",value)
    require(struct.unpack("<q",raw)[0]==value,"complete signed64 roundtrip")
    return raw

@dataclass(frozen=True)
class EncodedInterval:
    lower_exact:str
    upper_exact:str
    lower_q32:int
    upper_q32:int
    wire:bytes
    @property
    def record(self):
        return {"lower_exact":self.lower_exact,"upper_exact":self.upper_exact,
          "lower_Q32_signed_decimal":str(self.lower_q32),
          "upper_Q32_signed_decimal":str(self.upper_q32),
          "lower_signed_word_hex":self.wire[:8].hex(),"upper_signed_word_hex":self.wire[8:].hex(),
          "exact_outward_rounding":True,"binary64_used":False,"clamping_or_modulo_used":False}

def encode_interval(lower,upper):
    lo,hi=rational(lower),rational(upper)
    require(lo<=hi,"original exact interval order")
    a=(lo.numerator*Q)//lo.denominator
    b=-((-hi.numerator*Q)//hi.denominator)
    require(-M<=a<=b<=M,"outward Q32 endpoints exceed gate representable range")
    require(Fraction(a,Q)<=lo<=hi<=Fraction(b,Q),"outward containment")
    require(Fraction(a+1,Q)>lo and Fraction(b-1,Q)<hi,"tight directed rounding")
    raw=signed_q32_word(a)+signed_q32_word(b)
    return EncodedInterval(lower,upper,a,b,raw)

def digest_word(value):
    require(type(value) is str and re.fullmatch(r"[0-9a-f]{64}",value,re.ASCII) is not None,
            "exact lowercase SHA256 text")
    raw=bytes.fromhex(value)
    require(raw!=bytes(32),"nonzero bound identity")
    return raw

def encode_bindings(identities):
    require(type(identities) is dict and set(identities)==set(BINDINGS),"all and only24 identity roles")
    out=b"".join(digest_word(identities[name]) for name in BINDINGS)
    require(len(out)==768,"complete24 binding words")
    return out

def encode_risk(intervals):
    """Input rows must be produced by the separate authenticated-evidence resolver."""
    require(type(intervals) is list and len(intervals)==12,"fixed12 outward interval rows")
    out=[]
    for metric in METRICS:
        for group in GROUPS:
            row=intervals[len(out)]
            require(type(row) is dict and set(row)=={"metric","group","lower","upper"}
                    and row["metric"]==metric and row["group"]==group,"fixed metric/group order")
            out.append(encode_interval(row["lower"],row["upper"]))
    raw=b"".join(x.wire for x in out)
    require(len(raw)==192,"complete fixed interval payload")
    require(all(-(1<<57)<=sum(getattr(x,k) for x in out[:4])<=(1<<57)
                for k in ("lower_q32","upper_q32")),"signed64 sum envelope")
    return raw,[x.record for x in out]

def mathematical_verdict(intervals):
    """Exact statement about supplied enclosures, not source authentication."""
    require(type(intervals) is list and len(intervals)==12 and
            all(type(x) is EncodedInterval for x in intervals),"12 previously encoded intervals")
    lo=[x.lower_q32 for x in intervals];hi=[x.upper_q32 for x in intervals]
    false=any(x<0 for x in hi[:8]) or any(x>0 for x in lo[8:]) or sum(hi[:4])<=0
    passed=all(x>=0 for x in lo[:8]) and all(x<=0 for x in hi[8:]) and sum(lo[:4])>0
    require(not(false and passed),"disjoint proved truth and falsity")
    return "FAIL" if false else "PASS" if passed else "UNRESOLVED"
