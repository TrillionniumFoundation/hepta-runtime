"""Original 4x48 plus four biases. One private encoding, no prediction."""
import copy
from fractions import Fraction as F
import gzip,io,math,struct
from capture_io import need,canonical,record,read_exact,parse
WORK_R=F(134217727,2147483648)
ACTUAL_R=F(268435455,4294967296)
TAU=F(1,65536)
MACHINE_TAU=F(1,131072)
def finite(x):
    need(type(x) in (float,int) and math.isfinite(float(x)),"finite F64 word")
    y=float(x)
    if type(x) is int:need(int(y)==x,"exact integer conversion")
    return y
def word(x):return struct.pack("<d",finite(x))
def pack(xs):return b"".join(word(x) for x in xs)
def head(model):
    n=model["network"];w,b=n["w2"],n["b2"]
    need(type(w) is list and type(b) is list and len(w)==len(b)==4
         and all(type(r) is list and len(r)==48 for r in w),"4x48 plus four biases")
    return [[finite(v) for v in row]+[finite(b[i])] for i,row in enumerate(w)]
def without_Q(model):
    obj=copy.deepcopy(model)
    for r in range(3):
        obj["network"]["w2"][r]=None;obj["network"]["b2"][r]=None
    return canonical(obj).encode()
def encode_once(parent,raw,out,c):
    need(len(raw)==147 and c["candidate_encodings_started"]==0,"one147-word encoding")
    before=head(parent);flat=sum(before[:3],[]);raw=[finite(x) for x in raw]
    need(F(float(WORK_R))==WORK_R,"exact dyadic work radius")
    radius=float(WORK_R);projected=[min(radius,max(-radius,x)) for x in raw]
    updated=copy.deepcopy(parent);expected=copy.deepcopy(before)
    c["candidate_encodings_started"]+=1
    for r in range(3):
        for j in range(49):
            value=finite(before[r][j]+projected[r*49+j])
            expected[r][j]=value
            if j<48:updated["network"]["w2"][r][j]=value
            else:updated["network"]["b2"][r]=value
            c["private_candidate_Q_word_assignments"]+=1
    need(without_Q(updated)==without_Q(parent),"non-Q identity before encoding")
    encoded=canonical(updated).encode()
    pin=out.write("private/CANDIDATE.json.gz",gzip.compress(encoded,mtime=0))
    c["candidate_files_written"]+=1
    reread=read_exact(out.root/"private/CANDIDATE.json.gz",pin)
    with gzip.GzipFile(fileobj=io.BytesIO(reread)) as f:decoded=f.read(2*1024*1024+1)
    need(len(decoded)<=2*1024*1024,"candidate decode cap")
    candidate=parse(decoded);after=head(candidate);c["candidate_roundtrips_completed"]+=1
    need(canonical(candidate).encode()==encoded and pack(sum(after,[]))==pack(sum(expected,[])),
         "all196 words/full canonical roundtrip")
    need(without_Q(candidate)==without_Q(parent) and pack(after[3])==pack(before[3]),
         "all non-Q fields/B49 words unchanged")
    delta=[F(y)-F(x) for x,y in zip(flat,sum(after[:3],[]),strict=True)]
    linf=max(map(abs,delta));norm=sum((x*x for x in delta),F(0))
    c["candidate_encodings_completed"]+=1
    report={"gzip":pin,"canonical":record(encoded),"all196_words_roundtrip":True,
        "non_Q_canonical_identity":True,"B49_word_identity":True,
        "actual_delta_rule":"Fraction(new serialized F64)-Fraction(parent F64)",
        "actual_delta_linf_exact":str(linf),"actual_delta_l2_squared_exact":str(norm),
        "actual_box_pass":linf<=ACTUAL_R,"Frobenius_cap_pass":norm<=1,
        "work_box_projection_changed_words":sum(word(a)!=word(b) for a,b in zip(raw,projected)),
        "changed_Q_words":sum(word(a)!=word(b) for a,b in zip(flat,sum(after[:3],[]))),
        "projection_predeclared_not_a_scale_search":True,
        "parent_gzip_written":False,"adoption_pointer_written":False}
    out.save("private/ACTUAL_DELTA.json",{"delta":list(map(str,delta)),"report":report})
    return candidate,delta,report
