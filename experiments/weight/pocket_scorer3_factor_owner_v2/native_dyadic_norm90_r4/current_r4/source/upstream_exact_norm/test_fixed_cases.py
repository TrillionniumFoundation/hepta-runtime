"""Fixed public algebra fixtures. No model, private data, RNG, H or native call."""
from __future__ import annotations
import hashlib,json,math,os,resource,struct,sys,time
from fractions import Fraction
from pathlib import Path
import exact_reference as R
from core_fixture_evaluator import FixtureEvaluator,lint
CASES=[
("positive_zero",[0],[0]),("signed_zero",[0x80000000],[0]),
("min_subnormal",[1],[1]),("subnormal_step",[1],[2]),
("negative_subnormal",[0x80000002],[0x80000001]),
("max_subnormal",[0x007fffff],[0x00800000]),
("min_normal",[0x00800000],[0x007fffff]),
("one_identity",[0x3f800000],[0x3f800000]),
("one_sign",[0xbf800000],[0x3f800000]),
("max_identity",[0x7f7fffff],[0x7f7fffff]),
("max_sign",[0x7f7fffff],[0xff7fffff]),
("max_to_zero",[0x7f7fffff],[0]),("zero_to_max",[0],[0x7f7fffff]),
("exponent_gap",[0x7f7fffff],[1]),
("mixed_four",[1,0x00800000,0xbf800000,0x7f7fffff],[2,0x007fffff,0x3f800000,0xff7fffff]),
("mixed_eight",[0,0x80000000,1,0x80000001,0x3f800000,0xbf800000,0x7f7fffff,0xff7fffff],
 [0x80000000,0,2,0x80000002,0x3f80a3d7,0xbf8051eb,0xff7fffff,0x7f7fffff]),
("layer_below",[0x3f800000],[0x3f80a3d7]),("layer_above",[0x3f800000],[0x3f80a3d8]),
("global_below",[0x3f800000],[0x3f8051eb]),("global_above",[0x3f800000],[0x3f8051ec])]
EXPECTED_EXPORT_CALLS=90
def sha(b):return hashlib.sha256(b).hexdigest()
def packed(w):return struct.pack("<"+"I"*len(w),*w)
def oracle_value(word):
    v=struct.unpack("<f",struct.pack("<I",word))[0]
    if not math.isfinite(v):raise ValueError("nonfinite")
    return Fraction(*v.as_integer_ratio())
def oracle_sums(p,e):
    pp=[oracle_value(x) for x in p];ee=[oracle_value(x) for x in e]
    s=sum(((b-a)**2 for a,b in zip(pp,ee)),Fraction(0))*(1<<298)
    d=sum((a*a for a in pp),Fraction(0))*(1<<298)
    assert s.denominator==d.denominator==1
    return len(p),s.numerator,d.numerator
def page_input(p,e):
    return struct.pack("<QQQQ",R.PAGE_MAGIC,len(p),0,0)+b"".join(struct.pack("<II",a,b) for a,b in zip(p,e))
def page_output(n,s,d):
    return struct.pack("<20Q",R.PAGE_OUT_MAGIC,n,*R.limbs(s,9),*R.limbs(d,9))
def merge_input(records,n,mode):
    return struct.pack("<QQQQ",R.MERGE_MAGIC,n,len(records),mode)+b"".join(records)
def expected_merge(n,s,d,mode):
    tau=.005 if mode==1 else .0025
    assert struct.unpack("<Q",struct.pack("<d",tau))[0]==R.THRESHOLD_BITS[mode]
    t=Fraction(*tau.as_integer_ratio())
    lhs=s*t.denominator**2;rhs=d*t.numerator**2
    return struct.pack("<48Q",R.MERGE_OUT_MAGIC,n,mode,1 if lhs<=rhs else 2,
      *R.limbs(s,9),*R.limbs(d,9),*R.limbs(lhs,12),*R.limbs(rhs,12),0,0)
def durable(path,value):
    b=(json.dumps(value,indent=2,ensure_ascii=False)+"\n").encode()
    with path.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
    assert path.read_bytes()==b
    return {"bytes":len(b),"sha256":sha(b)}
def main():
    start=time.monotonic();root=Path(__file__).resolve().parent;out=Path(sys.argv[1]);out.mkdir(exist_ok=False)
    resource.setrlimit(resource.RLIMIT_CPU,(10,11));resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
    fr=(root/"SOURCE_FREEZE.json").read_bytes()
    for x in json.loads(fr)["files"]:
        b=(root/x["path"]).read_bytes();assert len(b)==x["bytes"] and sha(b)==x["sha256"]
    docs={n:json.loads((root/"generated_v1"/(n+".core.json")).read_text()) for n in ("dyadic_norm_page","dyadic_norm_merge")}
    lint_results={k:lint(v) for k,v in docs.items()}
    records=[];cases=[];calls=0;operations=0;ref={"aggregate":0,"page":0,"merge":0}
    def run(name,module,source,status,expected=None,unchanged=False,outlen=None,kind="fixed_finite_F32"):
        nonlocal calls,operations
        n=outlen if outlen is not None else 160 if module=="dyadic_norm_page" else 384
        initial=bytes([0xa5])*n;output=bytearray(initial);ev=FixtureEvaluator(docs[module])
        answer=ev.call(docs[module]["exports"][0],[source,output]);calls+=1;operations+=ev.operations
        assert answer==(status,),(name,answer,status)
        if expected is not None:assert bytes(output)==expected,name
        if unchanged:assert bytes(output)==initial,name
        cases.append({"name":name,"module":module,"input_hex":source.hex(),"initial_output_hex":initial.hex(),
          "expected_status":status,"expected_output_hex":None if expected is None else expected.hex(),
          "output_must_be_unchanged":unchanged,"failure_output_must_be_discarded":status!=0,
          "fixture_kind":kind,"stdlib_subset_operations":ev.operations,
          "observed_output_sha256":sha(bytes(output)),"actual_native_executed":False})
        return bytes(output)
    for name,p,e in CASES:
        n,s,d=oracle_sums(p,e);ref["aggregate"]+=1
        assert R.aggregate_f32_words(packed(p),packed(e))==(n,s,d)
        source=page_input(p,e);expected=page_output(n,s,d);ref["page"]+=1
        assert R.page_reference(source)==expected
        observed=run(name+"_page","dyadic_norm_page",source,0,expected);records.append((n,s,d,observed))
        for mode in (1,2):
            source=merge_input((observed,),n,mode);ref["merge"]+=1
            if d==0:
                try:R.merge_reference(source)
                except R.InvalidInput:pass
                else:raise AssertionError("zero parent accepted")
                run(name+"_merge_"+str(mode),"dyadic_norm_merge",source,2)
            else:
                expected=expected_merge(n,s,d,mode);assert R.merge_reference(source)==expected
                run(name+"_merge_"+str(mode),"dyadic_norm_merge",source,0,expected)
    # These comparator fixtures do NOT assert F32 tensor realizability.
    for mode in (1,2):
        for delta in (-1,0,1):
            s=R.K*R.K+delta;d=1<<(2*R.Q[mode]);source=merge_input((page_output(1,s,d),),1,mode)
            expected=expected_merge(1,s,d,mode);ref["merge"]+=1;assert R.merge_reference(source)==expected
            run("exact_threshold_"+str(mode)+"_"+str(delta),"dyadic_norm_merge",source,0,expected,kind="arithmetic_aggregate_not_F32_realizability")
    s=(1<<576)-1;d=(1<<574)-1;source=merge_input((page_output(1,s,d),),1,2)
    ref["merge"]+=1;assert R.merge_reference(source)==expected_merge(1,s,d,2)
    run("max_width_aggregate","dyadic_norm_merge",source,0,expected_merge(1,s,d,2),kind="arithmetic_aggregate_not_F32_realizability")
    source=merge_input((page_output(1,(1<<576)-1,1),page_output(1,1,1)),2,1)
    run("sum_overflow","dyadic_norm_merge",source,3,kind="malformed_aggregate")
    source=merge_input((page_output(1,0,1<<574),),1,1)
    run("denominator_width","dyadic_norm_merge",source,3,kind="malformed_aggregate")
    n=sum(x[0] for x in records);s=sum(x[1] for x in records);d=sum(x[2] for x in records)
    for mode in (1,2):
        source=merge_input(tuple(x[3] for x in records),n,mode);expected=expected_merge(n,s,d,mode)
        ref["merge"]+=1;assert R.merge_reference(source)==expected
        run("twenty_page_merge_"+str(mode),"dyadic_norm_merge",source,0,expected)
    for word in (0x7f800000,0xff800000,0x7fc00001,0xffc00001,0x7f800001,0xff800001):
        run("reject_nonfinite_"+hex(word),"dyadic_norm_page",page_input([0x3f800000],[word]),2,unchanged=True,kind="invalid_F32")
        try:R.decode_f32_word(word)
        except R.InvalidInput:pass
        else:raise AssertionError("nonfinite reference")
    valid=page_input([0x3f800000],[0x3f800000])
    bad=[b"",struct.pack("<QQQQ",0,1,0,0)+valid[32:],struct.pack("<QQQQ",R.PAGE_MAGIC,0,0,0),
         struct.pack("<QQQQ",R.PAGE_MAGIC,1025,0,0),struct.pack("<QQQQ",R.PAGE_MAGIC,1,1,0)+valid[32:],valid[:-1]]
    for i,source in enumerate(bad):
        run("page_format_"+str(i),"dyadic_norm_page",source,1,unchanged=True,kind="invalid_format")
    run("page_output_size","dyadic_norm_page",valid,1,unchanged=True,outlen=159,kind="invalid_format")
    good_record=page_output(1,0,1);good=merge_input((good_record,),1,1)
    bad=[b"",struct.pack("<QQQQ",0,1,1,1)+good_record,struct.pack("<QQQQ",R.MERGE_MAGIC,1,1,0)+good_record,
         struct.pack("<QQQQ",R.MERGE_MAGIC,1,0,1),struct.pack("<QQQQ",R.MERGE_MAGIC,2,1,1)+good_record,good+b"\0"]
    for i,source in enumerate(bad):
        run("merge_format_"+str(i),"dyadic_norm_merge",source,1,unchanged=True,kind="invalid_format")
    rejects=0
    for word in (True,-1,1<<32,"0",None):
        try:R.decode_f32_word(word)
        except R.InvalidInput:rejects+=1
        else:raise AssertionError("bad scalar type")
    for pair in ((b"",b""),(b"\0",b"\0"),(bytearray(4),bytes(4))):
        try:R.aggregate_f32_words(*pair)
        except R.InvalidInput:rejects+=1
        else:raise AssertionError("bad image")
    assert calls==EXPECTED_EXPORT_CALLS and rejects==8
    fixture_desc=durable(out/"FIXED_NATIVE_CASES.json",{"schema":"hepta.future-exact-norm.fixed-native-cases.v1",
      "actual_native_executions":0,"native_execution_authority":"Root after independent review","cases":cases})
    result={"schema":"hepta.future-exact-norm.stdlib-fixture-result.v1","status":"passed",
      "scope":"FUTURE_ADMISSION_ONLY arithmetic functionality","source_freeze_sha256":sha(fr),
      "fixed_finite_cases":len(CASES),"finite_input_words":sum(len(p) for _,p,e in CASES),
      "reference_public_calls":ref,"strict_input_rejections":rejects,
      "non_authoritative_Core_subset_calls":calls,"subset_instruction_operations":operations,
      "lint":lint_results,"fixtures":fixture_desc,"elapsed_before_final_result_fsync_s":time.monotonic()-start,
      "python":sys.version,"resource_limits":{"cpu_soft_hard_s":[10,11],"address_space_bytes":268435456},
      "official_Hepta_Core_verification":False,"official_Hepta_VM_execution":False,"native_execution":False,
      "private_array_reads":0,"model_calls":0,"fit_calls":0,"RNG_calls":0,"H_calls":0,
      "historical_r5_requalified":False,"model_admission":False}
    desc=durable(out/"RESULT.json",result)
    print(json.dumps({"status":"passed","result":desc,"fixture_cases":calls,"new_model_or_native_calls":0}))
if __name__=="__main__":main()
