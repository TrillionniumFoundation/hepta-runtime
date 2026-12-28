"""Actual HIA ELF qualification over the full finite grid. Numeric scope only."""
import argparse,hashlib,json,platform,time
from fractions import Fraction as F
from pathlib import Path
from native_structural import NativeStructuralBound
SCALE=1<<48
NAME="wsp_structural_calls_lower_q48"
REFERENCE_SHA256="dec725dc89a5277988bd65183ce7e49623dad25b5af0fac2f1674fc668fa2481"
def dump(path,value):
    raw=(json.dumps(value,sort_keys=True,separators=(",",":"))+"\n").encode()
    path.write_bytes(raw)
    return {"name":path.name,"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def pin(path):
    raw=Path(path).read_bytes()
    return {"name":Path(path).name,"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def exact_reference(k,j):
    if not (1<=k<=512 and 0<=j<=20): return 0,F(0),None
    # Derive A from exact alpha, independently of the Core's j+10 constant.
    alpha=F(1,800*(1<<j)); a=0
    while F(1,1<<a)>alpha: a+=1
    m=(a+k-1)//k
    lower=F(4,1<<j)*F(k,3*512)*F(1,1<<m)
    scaled=lower*SCALE
    return scaled.numerator//scaled.denominator,lower,{"A":a,"m":m,"exponent":j+m}
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--native",required=True);ap.add_argument("--sha256",required=True)
    ap.add_argument("--output-dir",required=True)
    ap.add_argument("--previous-observations",required=True)
    ap.add_argument("--previous-sha256",required=True);args=ap.parse_args()
    out=Path(args.output_dir);out.mkdir(parents=True,exist_ok=False)
    root=Path(__file__).resolve().parent;start=time.perf_counter();cpu=time.process_time()
    grid=[(k,j) for j in range(21) for k in range(513)]
    bad_k=[513,514,1023,1024,(1<<32)-1,1<<32,(1<<63)-1,1<<63,(1<<64)-1]
    bad_j=[21,22,31,32,63,64,65,(1<<32)-1,1<<32,1<<63,(1<<64)-1]
    invalid=[(k,j) for k in bad_k for j in [0,1,10,20,21,63,64,(1<<64)-1]]
    invalid += [(k,j) for j in bad_j for k in [0,1,2,10,30,511,512]]
    assert len(grid)==10773 and len(invalid)==149 and len(set(grid+invalid))==10922
    previous_raw=Path(args.previous_observations).read_bytes()
    assert hashlib.sha256(previous_raw).hexdigest()==args.previous_sha256
    previous_doc=json.loads(previous_raw)
    assert previous_doc["native_sha256"]=="0c762d1229a7f20d04a42750e38ceef33df1cfcd99609d7c496ace79e96a0a01"
    previous={(x["k"],x["j"]):int(x["actual_q48"]) for x in previous_doc["observations"]}
    assert len(previous)==10922
    observations=[];max_error=F(0);positive=0;max_q=0;max_exponent=0;max_m=0;host_refusals=0
    with NativeStructuralBound(args.native,args.sha256) as native:
        for category,cases in [("exhaustive_domain",grid),("invalid_u64",invalid)]:
            for k,j in cases:
                expected,lower,meta=exact_reference(k,j);actual=native.lower_q48(k,j)
                assert actual==expected,("native_rational_mismatch",k,j,actual,expected)
                assert actual==previous[(str(k),str(j))],("v1_v2_mismatch",k,j)
                encoded=F(actual,SCALE)
                assert encoded<=lower and 0<=lower-encoded<F(1,SCALE),("rounding",k,j)
                max_error=max(max_error,lower-encoded);positive+=actual>0;max_q=max(max_q,actual)
                if meta:
                    assert meta["A"]==j+10
                    assert 1<=meta["m"]<=30 and 1<=meta["exponent"]<=50
                    assert (k<<50)<=(1<<59) and (1536<<meta["exponent"])<(1<<61)
                    max_exponent=max(max_exponent,meta["exponent"]);max_m=max(max_m,meta["m"])
                observations.append({"category":category,"k":str(k),"j":str(j),"actual_q48":str(actual),
                                     "expected_q48":str(expected),"exact_lower_bound":str(lower)})
        for bad in [True,-1,1<<64,1.0,"1",None]:
            for pair in [(bad,0),(1,bad)]:
                before=native.calls
                try: native.lower_q48(*pair)
                except ValueError: host_refusals+=1
                else: raise AssertionError(("invalid_host_value_accepted",repr(pair)))
                assert native.calls==before
        native_calls=native.calls
    assert native_calls==10922 and host_refusals==12
    observations_pin=dump(out/"OBSERVATIONS.private.json",{
        "schema":"hepta.wsp.structural_bound_observations.v1",
        "abi":{"symbol":NAME,"arguments":["successes_k:u64","threshold_j:u64"],"returns":"u64"},
        "native_sha256":args.sha256,"observations":observations})
    result={
        "schema":"hepta.wsp.structural_bound_qualification.v2","status":"passed",
        "pointwise_v1_v2_equalities":10922,
        "previous_observations_sha256":args.previous_sha256,
        "previous_elf_sha256":previous_doc["native_sha256"],
        "previous_elf_reexecuted":False,
        "symbol":NAME,"input_domain":{"n":512,"k_inclusive":[0,512],"j_inclusive":[0,20]},
        "encoding":"Q48 unsigned floor; returned_word / 2^48 <= exact lower bound",
        "exhaustive_domain_native_calls":len(grid),"invalid_u64_native_calls":len(invalid),
        "total_native_calls":native_calls,"mismatches":0,"host_type_refusals_without_native_call":host_refusals,
        "positive_encoded_results":positive,"maximum_q48_word":str(max_q),
        "maximum_m":max_m,"maximum_shift_exponent":max_exponent,
        "maximum_exact_rounding_error":str(max_error),"strict_rounding_error_bound":"1/281474976710656",
        "oracle":"Fraction alpha-derived A, threshold and frequency formula, independent of emitted integer expression",
        "reference_statistics_source_sha256":REFERENCE_SHA256,
        "sources":[pin(root/n) for n in ["STRUCTURAL_BOUND.core.json","WORKLOAD_SERVICE.json","generate.py",
                                       "native_structural.py","qualify_structural.py"]],
        "native":pin(args.native),"observations":observations_pin,
        "environment":{"system":platform.system(),"machine":platform.machine(),"python":platform.python_version()},
        "wall_seconds":time.perf_counter()-start,"host_cpu_seconds":time.process_time()-cpu,
        "scope":{"numerical_qualification_only":True,"sample_count_provenance_verified":False,
                 "iid_assumptions_proven":False,"model_law_fosd_proven":False,
                 "population_confidence_coverage_proven":False,"deployment_authorized":False,
                 "model_training_or_model_inference_calls":0}}
    result_pin=dump(out/"QUALIFICATION.json",result)
    print(json.dumps({"status":"passed","total_native_calls":native_calls,
                      "result":result_pin,"observations":observations_pin},sort_keys=True))
if __name__=="__main__":main()
