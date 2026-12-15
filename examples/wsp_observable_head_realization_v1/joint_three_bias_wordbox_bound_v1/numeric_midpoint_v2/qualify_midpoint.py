"""Unexecuted12-case qualification of the numeric midpoint selector only.
No actual states, DP, model, candidate or provider. stdout is the owner artifact.
"""
import hashlib,json,sys
from pathlib import Path
from fractions import Fraction as F
import wordbox as w
import bound_certificate as c
import numeric_midpoint_branch as m

PINS={
 "wordbox.py":(5779,"246b711408b2178931a3c7cd00646666a89f572d877cd670ff2ecf18bf7c22b7"),
 "bound_certificate.py":(7963,"8bb52fe01e1bc7ef43106cfce862639623585d69eea8a2bcfccf57a75d0c4782"),
 "numeric_midpoint_branch.py":(1708,"4afafe59ab6a1aeb358ecbb48019dd91c678402e9777c1ce867c9760ad9e9d96")}
Z=1<<63
def require(ok,message):
    if not ok:raise AssertionError(message)
def ky(h):return w.key(int(h,16))
def pair(a,b):return (ky(a),ky(b))
def serial(box):return [[str(lo),str(hi)] for lo,hi in box]
def main():
    here=Path(__file__).resolve().parent
    for name,(n,sha) in PINS.items():
        raw=(here/name).read_bytes()
        require(len(raw)==n and hashlib.sha256(raw).hexdigest()==sha,"source identity "+name)
    count={"cases":0,"split_intents":0,"split_returned":0,"word_decode_entries":0,"DP":0}
    results=[];held={}
    codes={w.value.__code__,w.from_key.__code__,w.key.__code__}
    def prof(frame,event,arg):
        if event=="call" and frame.f_code in codes:
            count["word_decode_entries"]+=1
            require(count["word_decode_entries"]<=4096,"fixed decode cap")
    def test(name,box,axis,cut_hex):
        count["split_intents"]+=1
        r=m.split_numeric_midpoint(box);count["split_returned"]+=1
        require(r["axis"]==axis and r["cut"]==ky(cut_hex),"independent expected cut")
        a=axis;lo,hi=box[a];cut=r["cut"]
        require(lo<=cut<hi and r["left"][a]==(lo,cut) and r["right"][a]==(cut+1,hi),
                "closed integer cover")
        require(all(r["left"][j]==r["right"][j]==box[j] for j in range(3) if j!=a),
                "all other axes unchanged")
        count["cases"]+=1;row={"name":name,"status":"PASS","axis":axis,"cut":str(cut)}
        results.append(row);held[name]=(box,r)
        print(json.dumps({"case":row,"counts":dict(count)},sort_keys=True),flush=True)
    def single(p):return (p,(Z,Z),(Z,Z))
    sys.setprofile(prof)
    try:
        test("positive_midpoint",single(pair("3ff0000000000000","4000000000000000")),
             0,"3ff8000000000000")
        test("negative_midpoint",single(pair("c000000000000000","bff0000000000000")),
             0,"bff8000000000000")
        test("cross_zero",single(pair("bff0000000000000","3ff0000000000000")),
             0,"0000000000000000")
        test("signed_zero_pair",single(pair("8000000000000000","0000000000000000")),
             0,"8000000000000000")
        test("adjacent_positive",single(pair("3ff0000000000000","3ff0000000000001")),
             0,"3ff0000000000000")
        test("adjacent_negative",single(pair("bff0000000000001","bff0000000000000")),
             0,"bff0000000000001")
        test("subnormal_cross_zero",single(pair("8000000000000003","0000000000000003")),
             0,"0000000000000000")
        test("subnormal_normal_boundary",single(pair("000fffffffffffff","0010000000000001")),
             0,"0010000000000000")
        test("maximum_finite_no_float_overflow",single(pair("ffefffffffffffff","7fefffffffffffff")),
             0,"0000000000000000")
        test("numeric_width_beats_key_width",
             (pair("beb0000000000000","3eb0000000000000"),
              pair("3ff0000000000000","3ff2000000000000"),(Z,Z)),
             1,"3ff1000000000000")
        test("numeric_width_tie_lower_axis",
             (pair("bff0000000000000","3ff0000000000000"),
              pair("3ff0000000000000","4008000000000000"),(Z,Z)),
             0,"0000000000000000")
        # Use a retained split; no second split is needed for verifier coverage.
        box,r=held["cross_zero"]
        tree={"root":"0","nodes":{
            "0":{"box":serial(box),"upper":"1","bound":["certificate","r"],"kind":"split",
                 "axis":r["axis"],"cut":str(r["cut"]),"children":["1","2"]},
            "1":{"box":serial(r["left"]),"upper":"1","bound":["parent"],"kind":"frontier"},
            "2":{"box":serial(r["right"]),"upper":"1","bound":["parent"],"kind":"frontier"}}}
        v=c.verify_partition(tree,box,{"r":(box,F(1))},F(0))
        require(v["gap"]=="1" and v["frontier"]==2,"unchanged verifier accepts new cut")
        count["split_intents"]+=1
        try:m.split_numeric_midpoint(((Z,Z),(Z,Z),(Z,Z)))
        except ValueError:pass
        else:raise AssertionError("singleton accepted")
        count["cases"]+=1;results.append({"name":"coverage_and_singleton_refusal","status":"PASS"})
        require(count["cases"]==12 and count["split_intents"]==12 and
                count["split_returned"]==11,"exact fixed counts")
        sys.setprofile(None)
        print(json.dumps({"status":"PASS_12_NUMERIC_MIDPOINT_CASES",
                          "counts":count,"cases":results,"model":0,"actual_data":0,
                          "DP":0,"candidate":0,"source_pins":PINS},sort_keys=True),flush=True)
    except BaseException as exc:
        sys.setprofile(None)
        print(json.dumps({"status":"FAILED_RETAIN_STDOUT_NO_RETRY","counts":count,
                          "passed":results,"error_type":type(exc).__name__,
                          "error":str(exc)[:1024]},sort_keys=True),flush=True)
        raise
if __name__=="__main__":main()
