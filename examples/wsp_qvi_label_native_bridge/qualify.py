"""One bounded synthetic qualification; no model or candidate."""
import argparse,datetime,hashlib,json,platform,sys,time
from fractions import Fraction as F
from pathlib import Path
from bridge import AffineMargin as M, normalize, verify

PINNED={
 "api.py":"0f8221b3694aacc82d47f5bed9d1a1e14ce44c822d7bd91301f91a781a33bb52",
 "contract.py":"d554f917573b7d0ba80493150387ec0e26cc790829139651de73eab085d580d5",
 "reference.py":"a8e996cdf2469decf2640c9fed13353c7f8cdf685b424c6aec096ff8ff9d0cb6"}
IMAGE="dbc512b30fcf613f40ee332bb1f45503f3ed3ffef5c9342ecf3c86aab98649a2"
BUILD="0a1e074d4093fa82977e0c353933e8b51e6f05203a439a3561afbd4816379252"
def sha(raw):return hashlib.sha256(raw).hexdigest()
def serial(x):
 if isinstance(x,F):return {"numerator":str(x.numerator),"denominator":str(x.denominator)}
 raise TypeError(type(x).__name__)
def main():
 p=argparse.ArgumentParser()
 for flag in ["api-dir","target","output"]:p.add_argument("--"+flag,required=True,type=Path)
 a=p.parse_args()
 if a.output.exists():raise ValueError("exclusive output required")
 started=time.monotonic();bindings=[]
 for root,pins in [(a.api_dir,PINNED),(a.target,{"affine_margin.so":IMAGE,"build.json":BUILD})]:
  for name,expected in pins.items():
   path=root/name;raw=path.read_bytes()
   if sha(raw)!=expected:raise ValueError("dependency differs: "+name)
   bindings.append({"path":str(path),"bytes":len(raw),"sha256":expected})
 if any(n in sys.modules for n in ["api","contract","reference"]):raise ValueError("module collision")
 sys.path.insert(0,str(a.api_dir.resolve()))
 import api,reference
 native=api.NativeAffineMargin(a.target)
 signs=tuple(F(1 if i%2 else -1) for i in range(90))
 cases=[
  ("positive_constant",M(F(1),(F(0),),(F(0),)),True),
  ("orientation_positive",M(F(-1),(F(2),),(F(1),)),True),
  ("orientation_negative",M(F(1),(F(2),),(F(-1),)),False),
  ("weak_exact_tie",M(F(-1),(F(1),),(F(1),)),True),
  ("strict_exact_tie",M(F(-1),(F(1),),(F(1),),strict=True),False),
  ("strict_grid",M(F(1,1<<54),(F(0),),(F(0),),strict=True),True),
  ("strict_subgrid",M(F(1,1<<55),(F(0),),(F(0),),strict=True),False),
  ("ninety_terms",M(F(-89),signs,signs),True),
  ("rhs_boundary",M(F(4096),(F(0),),(F(0),)),True),
  ("large_exact_cancellation",M(-F(1<<1000),(F(1<<1000),),(F(1),)),True),
  ("large_coefficient_tiny_delta",M(F(0),(F(1<<1000),),(F(1,1<<1000),),strict=True),False)]
 rows=[]
 for name,row,expected in cases:
  normalized,scale,exact=normalize(row,api)
  oracle=reference.bounds(api.decode_valid_packet(api.encode_row(normalized)))
  result=verify(row,api,native)
  if ((result["certificate"]=="CERTIFIED")!=expected
      or result["original_slack_lower"]!=oracle["lower"]*16*scale
      or result["original_slack_upper"]!=oracle["upper"]*16*scale):
   raise AssertionError("qualification mismatch: "+name)
  rows.append({"case":name,"expected_certified":expected,**result})
 invalid=[
  ("empty",M(F(0),(),())),
  ("ninety_one",M(F(0),(F(0),)*91,(F(0),)*91)),
  ("mismatched",M(F(0),(F(0),),(F(0),F(0)))),
  ("radius_overflow",M(F(0),(F(0),),(F(1)+F(1,1<<52),))),
  ("implicit_float",M(F(0),(1.0,),(F(0),))),
  ("nonboolean_strict",M(F(0),(F(0),),(F(0),),strict=1)),
  ("fraction_bit_bound",M(F(1<<4096),(F(0),),(F(0),)))]
 refusals=[]
 for name,row in invalid:
  try:normalize(row,api)
  except (ValueError,TypeError) as e:refusals.append({"case":name,"exception":type(e).__name__})
  else:raise AssertionError("invalid admitted: "+name)
 elapsed=time.monotonic()-started
 result={"schema":"wsp-qvi-label-native-bridge-qualification-v1",
  "observed_utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),
  "python":platform.python_version(),"machine":platform.machine(),
  "bindings":bindings,"cases":rows,"host_refusals":refusals,
  "native_calls":len(rows),"new_model_calls":0,"optimizer_calls":0,
  "private_arrays_read":0,"native_rebuilds":0,"parameter_edits":0,
  "scope":"synthetic qualification only; no QVI candidate evaluated",
  "all_checks_passed":True,"elapsed_seconds":elapsed,
  "source_identities":[{"path":x.name,"sha256":sha(x.read_bytes()),"bytes":x.stat().st_size}
    for x in [Path(__file__),Path(__file__).with_name("bridge.py")]]}
 with a.output.open("x") as f:f.write(json.dumps(result,default=serial,indent=2,sort_keys=True)+"\n")
 print(json.dumps({"all_checks_passed":True,"native_calls":len(rows),
  "host_refusals":len(refusals),"elapsed_seconds":elapsed,
  "output_sha256":sha(a.output.read_bytes())},sort_keys=True))
if __name__=="__main__":main()
