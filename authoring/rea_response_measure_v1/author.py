"""Author the immutable REA response measurement continuation; development only."""
from pathlib import Path
import argparse,ast,hashlib,importlib.util,json,stat,sys
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[2]
sha=lambda b:hashlib.sha256(b).hexdigest()
def main():
 p=argparse.ArgumentParser();p.add_argument("--hepta",type=Path,required=True);a=p.parse_args()
 names=["authoring/rea_response_measure_v1/author.py","authoring/rea_response_measure_v1/measure.pseudo","authoring/rea_response_measure_v1/original.rs","authoring/public_publication_v1/source_support.py","native/binary_codec.hepta","native/binary_codec_composition.json"]
 def read(n):
  p=ROOT/n;st=p.lstat();assert stat.S_ISREG(st.st_mode)and st.st_nlink==1 and p.resolve(strict=True)==p
  return p.read_bytes()
 captured={n:read(n)for n in names}
 assert sha(captured[names[2]])=="b3761fc1e6ba87ced2e49fc7a077e8437d3b97b0f66f0bdf6260f351557a5531"
 assert sha(captured[names[3]])=="2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8"
 spec=importlib.util.spec_from_file_location("_rea_response_measure_support",ROOT/names[3]);support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
 api=support.tools(a.hepta);codec=json.loads(captured[names[5]]);assert sha(captured[names[4]])==codec["composed_source_sha256"]
 constants={k:int.from_bytes(v.encode(),"little")for k,v in dict(REQUEST="HREMQ001",RESPONSE="HREMR001",STATE="HREMW001",ARENA_STATE="HRAVDW01",ORDER_REPLY="HREOR001",NUMBER_REPLY="HRJSCR01").items()}
 success=b'{"content":[{"type":"text","text":""}],"structuredContent":null}'
 error=b'{"content":[{"type":"text","text":""}],"isError":true}'
 meta=b',"_meta":{"provenance":{"untrusted_content":true,"source":"analysis_target"}}'
 constants.update(ARENA=77824,INVALID=0xffffffff,CAPACITY=0xfffffffe,STRING_LIMIT=536870888-1024,SUCCESS_ENVELOPE=len(success)-4,ERROR_ENVELOPE=len(error),META_SIZE=len(meta))
 raw,aliases,proof=support.compile_new(api,captured[names[4]],{"load":"f13","put":"f22"},captured[names[1]].decode(),constants,"runtime_rea_response_measure")
 proof.update(schema="hepta.runtime.rea-response-measure.v1",constants=constants,aliases=aliases,inputs={n:dict(bytes=len(v),sha256=sha(v))for n,v in captured.items()},policy_domain="immutable owned serde Value; original complete UTF-16 part boundaries",arena_is_read_only=True,order_requires_actual_immutable_context_callee=True,numeric_requires_original_js_child=True,native_executed=False,public_qualified=False,whole_runtime_qualified=False)
 for n,v in captured.items():assert read(n)==v,n
 out=ROOT/"native/rea_response_measure.hepta";composition=out.with_suffix(".composition.json");assert not out.exists()and not composition.exists()
 out.write_bytes(raw);composition.write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n")
 for n,v in captured.items():assert read(n)==v,n
 print(json.dumps(dict(bytes=len(raw),sha256=sha(raw),functions=proof["functions"],blocks=proof["blocks"],operations=proof["operations"])),flush=True)
if __name__=="__main__":main()
