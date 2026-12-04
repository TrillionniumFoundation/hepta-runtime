#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise HIA typed projection against the whole original Rust provider."""
import argparse,copy,hashlib,json,pathlib,struct,subprocess,sys,time
sys.dont_write_bytecode=True
SEMANTICS="binary64_rne_gradual_separate_products_sum49_v1"
OUTER=("semantics","checkpoint_json","expected_checkpoint_sha256","expected_witness_sha256","source","rows")
SOURCE=("fit_id","protocol_sha256","feature_source_sha256","teacher_source_sha256","original_witness_record_sha256")
ROW=("source_row","state_sha256","teacher_table_sha256","hidden_f64_le_hex","hidden_sha256","multiplier_f64_le_hex","teacher_q_f64_le_hex","legal","target_action","competitor_action")
def compact(value):return json.dumps(value,ensure_ascii=False,separators=(",",":"),allow_nan=False)
def encoded(values):return b"".join(struct.pack("<d",x) for x in values).hex()
def bind(p):
 p["expected_checkpoint_sha256"]=hashlib.sha256(p["checkpoint_json"].encode()).hexdigest()
 h=hashlib.sha256(b"hepta.weight.continuation-witness.v1\0"+struct.pack("<Q",len(p["rows"])))
 for r in p["rows"]:
  h.update(struct.pack("<I",r["source_row"]))
  for key in ("state_sha256","teacher_table_sha256"):h.update(bytes.fromhex(r[key]))
  h.update(bytes(r["legal"]));h.update(bytes((r["target_action"],r["competitor_action"])))
  for key in ("multiplier_f64_le_hex","hidden_f64_le_hex","teacher_q_f64_le_hex"):h.update(bytes.fromhex(r[key]))
 p["expected_witness_sha256"]=h.hexdigest();return p
def fixture():
 cp={"schema":"joint-policy-v1","family":"renewal","fit":7,"head_dimensions":[85,48,4],
     "network":{"w2":[[0.0]*48 for _ in range(4)],"b2":[-1.0,1.0,0.0,0.0]}}
 hidden=encoded([0.0]*48+[1.0])
 return bind({"semantics":SEMANTICS,"checkpoint_json":compact(cp),"expected_checkpoint_sha256":"","expected_witness_sha256":"",
 "source":dict(zip(SOURCE,(7,"01"*32,"02"*32,"03"*32,"04"*32))),
 "rows":[dict(zip(ROW,(0,"05"*32,"06"*32,hidden,hashlib.sha256(bytes.fromhex(hidden)).hexdigest(),encoded([1.0]),encoded([0.,1.,0.,0.,0.,0.]),[False,True,True,False,False,False],1,2)))]})
def cases():
 base=fixture();cases=[]
 def add(name,p):cases.append((name,compact(p) if not isinstance(p,str) else p))
 def cp(name,raw):
  p=copy.deepcopy(base);p["checkpoint_json"]=raw;bind(p);add(name,p)
 add("base",base)
 add("arbitrary-field-order",{k:base[k] for k in reversed(OUTER)})
 add("escaped-key",compact(base).replace('"semantics"',r'"\u0073emantics"',1))
 p=copy.deepcopy(base);p["source"]=[p["source"][k] for k in SOURCE];p["rows"]=[[p["rows"][0][k] for k in ROW]];add("nested-struct-sequences",[p[k] for k in OUTER])
 p=copy.deepcopy(base);p["source"]["fit_id"]=4294967295;add("u32-maximum-metadata-mismatch",p)
 for name,mutate in [
  ("wrong-semantics",lambda p:p.update(semantics="wrong")),
  ("empty-checkpoint",lambda p:p.update(checkpoint_json="")),
  ("empty-rows",lambda p:p.update(rows=[])),
  ("uppercase-digest",lambda p:p.update(expected_checkpoint_sha256="AB"*32)),
  ("unknown-outer",lambda p:p.update(extra=True)),
  ("wrong-string-type",lambda p:p["rows"][0].update(hidden_f64_le_hex=True)),
  ("unknown-source",lambda p:p["source"].update(extra=0)),
  ("negative-fit",lambda p:p["source"].update(fit_id=-1)),
  ("float-fit",lambda p:p["source"].update(fit_id=7.0)),
  ("large-fit",lambda p:p["source"].update(fit_id=4294967296)),
  ("missing-row-field",lambda p:p["rows"][0].pop("legal")),
  ("legal-not-bool",lambda p:p["rows"][0].update(legal=[0,1,1,0,0,0])),
  ("legal-short",lambda p:p["rows"][0].update(legal=[False]*5)),
  ("legal-long",lambda p:p["rows"][0].update(legal=[False]*7)),
  ("action-over-u8",lambda p:p["rows"][0].update(target_action=256)),
 ]:
  p=copy.deepcopy(base);mutate(p);add(name,p)
 add("duplicate-known",compact(base).replace('"semantics":','"semantics":"x","semantics":',1))
 add("trailing-content",compact(base)+" false")
 add("short-outer-sequence",[])
 original_cp=base["checkpoint_json"]
 for literal in ("0.1","1.2345678901234567","1.00000000000000011102230246251565404236316680908203125","1.00000000000000011102230246251565404236316680908203126","2.2250738585072014e-308","4.9406564584124654e-324","-0.0","1.7976931348623157e308","0","-1","18446744073709551615","-9223372036854775808","1e-999"):
  cp("checkpoint-number-"+literal,original_cp.replace('"b2":[-1.0,1.0,0.0,0.0]','"b2":['+literal+',1.0,0.0,0.0]'))
 for name,suffix in (
  ("unknown-object",',"ignored":{"a":[true,null,1,"x"]}'),
  ("unknown-surrogate",r',"ignored":"\ud800"'),
  ("unknown-overflow-number",',"ignored":1e999'),
  ("unknown-negative-overflow-number",',"ignored":-1e999'),
  ("unknown-duplicate",',"ignored":0,"ignored":1'),
  ("unknown-invalid-escape",r',"ignored":"\q"'),
  ("unknown-invalid-number",',"ignored":1e'),
  ("unknown-depth-130",',"ignored":'+'['*130+'0'+']'*130),
  ("unknown-depth-1024",',"ignored":'+'['*1024+'0'+']'*1024),
  ("unicode-unknown",',"字😀":"值😀"'),
 ):
  cp(name,original_cp[:-1]+suffix+"}")
 c=json.loads(original_cp)
 cp("checkpoint-struct-sequence",[c[k] for k in ("schema","family","fit","head_dimensions","network")] and compact([c[k] for k in ("schema","family","fit","head_dimensions","network")]))
 c=json.loads(original_cp);c["network"]=[c["network"]["w2"],c["network"]["b2"]];cp("network-struct-sequence",compact(c))
 cp("checkpoint-duplicate-known",original_cp.replace('"fit":7','"fit":7,"fit":7'))
 cp("checkpoint-float-fit",original_cp.replace('"fit":7','"fit":7.0'))
 cp("checkpoint-overflow-head",original_cp.replace('"b2":[-1.0,1.0,0.0,0.0]','"b2":[1e999,1.0,0.0,0.0]'))
 cp("checkpoint-wrong-schema",original_cp.replace("joint-policy-v1","joint-policy-v2"))
 cp("checkpoint-wrong-hidden-dimension",original_cp.replace("[85,48,4]","[85,47,4]"))
 cp("checkpoint-invalid-json","{")
 cp("checkpoint-empty-object","{}")
 return cases
def frame(op,data,fit=0):return struct.pack("<8Q",int.from_bytes(b"HWCPRQ01","little"),op,len(data),fit,0,0,0,0)+data
def response(session,data):
 raw=session(data);assert len(raw)>=128 and raw[:8]==b"HWCPRS01"
 h=struct.unpack("<16Q",raw[:128]);assert h[1]==1 and h[6]==len(raw) and h[12:]==(0,0,0,0)
 return h,raw
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","manifest","oracle","output"):p.add_argument("--"+n,type=pathlib.Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True);sys.path.insert(0,str(a.runtime/"scripts"))
 from hia_native_loader import NativeModule,NativeCapacityError,NativeRejected
 rows=cases();inputs="".join(compact({"mode":"parse","text":raw})+"\n" for _,raw in rows).encode()
 oracle=subprocess.run([str(a.oracle)],input=inputs,capture_output=True,timeout=120,check=True)
 assert not oracle.stderr;expected=[json.loads(line) for line in oracle.stdout.splitlines()];assert len(expected)==len(rows)
 (a.output/"original-inputs.jsonl").write_bytes(inputs);(a.output/"original-results.jsonl").write_bytes(oracle.stdout)
 seen=[];mismatches=[];start=time.monotonic()
 errors={11:"certificate requires the fixed binary64 arithmetic declaration",12:"certificate checkpoint must contain 1..1048576 UTF-8 bytes",13:"certificate requires 1..8192 supplied witness rows",14:"certificate hex must be lowercase and have exactly 32 bytes"}
 with NativeModule(a.manifest,manifest_sha256=hashlib.sha256(a.manifest.read_bytes()).hexdigest()) as module:
  with module.session(output_capacity=67108864,workspace_capacity=268435456) as session:
   for (name,raw),want in zip(rows,expected,strict=True):
    try:
     h,got=response(session,frame(1,raw.encode()));code=h[2]
     if "typed_error" in want:assert code in (100,101),("typed-error",code,want)
     elif code:assert errors.get(code)==want["admitted"].get("error"),("early-error",code,want)
     else:
      canonical=got[h[4]:h[4]+h[5]].decode();assert canonical==want["canonical"],("canonical",canonical,want["canonical"])
      params=want["parameters"];assert h[3]==len(params["rows"]) and h[7]==params["source"]["fit_id"]
      vals=[params[k] for k in OUTER[:4]]+[params["source"][k] for k in SOURCE[1:]]
      for i,v in enumerate(vals):
       at,n=struct.unpack_from("<QQ",got,128+i*16);assert got[at:at+n].decode()==v,(i,v)
      for i,row in enumerate(params["rows"]):
       record=256+i*128
       assert struct.unpack_from("<4Q",got,record)==(row["source_row"],row["target_action"],row["competitor_action"],sum(int(v)<<j for j,v in enumerate(row["legal"])))
       for j,key in enumerate(ROW[1:7]):
        at,n=struct.unpack_from("<QQ",got,record+32+j*16);assert got[at:at+n].decode()==row[key],(i,key)
      cp=params["checkpoint_json"].encode();head,answer=response(session,frame(2,cp,params["source"]["fit_id"]))
      if "center" in want["admitted"]:
       assert head[2]==0,("checkpoint-rejected",head,want["admitted"])
       assert list(struct.unpack("<147Q",answer[128:]))==want["admitted"]["center"]
      elif want["admitted"]["error"] in ("certificate checkpoint parsing failed","certificate requires matching renewal 85/48/4 metadata and a finite output head"):
       assert head[2]!=0,("checkpoint-accepted",want)
     seen.append({"name":name,"status":"PASS","code":code});print(name,"PASS",code,flush=True)
    except Exception as e:
     issue={"name":name,"status":"FAIL","exception":repr(e),"original":want};mismatches.append(issue);seen.append({"name":name,"status":"FAIL"});print(name,"FAIL",repr(e)[:240],flush=True)
 report={"schema":"hepta.runtime.continuation-certificate-params.native.v1","status":"FAIL" if mismatches else "PASS","cases":seen,"mismatches":mismatches,"seconds":time.monotonic()-start,"manifest_sha256":hashlib.sha256(a.manifest.read_bytes()).hexdigest(),"public_handler_qualified":False}
 (a.output/"report.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n")
 print(json.dumps({"status":report["status"],"cases":len(rows),"failures":len(mismatches),"seconds":report["seconds"]}),flush=True)
 assert not mismatches,[x["name"] for x in mismatches]
if __name__=="__main__":main()
