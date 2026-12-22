"""Independent retained-byte audit; no compiler, native, candidate, Actor or DP call."""
from pathlib import Path
import gzip,hashlib,json,struct,sys,time
def need(x,m):
 if not x:raise ValueError(m)
def pin(x):return {"bytes":len(x),"sha256":hashlib.sha256(x).hexdigest()}
def main(root):
 t0=time.process_time();root=Path(root).resolve();pr=(root/"PROTOCOL.json").read_bytes();p=json.loads(pr);out=Path(p["output"])
 def read(x):
  b=Path(x["path"]).read_bytes();need(pin(b)=={k:x[k] for k in ("bytes","sha256")},"pinned bytes");return b
 for x in p["pins"]:read(x)
 m=json.loads((out/"MANIFEST.json").read_bytes());total=0
 for name,identity in m["files"].items():
  b=(out/name).read_bytes();need(pin(b)==identity,"saved artifact "+name);total+=len(b)
 r=json.loads((out/"RESULT.json").read_bytes());need(r["passed"] and r["protocol_sha256"]==pin(pr)["sha256"],"native passed record")
 cases=json.loads(read(p["cases"]));worlds=states=changes=0;invalid=0
 for i,c in enumerate(cases):
  call=json.loads((out/("%03d.CALL.json"%i)).read_bytes());page=gzip.decompress((out/("%03d.native.page.gz"%i)).read_bytes());wire=gzip.decompress(read(c["wire"]));expected=gzip.decompress(read(c["expected"]))
  need(pin(page)==call["output_actual_page"] and page[32:32+len(expected)]==expected,"whole saved native output")
  need(page[:32]==b"\xcc"*32 and page[32+len(expected):]==b"\xcc"*(len(page)-32-len(expected)),"all saved canaries")
  size=((len(wire)+64+4095)//4096)*4096;inputpage=b"\xcc"*32+wire+b"\xcc"*(size-32-len(wire));need(call["input_before_page"]==call["input_after_page"]==pin(inputpage),"complete input identity")
  need(call["passed"] and call["status"]==c["status"] and call["whole_fenv_preserved"] and call["fenv_before_hex"]==call["fenv_after_hex"],"returned status/environment")
  if c["status"]:
   need(expected==b"\xa5"*len(expected),"entire failure output unchanged");invalid+=1;continue
  body=page[32:32+len(expected)];header=struct.unpack_from("<8Q",body);n=c["states"];actions=bytearray();sw=0
  for j in range(n):
   w=wire[64+72*j:64+72*(j+1)];v=body[64+64*j:64+64*(j+1)];a,flag=struct.unpack_from("<2Q",v,48);parent=struct.unpack_from("<Q",w,64)[0]
   need(a<6 and flag in (0,1),"output scalar domains");need(v[:32]==w[:32],"Q0..3 byte passthrough");need(v[32:48]==(w[40:48]+w[32:40] if flag else w[32:48]),"exact Q4/Q5 word swap");need(flag==int(a!=parent) and (not flag or {a,parent}=={4,5}),"A-only action change");actions.append(a);sw+=flag
  need(header==(int.from_bytes(b"HIAASWO1","little"),1,n,64,sw,6,0,1),"full output header")
  need(bytes(actions)==read(c["expected_actions"]),"saved actual semantic A actions")
  if c["kind"]=="frozen177":worlds+=1;states+=n;changes+=sw
 need((worlds,states,changes)==(177,76984,p["counts"]["expected_swaps"]),"all actual worlds/states/swaps")
 result={"schema":"hepta.hia.semantic-A-qswap.saved-byte-audit.v1","passed":True,"protocol":pin(pr),"native_result":pin((out/"RESULT.json").read_bytes()),"verified_pins":len(p["pins"]),"verified_saved_files":len(m["files"]),"verified_saved_bytes":total,"native_calls_retained":len(cases),"real_worlds":worlds,"real_states":states,"real_Q_words":states*6,"real_actions":states,"swaps":changes,"rejected_preflight_fixtures":invalid,"new_compiler_calls":0,"new_native_calls":0,"new_candidate_calls":0,"new_Actor_calls":0,"new_DP_calls":0,"candidate_decision":p["candidate_decision"],"audit_CPU_seconds":time.process_time()-t0}
 dst=root/"INDEPENDENT_SAVED_BYTE_AUDIT.json"
 with dst.open("xb") as f:f.write((json.dumps(result,sort_keys=True,indent=2)+"\n").encode())
 print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main(sys.argv[1])
