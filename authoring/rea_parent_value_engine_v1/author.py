"""Author the fixed private REA descriptor/thread capability as a HIA emitter.
GNU tools are an independent development reference only, never an install step.
"""
from pathlib import Path
import argparse,hashlib,importlib.util,json,stat,sys
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[2]
SHA=lambda b:hashlib.sha256(b).hexdigest()
def main():
 p=argparse.ArgumentParser();p.add_argument("--hepta",type=Path,required=True);a=p.parse_args()
 names=["authoring/rea_parent_value_engine_v1/author.py","authoring/rea_parent_value_engine_v1/policy.pseudo","authoring/rea_parent_value_engine_v1/engine.bin","authoring/rea_parent_value_engine_v1/binding.json","scripts/rea_parent_value_engine.S","authoring/public_publication_v1/source_support.py","native/binary_codec.hepta","native/binary_codec_composition.json"]
 def read(n):
  path=ROOT/n;s=path.lstat();assert stat.S_ISREG(s.st_mode)and s.st_nlink==1 and path.resolve(strict=True)==path
  return path.read_bytes()
 captured={n:read(n)for n in names}
 binding=json.loads(captured[names[3]])
 assert SHA(captured[names[4]])=="f2b747c40ad66734065a8b77bbfbcd911f9a54df20ecf7bf306d94d99326f4e3"
 raw=captured[names[2]];assert SHA(raw)==binding["flat_sha256"]and len(raw)==binding["flat_bytes"]
 expected=["def entry(s:readbuf, o:mutbuf, w:mutbuf) -> u32:",
 "    if length(s) != 24:","        return INVALID",
 "    if load(s, 0) != REQUEST or load(s, 8) != 2 or load(s, 16) != 0:","        return INVALID",
 "    if length(o) < TOTAL:","        return CAPACITY",
 "    put(o, 0, RESPONSE)","    put(o, 8, 2)","    put(o, 16, 104)","    put(o, 24, FLAT)"]
 roles=["create","start","cancel","poll","release","destroy","take_value","value_step","value_destroy"]
 for i,n in enumerate(roles):expected.append("    put(o, "+str(32+i*8)+", "+str(binding["entries"][n])+")")
 cells=[(i,int.from_bytes(raw[i:i+8],"little"),min(8,len(raw)-i))for i in range(0,len(raw),8)]
 chunks=[cells[i:i+48]for i in range(0,len(cells),48)]
 for i in range(len(chunks)):expected.append("    emit_"+str(i)+"(o)")
 expected.append("    return TOTAL")
 for i,chunk in enumerate(chunks):
  expected.extend(["","def emit_"+str(i)+"(o:mutbuf) -> u64:"])
  for off,value,size in chunk:
   if size==8:expected.append("    put(o, "+str(104+off)+", "+str(value)+")")
   else:
    for j in range(size):expected.append("    store(o, "+str(104+off+j)+", "+str((value>>(8*j))&255)+")")
  expected.append("    return 0")
 assert captured[names[1]]==("\n".join(expected)+"\n").encode()
 spec=importlib.util.spec_from_file_location("_rea_parent_engine_support",ROOT/names[5])
 support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support);api=support.tools(a.hepta)
 codec=json.loads(captured[names[7]]);assert SHA(captured[names[6]])==codec["composed_source_sha256"]
 constants=dict(REQUEST=int.from_bytes(b"HRPEPQ02","little"),RESPONSE=int.from_bytes(b"HRPEPK02","little"),INVALID=0xffffffff,CAPACITY=0xfffffffe,FLAT=len(raw),TOTAL=104+len(raw))
 source,aliases,proof=support.compile_new(api,captured[names[6]],{"load":"f13","put":"f22"},captured[names[1]].decode(),constants,"runtime_rea_parent_value_engine_packer")
 proof.update(schema="hepta.runtime.rea-parent-value-engine-emitter.v2",constants=constants,aliases=aliases,mechanical=binding,input_files={n:dict(bytes=len(b),sha256=SHA(b))for n,b in captured.items()},native_executed=False,public_qualified=False,syscalls_only=True,policy_entries="private verified HIA supervision/numeric Value/decoder/finalizer; finish image retained by each owned Value")
 for n,b in captured.items():assert read(n)==b,n
 out=ROOT/"native/rea_parent_value_engine_packer.hepta";meta=ROOT/"native/rea_parent_value_engine_packer_composition.json"
 assert not out.exists()and not meta.exists()
 out.write_bytes(source);meta.write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n")
 for n,b in captured.items():assert read(n)==b,n
 print(json.dumps(dict(bytes=len(source),sha256=SHA(source),**{k:proof[k]for k in ["functions","blocks","operations"]})),flush=True)
if __name__=="__main__":main()
