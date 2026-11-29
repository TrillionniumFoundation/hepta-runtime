"""Fixed closed REA capabilities emitted by HIA; assembler is QA-only."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,stat,sys
sys.dont_write_bytecode=True
SHA=lambda b:hashlib.sha256(b).hexdigest()
SPECS={
 "flow":{"source_sha256":"5ce52ece4fb1e4217f325c6bc2a9c8a828d67d0e9fae460dca8d601559f1095c","source_bytes":17434,"prefix":"rea_evidence_verify_flow_","roles":["create","step","state","result","read_text","take_value","destroy"],"request":"HRGVPQ01","response":"HRGVPK01","label":"rea_evidence_verify_flow_engine_packer"}
}
def main():
 p=argparse.ArgumentParser();p.add_argument("--runtime",type=Path,required=True);p.add_argument("--hepta",type=Path,required=True);p.add_argument("--reference",type=Path,required=True);p.add_argument("--kind",choices=sorted(SPECS),required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
 root=a.runtime.resolve(strict=True);ref=a.reference.resolve(strict=True);spec=SPECS[a.kind];source=ref/(a.kind+".S");binary=ref/(a.kind+".bin");binding=ref/(a.kind+".json")
 def read(path):
  st=path.lstat();assert stat.S_ISREG(st.st_mode)and st.st_nlink==1 and path.resolve()==path
  return path.read_bytes()
 paths=[Path(__file__).resolve(),source,binary,binding,root/"authoring/public_publication_v1/source_support.py",root/"native/binary_codec.hepta",root/"native/binary_codec_composition.json"]
 before={str(q):read(q)for q in paths}
 assert len(before[str(source)])==spec["source_bytes"]and SHA(before[str(source)])==spec["source_sha256"]
 raw=before[str(binary)];bound=json.loads(before[str(binding)])
 assert bound["source_sha256"]==spec["source_sha256"]and bound["flat_bytes"]==len(raw)and bound["flat_sha256"]==SHA(raw)
 assert bound["reference_executed"]is False and bound["elf_relocation_sections"]==[]
 assert set(bound["exports"])=={spec["prefix"]+x for x in spec["roles"]+(["end"]if a.kind=="spawn"else[])}
 entries=[bound["exports"][spec["prefix"]+x]for x in spec["roles"]]
 assert entries==sorted(set(entries))and entries[0]==0 and all(0<=x<len(raw)for x in entries)
 if a.kind=="spawn":assert bound["exports"][spec["prefix"]+"end"]==len(raw)
 header=(5+len(entries))*8;total=header+len(raw)
 lines=["def entry(s:readbuf, o:mutbuf, w:mutbuf) -> u32:","    if length(s) != 24:","        return INVALID","    if load(s, 0) != REQUEST or load(s, 8) != 1 or load(s, 16) != 0:","        return INVALID","    if length(o) < TOTAL:","        return CAPACITY","    put(o, 0, RESPONSE)","    put(o, 8, 1)","    put(o, 16, HEADER)","    put(o, 24, FLAT)"]
 for j,x in enumerate(entries):lines.append("    put(o, "+str(32+j*8)+", "+str(x)+")")
 lines.append("    put(o, "+str(header-8)+", 0)")
 cells=[(j,int.from_bytes(raw[j:j+8],"little"),min(8,len(raw)-j))for j in range(0,len(raw),8)]
 chunks=[cells[j:j+48]for j in range(0,len(cells),48)]
 for j in range(len(chunks)):lines.append("    emit_"+str(j)+"(o)")
 lines.append("    return TOTAL")
 for j,chunk in enumerate(chunks):
  lines+=["","def emit_"+str(j)+"(o:mutbuf) -> u64:"]
  for off,value,n in chunk:
   if n==8:lines.append("    put(o, "+str(header+off)+", "+str(value)+")")
   else:
    for k in range(n):lines.append("    store(o, "+str(header+off+k)+", "+str((value>>(k*8))&255)+")")
  lines.append("    return 0")
 pseudo=("\n".join(lines)+"\n").encode()
 module_spec=importlib.util.spec_from_file_location("_rea_evidence_flow_author_support",paths[4]);support=importlib.util.module_from_spec(module_spec);module_spec.loader.exec_module(support)
 api=support.tools(a.hepta.resolve(strict=True));codec=json.loads(before[str(paths[6])]);assert SHA(before[str(paths[5])])==codec["composed_source_sha256"]
 constants=dict(REQUEST=int.from_bytes(spec["request"].encode(),"little"),RESPONSE=int.from_bytes(spec["response"].encode(),"little"),HEADER=header,FLAT=len(raw),TOTAL=total,INVALID=0xffffffff,CAPACITY=0xfffffffe)
 hia,aliases,proof=support.compile_new(api,before[str(paths[5])],{"load":"f13","put":"f22"},pseudo.decode(),constants,spec["label"])
 proof.update(schema="hepta.runtime.closed-rea-capability-emitter.v1",kind=a.kind,mechanical=bound,constants=constants,aliases=aliases,source_before={str(q):dict(bytes=len(v),sha256=SHA(v))for q,v in before.items()},reference_executed=False,native_executed=False,public_qualified=False)
 for q,v in before.items():assert read(Path(q))==v,q
 out=a.output;out.mkdir(mode=0o700);(out/"policy.pseudo").write_bytes(pseudo);(out/(spec["label"]+".hepta")).write_bytes(hia);(out/"composition.json").write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n")
 for q,v in before.items():assert read(Path(q))==v,q
 print(json.dumps({"kind":a.kind,"bytes":len(hia),"sha256":SHA(hia),"roles":spec["roles"],"entries":entries,**{k:proof[k]for k in ["functions","blocks","operations"]}}),flush=True)
if __name__=="__main__":main()
