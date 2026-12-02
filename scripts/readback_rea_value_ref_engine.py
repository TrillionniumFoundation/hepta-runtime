"""Full independent five-part frame reconstruction for actual ValueRef ownership."""
from pathlib import Path
import hashlib,importlib.util,json,struct,sys,time
G=Path(sys.argv[1]).resolve();B=Path(sys.argv[2]).resolve();B.mkdir(mode=0o700)
source=Path(__file__).resolve().parent/"hia_full_frame_capture.py";raw=source.read_bytes()
assert hashlib.sha256(raw).hexdigest()=="df7690907406dd68c79416adbe4da708c9fadb968963ef1a935b1295e683040b"
spec=importlib.util.spec_from_file_location("_original_value_ref_frame_reader",source);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
U=lambda b,at:struct.unpack_from("<Q",b,at)[0]
whole=hashlib.sha256();total=0;allframes=0;rows=[];started=time.monotonic()
for name in("main","arena","handle","reference"):
 root=G if name=="main"else G/("isolated-"+name)
 terminal=json.loads((root/"terminal.json").read_bytes());assert terminal["state"]=="PASS"
 if name=="main":assert terminal["controls"]==41
 else:assert terminal["sticky_custody_preserved"]and terminal["controls"]==1
 digest=hashlib.sha256();logical=0;count=0;batch=[];typed={}
 with(root/"full-frame-preimages.bin").open("rb")as stream:
  for part in m.captured_writes(stream,terminal["lossless_frame_stream"]["max_span"]):
   batch.append(part)
   if len(batch)!=6:continue
   header,meta,wire,out,before,after=batch;row=json.loads(meta)
   assert set(row)=={"number","tag","result"}and row["number"]==count
   assert struct.unpack("<6Q",header)==(len(meta),len(wire),len(out),len(before),len(after),0)
   original=dict(row,work_before_sha256=hashlib.sha256(before).hexdigest())
   oldmeta=json.dumps(original,sort_keys=True).encode()
   for blob in(struct.pack("<5Q",len(oldmeta),len(wire),len(out),len(after),0),oldmeta,wire,out,after):
    digest.update(blob);whole.update(blob);logical+=len(blob);total+=len(blob)
   tag=row["tag"]
   if tag.startswith("value-ref:"):
    label=tag[len("value-ref:"):];typed[label]=typed.get(label,0)+1
    if label.startswith(("borrow:","reject-","state")):
     assert before==after
     if label.startswith("borrow:"):assert out==before[128:192]and row["result"]==64
     if label=="state":assert out[:8]==b"HRAVRS01"and U(out,16)==U(before,48)and U(out,24)==U(before,56)
    elif label.startswith("create:"):
     assert row["result"]==U(out,16)and before==after
     assert len(out)==4096 and out[:8]==b"HRAVRF01"and U(out,48)==1 and U(out,56)==0
     assert out[128:136]==b"HREVBR01"and U(out,144)==U(before,40)and U(out,152)==U(before,48)
    elif label.startswith("last-release:"):
     assert row["result"]==0 and after==b""and set(json.loads(out))=={"reference","handle","arena"}
     assert all(x=={"result":-1,"errno":12}for x in json.loads(out).values())
    elif label=="32-independent-OS-threads":
     calls=json.loads(wire);assert len(calls)==len({x["native_tid"]for x in calls})==32
     assert all(x["retain"]==x["inner_release"]==x["own_release"]==0 and x["borrow"]==64 and bytes.fromhex(x["view"])==out for x in calls)
     assert before==after and U(before,48)==1
    elif label.startswith("last-release-sticky-"):
     assert row["result"]==(1<<64)-1 and U(after,48)==0 and U(after,56)==2 and U(after,64)==(1<<64)-1
     if name=="reference":assert U(after,32)==0 and after[144:160]==bytes(16)
     else:assert U(after,32)==U(before,32)
   count+=1;batch=[]
 assert not batch and count==terminal["frames"]
 controls=json.loads((root/"controls.json").read_bytes());assert len(controls)==terminal["controls"]
 if name=="main":
  assert typed["32-independent-OS-threads"]==1
  assert typed["last-release:last-threaded-release"]==typed["last-release:rawvalue-last-release"]==1
  waits=json.loads((root/"isolated-processes.json").read_bytes());assert len(waits)==3 and all(x["exit_code"]==0 and not x["timed_out"]and x["deadline_seconds"]==20 for x in waits)
 else:assert typed["last-release-sticky-"+name]==1
 allframes+=count;rows.append(dict(scenario=name,frames=count,original_five_part_bytes=logical,sha256=digest.hexdigest(),typed_calls=typed))
result=dict(state="PASS",frames=allframes,original_five_part_bytes=total,original_five_part_sha256=whole.hexdigest(),scenarios=rows,seconds=time.monotonic()-started,public_qualified=False,whole_runtime_qualified=False)
(B/"terminal.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n");print(json.dumps(result),flush=True)
