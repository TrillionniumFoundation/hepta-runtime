"""Rebuild every original five-part frame and recompare every readonly writer payload."""
from pathlib import Path
import hashlib,importlib.util,json,struct,sys,time
G=Path(sys.argv[1]).resolve();Q=Path(sys.argv[2]).resolve();Q.mkdir(mode=0o700)
B=G.parent;source=Path(__file__).resolve().parent/"hia_full_frame_capture.py"
assert hashlib.sha256(source.read_bytes()).hexdigest()=="df7690907406dd68c79416adbe4da708c9fadb968963ef1a935b1295e683040b"
s=importlib.util.spec_from_file_location("_original_full_frame_reader",source);m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
native=json.loads((G/"terminal.json").read_bytes());assert native["state"]=="PASS"and native["cases"]==682 and native["all_actual_value_arenas_readonly"]
U=lambda raw,at:struct.unpack_from("<Q",raw,at)[0]
digest=hashlib.sha256();amount=0;frames=0;batch=[];active={};writer_calls=0;started=time.monotonic()
with(G/"full-frame-preimages.bin").open("rb")as stream:
 for part in m.captured_writes(stream,native["lossless_frame_stream"]["max_span"]):
  batch.append(part)
  if len(batch)!=6:continue
  header,meta,wire,out,before,after=batch
  row=json.loads(meta);assert set(row)=={"number","tag","result"}and row["number"]==frames
  assert struct.unpack("<6Q",header)==(len(meta),len(wire),len(out),len(before),len(after),0)
  oldmeta=dict(row);oldmeta["work_before_sha256"]=hashlib.sha256(before).hexdigest()
  oldmeta=json.dumps(oldmeta,sort_keys=True).encode()
  for block in(struct.pack("<5Q",len(oldmeta),len(wire),len(out),len(after),0),oldmeta,wire,out,after):
   digest.update(block);amount+=len(block)
  if row["tag"].startswith("writer:"):
   label=row["tag"].split(":",1)[1];r=row["result"];assert 256<=r<=len(out)
   assert wire[:8]==b"HRAVDW01"and U(wire,40)==4 and U(wire,416)==0
   assert before[:8]==b"HREWQ001"and out[:8]==b"HREWR001"and len(before)==len(after)
   assert U(out,24)==r-256 and out[r:]==b"\xa5"*(len(out)-r)
   assert U(out,56)==len(wire)and U(out,64)==U(before,24)==U(wire,336)and U(out,72)==U(before,32)==U(wire,312)
   assert U(out,16)==U(after,136)
   if label not in active:assert U(before,8)==1;active[label]=wire
   else:assert active[label]==wire
   if U(out,8)in(3,4):del active[label]
   writer_calls+=1
  frames+=1;batch=[]
assert not batch and not active and frames==native["calls"]
cases=[json.loads(x)for x in(B/"cases.jsonl").read_bytes().split(b"\n")if x]
reference=[json.loads(x)for x in(B/"reference.stdout").read_bytes().split(b"\n")if x]
wire=[json.loads(x)for x in(B/"wire-reference.stdout").read_bytes().split(b"\n")if x]
rows=json.loads((G/"observations.json").read_bytes());counts={1:0,2:0,3:0}
for row in rows:
 actual=(G/("payload-"+row["label"]+".bin")).read_bytes();i=row["case"];mode=row["mode"]
 assert len(actual)==row["output_bytes"]and hashlib.sha256(actual).hexdigest()==row["output_sha256"]
 if mode==1:
  expected=reference[i]["rendered"];assert actual==expected.get("ok",expected.get("partial")).encode()
  assert row["error"]==expected.get("error")
 elif mode==3:
  assert"isError"not in wire[i]["wire"]and actual==wire[i]["wire_json"].encode()and row["error"]is None
 else:
  assert mode==2;text=wire[i]["wire_json"];marker=',"structuredContent":';a=text.index(marker)+len(marker)
  unused,b=json.JSONDecoder().raw_decode(text,a);assert actual==text[a:b].encode()and row["error"]is None
 counts[mode]+=1
assert counts[1]==682+sum(bool(x.get("tiny"))for x in cases)==native["producer_observations"]
assert counts[3]==sum("isError"not in x["wire"]for x in wire)==native["wire_observations"]
assert counts[2]==sum(bool(case.get("tiny"))and"isError"not in result["wire"]for case,result in zip(cases,wire))==native["serde_observations"]
controls=json.loads((G/"controls.json").read_bytes());assert len(controls)==native["controls"]
assert{"number-padding","order-duplicate","workspace-short","large-chunk"}<={x["label"]for x in controls}
result=dict(state="PASS",frames=frames,writer_calls=writer_calls,original_five_part_bytes=amount,original_five_part_sha256=digest.hexdigest(),complete_payloads_recompared=len(rows),mode_counts=counts,all_arena_bytes_immutable=True,controls=len(controls),seconds=time.monotonic()-started,public_qualified=False,whole_runtime_qualified=False)
(Q/"terminal.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n");print(json.dumps(result),flush=True)
