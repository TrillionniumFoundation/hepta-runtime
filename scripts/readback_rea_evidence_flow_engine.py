"""Read every complete mechanical owner preimage and reconstruct original frames."""
from pathlib import Path
import hashlib,importlib.util,json,struct,sys,time
G=Path(sys.argv[1]).resolve();Q=Path(sys.argv[2]).resolve();Q.mkdir(mode=0o700,exist_ok=False)
helper=Path(__file__).resolve().parent/"hia_full_frame_readback_identity.py"
assert hashlib.sha256(helper.read_bytes()).hexdigest()=='095210ce505e83b4171797e079483a672ba07368cb722f5079a3a851f95329df'
spec=importlib.util.spec_from_file_location("_complete_original_frame_reader",helper)
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
immutable_hashes=module.ImmutableDigestCache()
native=json.loads((G/"terminal.json").read_bytes())
assert native["state"]=="PASS"and native["original_observations"]==200 and native["exact_original_success_records"]==165
assert native["actual_hia_emitted_mechanical_owner"]and native["tasks_equal"]and native["fds_equal"]
CTX=303104;TABLE=256;BORROW=512;REQUEST=20480;ACTION=90112;INPUT=159744;OUTPUT=229376
u64=lambda raw,at:struct.unpack_from("<Q",raw,at)[0]
start=time.monotonic();number=0;amount=0;digest=hashlib.sha256();batch=[]
ready={};commits={};taken={};destroyed={};pending_arena=None;reserves=[];calls_by_callee={};step_counts={}
with(G/"full-frame-preimages.bin").open("rb")as stream:
 for span in module.captured_writes(stream,native["lossless_frame_stream"]["max_span"]):
  batch.append(span)
  if len(batch)!=6:continue
  header,meta,wire,out,before,after=batch
  record=json.loads(meta);tag=record["tag"];ret=record["result"]
  assert struct.unpack("<6Q",header)==(len(meta),len(wire),len(out),len(before),len(after),0)
  assert record["number"]==number and set(record)=={"number","tag","result"}
  original_meta=dict(record);original_meta["work_before_sha256"]=immutable_hashes.hexdigest(before)
  encoded_meta=json.dumps(original_meta,sort_keys=True).encode()
  for value in(struct.pack("<5Q",len(encoded_meta),len(wire),len(out),len(after),0),encoded_meta,wire,out,after):
   digest.update(value);amount+=len(value)
  if tag.startswith("owner-step:"):
   assert pending_arena is None and len(before)==len(after)==CTX and len(wire)==len(out)==128
   label=tag.split(":",1)[1];hb=struct.unpack("<16Q",wire);ha=struct.unpack("<16Q",out)
   assert before[:8]==after[:8]==b"HREFEC01"and before[TABLE:TABLE+112]==after[TABLE:TABLE+112]
   assert u64(before,32)==u64(after,32)==hb[2]==ha[2]
   assert u64(after,112)==u64(before,112)+1 and u64(after,40)==ret
   assert ret in(0,1,2,3,4)
   step_counts[label]=step_counts.get(label,0)+1
   is_reserve=False
   if ret==0:
    action=struct.unpack("<8s15Q",after[ACTION:ACTION+128]);callee=action[4]
    assert action[:3]==(b"HREFLR01",1,1)and 1<=callee<=10 and action[15]==0
    actual_return=u64(after,120);payload=u64(after,128);cap=u64(after,96)
    assert payload==(actual_return if actual_return<=cap else 0)
    ack=struct.pack("<8s7Q",b"HREFLQ01",1,2,action[3]+1,callee,actual_return,payload,0)+after[OUTPUT:OUTPUT+payload]
    assert after[REQUEST:REQUEST+u64(after,64)]==ack
    assert u64(after,72)==callee
    calls_by_callee[callee]=calls_by_callee.get(callee,0)+1
    if callee>3:assert hb==ha
    if callee==10 and actual_return==64:
     finish=after[OUTPUT:OUTPUT+64];fh=struct.unpack("<8s7Q",finish)
     if fh[1]==2:
      assert fh[0]==b"HRAVFR01"and fh[2]==fh[4]==0
      ready[label]=finish
    if callee==3 and actual_return==0:
     assert u64(after,104)==1 and after[INPUT:INPUT+64]==ready[label]
     fh=struct.unpack("<8s7Q",ready[label])
     assert hb[9]==3 and ha[9]==1 and ha[8]==ha[12]==0
     assert ha[10:12]==fh[5:7]and ha[7]==fh[3]
     assert label not in commits;commits[label]=ready[label]
    if callee==2 and actual_return==64:
     borrow=struct.unpack("<8s7Q",after[BORROW:BORROW+64])
     assert borrow==(b"HREVBR01",1,ha[5],ha[6],ha[10],ha[11],ha[7],ha[4])
     assert ha[6]>hb[6]and hb[9]==ha[9]==3
     reserves.append(dict(label=label,old_address=hb[5],new_address=ha[5],old_capacity=hb[6],new_capacity=ha[6],moved=hb[5]!=ha[5]))
     is_reserve=True
   pending_arena=(label,ret,hb,ha,is_reserve)
  elif tag.startswith("owner-arena:"):
   assert pending_arena is not None
   label,previous,hb,ha,is_reserve=pending_arena
   assert tag=="owner-arena:"+label and ret==previous and out==b""
   assert wire==struct.pack("<4Q",hb[5],hb[6],ha[5],ha[6])
   assert len(before)==hb[6]and len(after)==ha[6]
   if is_reserve:assert after[:len(before)]==before
   pending_arena=None
  elif tag.startswith("owner-take:"):
   label=tag.split(":",1)[1]
   assert len(before)==len(after)==CTX and len(out)==128 and wire==b""
   hh=struct.unpack("<16Q",out)
   assert ret==u64(before,32)==hh[2]and u64(before,40)==u64(before,104)==1
   assert hh[9]==1 and hh[8]==hh[12]==0 and label in commits
   expected=bytearray(before)
   for at in(32,BORROW+16,BORROW+24):struct.pack_into("<Q",expected,at,0)
   assert after==expected and label not in taken
   taken[label]=ret
  elif tag.startswith("owner-destroy:"):
   label=tag.split(":",1)[1]
   assert ret==0 and len(before)==CTX and after==b""and len(out)==8
   transferred=u64(out,0);assert transferred in(0,1)
   if transferred:
    assert wire==b""and u64(before,32)==0 and label in taken
   else:
    assert len(wire)==128 and u64(before,32)==u64(wire,16)
   assert label not in destroyed;destroyed[label]=bool(transferred)
  number+=1;batch=[]
assert not batch and pending_arena is None and number==native["frames"]
assert {int(k):v for k,v in native["callee_counts"].items()}==calls_by_callee
reference=(G/"original-report-reference.stdout").read_bytes().splitlines()
capacity=(G/"original-capacity-reference.stdout").read_bytes().splitlines()
observations=json.loads((G/"observations.json").read_bytes())
records=0;main=0;main_success=0;capacity_moved=False
for row in observations:
 label=row["label"]
 line=reference[int(label.split("-")[0])]if row["main"]else capacity[int(label.split("-")[1])]
 want=json.loads(line);main+=int(row["main"])
 assert label in destroyed and row["calls"]==step_counts[label]
 if row["status"]=="success":
  raw=(G/("record-"+label+".json")).read_bytes()
  assert line.startswith(b'{"ok":')and line.endswith(b"}")
  assert raw==line[6:-1]and hashlib.sha256(raw).hexdigest()==row["sha256"]
  assert label in commits and label in taken and destroyed[label]is True
  records+=1;main_success+=int(row["main"])
 else:
  assert row["reason"]==want["error"]["details"]["reason"]
  assert label not in taken and destroyed[label]is False
 if not row["main"]:
  actual=[x for x in reserves if x["label"]==label]
  assert row["reserve_calls"]==len(actual)
  capacity_moved|=any(x["moved"]for x in actual)
assert main==200 and main_success==165 and len(observations)==200+native["capacity_observations"]
assert capacity_moved and records==165+sum(x["status"]=="success"for x in observations if not x["main"])
assert reserves==json.loads((G/"moves.json").read_bytes())
controls=json.loads((G/"controls.json").read_bytes());assert len(controls)==native["controls"]
required={"create-actual-mmap-ENOMEM","create-actual-existing-edit","copied-caller-table-remains-independent","actual-flow-invalid-frame","result-before-terminal","take-before-commit"}
assert required<={x["label"]for x in controls}
assert all("abandon-"+str(k)in destroyed for k in(0,1,4,5,6,7,8,9,10,3))
outcome=dict(state="PASS",scope="actual_hia_emitted_fresh_evidence_mechanical_owner",frames=number,original_five_segment_bytes=amount,original_five_segment_sha256=digest.hexdigest(),main_observations_recompared=main,main_success_records_recompared=main_success,complete_success_records_recompared=records,actual_original_finish_commits=len(commits),actual_one_time_transfers=len(taken),actual_mremap_moves=reserves,mechanical_controls=len(controls),elapsed=time.monotonic()-start,public_qualified=False,whole_runtime_qualified=False)
(Q/"terminal.json").write_text(json.dumps(outcome,sort_keys=True,indent=2)+"\n")
print(json.dumps(outcome),flush=True)
