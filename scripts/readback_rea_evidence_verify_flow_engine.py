"""Independently reconstruct every complete general-owner boundary and binding."""
from pathlib import Path
import hashlib,importlib.util,json,struct,sys,time,traceback
G=Path(sys.argv[1]).resolve();Q=Path(sys.argv[2]).resolve();Q.mkdir(mode=0o700,exist_ok=False)
helper=Path(__file__).resolve().parent/"hia_full_frame_readback_identity.py"
assert hashlib.sha256(helper.read_bytes()).hexdigest()=="095210ce505e83b4171797e079483a672ba07368cb722f5079a3a851f95329df"
spec=importlib.util.spec_from_file_location("_complete_original_general_owner_reader",helper)
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);cache=module.ImmutableDigestCache()
native=json.loads((G/"terminal.json").read_bytes())
assert native["state"]=="PASS"and native["primary_cases"]==1583 and native["primary_success"]==591 and native["primary_errors"]==992 and native["observations"]==1587
assert native["actual_hia_emitted_mechanical_owner"]and native["tasks_equal"]and native["fds_equal"]
cases_raw=(G/"original-general-cases.jsonl").read_bytes()
assert len(cases_raw)==6195616 and hashlib.sha256(cases_raw).hexdigest()=="85890a7cec16871f0da1a37bb93b2b03f94686ee22363e0adcc47860983139a2"
cases=[json.loads(x)for x in cases_raw.splitlines()]
observations=json.loads((G/"observations.json").read_bytes());observers={r["label"]:r for r in observations}
assert len(observers)==len(observations)==1587
CTX=303104;TABLE=256;BORROW=512;REQUEST=20480;ACTION=90112;INPUT=159744;OUTPUT=229376
u64=lambda raw,at:struct.unpack_from("<Q",raw,at)[0]
sha=lambda raw:hashlib.sha256(raw).hexdigest()
start=time.monotonic();number=amount=0;digest=hashlib.sha256();batch=[];outcome={"state":"FAIL"}
ready={};commits={};taken={};destroyed={};pending=None;counts={};steps={};initial={};text_store={};text_reads={};terminal={};verify_terminal={}
can={};hash_state={};last_numeric={};last_js={};digests={};numeric_acks=digest_acks=js_acks=0;canonical_complete=0;value_preserved=0
try:
 with(G/"full-frame-preimages.bin").open("rb")as stream:
  for span in module.captured_writes(stream,native["lossless_frame_stream"]["max_span"]):
   batch.append(span)
   if len(batch)!=6:continue
   header,meta,wire,out,before,after=batch;record=json.loads(meta);tag=record["tag"];ret=record["result"]
   assert struct.unpack("<6Q",header)==(len(meta),len(wire),len(out),len(before),len(after),0)
   assert record["number"]==number and set(record)=={"number","tag","result"}
   original=dict(record);original["work_before_sha256"]=cache.hexdigest(before);encoded=json.dumps(original,sort_keys=True).encode()
   for value in(struct.pack("<5Q",len(encoded),len(wire),len(out),len(after),0),encoded,wire,out,after):digest.update(value);amount+=len(value)
   if tag.startswith("owner-create:"):
    label=tag.split(":",1)[1];assert before==after and len(out)==128 and len(wire)==96 and wire[:8]==b"HRGVET01"and u64(wire,8)==1 and u64(wire,88)==0
    assert 0<ret<(1<<63)
    initial[label]=(sha(before[:1024]),sha(before[2048:]),u64(out,80),u64(out,88))
   elif tag.startswith("owner-step:"):
    assert pending is None and len(before)==len(after)==CTX and len(wire)==len(out)==128
    label=tag.split(":",1)[1];hb=struct.unpack("<16Q",wire);ha=struct.unpack("<16Q",out)
    assert before[:8]==after[:8]==b"HRGVEC01"and before[TABLE:TABLE+96]==after[TABLE:TABLE+96]
    assert u64(before,32)==u64(after,32)==hb[2]==ha[2]and u64(after,112)==u64(before,112)+1 and u64(after,40)==ret
    assert ret in(0,1,2,3,4);steps[label]=steps.get(label,0)+1;action=None
    if ret==0:
     action=struct.unpack("<8s15Q",after[ACTION:ACTION+128]);callee=action[4];actual=u64(after,120);payload=u64(after,128);cap=u64(after,96)
     assert action[:3]==(b"HRGVFR01",1,1)and 1<=callee<=10 and action[15]==0 and u64(after,72)==callee
     assert payload==(actual if actual<=cap else 0)
     reply=after[OUTPUT:OUTPUT+payload]
     ack=struct.pack("<8s7Q",b"HRGVFQ01",1,2,action[3]+1,callee,actual,payload,0)+reply
     assert after[REQUEST:REQUEST+u64(after,64)]==ack
     incoming=after[INPUT:INPUT+u64(after,80)]
     counts[callee]=counts.get(callee,0)+1
     if callee not in(1,2):assert hb==ha
     if callee==1 and actual==64:
      assert hb[9]==1 and ha[9]==3 and ha[12]==int.from_bytes(b"HREVLS01","little")
      assert struct.unpack("<8s7Q",after[BORROW:BORROW+64])==(b"HREVBR01",1,ha[5],ha[6],ha[10],ha[11],ha[7],ha[4])
     if callee==8 and actual==64:
      fh=struct.unpack("<8s7Q",reply)
      assert fh[0]==b"HRAVFR01"and fh[2]==fh[4]==0 and fh[7]==1
      if fh[1]==2:ready[label]=reply
     if callee==2 and actual==0:
      assert u64(after,104)==1 and incoming==ready[label]
      fh=struct.unpack("<8s7Q",ready[label])
      assert hb[9]==3 and ha[9]==1 and ha[8]==ha[12]==0 and ha[10:12]==fh[5:7]and ha[7]==fh[3]
      assert label not in commits;commits[label]=reply
     if label in observers:
      if callee==7:assert actual in range(1,33);last_numeric[label]=reply
      if callee==6:
       assert incoming[:8]==b"HRJSCQ01"and actual==128 and reply[:8]==b"HRJSCR01"
       if u64(incoming,8)in(2,3):
        assert incoming[32:]==last_numeric[label];js_acks+=1
       if u64(reply,8)==0:last_js[label]=reply
      if callee==4:
       assert incoming[:8]==b"HRCAVQ01"and reply[:8]==b"HRCAVR01"
       op=u64(incoming,8);phase=u64(reply,8);chunk=reply[64:]
       assert actual==64+len(chunk)and u64(reply,16)==len(chunk)
       if op==1:
        mode=u64(incoming,32);node=u64(incoming,40)if mode==2 else initial[label][2]
        can[label]={"mode":mode,"node":node,"parts":[],"phase":phase}
       if op==4:assert incoming[40:]==last_js[label]
       current=can[label];current["parts"].append(chunk);current["phase"]=phase;current["last"]=chunk
       if phase in(3,6):
        complete=b"".join(current["parts"]);current["complete"]=complete
        expected=cases[observers[label]["ordinal"]]["profile_reference"if current["mode"]==2 else"semantic_reference"]
        if phase==3:assert complete==expected["ok"].encode()
        else:assert expected["error"]=="REA subset canonicalization depth exceeded"
        canonical_complete+=1
      if callee==5:
       assert incoming[:8]==b"HRSHAQ01";op=u64(incoming,8)
       if op in(2,3):assert incoming[24:152]==hash_state[label]
       if op==2:assert incoming[152:]==can[label]["last"]
       if op==3:
        assert actual==32 and can[label]["phase"]==3
        current=can[label];expected=cases[observers[label]["ordinal"]]["profile_reference"if current["mode"]==2 else"semantic_reference"]
        assert reply.hex()==expected["digest"]==sha(current["complete"])
        digests[label]=reply
       else:
        assert actual==128 and reply[:8]==b"HSHA2561";hash_state[label]=reply
      if callee==3:
       assert incoming[:8]==b"HREVRQ01"and after[18432:18432+len(incoming)]==incoming
       assert actual>=128 and reply[:8]==b"HREVRR01"and u64(reply,8)==1
       assert u64(reply,24)==u64(incoming,24)and(u64(reply,32),u64(reply,40))==initial[label][2:4]
       op=u64(incoming,16);status=u64(reply,16)
       if op==2:assert incoming[80:208]==last_js[label];numeric_acks+=1
       if op==3:
        dr=struct.unpack("<8s5Q",incoming[80:128]);current=can[label]
        assert dr[:2]==(b"HREGDR01",1)and dr[3:]==(current["mode"],current["node"],initial[label][3])
        if dr[2]==0:assert incoming[128:160]==digests[label]and current["phase"]==3
        else:assert dr[2]==1 and incoming[128:160]==bytes(32)and current["phase"]==6
        digest_acks+=1
       if status in(0,4):
        assert label not in verify_terminal;verify_terminal[label]=status
       if status in(5,6):
        assert op==4 and u64(reply,96)==actual-128 and u64(reply,112)==verify_terminal[label]
    else:assert hb==ha
    pending=(label,ret,hb,ha,action,after)
   elif tag.startswith("owner-arena:"):
    assert pending is not None
    label,previous,hb,ha,action,owner=pending
    assert tag=="owner-arena:"+label and ret==previous and out==b""and wire==struct.pack("<4Q",hb[5],hb[6],ha[5],ha[6])
    assert len(before)==hb[6]and len(after)==ha[6]
    if action is not None:
     count=action[5];offset=action[6];length=action[7]
     assert offset<=len(before)and length<=len(before)-offset
     assert owner[INPUT:INPUT+u64(owner,80)]==owner[ACTION+128:ACTION+128+count]+before[offset:offset+length]
     callee=action[4]
     if callee in(3,10):assert before==after
     if callee==2 and u64(owner,120)==0:
      assert (sha(after[:1024]),sha(after[2048:]))==initial[label][:2]
      value_preserved+=1
    pending=None
   elif tag.startswith("owner-text-store:"):
    label=tag.split(":",1)[1];total,offset,last,used=struct.unpack("<4Q",out)
    if ret<(1<<63):
     assert ret==len(wire)>0 and len(after)==total and offset+ret==used<=total and last==int(used==total)
     assert before[:offset]==after[:offset]and after[offset:used]==wire
     assert after[used:]==(before[used:]if before else bytes(total-used))
     text_store[label]=after
    else:assert ret>=((1<<64)-4095)and before==after
   elif tag.startswith("owner-read-text:"):
    label=tag.split(":",1)[1];offset,capacity=struct.unpack("<2Q",wire)
    assert before==after and len(before)==CTX and ret==min(capacity,len(text_store[label])-offset)
    assert len(out)==capacity and out[:ret]==text_store[label][offset:offset+ret]and out[ret:]==b"\xa5"*(capacity-ret)
    text_reads.setdefault(label,[]).append((offset,out[:ret]))
   elif tag.startswith("owner-result:"):
    label=tag.split(":",1)[1];assert before==after and len(before)==CTX and ret==128 and wire==b""
    assert out[:128]==before[ACTION:ACTION+128]and out[128:]==b"\xa5"*(len(out)-128)
    terminal[label]=struct.unpack("<8s15Q",out[:128])
   elif tag.startswith("owner-take:"):
    label=tag.split(":",1)[1];assert len(before)==len(after)==CTX and len(out)==128 and wire==b""
    hh=struct.unpack("<16Q",out);assert ret==u64(before,32)==hh[2]and u64(before,40)==u64(before,104)==1
    assert hh[9]==1 and hh[8]==hh[12]==0 and label in commits
    expected=bytearray(before)
    for at in(32,BORROW+16,BORROW+24):struct.pack_into("<Q",expected,at,0)
    assert after==expected and label not in taken;taken[label]=ret
   elif tag.startswith("owner-text-before-destroy:"):
    label=tag.split(":",1)[1];assert after==b""and before==text_store[label]
   elif tag.startswith("owner-destroy:"):
    label=tag.split(":",1)[1];assert ret==0 and len(before)==CTX and after==b""and len(out)==8
    transferred=u64(out,0);assert transferred in(0,1)
    if transferred:assert wire==b""and u64(before,32)==0 and label in taken
    else:assert len(wire)==128 and u64(before,32)==u64(wire,16)
    assert label not in destroyed;destroyed[label]=bool(transferred)
   number+=1;batch=[]
 assert not batch and pending is None and number==native["frames"]
 assert {int(k):v for k,v in native["callee_counts"].items()}==counts
 assert all("abandon-"+str(k)in destroyed for k in range(11))
 for row in observations:
  label=row["label"];case=cases[row["ordinal"]];reference=case["reference"]
  want=bytes.fromhex(case["original_line_hex"])[6:-1]if"ok"in reference else reference["error"].encode()
  assert label in destroyed and row["steps"]==steps[label]
  assert verify_terminal[label]==row["status"]==(0 if"ok"in reference else 4)
  actual=b"";position=0
  for offset,part in text_reads[label]:assert offset==position;actual+=part;position+=len(part)
  assert actual==want==text_store[label]==(G/"results"/(label+".bin")).read_bytes()
  assert len(actual)==row["bytes"]and sha(actual)==row["sha256"]and len(text_reads[label])==row["text_reads"]
  frame=terminal[label];assert frame[:2]==(b"HRGVFR01",1)and frame[12:14]==initial[label][2:4]and frame[14]==len(want)
  if row["status"]==0:
   assert frame[2]==0 and label in commits and label in taken and destroyed[label]is True
   assert (G/("record-"+label+".json")).is_file()
  else:assert frame[2]==2 and label not in taken and destroyed[label]is False
 assert sum(r["status"]==0 for r in observations[:1583])==591 and sum(r["status"]==4 for r in observations[:1583])==992
 controls=json.loads((G/"controls.json").read_bytes());assert len(controls)==native["controls"]
 required={"create-actual-mmap-ENOMEM","create-existing-edit","copied-caller-table-remains-independent","invalid-flow-no-synthetic-terminal","actual-text-mmap-ENOMEM","result-and-text-before-terminal","take-before-commit","read-text-self-alias"}
 assert required<={x["label"]for x in controls}
 assert destroyed["actual-text-ENOMEM"]is False and destroyed["invalid-flow-frame"]is False
 outcome=dict(state="PASS",scope="actual HIA general verification owner and full native result/continuation bindings",frames=number,original_five_segment_bytes=amount,original_five_segment_sha256=digest.hexdigest(),primary_cases=1583,primary_success=591,primary_errors=992,observations=1587,controls=len(controls),complete_native_texts=len(observations),actual_numeric_ack_bindings=numeric_acks,actual_numeric_to_js_bindings=js_acks,actual_digest_ack_bindings=digest_acks,original_canonical_streams=canonical_complete,actual_finish_commits=len(commits),actual_one_time_transfers=len(taken),complete_value_preservations=value_preserved,elapsed=time.monotonic()-start,public_qualified=False,whole_runtime_qualified=False)
except BaseException:outcome.update(error=traceback.format_exc(),frames=number,elapsed=time.monotonic()-start);raise
finally:
 (Q/"terminal.json").write_text(json.dumps(outcome,sort_keys=True,indent=2)+"\n");print(json.dumps(outcome),flush=True)
