"""Readonly producer text and actual rmcp success wire differential.
Every Value is decoded and finished by the existing HIA modules. Original
results are from the pinned full-graph Rust observer, including partial
error prefixes. No public admission or retained-session qualification is
claimed by this component gate.
"""
from pathlib import Path
import ast,ctypes,hashlib,json,os,struct,sys,time,traceback
HERE=Path(__file__).resolve().parent
original=HERE/"qualified-measure-order.py";frozen=original.read_bytes()
assert hashlib.sha256(frozen).hexdigest()=="17a9153aa07a0dabbdb8cdd219c93894320610fa50937af29d1eb3a8882f598b"
marker="cases=[json.loads(x)for x in(B/'cases.jsonl')"
assert frozen.count(marker.encode())==1
prefix=frozen.decode().split(marker)[0]
# Only the complete-byte capture implementation changes. All inherited
# native invocation, decoder, numeric and RecordOrder functions are exact.
prefix=prefix.replace("from hia_full_frame_capture import FrameCaptureWriter","from hia_full_frame_capture_paircache import FrameCaptureWriter")
g={"__file__":str(original),"__name__":"_frozen_actual_value_order_harness"}
exec(compile(prefix,str(original),"exec"),g)
B=g["B"];O=g["O"];SHA=g["SHA"];U=g["U"];P=g["P"];invoke=g["invoke"];need=g["need"]
writer=g["direct_image"](B/"modules/writer","d9c5a7add3f79389224e1a64c8a81287b136d6f9a4d432106901c68d7b0b30d1",
 "d42a07fb86b7a6805c367114a39e372220932188eec832166cec90a90131bc02",198394,"a4bd5bcc97a8603b46f4faec1f00c10c8be9f71aca3d77384be067977f345528")
cases_raw=(B/"cases.jsonl").read_bytes();reference_raw=(B/"reference.stdout").read_bytes()
assert SHA(cases_raw)=="81184feea01595accc5413c503c9fe55d6851ae65dbb74913da22afa4a890403"
assert SHA(reference_raw)=="18c399a2e950e766658d2662c3325efeeb4da7dd1973466cdf3b6beacb59e90f"
cases=[json.loads(x)for x in cases_raw.split(b"\n")if x]
reference=[json.loads(x)for x in reference_raw.split(b"\n")if x]
wire_rows=[json.loads(x)for x in(B/"wire-reference.stdout").read_bytes().split(b"\n")if x]
wire_requests=[json.loads(x)for x in(B/"wire-reference.stdin").read_bytes().split(b"\n")if x]
assert len(cases)==len(reference)==len(wire_rows)==len(wire_requests)==682
ACK=246784
def initial(arena,mode,meta=False,result_type=False,tiny=False):
 state=bytearray(ACK+256 if tiny else 262144)
 struct.pack_into("<8s4Q",state,0,b"HREWQ001",1,1,U(arena,336),U(arena,312))
 P(state,48,mode);P(state,56,int(meta));P(state,64,int(result_type));P(state,88,256)
 return state
def generic_reply(arena,node,pointer,want,index,seq):
 target=want["parts_order"][index]
 assert target["path"]==pointer and "keys"in target,(pointer,target)
 found={g["key"](arena,n):n for n in g["children"](arena,node)}
 names=target["keys"];assert len(names)==len(found)and set(names)==set(found)
 return struct.pack("<8s7Q",b"HREOR001",0,node,len(names),U(arena,336),U(arena,312),seq,0)+b"".join(struct.pack("<Q",found[n])for n in names)
def rendered_value(wire):
 text=wire["wire_json"];marker=',"structuredContent":'
 start=text.index(marker)+len(marker)
 unused,end=json.JSONDecoder().raw_decode(text,start)
 return text[start:end].encode()
def run_writer(arena,case,want,label,mode=1,meta=False,tiny=False,chunk=65536):
 state=initial(arena,mode,meta,mode==3,tiny)
 trace=[];parts=[];total=0;last_error=None;steps=0;grows=0;first_order=None;first_number=None
 original_state=g["order_init"](arena,tiny,label)if case["request"]["order"]=="record"and mode!=2 else None
 for unused in range(1000000):
  before=bytes(state);r,o,after=invoke(writer,arena,before,256+chunk,"writer:"+label)
  assert 256<=r<=256+chunk and o[:8]==b"HREWR001"and o[r:]==b"\xa5"*(len(o)-r),(label,r)
  state=bytearray(after);head=struct.unpack("<8s31Q",o[:256]);status,seq=head[1:3];steps+=1
  assert head[3]==r-256 and head[7]==len(arena)and head[8:10]==(U(arena,336),U(arena,312))
  assert head[18:]==(0,)*14,(label,head)
  parts.append(o[256:r]);total+=r-256;assert head[4]==total,(label,head[4])
  if status==5:
   assert head[15]>len(state)
   state=bytearray(need(bytes(state),head[15]));grows+=1
   if U(before,8)==3 and seq==U(before,16)-1:continue
   P(state,8,2);P(state,16,seq+1);P(state,72,1 if tiny else 65536);P(state,80,0);P(state,96,chunk);continue
  if status==0:
   P(state,8,2);P(state,16,seq+1);P(state,72,1 if tiny else 65536);P(state,80,0);P(state,96,chunk);continue
  if status==1:
   physical,pointer=g["path_at"](arena,state,head[13])
   if first_order is None:first_order=(arena,bytes(state),o)
   if original_state is not None:
    reply,original_state=g["order_query"](arena,original_state,head[10],physical,seq,case["request"].get("origin","native-tool"),label)
   else:reply=generic_reply(arena,head[10],pointer,want,len(trace),seq)
   diagnostic=U(reply,8)
   if diagnostic:
    last_error=g["order_error"](diagnostic,pointer);trace.append(dict(path=pointer,error=last_error))
   else:trace.append(dict(path=pointer,keys=[g["key"](arena,U(reply,64+8*j))for j in range(U(reply,24))]))
   assert len(reply)<=U(state,88)
   P(state,8,3);P(state,16,seq+1);P(state,72,0);P(state,80,len(reply));P(state,96,0);state[ACK:ACK+len(reply)]=reply;continue
  if status==2:
   at,size=head[11:13];assert at+size<=U(arena,312)and size<=32
   reply=g["js_reply"](arena[at:at+size],label+"-number")
   if first_number is None:first_number=(arena,bytes(state),o,reply)
   P(state,8,4);P(state,16,seq+1);P(state,72,0);P(state,80,128);P(state,96,0);state[ACK:ACK+128]=reply;continue
  assert status in(3,4),(label,head)
  body=b"".join(parts);error=None
  if status==4:
   assert head[14]>=257 and last_error is not None,(label,head)
   error="Object order unavailable at "+trace[-1]["path"]+": "+last_error
  if mode==1:
   expected=want["rendered"]
   if "ok"in expected:
    assert error is None and body==expected["ok"].encode(),(label,"producer text bytes",error)
   else:
    assert error==expected["error"]and body==expected["partial"].encode(),(label,"partial/error",error,expected)
   assert trace==want["parts_order"],(label,"raw traversal order",trace,want["parts_order"])
   assert head[5]==len(want["parts"]),(label,"raw part count",head[5],len(want["parts"]))
  elif mode==3:
   expected=wire_rows[case["ordinal"]];assert "isError"not in expected["wire"]
   assert error is None and body==expected["wire_json"].encode(),(label,"actual CallToolResult serialization")
   assert trace==want["parts_order"]
  else:
   assert mode==2 and not trace and error is None and body==rendered_value(wire_rows[case["ordinal"]]),(label,"actual structured Value serialization")
  (O/("payload-"+label+".bin")).write_bytes(body)
  # A completed or failed continuation cannot be replayed.
  terminal=bytearray(state);P(terminal,8,2);P(terminal,16,seq+1);P(terminal,72,65536);P(terminal,80,0);P(terminal,96,chunk)
  rr,oo,ww=invoke(writer,arena,bytes(terminal),256+chunk,"writer-after-terminal:"+label)
  assert rr==0xffffffff and oo==b"\xa5"*(256+chunk)and ww==bytes(terminal)
  return dict(label=label,case=case["ordinal"],mode=mode,tiny=tiny,output_bytes=len(body),output_sha256=SHA(body),error=error,steps=steps,grows=grows,part_count=head[5],order_queries=len(trace),actual_original_bytes_exact=True),first_order,first_number
 raise AssertionError((label,"writer progress bound"))
def private_controls(arena,order_pending,number_pending):
 controls=[]
 def rejected(label,raw,state,outcap=256,code=0xffffffff):
  r,o,w=invoke(writer,raw,state,outcap,"writer-control:"+label)
  assert r==code and o==b"\xa5"*outcap and w==state,(label,r)
  controls.append(dict(label=label,return_code=r))
 base=initial(arena,1,tiny=True)
 rejected("output-short",arena,bytes(base),255,0xfffffffe)
 rejected("workspace-short",arena,bytes(base[:ACK+127]),256,0xfffffffe)
 for label,at,val in[("magic",0,0),("unknown-op",8,0),("zero-seq",16,0),("first-seq",16,2),("root",24,0),("used",32,U(arena,312)+1),("reserved40",40,1),("mode-low",48,0),("mode-high",48,4),("text-meta",56,1),("text-result-type",64,1),("initial-budget",72,1),("initial-ack",80,1),("ackcap-short",88,127),("ackcap-align",88,129),("initial-chunk",96,1),("reserved104",104,1),("reserved112",112,1),("reserved120",120,1)]:
  state=bytearray(base);P(state,at,val);rejected(label,arena,bytes(state))
 for label,at,val in[("arena-magic",0,0),("unfinished",40,3),("raw-context",416,1)]:
  raw=bytearray(arena);P(raw,at,val);rejected(label,bytes(raw),bytes(base))
 r,o,started=invoke(writer,arena,bytes(base),256,"writer-control:init");assert r==256
 next_state=bytearray(started);P(next_state,8,2);P(next_state,16,2);P(next_state,72,65536);P(next_state,96,1)
 for label,at,val in[("replay",16,1),("skip",16,3),("late-mode",48,2),("late-meta",56,1),("late-result-type",64,1),("late-ackcap",88,128),("zero-budget",72,0),("large-budget",72,65537),("zero-chunk",96,0),("large-chunk",96,65537)]:
  state=bytearray(next_state);P(state,at,val);rejected(label,arena,bytes(state),257)
 state=bytearray(next_state);P(state,96,2);rejected("chunk-larger-than-output",arena,bytes(state),257,0xfffffffe)
 if order_pending:
  ar,state,out=order_pending;seq=U(out,16);node=U(out,80)
  nodes=g["children"](ar,node);reply=struct.pack("<8s7Q",b"HREOR001",0,node,len(nodes),U(ar,336),U(ar,312),seq,0)+b"".join(struct.pack("<Q",n)for n in nodes)
  accepted=bytearray(state);P(accepted,8,3);P(accepted,16,seq+1);P(accepted,72,0);P(accepted,80,len(reply));P(accepted,96,0);accepted[ACK:ACK+len(reply)]=reply
  for label,at,val in[("order-magic",ACK,0),("order-node",ACK+16,0),("order-root",ACK+32,0),("order-used",ACK+40,0),("order-seq",ACK+48,seq+1),("order-reserved",ACK+56,1),("order-size",80,63),("order-count",ACK+24,len(nodes)+1)]:
   bad=bytearray(accepted);P(bad,at,val);rejected(label,ar,bytes(bad))
  if len(nodes)>1:
   bad=bytearray(accepted);P(bad,ACK+72,nodes[0]);rejected("order-duplicate",ar,bytes(bad))
 if number_pending:
  ar,state,out,reply=number_pending;accepted=bytearray(state);P(accepted,8,4);P(accepted,16,U(out,16)+1);P(accepted,72,0);P(accepted,80,128);P(accepted,96,0);accepted[ACK:ACK+128]=reply
  for label,at,val in[("number-magic",ACK,0),("number-not-done",ACK+8,1),("number-seq",ACK+16,1),("number-size-zero",ACK+24,0),("number-size-high",ACK+24,33),("number-nonfinite",ACK+32,0x7ff0000000000000),("number-reserved",ACK+40,1),("number-payload-size",80,127)]:
   bad=bytearray(accepted);P(bad,at,val);rejected(label,ar,bytes(bad))
  bad=bytearray(accepted);bad[ACK+64]=ord("x");rejected("number-character",ar,bytes(bad))
  bad=bytearray(accepted);bad[ACK+127]=1;rejected("number-padding",ar,bytes(bad))
 return controls
start=time.monotonic();rows=[];failures=[];controls=[];baseline=None;order_pending=None;number_pending=None
progress=(O/"progress.jsonl").open("xb",buffering=0);outcome={}
before_fds=sorted(os.listdir("/proc/self/fd"));before_tasks=sorted(os.listdir("/proc/self/task"))
try:
 for case,want in zip(cases,reference):
  ordinal=case["ordinal"];label=str(ordinal)+"-"+case["label"]
  arena,decode_steps=g["decode_borrow"](case["value_json"].encode(),label,65536);assert arena is not None
  if baseline is None:baseline=arena
  for mode,tiny,chunk,suffix in[(1,False,65536,"text")]+([(1,True,7,"tiny")]if case.get("tiny")else[])+([(3,False,65536,"wire")]if "isError"not in wire_rows[ordinal]["wire"]else[])+([(2,True,7,"serde")]if case.get("tiny")and"isError"not in wire_rows[ordinal]["wire"]else[]):
   try:
    row,op,np=run_writer(arena,case,want,label+"-"+suffix,mode,mode==3 and wire_requests[ordinal]["operation"]!="export_evidence_bundle",tiny,chunk)
    row["decode_finish_steps"]=decode_steps;rows.append(row)
    if order_pending is None and op is not None:order_pending=op
    if number_pending is None and np is not None:number_pending=np
   except AssertionError:failures.append(dict(label=label+"-"+suffix,error=traceback.format_exc()))
  if ordinal%8==0:progress.write((json.dumps(dict(case=ordinal,observations=len(rows),failures=len(failures),calls=g["calls"],seconds=time.monotonic()-start))+"\n").encode())
 controls=private_controls(baseline,order_pending,number_pending)
 for address,raw in g["images"]:assert ctypes.string_at(address,len(raw))==raw
 assert sorted(os.listdir("/proc/self/task"))==before_tasks
 assert sorted(os.listdir("/proc/self/fd"))==before_fds
 outcome=dict(state="PASS"if not failures else"FAIL",cases=len(cases),producer_observations=sum(x["mode"]==1 for x in rows),wire_observations=sum(x["mode"]==3 for x in rows),serde_observations=sum(x["mode"]==2 for x in rows),controls=len(controls),calls=g["calls"],numeric_calls=g["numeric_calls"],failures=failures,seconds=time.monotonic()-start,all_actual_value_arenas_readonly=True,all_images_unchanged=True,public_qualified=False,whole_runtime_qualified=False)
finally:
 g["log"].close();g["rawlog"].close();progress.close()
 if not outcome:outcome=dict(state="FAIL",error=traceback.format_exc(),calls=g["calls"],seconds=time.monotonic()-start)
 outcome["lossless_frame_stream"]=g["log"].receipt()
 for name,value in[("observations.json",rows),("controls.json",controls),("terminal.json",outcome)]:
  (O/name).write_text(json.dumps(value,ensure_ascii=False,sort_keys=True,indent=2)+"\n")
 print(json.dumps({k:v for k,v in outcome.items()if k!="failures"}),flush=True)
raise SystemExit(0 if outcome["state"]=="PASS"else 1)
