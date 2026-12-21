"""Freeze native A-qswap inputs from retained wires and actual semantic A."""
from pathlib import Path
import ast,collections,gzip,hashlib,json,math,os,platform,shutil,struct,sys,time,zipfile
import generate as g
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT.parent
OLD=BASE/"compiler_archive/Hepta_NewLP_HIA_F64_Native_Qualification_20261221.private.zip"
SEM=BASE/"semantic_archive/Hepta_Semantic_Endpoint_Rewire_Fixed177_20261221_0b80.private.zip"
def need(x,m):
 if not x:raise ValueError(m)
def pin(x):return {"bytes":len(x),"sha256":hashlib.sha256(x).hexdigest()}
def jb(x):return (json.dumps(x,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def checked(x,p):need(pin(x)=={k:p[k] for k in ("bytes","sha256")},"retained byte identity");return x
def save(name,raw):
 p=ROOT/name;p.parent.mkdir(parents=True,exist_ok=True)
 with p.open("xb") as f:f.write(raw)
 return {"path":str(p),**pin(raw)}
def wire(rows):return struct.pack("<8Q",g.MAGIC,1,len(rows),72,64,6,0,0)+b"".join(rows)
def argmax(q,mask):
 ids=[i for i in range(6) if mask>>i&1];need(ids,"legal mask");a=ids[0]
 for i in ids[1:]:
  if q[i]>q[a]:a=i
 return a
def row(q,p,mask=63,parent=None):return struct.pack("<7d2Q",*q,p,mask,argmax(q,mask) if parent is None else parent)
def expected(rows,acts):
 out=[];swaps=0
 for r,a in zip(rows,acts):
  parent=struct.unpack_from("<Q",r,64)[0];swap=parent!=a
  need(not swap or {parent,a}=={4,5},"A terminal-only swap")
  q=r[:48] if not swap else r[:32]+r[40:48]+r[32:40]
  out.append(q+struct.pack("<2Q",a,int(swap)));swaps+=swap
 return struct.pack("<8Q",g.OUT_MAGIC,1,len(rows),64,swaps,6,0,1)+b"".join(out)
def main():
 t0=time.process_time();need(not (ROOT/"PROTOCOL.json").exists(),"new freeze only")
 checked(OLD.read_bytes(),{"bytes":79999210,"sha256":"366d8b657021059e7665458247d3d463bd26dd5718b010e789bb8ed6f81ea0e7"})
 checked(SEM.read_bytes(),{"bytes":4458477,"sha256":"ef25ab18eb10c1551889dae2d9e8597b98f210532a23a5147326a8cc13572930"})
 cases=[];pins=[];provenance=[];reconstructed=0;swaps=0
 def add(name,kind,rows,acts,status=0,wire_override=None,ambient=0):
  w=wire(rows) if wire_override is None else wire_override;e=expected(rows,acts) if status==0 else b"\xa5"*(64+64*len(rows))
  wp=save("inputs/"+name+".wire.gz",gzip.compress(w,mtime=0));ep=save("inputs/"+name+".expected.gz",gzip.compress(e,mtime=0));ap=save("inputs/"+name+".actions.u8",bytes(acts));pins.extend((wp,ep,ap))
  c={"name":name,"kind":kind,"states":len(rows),"status":status,"wire":wp,"wire_logical":pin(w),"expected":ep,"expected_logical":pin(e),"expected_actions":ap,"output_bytes":len(e),"ambient_round_mode":ambient};cases.append(c);return c
 with zipfile.ZipFile(OLD) as old,zipfile.ZipFile(SEM) as sem:
  oldp=json.loads(old.read("v2_preparation/PROTOCOL.json"));cpins={p["path"].split("/compiler/",1)[1]:p for p in oldp["pins"] if "/compiler/" in p["path"]};need(len(cpins)==52,"same52-file compiler")
  for rel,p in cpins.items():checked((ROOT/"compiler"/rel).read_bytes(),p)
  oldcases=json.loads(checked(old.read("v2_preparation/CASES.json"),oldp["cases"]))
  indexraw=old.read("v2_preparation/binding/INPUT_INDEX.json");checked(indexraw,{"bytes":433462,"sha256":"02d2274631b4430857d068bda0bb626809cf54b3fd580a6a15551943ee28a935"});index=json.loads(indexraw)["cases"]
  spr=sem.read("PROTOCOL.json");checked(spr,{"bytes":75948,"sha256":"49d0b2e009d142420d3d3b22d4ddf5cd05945fd566c813a16bfdfbe9fdf74737"})
  sm={v["name"]:v for v in json.loads(sem.read("actual/OUTPUT_MANIFEST.json"))};sem_result=sem.read("actual/RESULT.json");quality=json.loads(sem_result);need(quality["completed"],"actual semantic completed")
  def sr(name):return checked(sem.read("actual/"+name),sm[name])
  for name,data in (("INPUT_INDEX.json",indexraw),("SEMANTIC_PROTOCOL.json",spr),("SEMANTIC_RESULT.json",sem_result),("SEMANTIC_OUTPUT_MANIFEST.json",sem.read("actual/OUTPUT_MANIFEST.json")),("PRIOR_NATIVE_PROTOCOL.json",old.read("v2_preparation/PROTOCOL.json"))):pins.append(save("binding/"+name,data))
  groups=collections.defaultdict(list)
  for c in oldcases:
   if c["kind"]=="frozen177":groups[c["group"]].append(c)
  need(len(groups)==len(index)==177,"all177 groups")
  for meta in index:
   name="%03d_%s"%(meta["ordinal"],meta["case_id"]);parts=groups[name];need([x["group_part"] for x in parts]==list(range(len(parts))),"original order")
   rows=[];pa=bytearray();bank=bytearray();x85=bytearray()
   for part in parts:
    rel="v2_preparation/inputs/"+Path(part["wire"]["path"]).name;packed=checked(old.read(rel),part["wire"]);raw=checked(gzip.decompress(packed),part["wire_logical"]);need(len(raw)==760+736*part["states"],"old wire extent")
    for i in range(part["states"]):
     r=raw[760+736*i:760+736*(i+1)];qraw=r[680:728];q=struct.unpack("<6d",qraw);praw=r[664:672];mask=struct.unpack_from("<Q",r,728)[0];need(all(math.isfinite(v) for v in q),"finite parent Q")
     p=struct.unpack("<d",praw)[0];need(math.isfinite(p) and 0<=p<=1,"unchanged p domain");need(mask<=63 and mask&49==49 and q[0]==0 and q[4]==-q[5],"qswap preconditions")
     parent=argmax(q,mask);pa.append(parent);bank.extend(praw);x85.extend(r[:680]);rows.append(qraw+praw+struct.pack("<2Q",mask,parent));reconstructed+=1
    provenance.append({"archive_member":rel,"stored":pin(packed),"logical":pin(raw),"group":name,"part":part["group_part"]})
   need(len(rows)==meta["states"]<=g.MAX_N,"whole world");need(pin(bytes(pa))==meta["e6_actions_pin"],"parent action original hash");checked(bytes(x85),parts[0]["original_frozen_case"]["original_inputs"]["X85_logical"]);need(bytes(bank)==sr(name+"/BANK7.f64le"),"actual semantic bank7 bytes")
   aa=sr(name+"/A_submit_label_ACTIONS.u8");need(len(aa)==len(rows),"actual A actions");c=add(name,"frozen177",rows,aa);c["original_parent_actions"]=meta["e6_actions_pin"];c["actual_A_actions"]=pin(aa);c["bank7"]=pin(bytes(bank));changed=sum(a!=b for a,b in zip(pa,aa));c["expected_swaps"]=changed;swaps+=changed
  need(reconstructed==76984 and swaps==quality["aggregate"]["A_submit_label"]["changed_actions"],"complete actual A coverage")
  q=[0.,-.2,-.3,-.4,.6,-.6]
  good=[("swap_4_to_5",[row(q,.75)],[5],0x400),("swap_5_to_4_tie",[row([0.,-.2,-.3,-.4,-.6,.6],.5)],[4],0x800),("terminal_correct",[row(q,.25)],[4],0),("keep_continuation",[row([0.,.9,-.3,-.4,.6,-.6],.75)],[1],0),("continuation_tie",[row([0.,.6,-.3,-.4,.6,-.6],.75)],[1],0),("negative_zero_p",[row([0.,-.2,-.3,-.4,-.6,.6],-0.)],[4],0),("signed_zeros",[row([-0.,-0.,0.,-0.,0.,-0.],1.)],[0],0),("masked_high_Q",[row([0.,10.,20.,30.,.6,-.6],.75,49)],[5],0),("two_rows",[row(q,.75),row([0.,1.,-.3,-.4,-.6,.6],.1)],[5,1],0)]
  for name,rs,acts,ambient in good:add(name,"synthetic",rs,acts,ambient=ambient)
  def bad(name,rs,status):add(name,"synthetic",rs,[0]*len(rs),status=status)
  for name,p in (("reject_nan_p",float("nan")),("reject_infinite_p",float("inf")),("reject_negative_p",-.01),("reject_above_one_p",1.01)):bad(name,[row(q,p)],5)
  bad("reject_nan_Q_late",[row(q,.75),row([0.,-.2,float("nan"),-.4,.6,-.6],.75,parent=4)],4);bad("reject_infinite_Q",[row([0.,float("inf"),-.3,-.4,.6,-.6],.75,parent=1)],4)
  bad("reject_Q0_nonzero",[row([.1,-.2,-.3,-.4,.6,-.6],.75)],7);bad("reject_missing_stop",[row(q,.75,62)],6);bad("reject_missing_submit",[row(q,.75,31)],6);bad("reject_extra_mask",[row(q,.75,127)],6)
  bad("reject_noncomplement",[row([0.,-.2,-.3,-.4,.6,-.7],.75)],8);bad("reject_same_sign",[row([0.,-.2,-.3,-.4,.6,.6],.75)],8);bad("reject_parent_action",[row(q,.75,parent=5)],9)
  bw=wire([row(q,.75)]);add("reject_short_wire","synthetic",[row(q,.75)],[0],status=1,wire_override=bw[:-1]);h=bytearray(bw);struct.pack_into("<Q",h,0,0);add("reject_header","synthetic",[row(q,.75)],[0],status=2,wire_override=bytes(h))
  for name,count in (("reject_zero_count",0),("reject_large_count",g.MAX_N+1)):
   h=bytearray(bw);struct.pack_into("<Q",h,16,count);add(name,"synthetic",[row(q,.75)],[0],status=3,wire_override=bytes(h))
 cases=sorted(cases,key=lambda c:c["kind"]!="synthetic")
 pins.append(save("SOURCE_ARCHIVE_RECONSTRUCTION.json",jb({"source_archives":[{"library_file_id":"libfile_fde3_f-8616180e5cd88191a18702d91ace581e_8da960a3c0b48191a74898256d846263",**pin(OLD.read_bytes())},{"library_file_id":"libfile_fde3_f-0697a299c43c81919238cbf36f2f7f9d_8da960a3c0b48191a74898256d846263",**pin(SEM.read_bytes())}],"prior_wire_members":provenance,"reconstructed_parent_argmax_rows":reconstructed,"all_parent_action_hashes_equal":True,"all_bank7_bytes_equal_actual_semantic":True,"new_parent_Actor":0,"new_DP":0})))
 pins.append(save("cases.json",jb(cases)));casepin=pins[-1];pins.append(save("endpoint_swap.hepta",g.source_text().encode()));hiapin=pins[-1]
 for pth in sorted((ROOT/"source").glob("*.py")):ast.parse(pth.read_text());pins.append({"path":str(pth),**pin(pth.read_bytes())})
 for pth in sorted((ROOT/"compiler").rglob("*")):
  if pth.is_file():pins.append({"path":str(pth),**pin(pth.read_bytes())})
 pins.append({"path":str(ROOT/"MATHEMATICS.zh.md"),**pin((ROOT/"MATHEMATICS.zh.md").read_bytes())})
 python=Path(sys.executable).resolve();linker=Path(shutil.which("ld")).resolve();host={"python":{"path":str(python),**pin(python.read_bytes())},"linker":{"path":str(linker),**pin(linker.read_bytes())},"python_version":sys.version,"platform":platform.platform(),"machine":platform.machine()};pins.extend([host["python"],host["linker"]])
 p={"schema":"hepta.hia.semantic-A-qswap.qualification.v1","key":"wsp0b80-native-semantic-A-qswap-fixed177-20261221-v2","target":g.TARGET,"host":host,"cpu":min(os.sched_getaffinity(0)),"output":str(ROOT/"actual"),"pins":pins,"cases":casepin,"generated_hia":hiapin,"counts":{"real_worlds":177,"real_states":76984,"expected_swaps":swaps,"synthetic_cases":sum(c["kind"]=="synthetic" for c in cases),"total_native_calls":len(cases)},"status_contract":{"1":"exact buffer extents","2":"header","3":"row count","4":"finite Q6","5":"finite p in [0,1], signed zero allowed","6":"six-bit mask with STOP and both submits legal","7":"Q0 signed zero","8":"complementary terminal pair; any signed-zero pair allowed","9":"original first-legal parent action"},"arithmetic":"No floating arithmetic; finite IEEE unsigned monotone keys; signed zeros normalized only for comparison; raw output words copied.","ABI":"Unchanged original compiler 1MiB borrowed-buffer limit; live nonoverlapping mappings; readonly input; all rows preflight before writes; <=2048 states/call.","candidate_semantics":"A semantic program patch: conditionally exchange original Q4/Q5. No original4324-static-parameter edit claim.","candidate_decision":"NO_UNIVERSAL_TWO_LAW_ADMISSION: semantic177 A has independent-law regressions; native equivalence is not quality adoption.","semantic_result":pin(sem_result),"compiler_source_files":52,"preparation_cpu_seconds":time.process_time()-t0,"execution_budget":{"assemble":1,"verify":3,"emit":2,"compile":1,"native":len(cases),"automatic_retry":False},"no_parent_Actor_or_DP":True}
 pp=save("PROTOCOL.json",jb(p));save("FREEZE_RECEIPT.json",jb({"protocol":pp,"counts":p["counts"],"generated_hia":hiapin,"native_calls_so_far":0,"compiler_calls_so_far":0}));print(json.dumps({"frozen":True,"protocol":pp,"counts":p["counts"],"native_calls_so_far":0},sort_keys=True))
if __name__=="__main__":main()
