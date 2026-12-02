import ctypes,hashlib,json,os,pathlib,resource,signal,subprocess,sys,time,traceback
os.umask(0o022);resource.setrlimit(resource.RLIMIT_CORE,(0,0));assert ctypes.CDLL(None,use_errno=True).prctl(36,1,0,0,0)==0
B=pathlib.Path("/home/qian-qi/hia-runtime-rea-public-envelope-reference-v1-20261128-2ac5")
P=pathlib.Path("/home/qian-qi/hia-runtime-rea-value-reader-v2-20261128-2ac5")
E=pathlib.Path("/home/qian-qi/hia-runtime-rea-private-capabilities-v1-20261128-2ac5/edit-actual")
Q=B/"evidence-flow-qualification-v1";Q.mkdir(mode=0o700,exist_ok=False);(Q/"driver.py").write_text(sys.argv[1])
sha=lambda b:hashlib.sha256(b).hexdigest();rows=[];result={};adopted=[];t0=time.monotonic();captured={};original={}
binary=B/"full-original-target/release/hia-rea-pure-original"
def run(label,args,budget):
 t=time.monotonic()
 with(Q/(label+".stdout")).open("xb")as so,(Q/(label+".stderr")).open("xb")as se:
  p=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=so,stderr=se,start_new_session=True)
  try:code=p.wait(timeout=budget)
  except subprocess.TimeoutExpired:
   os.killpg(p.pid,signal.SIGKILL);p.wait(timeout=3);rows.append({"label":label,"argv":args,"timeout":budget,"timed_out":True,"elapsed":time.monotonic()-t});raise
 row={"label":label,"argv":args,"exit":code,"timeout":budget,"elapsed":time.monotonic()-t};rows.append(row);print(json.dumps({k:v for k,v in row.items()if k!="argv"}),flush=True);assert code==0,label
def check_original():
 for rel,pin in original.items():
  p=B/"original-project"/rel;raw=p.read_bytes()
  assert len(raw)==pin["bytes"]and sha(raw)==pin["sha256"]and p.stat().st_mode&0o7777==pin["mode"],rel
try:
 pins=json.loads(__PINJSON__)
 for name,pin in pins.items():
  raw=(B/name).read_bytes();assert len(raw)==pin["bytes"]and sha(raw)==pin["sha256"],name
 assert sha(binary.read_bytes())=="92eec862a620fa5acc907545bc8a33f26a1b8babce41c2e998f1a2404d4b9c9f"
 original=json.loads((B/"pure-original-build-v1/original-project-after.json").read_bytes());check_original()
 paths=[B/n for n in pins]+[B/"complete-evidence-qualification-v2/native/complete-rows.json",P/"qualify.py",P/"engine.S",P/"emitted-frame.bin",P/"binding.json",P/"emitter-controls.json",P/"compiled-identities.json",E/"manifest.json",E/"emitted-frame.bin"]
 for folder in [B/"native-report-build-v1/build-1",B/"native-js-number-build-v1/build-1",B/"native-evidence-append-build-v1/build-1",B/"native-evidence-finalize-build-v1/build-1",B/"native-evidence-flow-build-v1/build-1",P/"value",P/"policy"]:
  paths.extend(folder/n for n in ["compiler-observation.json","compiler-output.full.bin"])
 for folder,source in [(P/"decode-successor/decode-native-1","decode.hepta"),(P/"finish-successor/finish-native-1","finish.hepta"),(B/"native-canonical-sha-lowering-build-v1/construction/canonical-native","source.hepta"),(B/"native-canonical-sha-lowering-build-v1/construction/sha256-native","source.hepta")]:
  paths.extend(folder/n for n in ["manifest.json",source,"module.image.bin"])
 for p in paths:
  raw=p.read_bytes();captured[str(p)]={"bytes":len(raw),"sha256":sha(raw),"mode":p.stat().st_mode&0o7777}
 (Q/"inputs.json").write_text(json.dumps(captured,sort_keys=True,indent=2)+"\n")
 assert len((B/"report-reference.stdout").read_bytes().splitlines())==744
 run("native-evidence-flow",["/usr/bin/python3","-I","-S","-B",str(B/"qualify_evidence_flow_v1.py"),str(Q/"native")],120)
 result={"state":"PASS","commands":rows,"native":json.loads((Q/"native/terminal.json").read_bytes()),"elapsed":time.monotonic()-t0}
 assert result["native"]["state"]=="PASS"
except BaseException:
 result={"state":"FAIL","commands":rows,"traceback":traceback.format_exc(),"elapsed":time.monotonic()-t0}
 if(Q/"native/terminal.json").exists():result["native"]=json.loads((Q/"native/terminal.json").read_bytes())
finally:
 try:
  check_original();assert sha(binary.read_bytes())=="92eec862a620fa5acc907545bc8a33f26a1b8babce41c2e998f1a2404d4b9c9f"
  for name,pin in captured.items():
   p=pathlib.Path(name);raw=p.read_bytes();assert len(raw)==pin["bytes"]and sha(raw)==pin["sha256"]and p.stat().st_mode&0o7777==pin["mode"],name
  result["original_sources_unchanged"]=True;result["captured_inputs_unchanged"]=True
 except BaseException:result["state"]="FAIL";result["postcheck_error"]=traceback.format_exc()
 end=time.monotonic()+3
 while True:
  try:
   pid,status=os.waitpid(-1,os.WNOHANG)
   if pid==0:
    if time.monotonic()>=end:result["state"]="FAIL";result["cleanup_error"]="owned descendant remains";break
    time.sleep(.01);continue
   adopted.append([pid,status])
  except ChildProcessError:break
 if adopted:result["state"]="FAIL"
 result.update(original_source_files=len(original),captured_input_files=len(captured),adopted=adopted,elapsed=time.monotonic()-t0,public_qualified=False,whole_runtime_qualified=False)
 (Q/"terminal.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n");print(json.dumps({k:v for k,v in result.items()if k!="commands"}),flush=True)
sys.exit(0 if result["state"]=="PASS"else 1)
