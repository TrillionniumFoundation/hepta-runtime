import ast,hashlib,json,os,pathlib,shlex,subprocess,sys,time,traceback
os.umask(0o022)
P=pathlib.Path("/Users/qianqi/work/hia-runtime-rea-public-envelope-20261128-2ac5")
Q=P/"evidence-flow-qualification-v1";Q.mkdir(mode=0o700,exist_ok=False);(Q/"driver.py").write_text(sys.argv[1])
R=pathlib.Path("/Users/qianqi/work/hia-runtime-rea-elf-20261128-2ac5/source")
D=P/"evidence-append-complete-native-readback-v2/files"
source=(R/"scripts/qualify_rea_elf_evidence_flow.py").read_bytes()
assert hashlib.sha256(source).hexdigest()=="31bc360c36fe23901f63dc145336dfeaed6fb25e819ab21c626530fcdca9c308"
(Q/"qualify_evidence_flow_v1.py").write_bytes(source)
pins={}
for name,p in [("qualify_evidence_flow_v1.py",Q/"qualify_evidence_flow_v1.py"),("report-cases.jsonl",D/"report-cases.jsonl"),("report-reference.stdout",D/"report-reference.stdout"),("hia_full_frame_capture.py",R/"scripts/hia_full_frame_capture.py"),("hia_full_frame_capture_groups.py",R/"scripts/hia_full_frame_capture_groups.py")]:
 raw=p.read_bytes();pins[name]={"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
remote=sys.argv[2].replace("__PINJSON__",repr(json.dumps(pins,sort_keys=True)));ast.parse(remote)
(Q/"evidence-flow-remote-v1.py").write_text(remote);(Q/"inputs.json").write_text(json.dumps(pins,sort_keys=True,indent=2)+"\n")
B="/home/qian-qi/hia-runtime-rea-public-envelope-reference-v1-20261128-2ac5"
rows=[];out={};t0=time.monotonic()
def run(label,args,budget,required=True):
 t=time.monotonic()
 with(Q/(label+".stdout")).open("xb")as so,(Q/(label+".stderr")).open("xb")as se:r=subprocess.run(args,stdout=so,stderr=se,timeout=budget)
 row={"label":label,"argv":args,"exit":r.returncode,"elapsed":time.monotonic()-t,"timeout":budget};rows.append(row);print(json.dumps({k:v for k,v in row.items()if k!="argv"}),flush=True)
 if required and r.returncode:raise RuntimeError(label)
 return r.returncode
try:
 run("transfer",["scp","-q",str(Q/"qualify_evidence_flow_v1.py"),str(Q/"evidence-flow-remote-v1.py"),"desktop:"+B+"/"],60)
 code=run("native-qualification",["ssh","-o","BatchMode=yes","desktop",shlex.join(["/usr/bin/python3","-B",B+"/evidence-flow-remote-v1.py",remote])],300,False)
 run("readback",["scp","-q","desktop:"+B+"/evidence-flow-qualification-v1/terminal.json",str(Q/"remote-terminal.json")],60)
 out={"state":"PASS"if code==0 else"FAIL","remote":json.loads((Q/"remote-terminal.json").read_bytes()),"commands":rows,"elapsed":time.monotonic()-t0}
except BaseException:
 out={"state":"FAIL","traceback":traceback.format_exc(),"commands":rows,"elapsed":time.monotonic()-t0};raise
finally:
 (Q/"driver-terminal.json").write_text(json.dumps(out,sort_keys=True,indent=2)+"\n");print(json.dumps({k:v for k,v in out.items()if k!="commands"}),flush=True)
sys.exit(0 if out["state"]=="PASS"else 1)
