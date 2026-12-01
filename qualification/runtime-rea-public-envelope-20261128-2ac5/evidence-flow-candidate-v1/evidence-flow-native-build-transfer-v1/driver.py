import hashlib,json,pathlib,shlex,subprocess,sys,time,traceback
P=pathlib.Path("/Users/qianqi/work/hia-runtime-rea-public-envelope-20261128-2ac5");Q=P/"evidence-flow-native-build-transfer-v1";Q.mkdir(mode=0o700,exist_ok=False)
(Q/"driver.py").write_text(sys.argv[1]);(Q/"remote.py").write_text(sys.argv[2])
R=pathlib.Path("/Users/qianqi/work/hia-runtime-rea-elf-20261128-2ac5/source");B="/home/qian-qi/hia-runtime-rea-public-envelope-reference-v1-20261128-2ac5"
rows=[];out={};t0=time.monotonic()
def run(label,args,budget,required=True):
 t=time.monotonic()
 with(Q/(label+".stdout")).open("wb")as so,(Q/(label+".stderr")).open("wb")as se:r=subprocess.run(args,stdout=so,stderr=se,timeout=budget)
 row={"label":label,"argv":args,"exit":r.returncode,"elapsed":time.monotonic()-t,"timeout":budget};rows.append(row);print(json.dumps({k:v for k,v in row.items()if k!="argv"}),flush=True)
 if required and r.returncode:raise RuntimeError(label)
 return r.returncode
try:
 run("source-transfer",["scp","-q",str(R/"native/rea_elf_evidence_flow.hepta"),"desktop:"+B+"/"],30)
 run("driver-transfer",["scp","-q",str(Q/"remote.py"),"desktop:"+B+"/evidence-flow-native-build-remote-v1.py"],30)
 code=run("actual-build",["ssh","-o","BatchMode=yes","desktop",shlex.join(["/usr/bin/python3","-B",B+"/evidence-flow-native-build-remote-v1.py",sys.argv[2]])],90,False)
 run("complete-build-readback",["scp","-q","-r","desktop:"+B+"/native-evidence-flow-build-v1",str(Q/"actual")],30)
 run("terminal-readback",["scp","-q","desktop:"+B+"/native-evidence-flow-build-v1/terminal.json",str(Q/"remote-terminal.json")],30)
 out={"state":"PASS"if code==0 else"FAIL","remote":json.loads((Q/"remote-terminal.json").read_bytes()),"commands":rows,"elapsed":time.monotonic()-t0}
except BaseException as e:
 out={"state":"FAIL","error":str(e),"traceback":traceback.format_exc(),"commands":rows,"elapsed":time.monotonic()-t0};raise
finally:
 (Q/"terminal.json").write_text(json.dumps(out,sort_keys=True,indent=2)+"\n");print(json.dumps({k:v for k,v in out.items()if k!="commands"}),flush=True)
sys.exit(0 if out["state"]=="PASS"else 1)
