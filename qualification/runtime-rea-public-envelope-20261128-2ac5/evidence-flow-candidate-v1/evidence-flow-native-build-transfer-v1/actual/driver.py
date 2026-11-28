import hashlib,json,os,pathlib,resource,signal,subprocess,sys,time,traceback
os.umask(0o022);resource.setrlimit(resource.RLIMIT_CORE,(0,0))
B=pathlib.Path("/home/qian-qi/hia-runtime-rea-public-envelope-reference-v1-20261128-2ac5")
Q=B/"native-evidence-flow-build-v1";Q.mkdir(mode=0o700,exist_ok=False);(Q/"driver.py").write_text(sys.argv[1])
C=pathlib.Path("/home/qian-qi/hia-runtime-rea-elf-zlib-native-build-v2-20261128-2ac5/compiler")
sha=lambda b:hashlib.sha256(b).hexdigest()
src=B/"rea_elf_evidence_flow.hepta";raw=src.read_bytes();assert len(raw)==105057 and sha(raw)=="2f51a5b33a728a241aecd1a925b1434492867c0b292d84e91f4865a5eaab1776"
before={n:sha((C/n).read_bytes())for n in("observer.py","manifest.json","hia_native_loader.py","compiler.image.bin","compiler.hepta")}
rows=[];result={};start=time.monotonic()
try:
 for n in(1,2):
  out=Q/("build-"+str(n));out.mkdir(mode=0o700)
  cmd=["/usr/bin/python3","-I","-S","-B",str(C/"observer.py"),str(C),str(C/"manifest.json"),str(src),str(out)]
  t=time.monotonic()
  with(out/"stdout").open("wb")as stdout,(out/"stderr").open("wb")as stderr:
   p=subprocess.Popen(cmd,stdout=stdout,stderr=stderr,start_new_session=True)
   try:code=p.wait(timeout=20)
   except subprocess.TimeoutExpired:
    os.killpg(p.pid,signal.SIGKILL);p.wait(timeout=3);raise
  row={"argv":cmd,"exit":code,"seconds":time.monotonic()-t,"timeout":20};rows.append(row);assert code==0
  obs=json.loads((out/"compiler-observation.json").read_bytes());image=(out/"compiler-output.full.bin").read_bytes()[:obs["return"]]
  assert len(image)==obs["return"]and obs["source_unchanged"]and not obs["forbidden_compiler_modules_loaded"]
  (out/"image.bin").write_bytes(image);(out/"source.hepta").write_bytes(raw)
  m={"abi":"hepta.runtime.borrowed-bytes.linux-x86_64.v1","compiler_commit":"d3e2c90173cf733e42b299d0c4274df4b593a12f","compiler_sha256":before["compiler.image.bin"],"image":"image.bin","image_sha256":sha(image),"input_capacity":1048576,"name":"rea-elf-evidence-flow","output_capacity":1048576,"qualification":"development_fixed_point","schema":"hepta.runtime.native-module.v1","source":"source.hepta","source_sha256":sha(raw),"standalone":None,"target":"linux-x86_64","workspace_capacity":1048576}
  (out/"manifest.json").write_text(json.dumps(m,sort_keys=True,indent=2)+"\n")
 assert (Q/"build-1/image.bin").read_bytes()==(Q/"build-2/image.bin").read_bytes()
 assert src.read_bytes()==raw and before=={n:sha((C/n).read_bytes())for n in before}
 result={"state":"PASS","commands":rows,"image_bytes":len(image),"image_sha256":sha(image),"source_sha256":sha(raw),"elapsed":time.monotonic()-start,"scope":"Two real pinned B3 HIA emissions only; behavioral qualification pending"}
except BaseException as e:
 result={"state":"FAIL","commands":rows,"error":str(e),"traceback":traceback.format_exc(),"elapsed":time.monotonic()-start};raise
finally:
 (Q/"terminal.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n");print(json.dumps(result),flush=True)
