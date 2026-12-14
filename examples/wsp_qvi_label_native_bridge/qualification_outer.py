from pathlib import Path
import os,sys,runpy,json,hashlib,datetime,time
root=Path("/home/qian-qi/qvi_label_native_bridge_20261214_5177_v1")
os.umask(0o077)
attempt=root/"qualification_attempt_v1"
attempt.mkdir(mode=0o700,exist_ok=False)
def put(name,v):
 with (attempt/name).open("x") as f:json.dump(v,f,indent=2,sort_keys=True);f.write("\n");f.flush();os.fsync(f.fileno())
put("ATTEMPT.json",{"publication_commit":"0177f58a8845bd308d5a884c981481ee66912dd0","utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),"single_attempt":True,"new_model_calls":0,"native_calls_possible_max":11})
phase="preflight";started=time.monotonic()
try:
 for n,s in [("bridge.py","769684deecbc1ef25b44337df3eda59dc0ec7a6080a084a0cd426018d799ff54"),("qualify.py","8a42faab35484c40b208c97fc638c63c8b89cb85785caf29cda5010a26d3b850"),("QUALIFICATION_PROTOCOL_FROZEN.json","e84ee281c9b22e55695e6dcbc5fb31783e74a6303ace3c1b555da0458c27107e")]:
  p=root/n
  if p.is_symlink() or hashlib.sha256(p.read_bytes()).hexdigest()!=s:raise ValueError("source identity")
 base=Path("/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1")
 if hashlib.sha256((base/"python_install/python/bin/python3.12").read_bytes()).hexdigest()!="869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff":raise ValueError("python identity")
 sys.path.insert(0,str(root))
 sys.argv=[str(root/"qualify.py"),"--api-dir",str(base/"code"),"--target",str(base/"code/target"),"--output",str(attempt/"QUALIFICATION.json")]
 phase="qualification_requested"
 put("BEFORE_QUALIFICATION.json",{"phase":phase,"native_calls_possible_max":11,"models":0,"solvers":0,"private_data":0})
 runpy.run_path(str(root/"qualify.py"),run_name="__main__")
 result=json.loads((attempt/"QUALIFICATION.json").read_text())
 if not result["all_checks_passed"] or result["native_calls"]!=11 or len(result["host_refusals"])!=7:raise ValueError("qualification result")
 put("TRANSPORT_RESULT.json",{"status":"succeeded","native_calls":11,"host_refusals":7,"models":0,"solvers":0,"elapsed_seconds":time.monotonic()-started,"qualification_sha256":hashlib.sha256((attempt/"QUALIFICATION.json").read_bytes()).hexdigest()})
except BaseException as e:
 put("FAILURE.json",{"status":"failed","phase":phase,"error_type":type(e).__name__,"message":str(e),"native_calls":0 if phase=="preflight" else None,"native_calls_possible_max":0 if phase=="preflight" else 11,"models":0,"solvers":0,"no_retry":True})
 raise
