from pathlib import Path
import hashlib,json,os,signal,stat,subprocess,sys,time,traceback
R=Path("/Users/qianqi/work/hia-runtime-final-integration-20261128-2ac5");S=R/"source-public-file3";Q=S/"qualification/runtime-rea-evidence-flow-engine-20261128-2ac5/native-v1";B=R/"runtime-rea-mechanical-portable-readback-v1"
B.mkdir(mode=0o700);(B/"driver.py").write_text(sys.argv[1]);os.umask(0o022);start=time.monotonic();out={"state":"FAIL"}
def pin(p):
 b=p.read_bytes();st=p.stat();return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),mode=stat.S_IMODE(st.st_mode))
try:
 source=Q/"verify_complete_originals.py";before=pin(source);assert before["sha256"]=="9fcd56698b65ffc70183b2052ae8faf560029ffea33c4acfbb394ea48504160d"
 cmd=["/opt/homebrew/bin/python3.14","-I","-S","-B",str(source),str(Q)]
 t=time.monotonic();timed=False
 with(B/"stdout").open("xb")as so,(B/"stderr").open("xb")as se:
  p=subprocess.Popen(cmd,stdin=subprocess.DEVNULL,stdout=so,stderr=se,start_new_session=True)
  (B/"command.json").write_text(json.dumps(dict(argv=cmd,pid=p.pid,deadline_seconds=120))+"\n")
  try:rc=p.wait(timeout=120)
  except subprocess.TimeoutExpired:timed=True;os.killpg(p.pid,signal.SIGKILL);rc=p.wait(timeout=3)
 wait=dict(exit_code=rc,timed_out=timed,seconds=time.monotonic()-t,deadline_seconds=120);(B/"wait.json").write_text(json.dumps(wait)+"\n")
 assert rc==0 and not timed,wait
 actual=json.loads((B/"stdout").read_bytes());assert actual["state"]=="PASS"
 custody=json.loads((Q/"custody-terminal.json").read_bytes())
 assert actual["files"]==custody["source_files"]==2806 and actual["objects"]==custody["unique_objects"]==735 and actual["archive_sha256"]==custody["archive_sha256"]
 assert pin(source)==before
 qualification=json.loads((Q/"qualification.json").read_bytes());assert qualification["portable_cas_readback_pending"]
 qualification.update(portable_cas_readback_pending=False,portable_cas_readback_qualified=True,portable_cas_wait=wait,portable_cas_summary=actual)
 (Q/"qualification.json").write_text(json.dumps(qualification,sort_keys=True,indent=2)+"\n")
 for name in("stdout","stderr","command.json","wait.json"):
  (Q/("portable-readback."+name)).write_bytes((B/name).read_bytes());(Q/("portable-readback."+name)).chmod(0o644)
 out=dict(state="PASS",native_product_reexecuted=False,wait=wait,portable=actual,source_unchanged=True,public_qualified=False,whole_runtime_qualified=False)
except BaseException:out["error"]=traceback.format_exc()
finally:
 out["seconds"]=time.monotonic()-start;(B/"terminal.json").write_text(json.dumps(out,sort_keys=True,indent=2)+"\n");print(json.dumps(out),flush=True)
raise SystemExit(0 if out["state"]=="PASS"else 1)
