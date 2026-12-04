import base64,hashlib,importlib.util,json,os,pathlib,sys,time,traceback
os.umask(0o077)
base=pathlib.Path("/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/codex-bound-public-44918-v1")
src=base/"stage7d-complete-gate-evidence-v1";out=src/"published-reader-v1";out.mkdir(mode=0o700,exist_ok=False)
reader=sys.stdin.read();(out/"verify_archive.py").write_text(reader)
report={"schema":"hepta.runtime.independent-402-archive-reader-execution.v1","status":"HOLD","new_tests":0,"model_requests":0,"input_count_requests":0};started=time.monotonic_ns()
def sha(b):return hashlib.sha256(b).hexdigest()
try:
 pins=[("INDEX.json",src/"INDEX.json","b8c07e702df875d9950cedf19b724cf22c3da082d2ef25f7d03ad3b91b74fd97"),("ARCHIVE-REPORT.json",src/"REPORT.json","69319deb8fe908d8175b6f1cfea97b9f9f61ddefa189ad126c665248f52dd64a"),("complete-gate-REPORT.json",base/"stage7d-original-402-project-gate-v1/REPORT.json","6b02876d2cb9de8489360ff060307f04439486c6988671c18672e0d3f412ad1e")]
 for name,p,pin in pins:
  b=p.read_bytes();assert sha(b)==pin;(out/name).write_bytes(b)
 archive=json.loads((out/"ARCHIVE-REPORT.json").read_bytes())
 for row in archive["chunks"]:
  b=base64.b64decode(pathlib.Path(row["encoded_path"]).read_bytes(),validate=False)
  assert len(b)==row["bytes"] and sha(b)==row["sha256"];(out/row["name"]).write_bytes(b)
 hp=base/"stage7b-namespace-controls-v2/observer-tools/hia_maintenance_adapter.py";assert sha(hp.read_bytes())=="6ad95dc192748a0fa5909e1e1e004aa0f04bc9647fa9ac422558cc255a9749ad"
 spec=importlib.util.spec_from_file_location("original_archive_owner",hp);owned=importlib.util.module_from_spec(spec);sys.modules[spec.name]=owned;spec.loader.exec_module(owned)
 r,o,e=owned.run_owned([sys.executable,"-I","-B",str(out/"verify_archive.py"),"--directory",str(out)],cwd=out,stdin=b"",output=out/"owned",timeout_s=60,cleanup_s=3,memory_bytes=1<<30,maximum_output=16<<20,env={"PATH":"/usr/bin:/bin","PYTHONDONTWRITEBYTECODE":"1"})
 report["receipt"]=r;report["stdout"]=o.decode();report["stderr"]=e.decode()
 assert r["status"]=="RETURNED" and r["returncode"]==0 and r["termination_confirmed"] and not e
 result=json.loads(o);assert result["status"]=="PASS" and result["tests"]==402 and result["files"]==124
 report.update(status="PASS",reader_sha256=sha(reader.encode()),reader_result=result)
except BaseException as error:report["error"]={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()}
finally:
 report["elapsed_ns"]=time.monotonic_ns()-started;b=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode();(out/"READER-REPORT.json").write_bytes(b)
 print(json.dumps({"status":report["status"],"report":str(out/"READER-REPORT.json"),"bytes":len(b),"sha256":sha(b),"result":report.get("reader_result"),"error":report.get("error")},sort_keys=True),flush=True)
sys.exit(0 if report["status"]=="PASS" else 1)
