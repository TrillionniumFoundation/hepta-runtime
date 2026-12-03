import hashlib,importlib.util,json,os,pathlib,stat,sys,time,traceback
os.umask(0o077);payload=json.loads(sys.stdin.read())
base=pathlib.Path("/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/codex-bound-public-44918-v1");out=base/"stage8-frozen-maintenance-tools-v1/original-cargo-output-custody-controls-v1";out.mkdir(mode=0o700,exist_ok=False)
r={"schema":"hia.original-cargo-cache-capture-controls.v1","status":"HOLD","native_product_calls":0,"compiler_calls":0,"models":0,"input_count_requests":0,"source61_modified":False}
def sha(b):return hashlib.sha256(b).hexdigest()
try:
 for row in payload["files"]:
  raw=row["text"].encode();assert sha(raw)==row["sha256"];compile(raw,row["name"],"exec");p=out/row["name"];p.write_bytes(raw);p.chmod(0o400)
 helper=base/"stage7b-namespace-controls-v2/observer-tools/hia_maintenance_adapter.py"
 assert sha(helper.read_bytes())=="6ad95dc192748a0fa5909e1e1e004aa0f04bc9647fa9ac422558cc255a9749ad"
 sp=importlib.util.spec_from_file_location("cargo_capture_owned",helper);owned=importlib.util.module_from_spec(sp);sp.loader.exec_module(owned)
 rec,o,e=owned.run_owned(["/usr/bin/python3","-I","-B",str(out/"test_cargo_image_capture.py")],cwd=out,stdin=b"",output=out/"controls",timeout_s=60,cleanup_s=3,memory_bytes=1<<30,maximum_output=16<<20,env={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C","TMPDIR":str(out),"PYTHONDONTWRITEBYTECODE":"1"})
 r["receipt"]=rec;r["stderr"]=e.decode();assert rec["status"]=="RETURNED" and rec["returncode"]==0 and rec["termination_confirmed"] and b"Ran 9 tests" in e and e.rstrip().endswith(b"OK")
 r["files"]=[{"name":row["name"],"bytes":len(row["text"].encode()),"sha256":row["sha256"],"git_blob":row["git_blob"]} for row in payload["files"]]
 for row in payload["files"]:assert sha((out/row["name"]).read_bytes())==row["sha256"]
 r["status"]="PASS_NORMAL_CARGO_LINK_CAPTURE_NINE_CONTROLS";r["tests_run"]=9
except BaseException as e:r["error"]={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
raw=(json.dumps(r,sort_keys=True,indent=2)+"\n").encode();(out/"REPORT.json").write_bytes(raw);print(json.dumps({"report":str(out/"REPORT.json"),"bytes":len(raw),"sha256":sha(raw),**r},sort_keys=True),flush=True)
sys.exit(0 if r["status"].startswith("PASS_") else 1)
