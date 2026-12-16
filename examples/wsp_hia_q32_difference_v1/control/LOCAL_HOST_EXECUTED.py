import json,hashlib,os,pathlib,platform,resource,sys,tempfile,time
resource.setrlimit(resource.RLIMIT_AS,(512<<20,)*2)
resource.setrlimit(resource.RLIMIT_CPU,(20,)*2)
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
carrier_raw=pathlib.Path("/dev/shm/wsp_dcq32_local_host_20261215_5177_v1/carrier.json").read_bytes()
assert len(carrier_raw)==219106 and hashlib.sha256(carrier_raw).hexdigest()=="113a3328317b4f564a71e72ef287923d0a085fe0ffbb9dc2eb0d7059fe0a474d"
bundle=json.loads(carrier_raw)
pin=lambda raw:{"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
began=time.monotonic()
with tempfile.TemporaryDirectory(prefix="wsp_dcq32_host_5177_",dir="/dev/shm") as task:
    root=pathlib.Path(task)
    for name,item in bundle["files"].items():
        raw=item["content"].encode()
        assert pin(raw)=={"bytes":item["bytes"],"sha256":item["sha256"]}
        path=root/name;path.parent.mkdir(parents=True,exist_ok=True)
        with path.open("xb") as stream:stream.write(raw)
    sys.path.insert(0,str(root))
    import host_checks
    report,golden=host_checks.run()
    assert all(pin((root/name).read_bytes())=={"bytes":item["bytes"],"sha256":item["sha256"]} for name,item in bundle["files"].items())
    result={"schema":"wsp-q32-local-python-host-actual-v1","status":"PASS_HOST_PYTHON_ONLY","python_version":platform.python_version(),"source_seal":pin((root/"SOURCE_SEAL.json").read_bytes()),"source_before_after_equal":True,"source_files":len(bundle["files"]),"golden_packets":len(golden),"host_report":report,"wall_seconds":time.monotonic()-began,"native_calls":0,"compiler_calls":0,"model_calls":0,"DP_calls":0,"profile":"local CPython3.12 checked AST interpretation and exact integers, not AI395 CPython3.14/native"}
print(json.dumps(result,separators=(",",":"),sort_keys=True))
