import hashlib,json,os,resource,signal,stat,subprocess,time
from pathlib import Path
resource.setrlimit(resource.RLIMIT_CPU,(20,20))
resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
signal.signal(signal.SIGALRM,signal.SIG_DFL)
signal.setitimer(signal.ITIMER_REAL,70)
def need(x,m):
    if not x:raise ValueError(m)
def read(path,cap,digest=None,size=None,text=True):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,"rb") as f:
        a=os.fstat(f.fileno())
        need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_size<=cap,"regular bounded file")
        raw=f.read(cap+1);b=os.fstat(f.fileno())
    need(len(raw)==a.st_size and all(getattr(a,k)==getattr(b,k) for k in ("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns")),"stable complete read")
    s=hashlib.sha256(raw).hexdigest()
    need(digest is None or s==digest,"source identity")
    need(size is None or len(raw)==size,"exact byte extent")
    v={"path":str(path),"bytes":len(raw),"sha256":s,"stable_full_read":True}
    if text:v["text"]=raw.decode("utf-8","strict")
    return v
BASE=Path("/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/wsp_fit53_additional_frozen32_20261215_5177_v1")
record=read(BASE/"private_entry_v1/PREPARE_RECEIPT.json",2798,"2324e7ccb2e33c29a15fb6c2d153e9c3f487b2ad28916febbde808304e8b8160",2798)
done=read(BASE/"PREPARATION_COMPLETE.json",65536)
code=read(BASE/"private_entry_v1/additional_frozen32_private.py",164712,"0502b558e8fcb3d9ffd41e3cb3061de4241823120750d35c2fdc741ca6d36149",164712,False)
p=json.loads(record["text"]);c=json.loads(done["text"])
need(p["status"]=="PRIVATE_ENTRY_PREPARED_SCIENCE_NOT_STARTED" and c["status"]=="PASS_SOURCE_PRIVATE_PREPARATION_PRIOR_LOCAL_QUALIFICATION_REUSED","completed original preparation")
need(p["private_code_file"]=={k:code[k] for k in ("path","bytes","sha256")} and c["private_code_file"]==p["private_code_file"],"exact private entry")
need(p["private_head_payload"]["sha256"]=="64155e4b8dada38ba24eb64f4b3328d9f3a4b8846707d567c2120dc47706dcb6" and p["private_head_payload"]["words"]==196,"original 196 words")
need(p["whole_original_four_arm_archive"]=={"bytes":1188391,"sha256":"0f4689f1439092e2f9da1ee3f83f044c9b7488e41998c221bc57879cd47f87e2"},"original archive")
need(p["public_template"]=={"bytes":158467,"sha256":"05e488f9fee09281dd29579da33ee5fc2b6c1f48a5cd3d791d3c1a09ff047be6"},"frozen template")
expected={"A":"a8ee86a325ff01069177f33b3c7f617d5d2fa7135336779d99a261e43a1a3ea2","Q26":"3245dc1fd3de2606c222fdbb812d67409fcf8d368ce7f81dfe5a9bbb6664ab15","B35":"3bafa37e291301e11462d2a9125257b95073ef8b29d9a7bac9b7c3da38d2e7b1","Q26_B35":"a99059d072cb24e6cdfcc05d8e6e097382aee99ba0a03e0c983ea8e403c2302d"}
actual=p["complete_candidates"]["identities"]
need(set(actual)==set(expected),"all four models")
for arm,digest in expected.items():
    a=actual[arm]
    need(a["canonical_sha256"]==digest and a["non_head_canonical_content_unchanged"] and a["complete_serialization_roundtrip"],"complete candidate "+arm)
need(all(p[k]==0 for k in ("numerical_imports","new_schedule_generation","model_calls","DP_calls","solver_calls")),"preparation was not science")
print(json.dumps({"schema":"wsp-additional32-plan-preflight-v1","readback":[record,done,code],"new_model_solver_DP_native":0,"provider_allocation":0},sort_keys=True,allow_nan=False),flush=True)
command=["/home/qian-qi/.local/bin/hepta-compute","plan","--provider","colab","--accelerator","cpu","--timeout","600","--request-id","wsp-fit53-additional-frozen32-20261215-5177-v1","--source","/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/wsp_fit53_additional_frozen32_20261215_5177_v1/private_entry_v1/additional_frozen32_private.py","--artifact","additional_worlds_0.zip","--artifact","additional_worlds_1.zip","--artifact","additional_worlds_2.zip","--artifact","additional_worlds_3.zip","--artifact","additional_worlds_4.zip","--artifact","additional_worlds_5.zip","--artifact","additional_worlds_6.zip","--artifact","additional_worlds_7.zip","--artifact","additional_meta.zip"]
start=time.monotonic()
result=subprocess.run(command,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=50,check=False)
need(len(result.stdout)<=131072 and len(result.stderr)<=16384,"bounded plan output")
print(json.dumps({"schema":"wsp-additional32-plan-cli-result-v1","argv":command,"returncode":result.returncode,"stdout":result.stdout.decode("utf-8","strict"),"stderr":result.stderr.decode("utf-8","replace"),"stdout_sha256":hashlib.sha256(result.stdout).hexdigest(),"stderr_sha256":hashlib.sha256(result.stderr).hexdigest(),"wall_seconds":time.monotonic()-start,"allocation_execute_called":False,"request_id":"wsp-fit53-additional-frozen32-20261215-5177-v1","retry":False},sort_keys=True,allow_nan=False),flush=True)
raise SystemExit(result.returncode)
