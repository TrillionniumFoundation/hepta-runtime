"""Retain the completed eight-case host qualification; never execute a case."""
import hashlib,io,json,os,resource,stat,sys,time,zipfile
from pathlib import Path
BASE=Path("/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/txn_local_adapter_20261214_5177_v2")
OUT=BASE/"retention_v1"
PROTOCOL="6e409bcbcb8cbf1588c512e2b1b35bea5bbe1859556ad0cc5463fb5557d5a7c4"
RESULT="e3fc2b01786e729a7b33cf61dd28480387b7acfe605450d534dcadca7fa8e166"
REQUEST="9b1b7b7e9282b50522d055f10f275b8fca33013c7868a29c2a4f3adc976ea123"
def sha(b):return hashlib.sha256(b).hexdigest()
def canon(v):return (json.dumps(v,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def need(x,s):
    if not x:raise ValueError(s)
def syncdir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
def write(p,b):
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as f:
        need(f.write(b)==len(b),"short retention write");f.flush();os.fsync(f.fileno())
    syncdir(p.parent)
def read(p,cap=1048576):
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        s=os.fstat(fd)
        need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==os.getuid() and s.st_size<=cap,"private bounded regular file")
        with os.fdopen(os.dup(fd),"rb") as f:b=f.read(cap+1)
        t=os.fstat(fd)
        need((s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)==(t.st_dev,t.st_ino,t.st_size,t.st_mtime_ns,t.st_ctime_ns) and len(b)==s.st_size,"stable exact read")
        return b
    finally:os.close(fd)
os.umask(0o077)
os.sched_setaffinity(0,{0})
resource.setrlimit(resource.RLIMIT_CPU,(30,30))
resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
packet=json.loads(sys.stdin.buffer.read(524289))
need(set(packet)=={"pack_source","exact_h_request","operator_status","operator_logs","dispatch_intent"},"retention packet")
need(sha(packet["pack_source"].encode())==sys.argv[1],"frozen retention source")
need(sha(packet["exact_h_request"].encode())==REQUEST,"exact actual H request")
root=BASE.lstat()
need(stat.S_ISDIR(root.st_mode) and not stat.S_ISLNK(root.st_mode) and root.st_uid==os.getuid(),"task root")
OUT.mkdir(mode=0o700,exist_ok=False);syncdir(BASE)
write(OUT/"pack_evidence.py",packet["pack_source"].encode())
write(OUT/"RETENTION_INTENT.json",canon({"schema":"wsp-local-adapter-host-retention-intent-v2","source_sha256":sys.argv[1],"qualification_reexecution":False,"new_native_model_solver_DP_calls":0,"max_original_entries":512,"max_original_bytes":8388608}))
started=time.monotonic()
try:
    members={}
    visited=0
    total=0
    def add(name,p):
        global visited,total
        visited+=1;need(visited<=512,"entry budget")
        b=read(p);total+=len(b);need(total<=8388608,"read byte budget")
        need(name not in members,"unique retention member");members[name]=b
    for dirname in ("source_v2","attempt_v2"):
        root=BASE/dirname
        for parent,dirs,files in os.walk(root,followlinks=False):
            for d in dirs:
                s=(Path(parent)/d).lstat()
                need(stat.S_ISDIR(s.st_mode) and not stat.S_ISLNK(s.st_mode),"no linked directory")
            for name in sorted(files):
                p=Path(parent)/name
                add(str(p.relative_to(BASE)),p)
    for name in ("SOURCE_PAYLOAD.json","TRANSPORT_BINDING.json"):add(name,BASE/name)
    protocol_raw=members["source_v2/SOURCE_PROTOCOL.json"]
    need(sha(protocol_raw)==PROTOCOL,"original protocol")
    protocol=json.loads(protocol_raw)
    source_checks={}
    for name,spec in protocol["files"].items():
        b=members["source_v2/"+name]
        need({"bytes":len(b),"sha256":sha(b)}==spec,"unchanged qualified source")
        source_checks[name]=spec
    source_names={n.removeprefix("source_v2/") for n in members if n.startswith("source_v2/")}
    payload=json.loads(members["SOURCE_PAYLOAD.json"])
    need(source_names=={x["name"] for x in payload["files"]} and len(source_names)==19,"exact source member set")
    for item in payload["files"]:
        need(members["source_v2/"+item["name"]]==item["content"].encode(),"exact transported source")
    need(sha(members["attempt_v2/host_control/RESULTS.json"])==RESULT,"original result")
    result=json.loads(members["attempt_v2/host_control/RESULTS.json"])
    need(result["count"]==8 and result["status"]=="PASS" and all(x["passed"] for x in result["cases"]),"retained eight cases")
    need(result["native_model_solver_DP_calls"]==0 and result["actual_checkpoint_or_arrays_decoded"]==0 and result["actual_native_cleanup_window_proved"] is False,"qualification scope")
    for key in ("exact_h_request","operator_status","operator_logs","dispatch_intent"):
        members["operator/"+key+".json"]=packet[key].encode()
    members["retention/pack_evidence.py"]=packet["pack_source"].encode()
    manifest={"schema":"wsp-local-adapter-host-original-file-manifest-v2","members":{n:{"bytes":len(b),"sha256":sha(b)} for n,b in sorted(members.items())},"original_file_count":visited,"original_bytes":total,"frozen_source_unchanged":source_checks,"qualification_reexecution":False,"new_native_model_solver_DP_calls":0}
    manifest_raw=canon(manifest);write(OUT/"ORIGINAL_FILE_MANIFEST.json",manifest_raw)
    members["retention/ORIGINAL_FILE_MANIFEST.json"]=manifest_raw
    memory=io.BytesIO()
    with zipfile.ZipFile(memory,"w",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for name,b in sorted(members.items()):
            item=zipfile.ZipInfo(name,date_time=(1980,1,1,0,0,0));item.compress_type=zipfile.ZIP_DEFLATED
            item.external_attr=(stat.S_IFREG|0o600)<<16;z.writestr(item,b)
    archive=memory.getvalue()
    path=OUT/"HOST_FINALIZATION_EVIDENCE.zip";write(path,archive)
    need(read(path,8388608)==archive,"retained archive full readback")
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        need(z.testzip() is None and set(z.namelist())==set(members),"retained CRC and member set")
        for name,b in members.items():need(z.read(name)==b,"retained member equality")
    receipt={"schema":"wsp-local-adapter-host-retention-receipt-v2","status":"complete","archive_bytes":len(archive),"archive_sha256":sha(archive),"archive_members":len(members),"manifest_sha256":sha(manifest_raw),"original_file_count":visited,"original_bytes":total,"source_files_reauthenticated":len(source_checks),"all_crc_member_bytes_sha_pass":True,"new_native_model_solver_DP_calls":0,"qualification_reexecution":False,"wall_seconds":time.monotonic()-started}
    write(OUT/"RETENTION_RECEIPT.json",canon(receipt));print(json.dumps(receipt,sort_keys=True))
except BaseException as error:
    write(OUT/"RETENTION_FAILURE.json",canon({"type":type(error).__name__,"message":str(error),"new_native_model_solver_DP_calls":0,"qualification_reexecution":False,"retry":False}))
    raise
