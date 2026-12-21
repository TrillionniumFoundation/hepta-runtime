"""Shared strict I/O for prepared fixed32 option-cycle64. No model imports."""
from __future__ import annotations
import hashlib,json,os,re,stat,time
from pathlib import Path

STAGE=Path("/home/alex/wsp_laya_option_cycle64_stage_4e1f_v2")
OUT=Path("/home/alex/wsp_laya_option_cycle64_4e1f_v2")
PYTHON="/home/alex/.local/share/heptatrader/laya-runtime/venvs/20261021-rocm714-torch213-transformers5202/bin/python"
RUNTIME=Path("/home/alex/.local/share/heptatrader/laya-resident/releases/08082d837b9c3d27ed2dc8dd1c87250536880120abec26a9861f983e7c08e223")
UNIT="wsp-laya-option-cycle64-4e1f-v2.service"
PROFILE="WSP_LAYA_FIXED32_OPTION_CYCLE64_POCKET4_V1"
JOB_SHA="6aa613e66402422a3a3e8061d5d4b64543579e4823518dd39cccd2d39131b5a5"
CANDIDATE_SHA="4e394fc98e2cce78629ca38f024b403f9fbcf236f5c521167a1dd6861e0ca6a9"
LATEST_SHA="94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0"
PARENT_SHA="52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73"
PARENT_MANIFEST_SHA="e95792264cb554d8d091d6d8e6ef65d68b293f8df2a9c29cb418e2251273f904"
CLOSED_SHA="450f0903302ff5d187d888e32a8aac69bfe8cb00eeaaa8c523cb8c11d1e41e19"
DATASET_SHA="3d433188692b36ae93cef13192a79397f64e256a6788e0adc401b188e47452e9"
BASE_MANIFEST_SHA="3e5ec6c86be1cfa0bad3835467a7dd4b06f59f76dc956e920a3fcd2de6428701"
KERNEL_SHA="4311aa43e97425fd8b3e1c43677eea6d9211fd2e571613eaa461b000477f54f8"
ORIGINAL_RUNTIME_SHA="b7766d222914ae2c69b6c7db20c3d54082e52658db4ddecd25138c104c3e097c"
SOURCE_FILES=("capture_support.py","capture_owner.py","capture_worker.py","snapshot_heads.py","original_capture_kernel.py","activation_cycle_kernel.py","cycle_layout.py","cycle_metrics.py")
MAX_CONTROL=2*1024**2
MAX_CONTROL_FILE=512*1024
TOTAL_OUTPUT=192*1024**2
MAX_CACHE=128*1024**2
MAX_LOG=1024**2
WORKER_SECONDS=180
UNIT_SECONDS=240
STOP_SECONDS=15
MEMORY_BYTES=6*1024**3
TASK_LIMIT=96
SNAPSHOTS={}

def need(v,why):
    if not v:raise ValueError(why)

def canonical(v):
    return (json.dumps(v,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()

def sha(raw):return hashlib.sha256(raw).hexdigest()

def unique(items):
    d={}
    for k,v in items:
        need(k not in d,"DUPLICATE_JSON_KEY");d[k]=v
    return d

def decode(raw):
    return json.loads(raw,object_pairs_hook=unique,
      parse_constant=lambda _:(_ for _ in ()).throw(ValueError("NONFINITE_JSON")))

def stamp(s):
    return (s.st_dev,s.st_ino,s.st_size,str(s.st_mtime_ns),str(s.st_ctime_ns),s.st_mode,s.st_uid,s.st_gid,s.st_nlink)

def pinned(path,expected=None,maximum=8*1024**2,collect=True,exact_bytes=None):
    path=Path(path)
    need(path.is_absolute() and path.resolve()==path,"INPUT_PATH_ALIAS")
    before=path.lstat()
    if str(path) in SNAPSHOTS:
        need(stamp(before)==SNAPSHOTS[str(path)],"INPUT_IDENTITY_CHANGED_BEFORE_REUSE")
    need(stat.S_ISREG(before.st_mode) and 0<=before.st_size<=maximum,"REGULAR_INPUT_CAP")
    need(exact_bytes is None or before.st_size==exact_bytes,"INPUT_BYTES_BEFORE_READ:"+str(path))
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    h=hashlib.sha256();parts=[];n=0
    with os.fdopen(fd,"rb") as f:
        need(stamp(os.fstat(f.fileno()))==stamp(before),"OPEN_IDENTITY")
        while n<before.st_size:
            b=f.read(min(1024*1024,before.st_size-n))
            if not b:break
            n+=len(b);need(n<=maximum,"GROWING_INPUT_CAP");h.update(b)
            if collect:parts.append(b)
        after=os.fstat(f.fileno())
    need(stamp(before)==stamp(after)==stamp(path.lstat()) and n==before.st_size,"UNSTABLE_INPUT")
    actual=h.hexdigest()
    need(expected is None or actual==expected,"INPUT_SHA:"+str(path))
    need(exact_bytes is None or n==exact_bytes,"INPUT_BYTES:"+str(path))
    SNAPSHOTS[str(path)]=stamp(after)
    pin={"path":str(path),"bytes":n,"sha256":actual,"stat":list(stamp(after))}
    return (b"".join(parts) if collect else None),pin

def unchanged():
    need(all(stamp(Path(p).lstat())==s for p,s in SNAPSHOTS.items()),"PINNED_INPUT_CHANGED_AFTER_USE")

def json_pin(path,expected,maximum=8*1024**2,exact_bytes=None):
    raw,pin=pinned(path,expected,maximum,True,exact_bytes)
    return decode(raw),pin

def check_request(path,expected):
    need(Path(path)==STAGE/"REQUEST.json" and re.fullmatch("[0-9a-f]{64}",expected),"REQUEST_LOCATION")
    r,pin=json_pin(path,expected,256*1024)
    need(r.get("schema")=="wsp.laya.fixed32.option-cycle.request.v1" and r.get("profile")==PROFILE
      and r.get("approval")=="ROOT_APPROVED_FIXED32_NOOP_CYCLE64_ONLY"
      and re.fullmatch("[0-9a-f]{40}",str(r.get("source_publication",""))),"EXPLICIT_CYCLE_APPROVAL")
    need(r.get("output_root")==str(OUT) and r.get("stage_root")==str(STAGE) and r.get("unit")==UNIT,"EXACT_EVENT_ROOTS")
    need(r.get("fixed_counts")=={"NOOP":32,"CYCLE":32,"model_forwards_maximum":64,"training_steps":0,"parameter_edits":0},"FIXED64_COUNTS")
    need(set(r.get("sources",{}))==set(SOURCE_FILES),"SOURCE_CLOSURE")
    for name,h in r["sources"].items():
        need(re.fullmatch("[0-9a-f]{64}",h),"SOURCE_PIN")
        pinned(STAGE/name,h,128*1024,False)
    need(r["sources"]["activation_cycle_kernel.py"]==KERNEL_SHA,"FROZEN_CYCLE_KERNEL")
    binding,bpin=json_pin(STAGE/"CYCLE_BINDING.json",r["binding_sha256"],256*1024)
    need(binding.get("profile")==PROFILE and len(binding.get("ordered_rows",[]))==64,"FIXED_INPUT_BINDING")
    inputs,ipin=json_pin(STAGE/"INPUT_MANIFEST.json",r["input_manifest_sha256"],256*1024)
    need(type(inputs)is list and len(inputs)==424 and len({x["path"] for x in inputs})==424,"EXACT_424_INPUT_FILES")
    want={**r["sources"],"CYCLE_BINDING.json":r["binding_sha256"],"INPUT_MANIFEST.json":r["input_manifest_sha256"],"REQUEST.json":expected}
    for item in inputs:
        rel=Path(item["path"])
        need(not rel.is_absolute() and ".." not in rel.parts and rel.parts[0]=="inputs","INPUT_MEMBER_PATH")
        need(type(item["bytes"])is int and 0<=item["bytes"]<=256*1024,"INPUT_MEMBER_CAP")
        need(item["path"] not in want,"DUPLICATE_INPUT_MEMBER")
        want[item["path"]]=item["sha256"]
    complete,staging_pin=json_pin(STAGE/"STAGING_COMPLETE.json",None,256*1024)
    need(complete.get("schema")=="wsp.laya.option-cycle.staging-complete.v1" and complete.get("profile")==PROFILE
        and complete.get("request_sha256")==expected,"STAGE_NOT_COMPLETE")
    rows=complete.get("files",[])
    need(len(rows)==len(want)==435 and {x["name"]:x["sha256"] for x in rows}==want,"STAGING_COMPLETE_FILE_SET")
    for item in rows:pinned(STAGE/item["name"],item["sha256"],256*1024,False,item["bytes"])
    return r,binding,pin,bpin

class Evidence:
    def __init__(self,directory):
        self.root=Path(directory);self.root.mkdir(mode=0o700)
        self.claimed=0;self.records=[]
    def write(self,name,raw):
        need(type(raw)is bytes and len(raw)<=MAX_CONTROL_FILE
             and re.fullmatch("[A-Za-z0-9_.-]+",name),"CONTROL_FILE_CAP")
        need(self.claimed+len(raw)<=MAX_CONTROL,"CONTROL_TOTAL_CAP");self.claimed+=len(raw)
        p=self.root/name
        with p.open("xb") as f:
            at=0
            while at<len(raw):
                n=f.write(raw[at:]);need(type(n)is int and n>0,"CONTROL_SHORT_WRITE");at+=n
            f.flush();os.fsync(f.fileno())
        need(p.read_bytes()==raw,"CONTROL_READBACK");p.chmod(0o400)
        pin={"name":name,"bytes":len(raw),"sha256":sha(raw)};self.records.append(pin);return pin
    def json(self,name,v):return self.write(name,canonical(v))

def output_usage(root):
    root=Path(root);stack=[root];total=0;cache=0;count=0;dirs=0
    while stack:
        p=stack.pop();dirs+=1;need(dirs<=512,"OUTPUT_DIRECTORY_CAP")
        for x in os.scandir(p):
            s=x.stat(follow_symlinks=False);count+=1;need(count<=16384,"OUTPUT_ENTRY_CAP")
            if stat.S_ISDIR(s.st_mode):stack.append(Path(x.path))
            else:
                need(stat.S_ISREG(s.st_mode),"OUTPUT_NONREGULAR")
                total+=s.st_size
                if "gpu-tmp" in Path(x.path).relative_to(root).parts:cache+=s.st_size
    need(total<=TOTAL_OUTPUT and cache<=MAX_CACHE,"OUTPUT_TOTAL_OR_CACHE_CAP")
    return {"bytes":total,"gpu_cache_bytes":cache,"entries":count,"directories":dirs}

def raw_inputs():
    job,jpin=json_pin(STAGE/"inputs/TRAINING_JOB.original.json",JOB_SHA,64*1024,33745)
    candidate,cpin=json_pin(STAGE/"inputs/LATEST_CANDIDATE.original.json",CANDIDATE_SHA,256*1024,219353)
    need(job["python"]==PYTHON and Path(job["runtime_directory"])==RUNTIME,"ORIGINAL_RUNTIME")
    need(candidate["candidate_id"]=="8fe51f354c8a75001b0948c3588cab7d62dcb54c90f932f32e7bf9eb1505bf5a"
        and candidate["parent_id"]==job["parent_id"] and candidate["adapter_sha256"]==LATEST_SHA,"FROZEN_CANDIDATE")
    need(candidate["price_input_profile"]==candidate["parent_price_input_profile"]==candidate["action_input_profile"]=="LEGACY_RAW_CAUSAL_QUOTES_V1","ORIGINAL_RAW_CODEC")
    need(len(job["runtime_sha256"])==122,"ORIGINAL_RUNTIME_INVENTORY")
    pins=[jpin,cpin];total=0
    for rel,h in sorted(job["runtime_sha256"].items()):
        p=Path(rel);need(not p.is_absolute() and ".." not in p.parts,"RUNTIME_RELATIVE")
        planned=(RUNTIME/p).lstat().st_size
        need(0<=planned<=256*1024**2 and total+planned<=512*1024**2,"RUNTIME_TOTAL_BYTE_CAP")
        total+=planned
        _,v=pinned(RUNTIME/p,h,planned,False,planned);pins.append(v)
    latest,lpin=pinned(STAGE/"inputs/LATEST_ADAPTER.original.safetensors",LATEST_SHA,16384,True,9988)
    parent,ppin=pinned(STAGE/"inputs/PARENT_ADAPTER.original.safetensors",PARENT_SHA,16384,True,9572)
    bm,bmpin=json_pin(STAGE/"inputs/BASE_MANIFEST.original.json",BASE_MANIFEST_SHA,8192,1416)
    runtime,rpin=json_pin(STAGE/"inputs/RUNTIME_BEFORE.original.json",ORIGINAL_RUNTIME_SHA,8192,5168)
    pins.extend((lpin,ppin,bmpin,rpin))
    from cycle_layout import load_original32
    def reader(path,h,n):return pinned(path,h,256*1024,True,n)[0]
    rows,original_binding=load_original32(STAGE/"inputs/original32",reader)
    return {"job":job,"candidate":candidate,"latest":latest,"parent":parent,"base_manifest":bm,
            "runtime_reference":runtime["runtime"],"rows":rows,"original_binding":original_binding,"pins":pins,
            "old_ACT_rows_opened":0,"new480_rows_opened":0,"tokenization_calls":0}
