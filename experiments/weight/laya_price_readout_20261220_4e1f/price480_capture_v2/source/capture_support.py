"""Shared strict I/O for prepared price480 capture. No model imports."""
from __future__ import annotations
import hashlib,json,os,re,stat,time
from pathlib import Path

STAGE=Path("/home/alex/wsp_laya_price480_stage_4e1f_20261220_v2")
OUT=Path("/home/alex/wsp_laya_price480_4e1f_20261220_v2")
PYTHON="/home/alex/.local/share/heptatrader/laya-runtime/venvs/20261021-rocm714-torch213-transformers5202/bin/python"
RUNTIME=Path("/home/alex/.local/share/heptatrader/laya-resident/releases/08082d837b9c3d27ed2dc8dd1c87250536880120abec26a9861f983e7c08e223")
UNIT="wsp-laya-price480-4e1f-20261220-v2.service"
PROFILE="WSP_LAYA_PRICE480_POCKET4_CAPTURE_V1"
JOB_SHA="6aa613e66402422a3a3e8061d5d4b64543579e4823518dd39cccd2d39131b5a5"
CANDIDATE_SHA="4e394fc98e2cce78629ca38f024b403f9fbcf236f5c521167a1dd6861e0ca6a9"
LATEST_SHA="94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0"
PARENT_SHA="52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73"
PARENT_MANIFEST_SHA="e95792264cb554d8d091d6d8e6ef65d68b293f8df2a9c29cb418e2251273f904"
CLOSED_SHA="450f0903302ff5d187d888e32a8aac69bfe8cb00eeaaa8c523cb8c11d1e41e19"
DATASET_SHA="3d433188692b36ae93cef13192a79397f64e256a6788e0adc401b188e47452e9"
BASE_MANIFEST_SHA="3e5ec6c86be1cfa0bad3835467a7dd4b06f59f76dc956e920a3fcd2de6428701"
KERNEL_SHA='d42101f7c2ae0e674cac376dafa9b48fc59d2e8e7e88cbb6c20134ef9bf82928'
PREVIOUS_INPUT_PINS={'inputs/CAPTURE72_BINDING.original.json': '2e54b03352a2f0106689ddd7c89f34e85d5d6f3cc5e8ba295bd601e64fb07ae0', 'inputs/CAPTURE72_MANIFEST.original.json': '275be5f17c125871fbc7cc319722336d00d0a53db55f8f86a9a0f92796284180', 'inputs/CAPTURE72_RUNTIME_BEFORE.original.json': 'b7766d222914ae2c69b6c7db20c3d54082e52658db4ddecd25138c104c3e097c', 'inputs/CAPTURE72_HEAD_MANIFEST.original.json': '1616fd793dd7328364d0c854152231712320af3f6299ee05389c7f5a0913d8ac'}
SOURCE_FILES=("capture_support.py","capture_owner.py","capture_worker.py","snapshot_heads.py","activation_capture_kernel.py")
MAX_CONTROL=2*1024**2
MAX_CONTROL_FILE=512*1024
TOTAL_OUTPUT=192*1024**2
MAX_CACHE=128*1024**2
MAX_LOG=1024**2
WORKER_SECONDS=540
UNIT_SECONDS=600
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
    need(r.get("schema")=="wsp.laya.price480.capture.request.v1" and r.get("profile")==PROFILE
      and r.get("approval")=="ROOT_APPROVED_480_FORWARD_CAPTURE_ONLY"
      and re.fullmatch("[0-9a-f]{40}",str(r.get("source_publication",""))),"EXPLICIT_CAPTURE_APPROVAL")
    need(set(r.get("sources",{}))==set(SOURCE_FILES),"SOURCE_CLOSURE")
    for name,h in r["sources"].items():
        need(re.fullmatch("[0-9a-f]{64}",h),"SOURCE_PIN")
        pinned(STAGE/name,h,128*1024,False)
    need(r["sources"]["activation_capture_kernel.py"]==KERNEL_SHA,"FROZEN_KERNEL")
    binding,bpin=json_pin(STAGE/"CAPTURE_BINDING.json",r["binding_sha256"],128*1024)
    need(binding.get("profile")==PROFILE and len(binding.get("rows",[]))==480,"FIXED_INPUT_BINDING")
    originals={"inputs/TRAINING_JOB.original.json":JOB_SHA,"inputs/LATEST_CANDIDATE.original.json":CANDIDATE_SHA,
               "inputs/LATEST_ADAPTER.original.safetensors":LATEST_SHA}
    originals.update(PREVIOUS_INPUT_PINS)
    need(r.get("input_sha256")==originals,"EXACT_ORIGINAL_INPUT_PINS")
    complete,staging_pin=json_pin(STAGE/"STAGING_COMPLETE.json",None,65536)
    need(complete.get("schema")=="wsp.laya.capture.staging-complete.v1"
         and complete.get("profile")==PROFILE and complete.get("request_sha256")==expected,"STAGE_NOT_COMPLETE")
    rows=complete.get("files",[])
    want={**r["sources"],**originals,"CAPTURE_BINDING.json":r["binding_sha256"],"REQUEST.json":expected}
    need(len(rows)==len(want)==14 and {x["name"]:x["sha256"] for x in rows}==want,"STAGING_COMPLETE_FILE_SET")
    for item in rows:
        pinned(STAGE/item["name"],item["sha256"],256*1024,False,item["bytes"])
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
         and candidate["parent_id"]==job["parent_id"]
         and candidate["adapter_sha256"]==LATEST_SHA,"FROZEN_CANDIDATE")
    pins=[jpin,cpin];total=0
    need(len(job["runtime_sha256"])==122,"ORIGINAL_RUNTIME_INVENTORY")
    for rel,h in sorted(job["runtime_sha256"].items()):
        p=Path(rel);need(not p.is_absolute() and ".." not in p.parts,"RUNTIME_RELATIVE")
        planned=(RUNTIME/p).lstat().st_size
        need(0<=planned<=256*1024**2 and total+planned<=512*1024**2,"RUNTIME_TOTAL_BYTE_CAP")
        total+=planned
        _,v=pinned(RUNTIME/p,h,planned,False,planned);pins.append(v)
    latest,lpin=pinned(STAGE/"inputs/LATEST_ADAPTER.original.safetensors",LATEST_SHA,16384,True,9988)
    parent,ppin=pinned(Path(job["parent_directory"])/"adapter.safetensors",PARENT_SHA,16384,True,9572)
    pm,pmpin=json_pin(Path(job["parent_directory"])/"candidate.json",PARENT_MANIFEST_SHA,1024**2)
    dataset,dpin=json_pin(job["dataset"],DATASET_SHA,8*1024**2,6280109)
    closed,sp=json_pin(job["closed_action_source"],CLOSED_SHA,2*1024**2,969972)
    bm,bmpin=json_pin(Path(job["base_directory"])/"base-manifest.json",BASE_MANIFEST_SHA,8192,1416)
    pins.extend((lpin,ppin,pmpin,dpin,sp,bmpin))
    previous={}
    for name,h in PREVIOUS_INPUT_PINS.items():
        value,v=json_pin(STAGE/name,h,256*1024)
        previous[name]=value;pins.append(v)
    need(len(closed["original_file_pins"])==116,"EXACT_116_SOURCE_PINS")
    original_receipts=[];issues=[];read_total=0;read_claimed=0
    for p in closed["original_file_pins"]:
        try:
            path=Path(p["path"])
            need(path.is_relative_to(Path(closed["evaluation_root"])),"HISTORICAL_RECEIPT_SCOPE")
            planned=path.lstat().st_size
            need(0<=planned<=8*1024**2 and read_claimed+planned<=128*1024**2,"HISTORICAL_RECEIPTS_TOTAL_CAP")
            read_claimed+=planned
            _,v=pinned(path,p["sha256"],planned,False,planned)
            read_total+=v["bytes"]
            original_receipts.append(v)
        except (OSError,ValueError) as exc:
            issues.append({"path":p["path"],"expected_sha256":p["sha256"],"exception_type":type(exc).__name__,"exception":str(exc)[:1024]})
    return {"job":job,"candidate":candidate,"parent_manifest":pm,"latest":latest,"parent":parent,
            "dataset":dataset,"closed":closed,"base_manifest":bm,"pins":pins,"previous":previous,
            "historical_original_receipts":original_receipts,"historical_original_issues":issues,
            "historical_original_read_bytes":read_total,"historical_original_read_bytes_claimed":read_claimed}

class BlockModelImports:
    def find_spec(self,fullname,path=None,target=None):
        if fullname.split(".")[0] in {"torch","laya","transformers","safetensors","numpy"}:
            raise ImportError("MODEL_PACKAGE_BEFORE_SANDBOX:"+fullname)
        return None

def prepare_rows(data,binding):
    # Original V6 training eligibility applies only to the original 32 rows.
    # Remaining 480 are immutable historical diagnostic inputs, not admitted training.
    import sys
    guard=BlockModelImports();sys.meta_path.insert(0,guard)
    try:
        from laya_cell.integrity import digest
        from laya_cell.dataset import rows_for_training
        from laya_cell.resident_training_v2 import timed_rows
        from laya_cell.resident_training_v3 import primary_rows
        from laya_cell.resident_training_v6 import check_training_rows
        from laya_cell.resident_row_accounting import row_id
        from laya_cell.resident_closed_action_training import check_source
        job,candidate=data["job"],data["candidate"]
        need(candidate["price_input_profile"]==candidate["parent_price_input_profile"]==candidate["action_input_profile"]=="LEGACY_RAW_CAUSAL_QUOTES_V1","RAW_INPUT_PROFILE")
        need(not data["historical_original_issues"],"HISTORICAL_116_ORIGINALS_INCOMPLETE")
        check_source(data["closed"],verify_originals=False)
        need(digest(data["base_manifest"])==candidate["base_id"] and data["parent_manifest"]["candidate_id"]==job["parent_id"],"BASE_PARENT_BINDING")
        rows,excluded=rows_for_training(data["dataset"],job["window"])
        rows=primary_rows(timed_rows(rows,data["dataset"]))
        need(len(rows)==512 and len({row_id(x) for x in rows})==512,"EXACT_ORIGINAL_PRICE512_POPULATION")
        previous=data["previous"]["inputs/CAPTURE72_BINDING.original.json"]
        previous_manifest=data["previous"]["inputs/CAPTURE72_MANIFEST.original.json"]
        need(len(previous["rows"])==72 and [x["kind"] for x in previous["rows"]]==["PRICE"]*32+["ACT"]*40,"PREVIOUS_CAPTURE_ROLE_ORDER")
        need(previous_manifest["model_forwards_started"]==previous_manifest["model_forwards_returned"]==72 and len(previous_manifest["records"])==937,"PREVIOUS_CAPTURE_COMPLETE")
        allowed=set(job["training_row_ids"])
        old_rows=[r for r in rows if row_id(r) in allowed]
        need(len(old_rows)==len(allowed)==32 and allowed==set(binding["excluded_previous_PRICE32_row_ids"]),"EXACT_OLD32_EXCLUSION")
        check_training_rows(old_rows,cutoff_ms=job["window"]["training_end_ms"])
        for row,wanted in zip(old_rows,previous["rows"][:32]):
            need({"kind":"PRICE","row_id":row_id(row),"input_id":digest(row["state"]),"target_class":row["target_class"]}=={key:wanted[key] for key in ("kind","row_id","input_id","target_class")},"PREVIOUS_PRICE32_IDENTITY")
        need([x["training_row_id"] for x in candidate["final_price_raw_forward_receipts"]]==[row_id(x) for x in old_rows],"ORIGINAL_PRICE_FORWARD_ORDER")
        rows=[r for r in rows if row_id(r) not in allowed]
        need(len(rows)==480 and len(binding["rows"])==480,"EXACT_REMAINING_PRICE480")
        seen=[]
        for row,wanted in zip(rows,binding["rows"]):
            identity={"kind":"PRICE","row_id":row_id(row),"input_id":digest(row["state"])}
            need(identity=={k:wanted[k] for k in identity} and row["target_class"]==wanted["target_class"],"ORDERED_INPUT_OR_TARGET_CHANGED")
            need(wanted["parent_correct"] is None and wanted["frozen_parent_probs"] is None,"PARENT_PREDICTION_UNAVAILABLE")
            seen.append(identity)
        need(binding["previous_capture_manifest_sha256"]==PREVIOUS_INPUT_PINS["inputs/CAPTURE72_MANIFEST.original.json"] and binding["previous_head_manifest_sha256"]==PREVIOUS_INPUT_PINS["inputs/CAPTURE72_HEAD_MANIFEST.original.json"],"PREVIOUS_CAPTURE_BINDING")
        return rows,{"ordered_rows":seen,"PRICE":480,"ACT":0,"reused_previous_PRICE":32,"new_forward_previous_PRICE":0,
          "excluded_previous_PRICE32_row_ids":[row_id(x) for x in old_rows],"excluded_price_records":len(excluded),
          "new_observations":0,"new_labels":0,"heldout_quality_claimed":False,"current_dataset_generation":False,
          "historical_receipts_verified":116,"source_population_refrozen":False,
          "parent_prediction_status":"UNAVAILABLE_NOT_COMPUTED","cross_run_bitwise_output_identity_claimed":False}
    finally:sys.meta_path.remove(guard)
