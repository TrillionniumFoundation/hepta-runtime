# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Unique saved-byte and environment binding; no numerical imports or execution."""
import base64, gzip, hashlib, io, json, os, stat, sys, time
from pathlib import Path

REQ = PRELOADED_REQUEST
PLAN = REQ["plan"]
STARTED = METADATA_STARTED
DEADLINE = METADATA_DEADLINE
ROOT = Path(PLAN["output_root"])
PAYLOAD = Path(PLAN["input_root"])
COUNTS = {"source_files_written": 0, "original_file_reads_completed": 0,
          "original_bytes_hashed": 0, "runtime_files_hashed": 0,
          "runtime_bytes_hashed": 0, "child_base64_decodes": 0,
          "snapshot_part_copies": 0, "selected_adapter_copies": 0,
          "tensor_payload_decodes": 0, "label_values_consumed": 0,
          "torch_numpy_imports": 0, "model_forwards": 0, "native_calls": 0,
          "compiler_calls": 0, "training_calls": 0, "RNG_calls": 0}
INPUTS, RUNTIME, OUTPUTS = [], [], []
CACHE = {}
def sha(raw):
    return hashlib.sha256(raw).hexdigest()
def due():
    if time.monotonic() >= DEADLINE:
        raise TimeoutError("metadata absolute deadline")
def audit(event, args):
    if event == "import" and args and str(args[0]).split(".")[0] in {
            "torch", "numpy", "scipy", "ctypes", "random", "secrets",
            "subprocess", "multiprocessing"}:
        raise PermissionError("forbidden numerical/native/process import")
    if event in {"subprocess.Popen", "os.system", "os.fork", "os.posix_spawn",
                 "socket.connect", "socket.bind", "ctypes.dlopen"}:
        raise PermissionError("metadata-only operation")
sys.addaudithook(audit)
def safe_rel(name):
    p=Path(name)
    if p.is_absolute() or any(x in {"", ".", ".."} for x in p.parts):
        raise ValueError("relative member path required")
    return p
def fsync_dir(p):
    fd=os.open(p, os.O_RDONLY|os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)
def create(name, raw):
    due()
    if not isinstance(raw, bytes): raise TypeError("raw bytes required")
    if sum(x["bytes"] for x in OUTPUTS) + len(raw) > PLAN["limits"]["output_bytes"]:
        raise ValueError("metadata output byte cap")
    p=ROOT/safe_rel(name)
    p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd=os.open(p, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb",closefd=False) as f:
            f.write(raw); f.flush(); os.fsync(f.fileno())
    finally: os.close(fd)
    fsync_dir(p.parent)
    with p.open("rb") as f: check=f.read(len(raw)+1)
    if check != raw: raise ValueError("written bytes differ")
    row={"path":str(p),"relative_path":str(safe_rel(name)),
         "bytes":len(raw),"sha256":sha(raw)}
    OUTPUTS.append(row)
    due()
    return row
def pack(value):
    return (json.dumps(value,sort_keys=True,indent=2,ensure_ascii=False)+"\n").encode("utf-8")
def read_fixed(path, desc, runtime=False, retain=True):
    due()
    p=Path(path)
    if not p.is_absolute(): raise ValueError("absolute source path required")
    resolved=str(p.resolve(strict=True))
    st0=p.stat()
    if not stat.S_ISREG(st0.st_mode) or st0.st_size != desc["bytes"]:
        raise ValueError("source regular size mismatch: "+str(p))
    h=hashlib.sha256()
    chunks=[]; n=0
    with p.open("rb") as f:
        before=os.fstat(f.fileno())
        while True:
            due()
            chunk=f.read(1024*1024)
            if not chunk: break
            n+=len(chunk)
            if n>desc["bytes"]: raise ValueError("source grew")
            h.update(chunk)
            if retain: chunks.append(chunk)
        after=os.fstat(f.fileno())
    st1=p.stat()
    key=lambda st:(st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
    if (key(before)!=key(after) or key(st0)!=key(st1) or key(before)!=key(st0)
            or str(p.resolve(strict=True))!=resolved):
        raise ValueError("source changed during read")
    if n!=desc["bytes"] or h.hexdigest()!=desc["sha256"]:
        raise ValueError("source hash mismatch: "+str(p))
    row={"path":str(p),"resolved_path":resolved,"bytes":n,"sha256":h.hexdigest(),
         "read_only":True,"stable_stat_before_after":True}
    if runtime:
        RUNTIME.append(row); COUNTS["runtime_files_hashed"]+=1
        COUNTS["runtime_bytes_hashed"]+=n
    else:
        INPUTS.append(row); COUNTS["original_file_reads_completed"]+=1
        COUNTS["original_bytes_hashed"]+=n
    return b"".join(chunks) if retain else None
def read_once(path,desc):
    path=str(path)
    if path not in CACHE: CACHE[path]=read_fixed(path,desc)
    raw=CACHE[path]
    if len(raw)!=desc["bytes"] or sha(raw)!=desc["sha256"]:
        raise ValueError("same path with conflicting descriptor")
    return raw
def safetensor_header(raw):
    if len(raw)<8: raise ValueError("short safetensors")
    n=int.from_bytes(raw[:8],"little")
    if not 1<=n<=65536 or 8+n>len(raw): raise ValueError("header bound")
    doc=json.loads(raw[8:8+n])
    rows=[]
    for name,value in doc.items():
        if name=="__metadata__": continue
        if not isinstance(value,dict) or value.get("dtype")!="F32":
            raise ValueError("unexpected factor dtype")
        lo,hi=value["data_offsets"]
        if type(lo)is not int or type(hi)is not int or not 0<=lo<=hi<=len(raw)-8-n:
            raise ValueError("factor span")
        rows.append({"name":name,"shape":value["shape"],"dtype":value["dtype"],
                     "span":[8+n+lo,8+n+hi],"bytes":hi-lo,
                     "sha256":sha(raw[8+n+lo:8+n+hi])})
    return sorted(rows,key=lambda x:x["name"])
def run():
    due()
    if not sys.flags.isolated or not sys.flags.dont_write_bytecode or sys.flags.optimize:
        raise ValueError("isolated -I -B unoptimized interpreter required")
    if sys.byteorder!="little" or os.uname().machine!="x86_64":
        raise ValueError("fixed little endian x86_64 metadata epoch required")
    ROOT.mkdir(mode=0o700,exist_ok=False)
    fsync_dir(ROOT.parent)
    create("metadata_source.py",REQ["source"].encode("utf-8"))
    create("METADATA_PLAN.json",pack(PLAN))
    bundle=REQ["bundle"]
    freeze_raw=bundle["SOURCE_FREEZE.json"].encode("utf-8")
    if sha(freeze_raw)!=PLAN["source_freeze_sha256"]:
        raise ValueError("source freeze identity")
    freeze=json.loads(freeze_raw)
    expected={x["path"]:x for x in freeze["files"]}
    if len(expected)!=25 or set(bundle)!=set(expected)|{"SOURCE_FREEZE.json","INDEPENDENT_SOURCE_REVIEW.json"}:
        raise ValueError("exact source bundle membership")
    review_raw=bundle["INDEPENDENT_SOURCE_REVIEW.json"].encode("utf-8")
    if sha(review_raw)!=PLAN["source_review_sha256"]:
        raise ValueError("source review identity")
    review=json.loads(review_raw)
    if (review.get("review_pass") is not True or
            review.get("source_freeze_sha256")!=PLAN["source_freeze_sha256"] or
            review.get("scientific_execution_admitted") is not False):
        raise ValueError("source-only review boundary")
    for name,text in bundle.items():
        raw=text.encode("utf-8")
        if name in expected and (len(raw)!=expected[name]["bytes"] or sha(raw)!=expected[name]["sha256"]):
            raise ValueError("source bytes mismatch")
        create("source_bundle/"+name,raw)
        COUNTS["source_files_written"]+=1
    old_freeze=read_once(PLAN["r5_freeze"]["path"],PLAN["r5_freeze"])
    old_freeze_doc=json.loads(old_freeze)
    portable=read_once(PAYLOAD/"PORTABLE_MANIFEST.private.json",PLAN["portable_manifest"])
    portable_doc=json.loads(portable)
    source_map={x["name"]:x for x in portable_doc["files"]}
    if len(source_map)!=758 or len(portable_doc["files"])!=758:
        raise ValueError("758 entries plus manifest itself are 759 files")
    if sum(x["bytes"] for x in source_map.values())!=portable_doc["uncompressed_original_input_bytes"]:
        raise ValueError("complete original byte total")
    for member,desc in source_map.items():
        read_once(PAYLOAD/safe_rel(member),desc)
    if len(CACHE)!=760: raise ValueError("758 members plus two original metadata reads")
    create("original_metadata/R5_SOURCE_FREEZE.json",old_freeze)
    create("original_metadata/PORTABLE_MANIFEST.private.json",portable)
    snapshot=read_once(PAYLOAD/"snapshot/MANIFEST.json",PLAN["snapshot_manifest"])
    sm=json.loads(snapshot)
    if len(sm["tensors"])!=9 or sm["latest_adapter_sha256"]!=PLAN["child_sha256"]:
        raise ValueError("snapshot fixed child/tensor identity")
    if sm["parent_adapter_sha256"]!=PLAN["parent_adapter_sha256"]:
        raise ValueError("original parent adapter anchor")
    create("inputs/snapshot/MANIFEST.json",snapshot)
    capture_desc=source_map["capture/action_inputs.private.json.gz"]
    if capture_desc!=PLAN["capture"]: raise ValueError("capture manifest exact descriptor")
    capture=read_once(PAYLOAD/capture_desc["name"],capture_desc)
    with gzip.GzipFile(fileobj=io.BytesIO(capture)) as f:
        capture_json=f.read(16*1024*1024+1)
        if len(capture_json)>16*1024*1024 or f.read(1):
            raise ValueError("capture uncompressed cap")
    capture_doc=json.loads(capture_json)
    if capture_doc.get("schema")!="wsp.fixed72.action-diagnostic-inputs.v1":
        raise ValueError("capture schema")
    if capture_doc.get("latest_adapter_sha256")!=PLAN["child_sha256"]:
        raise ValueError("capture child identity")
    if capture_doc.get("parent_adapter_sha256")!=PLAN["parent_adapter_sha256"]:
        raise ValueError("capture parent identity")
    child=base64.b64decode(capture_doc["latest_adapter_safetensors_b64"],validate=True)
    COUNTS["child_base64_decodes"]+=1
    if len(child)!=9988 or sha(child)!=PLAN["child_sha256"]:
        raise ValueError("exact child serialized bytes")
    create("inputs/CHILD.adapter.safetensors",child)
    headers={"CHILD":safetensor_header(child)}
    del capture_doc,capture_json
    for tensor in sm["tensors"]:
        chunks=[]; offset=0
        for part in tensor["parts"]:
            rel="snapshot/"+part["name"]
            desc=source_map[rel]
            if part["offset"]!=offset or desc["bytes"]!=part["bytes"] or desc["sha256"]!=part["sha256"]:
                raise ValueError("snapshot manifest part relation")
            raw=read_once(PAYLOAD/rel,desc)
            create("inputs/"+rel,raw)
            COUNTS["snapshot_part_copies"]+=1
            chunks.append(raw);offset+=len(raw)
        joined=b"".join(chunks)
        if len(joined)!=tensor["bytes"] or sha(joined)!=tensor["sha256"]:
            raise ValueError("whole snapshot tensor identity")
    if COUNTS["snapshot_part_copies"]!=11: raise ValueError("eleven source parts")
    for arm,desc in PLAN["selected_adapters"].items():
        raw=read_once(desc["path"],desc)
        create("inputs/"+arm+".adapter.safetensors",raw)
        headers[arm]=safetensor_header(raw)
        COUNTS["selected_adapter_copies"]+=1
    if set(headers)!={"CHILD","DIRECT_RIDGE","BP_FIXED_BRIER"}:
        raise ValueError("fixed selected adapters")
    child_headers={x["name"]:x for x in headers["CHILD"]}
    for arm,rows in headers.items():
        if len(rows)!=6 or {x["name"] for x in rows}!=set(child_headers):
            raise ValueError("fixed factor header set")
        for row in rows:
            old=child_headers[row["name"]]
            if row["shape"]!=old["shape"] or row["dtype"]!=old["dtype"] or row["span"]!=old["span"]:
                raise ValueError("candidate factor layout changed")
            if row["name"]!="model.scorer.3.A" and row["sha256"]!=old["sha256"]:
                raise ValueError("candidate changed a fixed factor")
    if child_headers["model.scorer.3.A"]["shape"]!=[1,768]:
        raise ValueError("actual scorer3 A shape")
    runtime=old_freeze_doc["bound_files"]
    runtime=[x for x in runtime if x["role"]=="runtime_key_file"]
    if runtime!=PLAN["runtime_key_files"] or len(runtime)!=92:
        raise ValueError("original runtime descriptor set")
    for desc in runtime: read_fixed(desc["path"],desc,runtime=True,retain=False)
    if sys.version!=old_freeze_doc["environment"]["python"] or sys.executable!=PLAN["python"]:
        raise ValueError("actual interpreter epoch mismatch")
    forbidden={"torch","numpy","scipy","ctypes","random","secrets","subprocess","multiprocessing"}
    if forbidden.intersection(sys.modules): raise ValueError("forbidden module loaded")
    result={"schema":"hepta.pocket.scorer3.saved-byte-binding.v1",
      "status":"completed_metadata_only","scientific_execution_admitted":False,
      "production_adoption_count":0,"source_freeze_sha256":PLAN["source_freeze_sha256"],
      "source_review_sha256":PLAN["source_review_sha256"],
      "old_r5_execution_replayed":False,"old_unknown_leases_reused":False,
      "new_lease_acquired":False,"source_bundle_imported_or_compiled":False,
      "capture_handling":"bounded gzip+JSON; only named serialized child field base64-decoded; no label or tensor feature consumed",
      "actual_environment":{"python":sys.version,"executable":sys.executable,
          "byteorder":sys.byteorder,"uname":list(os.uname()),"isolated":bool(sys.flags.isolated),
          "versions_from_bound_original_metadata":old_freeze_doc["environment"]["distribution_versions_metadata_only"],
          "runtime_key_file_count":len(RUNTIME),"torch_numpy_imported":False,
          "full_runtime_image_byte_identity_claimed":False},
      "inputs":INPUTS,"runtime_key_files":RUNTIME,"factor_header_identities":headers,
      "counts":COUNTS,"copied_outputs":OUTPUTS.copy(),
      "elapsed_before_terminal_fsync":time.monotonic()-STARTED,
      "deadline_seconds":PLAN["limits"]["wall_seconds"],
      "counter_failure_semantics":"completed file/batch lower bounds; a partial failure is not zero work"}
    create("ACTUAL_INPUT_ENVIRONMENT_BINDING.json",pack(result))
    fsync_dir(ROOT)
    due()
    print(json.dumps({"status":"completed_metadata_only","output_root":str(ROOT),
      "binding_bytes":OUTPUTS[-1]["bytes"],"binding_sha256":OUTPUTS[-1]["sha256"],
      "elapsed_including_binding_fsync":time.monotonic()-STARTED,"counts":COUNTS},
      sort_keys=True),flush=True)
    due()
run()
