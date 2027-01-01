"""Future metadata-only, create-only, bounded current three-store observation.

No SDK/model/NumPy/Torch import, constructor, candidate creation, target-word
lowerer call or native call. The new IR copies the exact prior successful
stage's saved triples and binds the current full head; it computes no new word.
Root must supply a new metadata request identity.
Opening the original databases is query_only+immutable and only on held closed
inodes. This script does not manufacture the scientific admission.
"""
import time
START=time.monotonic()
import argparse,fcntl,hashlib,json,os,resource,signal,sqlite3,stat,sys
from pathlib import Path

def need(ok,code):
    if not ok:raise ValueError(code)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def wire(value):return (json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def due():need(time.monotonic()-START<45,"METADATA_FIXED_45_SECOND_DEADLINE")
def canonical(p):
    p=Path(p);need(p.is_absolute() and p.resolve()==p and not p.is_symlink(),"CANONICAL_ORIGINAL_PATH")
    return p
READ={"attempts":0,"completed":0,"bytes":0}
def observed(path,keep=False,limit=16*1024*1024):
    due();p=canonical(path);READ["attempts"]+=1
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        s=os.fstat(fd);need(stat.S_ISREG(s.st_mode) and 0<=s.st_size<=limit,"BOUNDED_REGULAR_INPUT")
        h=hashlib.sha256();chunks=[];n=0
        while True:
            due();raw=os.read(fd,1024*1024)
            if not raw:break
            h.update(raw);n+=len(raw);READ["bytes"]+=len(raw)
            need(READ["bytes"]<=2*1024*1024*1024,"METADATA_TOTAL_READ_CAP")
            if keep:chunks.append(raw)
        z=os.fstat(fd)
        ident=lambda x:(x.st_dev,x.st_ino,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
        need(ident(s)==ident(z) and n==s.st_size,"METADATA_STABLE_FILE")
        READ["completed"]+=1
        return {"path":str(p),"bytes":n,"sha256":h.hexdigest()},b"".join(chunks) if keep else None
    finally:os.close(fd)
def pinned(d,keep=False):
    a,raw=observed(d["path"],keep,limit=1024*1024*1024)
    need(a=={k:d[k] for k in ("path","bytes","sha256")},"EXACT_PINNED_INPUT_BYTES")
    return raw
def create(path,raw):
    due();p=canonical(path);need(len(raw)<=8*1024*1024,"METADATA_FILE_OUTPUT_CAP")
    p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb",closefd=False) as f:f.write(raw);f.flush();os.fsync(f.fileno())
    finally:os.close(fd)
    fd=os.open(p.parent,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
    d,back=observed(p,True)
    need(back==raw,"NEW_METADATA_ORIGINAL_BYTE_READBACK")
    return d
def snapshot(db,owner=False):
    expected=("head","versions","operations") if owner else (
      "artifacts","profiles","contexts","requests","costs","cursors","slots","versions","leases","execution_budgets")
    names={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    need(names==set(expected)|(set() if owner else {"sqlite_sequence"}),"ORIGINAL_SQL_SCHEMA_NAMES")
    state={}
    for name in expected:
        info=list(db.execute("PRAGMA table_info("+name+")"));columns=[r[1] for r in info]
        keys=[r[1] for r in sorted((r for r in info if r[5]),key=lambda r:r[5])]
        need(keys,"ORIGINAL_PRIMARY_KEY")
        rows=[dict(zip(columns,tuple(r))) for r in db.execute("SELECT * FROM "+name)]
        need(len(rows)<=12000,"SQL_ROW_CAP")
        rows.sort(key=lambda r:tuple(str(r[k]) for k in keys))
        state[name]={"columns":columns,"primary_key":keys,"rows":rows}
    seq={} if owner else {r[0]:r[1] for r in db.execute("SELECT name,seq FROM sqlite_sequence")}
    return state,seq

def main():
    p=argparse.ArgumentParser();p.add_argument("--request",required=True);p.add_argument("--request-sha256",required=True)
    a=p.parse_args()
    def stop(*_):raise TimeoutError("owner587 metadata fixed limit")
    signal.signal(signal.SIGALRM,stop);signal.signal(signal.SIGXCPU,stop)
    signal.setitimer(signal.ITIMER_REAL,max(.001,45-(time.monotonic()-START)))
    resource.setrlimit(resource.RLIMIT_CPU,(30,31));resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0));resource.setrlimit(resource.RLIMIT_FSIZE,(8*1024*1024,8*1024*1024))
    os.umask(0o077)
    d,raw=observed(a.request,True);need(d["sha256"]==a.request_sha256,"FIXED_METADATA_REQUEST")
    q=json.loads(raw)
    need(q.get("schema")=="hepta.target-word.original-owner587.metadata-request.v1"
         and q.get("metadata_only_admitted") is True and q.get("scientific_execution_admitted") is False,
         "METADATA_ONLY_ROOT_REQUEST")
    out=canonical(q["output_root"]);need(not out.exists(),"NEW_METADATA_IDENTITY_NO_OVERWRITE")
    out.mkdir(mode=0o700,parents=False,exist_ok=False)
    create(out/"INTENT.private.json",wire({"request":d,"pid":os.getpid(),"metadata_only":True,
      "SDK_imports":0,"native_calls":0,"model_calls":0,"automatic_retry":False}))
    locks=[];bindings={};immutable=[];error=None
    try:
        need(type(q["immutable_bindings"]) is list and len(q["immutable_bindings"])<=1800,"FINITE_METADATA_CLOSURE")
        paths=set()
        for item in q["immutable_bindings"]:
            need(item["path"] not in paths,"UNIQUE_IMMUTABLE_BINDINGS");paths.add(item["path"])
            pinned(item);immutable.append({k:item[k] for k in ("path","bytes","sha256")})
        sf=json.loads(pinned(q["source_freeze"],True))
        need(sf["schema"]=="hepta.target-word.original-owner587.source-freeze.v1","CURRENT_NEW_SOURCE_FREEZE")
        basis=json.loads(pinned(q["runtime_basis"],True))
        need(q["runtime_basis"]["sha256"]=="b5c47132632d6005628d2ee559e8cad89ab9c016ba6f0556405cac2954e8cc0a"
             and sys.version==basis["actual_environment"]["python"]
             and sys.executable==basis["actual_environment"]["executable"]
             and sys.flags.isolated==1 and sys.dont_write_bytecode
             and not any(n in sys.modules for n in ("hepta","numpy","torch")),
             "ORIGINAL_INTERPRETER_NO_SDK_OR_NUMERIC_IMPORTS")
        need(len(basis["runtime_key_files"])==92,"ORIGINAL_KEY_RUNTIME_COUNT")
        for key in basis["runtime_key_files"]:pinned(key)
        cf=json.loads(pinned(q["compiler_freeze"],True))
        need(q["compiler_freeze"]["sha256"]=="f5393ea9b18305606dde82af70cbd2310ddebb7edc012df7ae95c971b11e2aee"
             and cf["source_commit"]=="329f2fa161091262ae6f24bff91256a66047e4f5"
             and cf["selected_files"]==492 and cf["selected_bytes"]==30163227,"ORIGINAL_COMPILER_492_IDENTITY")
        compiler=canonical(cf["compiler_root"])
        for item in cf["files"]:
            rel=Path(item["path"])
            need(not rel.is_absolute() and ".." not in rel.parts
                 and item["absolute_path"]==str(compiler/rel),"COMPILER_CANONICAL_ORIGINAL_PATH")
            pinned({"path":item["absolute_path"],"bytes":item["bytes"],"sha256":item["sha256"]})
        supplement=json.loads(pinned(q["compiler_resource_supplement"],True))
        need(q["compiler_resource_supplement"]["sha256"]=="52874888062453912b66378f78dcf7616e5902632a72d2ccae0be86999849c33",
             "ORIGINAL_SOURCE_MARKER_SUPPLEMENT")
        pinned(supplement["marker"])
        source=canonical(q["source_root"])
        for item in sf["files"]:
            rel=Path(item["path"]);need(not rel.is_absolute() and ".." not in rel.parts,"SOURCE_RELATIVE_PATH")
            pinned({"path":str(source/rel),"bytes":item["bytes"],"sha256":item["sha256"]})
        # Original byte-only input closure: 11 parts / 9 snapshot matrices, two
        # adapters, manifest and the exact old source modules. No tensor or F32
        # deserialization, caches, logits, labels or evaluation rows.
        copied={r["relative_path"]:r for r in basis["copied_outputs"]}
        need(len(copied)==len(basis["copied_outputs"]),"UNIQUE_ORIGINAL_COPIED_INPUT_PATHS")
        required=["inputs/snapshot/MANIFEST.json","inputs/CHILD.adapter.safetensors",
                  "inputs/DIRECT_RIDGE.adapter.safetensors"]
        required += [r for r in copied if r.startswith("inputs/snapshot/") and r.endswith(".f32le")]
        required += ["source_bundle/source/"+name for name in
                     ("pocket_scorer3_bytes.py","pocket_factor_owner.py","original_parent_budget.py","original_norm_receiver.py")]
        required += ["source_bundle/upstream_runtime/"+name for name in
                     ("paged_owner.py","owner_metadata_v2.py","native_owner_integration.py","f32_page.py","leased_backend.py","word_patch.py")]
        required += ["source_bundle/upstream_pocket/"+name for name in
                     ("original_source/model.py","original_source/resident_model.py","original_source/integrity.py",
                      "original_source/tokenizer.py","bridge/deployed_oracles.py","bridge/act_contract.py","bridge/act_numeric.py")]
        need(sum(r.endswith(".f32le") for r in required)==11,"ELEVEN_ORIGINAL_SNAPSHOT_PARTS")
        input_root=Path(q["runtime_basis"]["path"]).parent
        for rel in required:
            item=copied[rel]
            need(item["path"]==str(input_root/rel),"EXACT_ORIGINAL_INPUT_PATH")
            pinned(item)
        old=json.loads(pinned(q["previous_transaction_result"],True))
        config=json.loads(pinned(q["previous_transaction_config"],True))
        qual=json.loads(pinned(q["parameter_qualification_result"],True))
        need(q["previous_transaction_result"]["sha256"]=="558d7b80b45a7e145909885fdd9f3b22783fd17d56234a5f6170552c3287fc41"
             and old["phase_config"]==q["previous_transaction_config"],"FIXED_PRIOR_TRANSACTION")
        previous_head=next(x for x in old["case_results"] if x["selection"]=="DIRECT_RIDGE")["decision"]["head"]
        roots={"parameter":Path("/home/qian-qi/HeptaRuntimeTasks/wsp-pocket768-sdk-route-bd719729-v4/native_service"),
               "norm":Path("/home/qian-qi/HeptaRuntimeTasks/wsp-dyadic-norm90-bd719729-20261231-v4.qualification_r2_once/phase/sdk_store")}
        ownerpath=canonical(config["output_root"])/"DIRECT_RIDGE.owner.sqlite"
        expected_paths={"parameter":roots["parameter"]/"state.sqlite3","norm":roots["norm"]/"state.sqlite3","owner":ownerpath}
        need(q["current_SQL_paths"]=={k:str(v) for k,v in expected_paths.items()},"THREE_SOURCE_DERIVED_SQL_PATHS")
        identities=set()
        for label,path in expected_paths.items():
            due();canonical(path)
            need(not Path(str(path)+"-wal").exists() and not Path(str(path)+"-shm").exists(),"QUIESCENT_CLOSED_SQL")
            fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC);locks.append(fd)
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            st=os.fstat(fd);ident=(st.st_dev,st.st_ino)
            need(ident not in identities,"THREE_DISTINCT_SQL_INODES");identities.add(ident)
            sql,sqlraw=observed(path,True)
            db=sqlite3.connect("file:"+str(path)+"?mode=ro&immutable=1",uri=True)
            try:
                db.execute("PRAGMA query_only=ON")
                need(db.execute("PRAGMA integrity_check").fetchone()==("ok",),"CURRENT_SQL_INTEGRITY")
                tables,seq=snapshot(db,label=="owner")
            finally:db.close()
            need(observed(path,True)[1]==sqlraw,"SQL_BEFORE_AFTER_READ_IDENTICAL")
            create(out/"SQL_RAW.private"/(label+".sqlite3"),sqlraw)
            logical=create(out/(label+".LOGICAL_ROWS.private.json"),wire({"tables":tables,"sqlite_sequence":seq}))
            immutable.append(logical);inventory=None;head_hash=None
            if label=="owner":
                need(len(tables["head"]["rows"])==1,"ONE_ORIGINAL_OWNER_HEAD")
                head=json.loads(tables["head"]["rows"][0]["body"])
                canonical_wire=lambda v:json.dumps(v,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
                need(canonical_wire(head)==canonical_wire(previous_head),"ORIGINAL_COMPLETE_READY_HEAD_UNCHANGED")
                need(head["state"]=="ready" and head["reservation"] is None and head["pending_stage"] is None
                     and head["candidate_artifact"] is None and type(head["generation"]) is int
                     and 0<=head["generation"]<2**63 and type(head["epoch"]) is int and 0<=head["epoch"]<=2**64-3,
                     "CURRENT_HEAD_AND_TWO_EPOCH_RESERVE")
                need(all(r["phase"]=="complete" and r["reply"] is not None for r in tables["operations"]["rows"]),
                     "NO_OLD_UNCONFIRMED_OWNER_OPERATION")
                head_hash=sha(canonical_wire(head))
            else:
                leases=tables["leases"]["rows"]
                need(len(leases)==4 and all(x["active"]==0 for x in leases),"FOUR_EXISTING_RELEASED_LEASES")
                if label=="norm":
                    need(sql["bytes"]==1085440 and sql["sha256"]=="d43979550ba8809f4b7ae744930ca17ea393245e975e2d72ffa9bb12a7e47429",
                         "EXACT_SAVED_POST_582_NORM_SQL")
                else:
                    wanted={x["released_qualification_lease"]["id"] for x in qual["subjects"].values()}
                    wanted|={x["id"] for x in old["new_leases"].values()}
                    need({x["id"] for x in leases}==wanted,"ONLY_THE_PRIOR_QUALIFICATION_AND_TRANSACTION_LEASES")
                files=[];total=0
                hashes={r["sha256"] for r in tables["artifacts"]["rows"]}
                need(len(hashes)<=4096,"OLD_ARTIFACT_COUNT_CAP")
                for digest in sorted(hashes):
                    item,_=observed(roots[label]/"artifacts"/digest)
                    need(item["sha256"]==digest,"ALL_ORIGINAL_ARTIFACT_BYTES")
                    files.append(item);total+=item["bytes"]
                    need(total<=64*1024*1024,"OLD_ARTIFACT_BYTE_CAP")
                inventory=create(out/(label+".ARTIFACT_INVENTORY.private.json"),wire({"files":files,"bytes":total}))
                immutable.append(inventory)
            bindings[label]={"SQL":sql,"logical_rows":logical,"artifact_inventory":inventory,"head_sha256":head_hash}
        # Existing successful stage already retained the exact 768 triples.
        # Copy them into a NEW request identity; do not regenerate a candidate,
        # decode an adapter, call FixedPlan/lower_ir, or replay the old stage.
        prior_case=next(x for x in old["case_results"] if x["selection"]=="DIRECT_RIDGE")
        edits=prior_case["stage"]["edits"];sealed=previous_head["tensor_binding"]
        ow=lambda v:json.dumps(v,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
        need(type(edits) is list and len(edits)==768
             and all(type(e) is list and len(e)==3 and all(type(w) is int for w in e) for e in edits)
             and [e[0] for e in edits]==list(range(768))
             and all(0<=w<2**32 and (w&0x7f800000)!=0x7f800000 for e in edits for w in e[1:])
             and sha(ow(edits)+b"\n")==sealed["write_set_sha256"],"EXACT_PRIOR_SAVED_TRIPLES_AND_NEWLINE_DIGEST")
        need(sealed["starting_child_adapter_sha256"]=="94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0"
             and sealed["selected_adapter_sha256"]=="02c7c02a25a8326ebc491ac0e3d96f202359c561bee89feec25ad152e4132d86"
             and sealed["a_span"]==[6912,9984] and sealed["shape"]==[1,768],"EXACT_ORIGINAL_SAVED_A_SCOPE")
        ir={"schema":"hepta.pocket.scorer3.target-word-ir.v1","selection":"DIRECT_RIDGE",
          "stage_key":"target-word-owner587-bd719729-v3/DIRECT_RIDGE/stage","expected_head":previous_head,
          "factor":{"name":"model.scorer.3.A","dtype":"f32le","shape":[1,768],"bytes":3072,
                    "adapter_byte_span":sealed["a_span"]},"edits":edits,
          "candidate_a_sha256":sealed["selected_a_sha256"],"selected_adapter_sha256":sealed["selected_adapter_sha256"],
          "starting_child_adapter_sha256":sealed["starting_child_adapter_sha256"],
          "fixed_plan_write_set_sha256":sealed["write_set_sha256"],"owner_write_set_sha256":sha(ow(edits)),
          "numeric_contract_sha256":sealed["numeric_contract_sha256"],
          "supplemental_numeric_evidence_sha256":"7800927c6e20769e772046070e5a8efb0e0a5002af0c349708d25d5b9fa7bb81",
          "mode":"buffer","always_restore":True,"production_adoption_admitted":False}
        ir_descriptor=create(out/"TARGET_WORD_IR.private.json",ow(ir));immutable.append(ir_descriptor)
        result={"schema":"hepta.target-word.original-owner587.current-binding.v1","metadata_pass":True,
          "source_freeze_sha256":q["source_freeze"]["sha256"],"current_store_bindings":bindings,
          "immutable_bindings":immutable,"SDK_imports":0,"SDK_constructors":0,"native_calls":0,"model_calls":0,
          "scientific_execution_admitted":False,"target_word_ir_generated":True,"target_word_ir":ir_descriptor,
          "saved_edit_triples_copied":768,"new_target_word_values_computed":0,
          "adapter_binary_arrays_decoded":0,"original_FixedPlan_or_lowerer_called":False,"new_candidate_created":False,
          "supplemental_digest_scope":"historical_582_result_identity_only_not_new_fact_or_authority",
          "read_counts":dict(READ),"actual_python":sys.version,"actual_executable":sys.executable,
          "runtime_key_files_verified":92,"compiler_original_files_verified":492,
          "original_input_source_files_verified":len(required),"original_snapshot_parts_hashed_not_decoded":11,
          "elapsed_before_result_fsync_seconds":time.monotonic()-START,
          "CPU_since_process_start_prefix_seconds":resource.getrusage(resource.RUSAGE_SELF).ru_utime+resource.getrusage(resource.RUSAGE_SELF).ru_stime,
          "timing_origins_differ_do_not_add":True}
        create(out/"CURRENT_BINDING.private.json",wire(result));due()
    except BaseException as exc:
        error={"type":type(exc).__name__,"message":str(exc)}
        try:create(out/"FAILED.private.json",wire({"metadata_pass":False,"error":error,"read_counts":READ,
          "SDK_imports":0,"native_calls":0,"scientific_execution_admitted":False,"automatic_retry":False}))
        except BaseException:pass
        raise
    finally:
        while locks:
            fd=locks.pop()
            try:fcntl.flock(fd,fcntl.LOCK_UN)
            finally:os.close(fd)
    return 0

if __name__=="__main__":raise SystemExit(main())
