"""Actual A/B of original R3 materialization and explicit single-working profile."""
from __future__ import annotations
import argparse,ast,base64,gzip,hashlib,importlib.util,json,os,signal,subprocess,sys,time,types
from pathlib import Path

SOURCE_HEAD="3c3ec9c2b7e84bbf8fcc331704395ef9fb691186"
SOURCE_TREE="ded40a3fbe5edc83a0b9ae56b5b1927fe65b2b53"
SOURCE_PARENTS=["0f72a0a8c777c1c0545f83ee7d23b51299517ed7","4cb9f5beb73fe82394f38f5568a225419fc8ad80"]
SOURCE_FILES=29893
SOURCE_BYTES=1185697089
FINAL_FILES=13387
PREPARE_PIN={"bytes":67008,"sha256":"8c5296352b5f31fe40c4a41c5161468e44b12a630db8277504ac466d6fc7e2bd"}
HELPER_PIN={"bytes":39455,"sha256":"cbc15d5141eae343393f4939b91511590fae19c40eaca26d3fe31a211f326b49"}
HELPER=Path(__file__).with_name("hia_native_single_working_source.py")
HELPER_RAW=HELPER.read_bytes()
assert {"bytes":len(HELPER_RAW),"sha256":hashlib.sha256(HELPER_RAW).hexdigest()}==HELPER_PIN
m=types.ModuleType("actual_single_working_profile")
m.__file__=str(HELPER.absolute())
exec(compile(HELPER_RAW,m.__file__,"exec"),m.__dict__)

def need(ok,message):
    if not ok:raise ValueError(message)

def write(path,value):
    raw=m.canonical(value)
    with path.open("xb") as out:out.write(raw);out.flush();os.fsync(out.fileno())
    need(path.read_bytes()==raw,"complete report readback")
    return m.pin(raw)

def packed(path,value):
    raw=m.canonical(value);compressed=gzip.compress(raw,mtime=0)
    with path.open("xb") as out:out.write(compressed);out.flush();os.fsync(out.fileno())
    need(gzip.decompress(path.read_bytes())==raw,"full compressed inventory readback")
    return {"path":str(path),"compressed":m.pin(compressed),"decoded":m.pin(raw)}

def original_prepare(source):
    with m.Tree(source) as tree:
        module=m.load_module(tree,".github/scripts/hia_native_prepare.py",PREPARE_PIN)
    for name in ("proc_table","Owner"):
        original=next(n for n in ast.parse((source/".github/scripts/hia_native_prepare.py").read_bytes()).body if getattr(n,"name",None)==name)
        copied=next(n for n in ast.parse(HELPER.read_bytes()).body if getattr(n,"name",None)==name)
        need(ast.dump(original,include_attributes=False)==ast.dump(copied,include_attributes=False),
             "original owner complete AST changed")
    return module

def owned(command,evidence,seconds,*,cwd=None):
    evidence.mkdir(mode=0o700)
    owner=m.Owner();child=None;error=None;cleanup=None
    start=time.monotonic()
    try:
        child=owner.launch("child",command,evidence,cwd=cwd)
        while child.returncode is None:
            owner.tick()
            if owner.interrupted:raise InterruptedError("diagnostic interrupted")
            if time.monotonic()-start>=seconds:raise TimeoutError("original arm work deadline")
            time.sleep(0.02)
        need(child.returncode==0,"actual child returned "+str(child.returncode))
        need(owner.observed_echild,"actual child left an owned descendant")
        need(time.monotonic()-start<seconds,"late child completion")
    except BaseException as caught:error=caught
    finally:
        work_elapsed=time.monotonic()-start
        try:cleanup=owner.cleanup()
        finally:owner.close()
    streams={}
    for name in ("stdout","stderr"):
        path=evidence/("child."+name)
        if path.exists():
            with m.Tree(evidence) as tree:
                raw,_=tree.raw(path.name)
            streams[name]={"path":str(path),**m.pin(raw)}
    result={"command":command,"work_seconds":seconds,"cleanup_seconds":3,
            "work_elapsed_seconds":work_elapsed,"elapsed_seconds":time.monotonic()-start,
            "returncode":child.returncode if child else None,"cleanup":cleanup,
            "events":owner.events,"error":None if error is None else type(error).__name__+": "+str(error),
            "streams":streams,"status":"PASS" if error is None and cleanup["complete"] else "HOLD"}
    write(evidence/"owner.json",result)
    return result

def candidate(source,output):
    # This is a named new launcher, not a replacement or monkeypatch of an old reader.
    started=time.monotonic();deadline=started+900
    old_handler=signal.signal(signal.SIGALRM,m.alarm)
    signal.setitimer(signal.ITIMER_REAL,900)
    original=original_prepare(source)
    historical_input,evidence=original.mapped_paths(output)
    error=None;owner=None;child=None;result=None;receipt=None
    try:
        receipt=original.normalize_source(source,historical_input,evidence)
        need(time.monotonic()<deadline,"outer normalization consumed original work budget")
        owner=m.Owner()
        command=[sys.executable,"-I","-B",str(HELPER.absolute()),"--profile",m.PROFILE,
                 "--source",str(historical_input),"--output",str(output)]
        child=owner.launch("single-working-reader",command,evidence,cwd=source)
        while child.returncode is None:
            owner.tick()
            if owner.interrupted:raise InterruptedError("new profile interrupted")
            need(time.monotonic()<deadline,"new profile original 900 deadline")
            time.sleep(0.02)
        need(child.returncode==0 and owner.observed_echild,"single-working reader terminal failure")
        original.verify_source_map(source,historical_input,evidence)
        with m.Tree(evidence) as tree:
            stdout,_=tree.raw("single-working-reader.stdout")
            stderr,_=tree.raw("single-working-reader.stderr")
        need(not stderr,"new materializer emitted stderr")
        result=json.loads(stdout)
        need(result["single_working_source_profile"]["status"]=="SINGLE_WORKING_SOURCE_MATERIALIZED",
             "new materializer did not produce its explicit source receipt")
        need(not (output.with_name(output.name+".single-working-evidence")/"late-outcome.json").exists(),
             "late source publication")
        result["current_preparation_historical_input_mapping"]=receipt
        result["historical_materializer_profile"]="single-working-v1"
    except BaseException as caught:error=caught
    finally:
        signal.setitimer(signal.ITIMER_REAL,0);signal.signal(signal.SIGALRM,old_handler)
        if owner is not None:
            try:cleanup=owner.cleanup()
            finally:owner.close()
        else:cleanup=None
    record={"schema":"hepta.runtime.single-working-outer-launcher-observation.v1",
            "status":"PASS" if error is None and cleanup and cleanup["complete"] else "HOLD",
            "profile":"single-working-v1","elapsed_seconds":time.monotonic()-started,
            "work_seconds":900,"cleanup_seconds":3,"cleanup":cleanup,
            "events":owner.events if owner else [],
            "error":None if error is None else type(error).__name__+": "+str(error),
            "original_normalize_and_verify_executed":receipt is not None,
            "native_or_rust_executed":False,"whole_runtime_qualified":False}
    if evidence.exists():write(evidence/"single-working-outer-result.json",record)
    if record["status"]!="PASS":return 1
    try:
        need(time.monotonic()<deadline,"late new profile report")
        print(json.dumps(result,sort_keys=True),flush=True)
        need(time.monotonic()<deadline,"late new profile stdout")
    except BaseException as error:
        write(evidence/"single-working-outer-late.json",{"status":"HOLD","error":str(error),"whole_runtime_qualified":False})
        return 1
    return 0

def git(source,*args):
    r=subprocess.run(["git","-C",str(source),*args],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=60)
    need(r.returncode==0 and not r.stderr,"read-only Git command failed")
    return r.stdout

def full_source(source):
    need(git(source,"rev-parse","HEAD").decode().strip()==SOURCE_HEAD,"actual Runtime head")
    need(git(source,"rev-parse","HEAD^{tree}").decode().strip()==SOURCE_TREE,"actual Runtime tree")
    commit=git(source,"cat-file","commit","HEAD")
    parents=[line.split(b" ",1)[1].decode() for line in commit.split(b"\n") if line.startswith(b"parent ")]
    need(parents==SOURCE_PARENTS,"ordered actual source parents")
    raw=git(source,"ls-tree","-rz","--full-tree","HEAD")
    expected={}
    for record in raw.split(b"\0"):
        if not record:continue
        meta,name=record.split(b"\t",1);mode,kind,blob=meta.decode().split(" ")
        need(kind=="blob" and mode in ("100644","100755"),"ordinary actual Git source mode")
        name=name.decode();m.parts(name);need(name not in expected,"duplicate Git source")
        expected[name]=(blob,int(mode[-3:],8))
    need(len(expected)==SOURCE_FILES,"complete actual Git source count")
    rows={}
    with m.Tree(source) as tree:
        for name,(blob,mode) in sorted(expected.items()):
            with tree.parent(name) as (parent,leaf):
                row,_=tree._read(parent,leaf,name)
            need(row["git_blob"]==blob and row["mode"]==mode,"complete Git/physical source mismatch: "+name)
            rows[name]=row
    need(sum(r["bytes"] for r in rows.values())==SOURCE_BYTES,"complete actual source byte count")
    need(not git(source,"status","--porcelain","--untracked-files=no"),"actual source not clean")
    return rows

def raw_files(evidence):
    names=[]
    for name in ("report.json","baseline/owner.json","baseline/child.stdout","baseline/child.stderr",
                 "candidate/owner.json","candidate/child.stdout","candidate/child.stderr"):
        path=evidence/name
        if path.exists() and path.stat().st_size<=16*1024*1024:names.append((name,path))
    for name,path in names:
        raw=path.read_bytes()
        encoded=base64.b64encode(raw).decode()
        for offset in range(0,max(1,len(encoded)),24000):
            print("MATERIALIZER_AB_FILE "+json.dumps({"path":name,**m.pin(raw),"base64_offset":offset,
                  "base64_bytes":len(encoded),"data_base64":encoded[offset:offset+24000]},sort_keys=True),flush=True)

def observe(source,evidence):
    evidence.mkdir(mode=0o700)
    report={"schema":"hepta.runtime.single-working-materializer-ab.v1","status":"HOLD",
            "source_head":SOURCE_HEAD,"source_tree":SOURCE_TREE,
            "source_files":SOURCE_FILES,"source_bytes":SOURCE_BYTES,
            "original_prepare":PREPARE_PIN,"new_helper":HELPER_PIN,
            "native_or_rust_executed":False,"whole_runtime_qualified":False,
            "old_gate_failure_reclassified":False,"arms":{}}
    started=time.monotonic()
    try:
        before=full_source(source)
        report["source_before"]=packed(evidence/"full-source-before.json.gz",before)
        original=original_prepare(source)
        # Both arms execute the original outer normalize_source and verify_source_map.
        # Default A uses the complete original CLI with all original copy layers.
        arm_a_output=evidence/"baseline-source"
        arm_b_output=evidence/"candidate-source"
        commands=[
            ("baseline",[sys.executable,"-I","-B",str(source/".github/scripts/hia_native_prepare.py"),
                         "materialize","--source",str(source),"--output",str(arm_a_output)]),
            ("candidate",[sys.executable,"-I","-B",str(Path(__file__).absolute()),"candidate",
                          "--source",str(source),"--output",str(arm_b_output)])]
        for name,command in commands:
            outcome=owned(command,evidence/name,900,cwd=source)
            report["arms"][name]=outcome
            need(outcome["status"]=="PASS","actual "+name+" materializer HOLD")
        with m.Tree(arm_a_output) as a,m.Tree(arm_b_output) as b:
            arows=a.scan();brows=b.scan()
        need(len(arows)==FINAL_FILES and len(brows)==FINAL_FILES,"complete final 13387 file domain")
        need(m.content_map(arows)==m.content_map(brows),"all final bytes/modes/Git blobs differ")
        report["baseline_final"]=packed(evidence/"baseline-final.json.gz",arows)
        report["candidate_final"]=packed(evidence/"candidate-final.json.gz",brows)
        report["complete_final_map"]=packed(evidence/"common-final-map.json.gz",m.content_map(arows))
        for name,output in (("baseline",arm_a_output),("candidate",arm_b_output)):
            historical_input,source_evidence=original.mapped_paths(output)
            original.verify_source_map(source,historical_input,source_evidence)
            with m.Tree(output) as tree:
                base=tree.raw("HISTORICAL_PUBLIC_SOURCE.json")[0]
                recipe=tree.raw("HISTORICAL_RECIPE_SOURCE.json")[0]
                batch=tree.raw("HISTORICAL_BATCH_ROUTING_SOURCE.json")[0]
            report[name+"_original_receipts"]={n:m.pin(raw) for n,raw in (("base",base),("recipe",recipe),("batch",batch))}
        after=full_source(source)
        report["source_after"]=packed(evidence/"full-source-after.json.gz",after)
        need(before==after,"all original physical source eight-field identities changed")
        need(HELPER.read_bytes()==HELPER_RAW,"helper bytes changed")
        a_elapsed=report["arms"]["baseline"]["work_elapsed_seconds"]
        b_elapsed=report["arms"]["candidate"]["work_elapsed_seconds"]
        report.update(status="PASS",final_files=FINAL_FILES,all_final_bytes_modes_git_equal=True,
                      all_original_source_eight_fields_unchanged=True,
                      original_default_materializer_actually_executed=True,
                      explicit_new_profile_actually_executed=True,
                      wall_reduction_fraction=(a_elapsed-b_elapsed)/a_elapsed,
                      source_only_not_prepare_native_qualification=True)
    except BaseException as caught:
        report["error"]=type(caught).__name__+": "+str(caught)
    report["elapsed_seconds"]=time.monotonic()-started
    write(evidence/"report.json",report)
    print("MATERIALIZER_AB_RESULT "+json.dumps(report,sort_keys=True),flush=True)
    raw_files(evidence)
    return 0 if report["status"]=="PASS" else 1

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("mode",choices=("candidate","observe"))
    parser.add_argument("--source",type=Path,required=True)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--evidence",type=Path)
    args=parser.parse_args();source=args.source.absolute()
    if args.mode=="candidate":
        need(args.output is not None and args.evidence is None,"candidate arguments")
        return candidate(source,args.output.absolute())
    need(args.evidence is not None and args.output is None,"observer arguments")
    return observe(source,args.evidence.absolute())

if __name__=="__main__":
    raise SystemExit(main())
