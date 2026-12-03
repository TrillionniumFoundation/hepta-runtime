"""Read preserved cold journals; never replay a plan or execute native code."""
from __future__ import annotations
import argparse,base64,gzip,hashlib,importlib.util,io,json,os,pathlib,signal,stat,struct,sys,time,zipfile
START=time.monotonic()
DEADLINE=START+300
def check():
    if time.monotonic()>=DEADLINE:raise TimeoutError("original journal diagnostic 300 seconds")
def alarm(signum,frame):raise TimeoutError("original journal diagnostic interrupted or 300 seconds")
def require(value,message):
    if not value:raise ValueError(message)
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def exact_json(raw):
    def pairs(rows):
        out={}
        for k,v in rows:
            if k in out:raise ValueError("duplicate JSON field")
            out[k]=v
        return out
    return json.loads(raw,object_pairs_hook=pairs)
def module(path,name,expected):
    raw=path.read_bytes()
    require(pin(raw)==expected,"exact observer module bytes differ: "+name)
    obj=type(sys)(name);obj.__file__=str(path);sys.modules[name]=obj
    exec(compile(raw,str(path),"exec"),obj.__dict__)
    return obj,raw
PARSER={"bytes":56551,"sha256":"a70e0e99491fa0f94da98dcadbf7a70186c6cdf644ea2317e7fd94013221e4b7"}
EXTENSION={"bytes":1996,"sha256":"bf9d85f208902595026fc7f58fe690a9c8d97decb8df36ecad56566a1bcc40c7"}
CATALOG={"bytes":13196,"sha256":"abf532203c96ad87dcd8ec417dea85fd15147c4785c520bbf7317c0068e73a13"}
NATIVE_OBSERVER={"bytes":1107,"sha256":"830b80e8b1acf852cb7cb103abe453cfdd800b34d6f992e5396769cb6c7f8e30"}
OWNER_FIELDS=("magic","status","owner_pid","request_owner_pid","work_start_ns","work_deadline_ns","qualification_seconds","cleanup_limit_ns","leader_pid","leader_return_code","timed_out","leader_exit_observed","cleanup_complete","observed_echild","error_phase","interrupted_signal","event_count","event_overflow","process_count","cleanup_start_ns","cleanup_deadline_ns","cleanup_deadline_exceeded","leader_reaped","report_time_ns","remaining_direct_children","process_limit","event_limit","proc_scan_limit","schema_version","reserved29","reserved30","reserved31")
def owner(raw):
    require(len(raw)>=256 and raw[:8]==b"HIACOR01","original full cold owner header")
    h=struct.unpack_from("<32Q",raw)
    require(h[16]<=16384 and h[18]<=4096 and len(raw)==256+h[16]*40+h[18]*48,"original full owner process/event extent")
    require(h[6]==180 and h[7]==3_000_000_000 and h[5]-h[4]==180_000_000_000,"original unchanged 180+3 owner")
    require(h[25:29]==(4096,16384,65536,1) and h[29:]==(0,0,0),"original owner limits/version")
    require(h[4]<=h[19]<=h[23] and h[20]==h[19]+h[7],"original owner monotonic field relation")
    return {"pin":pin(raw),"raw_base64":base64.b64encode(raw).decode(),"header_u64":dict(zip(OWNER_FIELDS,map(str,h))),
            "native_work_ns":str(h[19]-h[4]),"native_cleanup_ns":str(h[23]-h[19]),
            "budget_seconds":180,"cleanup_seconds":3,"original_result_reclassified":False}
def read(path,maximum,parser):
    with parser.held_regular(path) as (stream,before):
        require(0<=before.st_size<=maximum,"owned input extent")
        out=[];amount=0
        while True:
            check();part=stream.read(min(1<<20,maximum+1-amount))
            if not part:break
            amount+=len(part);require(amount<=maximum,"owned input grew");out.append(part)
        require(amount==before.st_size,"owned full input size")
        return b"".join(out)
def save(path,raw,parser):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        view=memoryview(raw)
        while view:
            check();n=os.write(fd,view);require(n>0,"durable output short write");view=view[n:]
        os.fsync(fd)
    finally:os.close(fd)
    require(read(path,len(raw),parser)==raw,"durable full readback differs")
    return pin(raw)
def dump(path,value,parser):
    return save(path,(json.dumps(value,sort_keys=True,separators=(",",":"))+"\n").encode(),parser)
def streamed_pin(stream):
    h=hashlib.sha256();total=0
    while True:
        check();b=stream.read(1<<20)
        if not b:break
        total+=len(b);h.update(b)
    return {"bytes":total,"sha256":h.hexdigest()}
def retained_entry(archive,index,name,parser,destination=None):
    require(name in index,"exact retained input missing: "+name)
    row=index[name];info=archive.getinfo(row["exported_path"])
    require(info.file_size==row["bytes"] and info.CRC==row["crc32"],"retained member metadata differs")
    h=hashlib.sha256();amount=0;parts=[];fd=None
    if destination is not None:
        fd=os.open(destination,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        with archive.open(info) as stream:
            while True:
                check();b=stream.read(1<<20)
                if not b:break
                amount+=len(b);h.update(b);require(amount<=row["bytes"],"retained input grew")
                if fd is None:parts.append(b)
                else:
                    view=memoryview(b)
                    while view:
                        check();n=os.write(fd,view);require(n>0,"retained input write");view=view[n:]
        require({"bytes":amount,"sha256":h.hexdigest()}=={k:row[k] for k in ("bytes","sha256")},"retained complete CRC/SHA differs")
        if fd is not None:os.fsync(fd)
    finally:
        if fd is not None:os.close(fd)
    return b"".join(parts) if destination is None else {k:row[k] for k in ("bytes","sha256")}
def summarize(parsed,native_image_material_bound):
    groups={};runs=[]
    for run in parsed["run_custody"]:
        check()
        item={k:run.get(k) for k in ("record","journal_failure_u64","mode_u64","budget_seconds_u64","decoded","original_driver_custody_fields_valid","input_comparison_eligible","input_comparison_key_sha256")}
        item["inputs"]=run["inputs"]
        item["result"]=run["result"]
        image=run["inputs"][0] if run["inputs"] else None
        image_sha=None if image is None else image.get("current_sha256")
        group=groups.setdefault((image_sha,run["mode_u64"]),{"image_sha256":image_sha,"mode_u64":run["mode_u64"],"runs":0,"complete_valid_receipts":0,"reported_child_elapsed_ns_sum":"0","reported_native_interval_ns_sum":"0","native_observer_bound_runs":0,"mode1_start_min_ns":None,"mode1_finished_max_ns":None})
        group["runs"]+=1
        if run.get("decoded"):
            receipt=run["receipt"];request=run["request"]
            item["request"]=request
            item["receipt"]=receipt
            item["parts"]=run["parts"]
            item["stdout_prefix_observation"]=run.get("stdout_prefix_observation")
            if run["original_driver_custody_fields_valid"]:group["complete_valid_receipts"]+=1
            if receipt["schema"]=="HIASBR01":
                ns=int(receipt["fields_u64"]["elapsed_ns"])
                group["reported_child_elapsed_ns_sum"]=str(int(group["reported_child_elapsed_ns_sum"])+ns)
            elif receipt["schema"]=="HIACOR01":
                f=receipt["fields_u64"];lo=int(f["request_start_ns"]);hi=int(f["finished_ns"])
                group["mode1_start_min_ns"]=str(lo if group["mode1_start_min_ns"] is None else min(lo,int(group["mode1_start_min_ns"])))
                group["mode1_finished_max_ns"]=str(hi if group["mode1_finished_max_ns"] is None else max(hi,int(group["mode1_finished_max_ns"])))
            obs=run.get("stdout_prefix_observation",{}).get("HIAOBR02")
            if native_image_material_bound and obs is not None and image_sha==NATIVE_OBSERVER["sha256"] and image["bytes"]==str(NATIVE_OBSERVER["bytes"]):
                group["native_observer_bound_runs"]+=1
                group["reported_native_interval_ns_sum"]=str(int(group["reported_native_interval_ns_sum"])+int(obs["reported_native_interval_ns_u64"]))
                item["native_interval_image_binding"]=NATIVE_OBSERVER
        runs.append(item)
    summary={k:parsed[k] for k in ("diagnostic_status","original_driver_pid_u64","driver_pid_provenance","original_outer_deadline_ns","encoded_bytes","encoded_sha256","full_physical_hash_complete","complete_physical_bytes","incomplete_physical_frame","malformed","chunks","modes","all_plan_records_and_physical_frames_complete","driver_completion","complete_records","started_records","all_plan_records_complete","logical_bytes","logical_sha256","complete_operations","result_bytes_by_operation","trailing_logical_header","incomplete_record","failed_records")}
    summary["last_complete_record"]=parsed["records"][-1] if parsed["records"] else None
    summary["last_complete_RUN"]=runs[-1] if runs else None
    summary["RUN_count"]=len(runs)
    summary["per_image_observations"]=list(groups.values())
    summary["whole_phase_wall_ns"]=None
    summary["timing_scope"]="HIASBR elapsed is a reported child duration, HIAOBR02 an image-bound native interval, HIACOR times the original request/owner clock; no CPU or whole-phase duration inferred."
    return summary,runs
def main():
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,"isolated unoptimized original diagnostic")
    p=argparse.ArgumentParser();p.add_argument("--root",type=pathlib.Path,required=True);p.add_argument("--observer",type=pathlib.Path,required=True);p.add_argument("--case",required=True);p.add_argument("--self-sha256",required=True)
    args=p.parse_args()
    source=args.observer/".github/scripts";self_path=pathlib.Path(__file__).absolute()
    require(hashlib.sha256(self_path.read_bytes()).hexdigest()==args.self_sha256,"analysis exact self source")
    parser,parser_raw=module(source/"hia_cold_journal_diagnostic.py","hia_cold_journal_diagnostic",PARSER)
    extension,extension_raw=module(source/"native_stdout_prefix.py","native_stdout_prefix",EXTENSION);extension.instrument(parser)
    helper_spec=importlib.util.spec_from_file_location("artifact_helper",source/"artifact_ci.py")
    helper=importlib.util.module_from_spec(helper_spec);helper_spec.loader.exec_module(helper)
    signal.signal(signal.SIGALRM,alarm);signal.signal(signal.SIGTERM,alarm);signal.setitimer(signal.ITIMER_REAL,max(.001,DEADLINE-time.monotonic()))
    out=args.root/"phase-analysis";out.mkdir(mode=0o700)
    report={"schema":"hepta.original-current-cold-phase-diagnostic.v1","status":"HOLD","case":args.case,"diagnostic_limit_seconds":300,"native_executed":False,"original_gate_retried":False,"whole_cold_qualified":False,"prior_failures_reclassified":False,"phases":[]}
    try:
        prepared=exact_json(read(args.root/"prepare.json",8<<20,parser));before=helper.identity(args.observer)
        require(before==prepared["observer"] and prepared["case"]==args.case,"complete observer preparation source binding")
        transport_terminal=exact_json(read(args.root/"terminal-admission.json",8<<20,parser))
        require(transport_terminal["passed"] is True and transport_terminal["output_complete"] is True and transport_terminal["returncode"]==0,"original artifact reader actual terminal")
        root=args.root/"readback"
        require(not (root/"failure.json").exists() and not list(root.glob("late-*.json")) and not list(args.root.glob("late-*.json")),"transport late/failure marker")
        transport_raw=read(root/"report.json",8<<20,parser);require(pin(transport_raw)==transport_terminal["report"],"transport exact report")
        transport=exact_json(transport_raw)
        require(transport["status"]=="COMPLETE_TRANSPORT_READBACK" and len(transport["artifacts"])==1 and transport["source_input_public"]["case"]==args.case,"complete original artifact scope")
        config=helper.COLD_ROOT
        index_raw=read(root/"physical-phase-index.json",8<<20,parser)
        require(pin(index_raw)==transport["physical_phase_export"]["index"],"retained full input index pin")
        index_rows=exact_json(index_raw)
        require(len(index_rows)==transport["physical_phase_export"]["members"],"retained input set size")
        index={x["path"]:x for x in index_rows};require(len(index)==len(index_rows),"retained input duplicate")
        archive_path=root/"physical-phase-journals.zip"
        with parser.held_regular(archive_path) as (stream,original):
            require(original.st_size<=512<<20 and streamed_pin(stream)==transport["physical_phase_export"]["zip"],"retained ZIP whole-byte pin")
            stream.seek(0)
            with zipfile.ZipFile(stream) as archive:
                require(archive.namelist()==[r["exported_path"] for r in index_rows],"retained ZIP full ordered inventory")
                owner_raw=retained_entry(archive,index,config+"/process-owner.receipt",parser)
                owner_report=owner(owner_raw);report["original_owner"]=owner_report
                save(out/"original-process-owner.receipt",owner_raw,parser)
                catalog_path=config+"/source/docs/HIA_COLD_PLAN_CATALOG.json"
                catalog_raw=retained_entry(archive,index,catalog_path,parser);require(pin(catalog_raw)==CATALOG,"exact original sixty-phase catalogue")
                catalog=exact_json(catalog_raw);require(len(catalog)==60 and len({x["id"] for x in catalog})==60 and sum(x["node_count"] for x in catalog)==479882,"original complete phase/node inventory")
                observer_paths=[name for name in (
                    config+"/qualification/base/native-observer.elf",
                    config+"/qualification/reference-observers/reference-native-observer.bin") if name in index]
                native_image_bound=bool(observer_paths)
                for offset,name in enumerate(observer_paths):
                    raw_observer=retained_entry(archive,index,name,parser)
                    require(pin(raw_observer)==NATIVE_OBSERVER,"full actual native interval image")
                    save(out/("original-native-observer-"+str(offset)+".elf"),raw_observer,parser)
                report["native_interval_image"]={"expected":NATIVE_OBSERVER,"actual_full_material_paths":observer_paths,
                    "actual_full_material_bound":native_image_bound,"absent_image_never_interprets_prefix":True}
                report["original_catalog"]=CATALOG
                for ordinal,phase in enumerate(catalog):
                    check();name=phase["id"]
                    require(name and all(c in "abcdefghijklmnopqrstuvwxyz0123456789-" for c in name),"original phase name")
                    plan_name=config+"/source/examples/hia_bootstrap/cold_plans/"+name+".hiacases"
                    plan_raw=retained_entry(archive,index,plan_name,parser)
                    actual_plan=parser.Plan(plan_raw,phase["plan_sha256"],phase["node_count"])
                    row={"ordinal":ordinal,"catalogue":phase,"full_plan":pin(plan_raw),"plan_RUN_nodes":sum(x["op"]==5 for x in actual_plan.nodes)}
                    journal_name=config+"/qualification/"+name+"/evidence.hiaqj"
                    if journal_name not in index:
                        row.update(status="NO_JOURNAL_IN_COMPLETE_ORIGINAL_ARTIFACT",whole_phase_wall_ns=None)
                        report["phases"].append(row);continue
                    phase_dir=out/name;phase_dir.mkdir(mode=0o700)
                    save(phase_dir/"plan.hiacases",plan_raw,parser)
                    journal_pin=retained_entry(archive,index,journal_name,parser,phase_dir/"evidence.hiaqj")
                    parsed=parser.parse_file(phase_dir/"evidence.hiaqj",phase_dir/"plan.hiacases",
                        expected_plan_sha256=phase["plan_sha256"],expected_nodes=phase["node_count"],
                        expected_physical_sha256=journal_pin["sha256"],driver_pid=None,
                        deadline_ns=owner_report["header_u64"]["work_deadline_ns"],observation_deadline=DEADLINE)
                    summary,runs=summarize(parsed,native_image_bound);row.update(summary)
                    full_raw=parser.encoded(parsed);compressed=gzip.compress(full_raw,compresslevel=3,mtime=0)
                    require(gzip.decompress(compressed)==full_raw,"whole phase report gzip roundtrip")
                    full_pin=save(phase_dir/"complete-parser-report.json.gz",compressed,parser)
                    run_raw=(json.dumps(runs,sort_keys=True,separators=(",",":"))+"\n").encode()
                    run_compressed=gzip.compress(run_raw,compresslevel=3,mtime=0)
                    require(gzip.decompress(run_compressed)==run_raw,"whole RUN report gzip roundtrip")
                    run_pin=save(phase_dir/"all-RUN-custody.json.gz",run_compressed,parser)
                    row["complete_parser_report"]={"raw":pin(full_raw),"gzip":full_pin}
                    row["all_RUN_custody"]={"raw":pin(run_raw),"gzip":run_pin}
                    report["phases"].append(row)
                    print("PHASE "+json.dumps({"ordinal":ordinal,"id":name,"records":parsed["complete_records"],"plan_nodes":phase["node_count"],"runs":len(runs),"status":parsed["diagnostic_status"],"elapsed_seconds":time.monotonic()-START}),flush=True)
                require(len(report["phases"])==60,"all original phase inventory observed")
            stream.seek(0);require(streamed_pin(stream)==transport["physical_phase_export"]["zip"],"retained archive after complete parser changed")
        require(read(source/"hia_cold_journal_diagnostic.py",65536,parser)==parser_raw and read(source/"native_stdout_prefix.py",4096,parser)==extension_raw,"parser/extension source changed")
        require(before==helper.identity(args.observer),"full observer source after changed")
        report.update(status="COMPLETE_READONLY_PHASE_DIAGNOSTIC",transport_terminal=transport_terminal,
            observed_journal_phases=sum("diagnostic_status" in x for x in report["phases"]),
            complete_plan_journals=sum(x.get("all_plan_records_and_physical_frames_complete") is True for x in report["phases"]),
            elapsed_seconds=time.monotonic()-START,
            source_before_after=before,
            timing_limitations=["No whole-phase clock is synthesized from ZIP timestamps or HIASUB deadlines.","No top-level owner PID substitutes for the per-phase driver.","No original native result is reclassified; complete journal bytes do not alone qualify owner/phase/archive.","All 32Q u64 owner fields and per-RUN original u64 values stay decimal strings."])
        raw=(json.dumps(report,sort_keys=True,separators=(",",":"))+"\n").encode()
        rp=save(out/"report.json",raw,parser);check()
        carrier=gzip.compress(raw,compresslevel=6,mtime=0);require(gzip.decompress(carrier)==raw,"summary carrier roundtrip")
        cp=save(out/"report.json.gz",carrier,parser)
        print("PHASE_REPORT_BEGIN "+json.dumps({"raw":rp,"gzip":cp,"base64_chars":len(base64.b64encode(carrier))}),flush=True)
        encoded=base64.b64encode(carrier).decode()
        for offset in range(0,len(encoded),49152):
            check();print("PHASE_REPORT_PART "+str(offset//49152)+" "+encoded[offset:offset+49152],flush=True)
        print("PHASE_REPORT_END "+json.dumps({"raw":rp,"gzip":cp,"parts":(len(encoded)+49151)//49152}),flush=True)
        check()
        terminal={"schema":"hepta.original-phase-analysis-terminal.v1","passed":True,"output_complete":True,"returncode":0,"report":rp,"elapsed_seconds":time.monotonic()-START,"native_executed":False,"whole_cold_qualified":False}
        dump(out/"terminal.json",terminal,parser);check()
        print("PHASE_ANALYSIS_COMPLETE "+json.dumps(terminal,sort_keys=True),flush=True);check()
        return 0
    except BaseException as error:
        signal.setitimer(signal.ITIMER_REAL,0)
        failure={"schema":report["schema"],"status":"HOLD","passed":False,"error_type":type(error).__name__,"error":str(error)[:2000],"elapsed_seconds":time.monotonic()-START,"completed_phase_rows":len(report["phases"]),"native_executed":False,"whole_cold_qualified":False}
        # Error retention must remain possible after the diagnostic deadline.
        raw=(json.dumps(failure,sort_keys=True)+"\n").encode()
        fd=os.open(out/"failure.json",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        try:
            with os.fdopen(fd,"wb",closefd=False) as f:f.write(raw);f.flush();os.fsync(fd)
        finally:os.close(fd)
        print("PHASE_ANALYSIS_HOLD "+json.dumps(failure,sort_keys=True),flush=True)
        raise
    finally:signal.setitimer(signal.ITIMER_REAL,0)
if __name__=="__main__":raise SystemExit(main())
