# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Copy one existing exact source ZIP over the observed SSH route; no Rust build."""
import hashlib
import sys
from pathlib import Path
_COMMON=Path(__file__).resolve().with_name("mac_control_common.py")
_COMMON_RAW=_COMMON.read_bytes()
if len(_COMMON_RAW)!=21198 or hashlib.sha256(_COMMON_RAW).hexdigest()!="da51eebcd8a9d7ab9e3aa35d5b7a9c9f674b3705b5bf16de42c173ecb4c7d51f":
    raise RuntimeError("SEALED_MAC_CONTROL_COMMON")
exec(compile(_COMMON_RAW,str(_COMMON),"exec"),globals())
import platform
import shlex
import shutil
import zipfile

def stopped(number,frame):
    raise TimeoutError("SOURCE_TRANSFER_STAGE_DEADLINE")

def rows(raw,count,size):
    obj=parse(raw)
    need(type(obj)is dict and set(obj)=={"files"} and type(obj["files"])is list,"SNAPSHOT_SCHEMA")
    result={}
    for x in obj["files"]:
        need(type(x)is dict and set(x)=={"path","bytes","sha256"},"SNAPSHOT_ROLE")
        safe_relative(x["path"])
        need(x["path"]not in result and type(x["bytes"])is int and 0<=x["bytes"]<=67108864 and
             type(x["sha256"])is str and len(x["sha256"])==64 and
             set(x["sha256"])<=set("0123456789abcdef"),"SNAPSHOT_UNIQUE_PIN")
        result[x["path"]]=x
    need(len(result)==count and sum(x["bytes"]for x in result.values())==size and
         list(result)==sorted(result),"SNAPSHOT_COMPLETE_TOTAL")
    return result

def ensure_parents(root,relative):
    cur=root
    for part in relative.parts[:-1]:
        cur=cur/part
        if not cur.exists():mkdir(cur)
        need(cur.resolve(strict=True)==cur and cur.is_dir(),"REAL_SOURCE_PARENT")

def export_binding(control,cfg):
    b=json_file(control/"EXPORT_BINDING.json",1048576,cfg["archive_binding"])
    need(set(b)=={"schema","terminal","result_raw","complete_raw","result_pin","complete_pin"}and
         b["schema"]=="wsp-f64-existing-source-export-binding.v1","EXPORT_BINDING_FIELDS")
    t=b["terminal"]
    need(set(t)=={"host","job_id","request_digest","state","exit_code","terminal_publication_confirmed",
        "output_complete","output_durable"}and t["host"]=="ai395"and t["state"]=="succeeded"and
        type(t["exit_code"])is int and t["exit_code"]==0 and t["terminal_publication_confirmed"]is True and
        t["output_complete"]is True and t["output_durable"]is True and
        type(t["job_id"])is str and t["job_id"] and type(t["request_digest"])is str and
        len(t["request_digest"])==64,"ROOT_OBSERVED_EXPORT_TERMINAL")
    fixed=cfg["actual_export_expected"]
    need(b["result_pin"]==fixed["result_pin"]and b["complete_pin"]==fixed["complete_pin"]and
         t["job_id"]==fixed["job_id"]and t["request_digest"]==fixed["request_digest"],"FIXED_ACTUAL_EXPORT")
    rr=b["result_raw"].encode();cr=b["complete_raw"].encode()
    need(pin(rr)==b["result_pin"]and pin(cr)==b["complete_pin"]and len(rr)<=1048576 and len(cr)<=1048576,
         "ORIGINAL_RECEIPT_BYTES")
    r=parse(rr);c=parse(cr)
    need(r["schema"]=="wsp-f64-existing-source-export.v1"and r["status"]=="EXACT_SOURCE_ARCHIVED_NO_BUILD"and
         r["failure"]is None and r["source_unchanged"]is True and r["full_member_readback"]is True and
         r["source_files"]==11041 and r["source_bytes"]==250185604 and r["archive_members"]==11042 and
         r["snapshot"]==cfg["original_source_snapshot"],"EXACT_EXPORT_SOURCE_CLOSURE")
    base=cfg["export_root"]
    for name in("Rust","tests","native","models","network","subprocesses","source_mutations"):
        need(type(r[name])is int and r[name]==0,"ARCHIVE_SCOPE")
    ar=r["archive"];need(ar==fixed["archive"],"ACTUAL_ORIGINAL_ARCHIVE")
    need(set(ar)=={"path","bytes","sha256"}and ar["path"]==base+"/SOURCE.original.zip"and
         type(ar["bytes"])is int and 0<ar["bytes"]<=293601280 and
         type(ar["sha256"])is str and len(ar["sha256"])==64 and
         set(ar["sha256"])<=set("0123456789abcdef"),"EXACT_EXPORT_ARCHIVE_ROLE")
    need(c["RESULTS"]=={"path":base+"/RESULTS.json",**b["result_pin"]}and
         c["status"]==r["status"]and c["archive"]==ar,"EXPORT_COMPLETE_CHAIN")
    return b,r,rr,cr

def prepare_expected(archive,control,cfg):
    infos=archive.infolist()
    need(len(infos)==11042 and len({x.filename for x in infos})==11042,"EXACT11042_ARCHIVE_MEMBERS")
    si=archive.getinfo("SOURCE_SNAPSHOT.original.json")
    need(si.file_size==2093063 and not si.is_dir()and not(si.flag_bits&1),"SNAPSHOT_SIZE_BEFORE_READ")
    old_snapshot=archive.read(si)
    need(pin(old_snapshot)==cfg["original_source_snapshot"],"OLD_SOURCE_SNAPSHOT_PIN")
    expected=rows(old_snapshot,11041,250185604)
    need(archive.namelist()==["workspace/"+p for p in sorted(expected)]+["SOURCE_SNAPSHOT.original.json"],
         "EXACT_ARCHIVE_NAMES_AND_ORDER")
    delta=json_file(control/"SOURCE_DELTA.json",65536,cfg["source_delta"])
    need(delta["old_source_snapshot"]==cfg["original_source_snapshot"]and
         delta["new_source_snapshot"]==cfg["source_snapshot"]and len(delta["changes"])==2,
         "EXACT_TWO_PREVIOUSLY_REVIEWED_LINT_EDITS")
    changed={}
    for e in delta["changes"]:
        name=e["path"];safe_relative(name)
        need(name in expected and name not in changed and
             {k:expected[name][k]for k in("bytes","sha256")}==e["before"],"OLD_LINT_SOURCE_PIN")
        raw=e["content"].encode()
        need(pin(raw)==e["after"],"NEW_LINT_SOURCE_PIN")
        changed[name]=raw
    final={name:dict(row)for name,row in expected.items()}
    for name,raw in changed.items():final[name]={"path":name,**pin(raw)}
    snapshot=canonical({"files":[final[name]for name in sorted(final)]})
    need(pin(snapshot)==cfg["source_snapshot"]and len(final)==11041 and
         sum(x["bytes"]for x in final.values())==250185556,"COMPLETE_FINAL_SOURCE_SNAPSHOT")
    return expected,changed,final,snapshot,old_snapshot

def materialize(archive,workspace,expected,changed):
    mkdir(workspace);seen=set();folded=set();total=0
    for info in archive.infolist():
        if info.filename=="SOURCE_SNAPSHOT.original.json":
            need(info.file_size==2093063 and not info.is_dir()and not(info.flag_bits&1),"SNAPSHOT_MEMBER")
            continue
        need(info.filename.startswith("workspace/"),"SOURCE_PREFIX")
        name=info.filename[len("workspace/"):];rel=safe_relative(name)
        need(name in expected and name not in seen and name.casefold()not in folded,"UNIQUE_CASE_SOURCE")
        mode=(info.external_attr>>16)&0xffff
        need(not info.is_dir()and not(info.flag_bits&1)and stat.S_IFMT(mode)==stat.S_IFREG and
             not(mode&0o7000)and info.file_size==expected[name]["bytes"]and
             0<=info.file_size<=67108864,"SOURCE_ZIP_REGULAR_MODE_SIZE")
        raw=archive.read(info)
        need(pin(raw)=={k:expected[name][k]for k in("bytes","sha256")},"SOURCE_MEMBER_CRC_SHA")
        seen.add(name);folded.add(name.casefold());total+=len(raw)
        ensure_parents(workspace,rel)
        # Private destination permissions preserve only original executable intent.
        write_new(workspace/rel,changed.get(name,raw),67108864,0o700 if mode&0o111 else 0o600)
    need(seen==set(expected)and total==250185604,"COMPLETE_ORIGINAL_SOURCE")
    return {"files":len(seen),"bytes":total,"all_member_CRC_SHA":True,
            "file_modes":"Private0600/0700; executable intent only, no privileged modes",
            "source_origin":"Exact existing AI395 v4 snapshot, not a fresh checkout"}

def main():
    control=Path(__file__).resolve().parent;root=control.parent
    cfg=json_file(control/"CONFIG.json",65536);seal=json_file(control/"CONTROL_SEAL.json",65536)
    started=time.monotonic();whole=started+600;work_end=started+480
    failure=None;source_final=None;details={};before={};protected={};runner=None
    clean=False;archive_path=None;finalization_errors=[];work_role=reap_role=None
    try:
        need(root==Path(cfg["task_root"])and root.resolve(strict=True)==root and
             os.geteuid()==501 and platform.system()=="Darwin"and platform.machine()=="arm64"and
             platform.python_version()=="3.9.6"and sys.flags.isolated and sys.dont_write_bytecode,
             "OBSERVED_MAC_PROFILE")
        for role in seal["files"]:identity(control/safe_relative(role["path"]),1048576,role)
        identity(Path(sys.executable).resolve(),33554432,cfg["python"])
        details["resource_contract"]=own_limits(180,900,1073741824,2147483648,536870912)
        for s in(signal.SIGALRM,signal.SIGINT,signal.SIGTERM,signal.SIGXCPU):signal.signal(s,stopped)
        signal.alarm(480)
        need(shutil.disk_usage(root).free>=12884901888,"SOURCE_DISK_12GIB")
        protected={"runtime_config":cfg["runtime_config"],"ssh":cfg["ssh"],
                   "clang":cfg["clang"],"xcrun":cfg["xcrun"],**cfg["tools"]}
        for name,role in protected.items():
            before[name]=identity(Path(role["path"]).resolve(),536870912,role)
        configuration=json_file(cfg["runtime_config"]["path"],65536,cfg["runtime_config"])
        host=configuration["hosts"]["ai395"]
        need(host["ssh_target"]=="ai395-lan"and host["allow_execute"]is True and
             host["allow_write"]is True and host["allow_job_network"]is True and
             host["execution_mode"]=="operator"and host["platform"]=="linux","EXISTING_AI395_ROUTE")
        details["route"]={"config_identity":cfg["runtime_config"],"host":"ai395",
            "ssh_target":"ai395-lan","source":"Observed current disk config; not daemon loaded-policy proof",
            "config_mutation":False,"credential_contents_read_or_emitted":False}
        binding,export,rr,cr=export_binding(control,cfg)
        mkdir(root/"originals")
        write_new(root/"originals"/"AI_EXPORT_RESULTS.original.json",rr,1048576)
        write_new(root/"originals"/"AI_EXPORT_COMPLETE.original.json",cr,1048576)
        remote=identity(control/"remote_read.py",16384,cfg["remote_read"],True)[1].decode()
        ar=export["archive"]
        command=shlex.join([cfg["remote_python"],"-I","-B","-u","-c",remote,
            str(ar["bytes"]),ar["sha256"],str(binding["result_pin"]["bytes"]),binding["result_pin"]["sha256"],
            str(binding["complete_pin"]["bytes"]),binding["complete_pin"]["sha256"]])
        argv=[cfg["ssh"]["path"],"-T","-o","BatchMode=yes","-o","ConnectTimeout=10",
            "-o","ConnectionAttempts=1","-o","LogLevel=ERROR","ai395-lan",command]
        env=dict(os.environ);env.update(LC_ALL="C")
        runner=Runner(root/"stage_logs",work_end,env,total_cap=ar["bytes"]+65536)
        row=runner.run("SOURCE_TRANSFER",argv,root,420,90,2147483648,True,
                       stdout_cap=ar["bytes"],stderr_cap=65536)
        need(row["stderr"]["bytes"]==0,"READONLY_REMOTE_STDERR")
        archive_path=Path(row["stdout"]["path"])
        identity(archive_path,293601280,ar)
        details["transfer"]={"archive":{"path":str(archive_path),"bytes":ar["bytes"],"sha256":ar["sha256"]},
            "remote_export_terminal":binding["terminal"],"remote_get_attempts":1,"source_archive_writes":0,
            "source_scope":"Only one exact verified public research source ZIP; no cache or binary reads",
            "remote_exit0_after_pre_and_post_complete_SHA":True}
        with zipfile.ZipFile(archive_path,"r")as archive:
            expected,changed,final,snapshot,old_snapshot=prepare_expected(archive,control,cfg)
            write_new(root/"originals"/"SOURCE_SNAPSHOT.original.json",old_snapshot,4194304)
            write_new(root/"SOURCE_SNAPSHOT.json",snapshot,4194304)
            details["materialization"]=materialize(archive,root/"workspace",expected,changed)
        source_final=inventory(root/"workspace",final)
        need(source_final==cfg["source_counts"],"FULL_FINAL_SOURCE")
        identity(archive_path,293601280,ar)
        details["archive_member_count"]=11042
        details["applied_exact_two_lint_changes"]=2
    except BaseException as exc:failure=error(exc)
    finally:
        signal.alarm(0)
        for s in(signal.SIGINT,signal.SIGTERM):signal.signal(s,signal.SIG_IGN)
        signal.signal(signal.SIGALRM,stopped)
        try:
            signal.alarm(max(1,min(5,int(whole-time.monotonic()))))
            work_role=write_new(root/"WORK_PHASE_END.json",canonical({
                "schema":"wsp-f64-source-stage-work-ended.v1","status":"RETENTION_PENDING",
                "failure":failure,"runs":runner.rows if runner else[],
                "active_child":runner.active.pid if runner and runner.active is not None else None,
                "native_calls":0,"Rust":0}),1048576)
        except BaseException as exc:finalization_errors.append({"phase":"work_receipt",**error(exc)})
        finally:signal.alarm(0)
        try:
            available=int(whole-time.monotonic())-90
            need(available>0,"NO_STAGE_REAP_WINDOW");signal.alarm(min(30,available))
            clean=runner.finish()if runner else True
            if runner:need(clean,"SOURCE_TRANSFER_REAP_UNKNOWN")
        except BaseException as exc:finalization_errors.append({"phase":"reap",**error(exc)})
        finally:signal.alarm(0)
        try:
            signal.alarm(max(1,min(5,int(whole-time.monotonic()))))
            reap_role=write_new(root/"REAP_RESULT.json",canonical({
                "schema":"wsp-f64-source-stage-reap.v1",
                "direct_children_reaped_and_groups_absent":clean,
                "cleanup_rows":runner.cleanup_rows if runner else[],
                "finish_errors":runner.finish_errors if runner else[],
                "rss_queries":runner.query_rows if runner else[],
                "scope":"Fresh owned Mac SSH and bounded ps children only. Historical Git and remote process groups not claimed."}),8388608)
        except BaseException as exc:finalization_errors.append({"phase":"reap_receipt",**error(exc)})
        finally:signal.alarm(0)
        partial={}
        try:
            available=int(whole-time.monotonic())-20
            need(available>0,"NO_STAGE_POST_AUDIT_WINDOW");signal.alarm(min(70,available))
            if archive_path is None and runner is not None:
                candidate=root/"stage_logs"/"SOURCE_TRANSFER.stdout"
                if candidate.exists():archive_path=candidate
            if archive_path is not None:partial["archive"]={"path":str(archive_path),**identity(archive_path,293601280)}
            for name,role in protected.items():
                need(name in before and identity(Path(role["path"]).resolve(),536870912,role)==before[name],
                     "PROTECTED_FINAL:"+name)
            if source_final is not None:
                snap=json_file(root/"SOURCE_SNAPSHOT.json",4194304,cfg["source_snapshot"])
                need(inventory(root/"workspace",{x["path"]:x for x in snap["files"]})==source_final,
                     "FINAL_SOURCE_UNCHANGED")
        except BaseException as exc:finalization_errors.append({"phase":"post_audit",**error(exc)})
        finally:signal.alarm(0)
        passed=failure is None and clean and not finalization_errors and source_final==cfg["source_counts"]and time.monotonic()<whole
        signal.alarm(max(1,min(20,int(whole-time.monotonic()))))
        result={"schema":"wsp-f64-mac-existing-source-stage.v1",
            "status":"SOURCE_READY_NOT_COMPILED"if passed else"FAILED_OR_PARTIAL",
            "failure":failure,"finalization_errors":finalization_errors,"task_root":str(root),
            "workspace":str(root/"workspace"),"source":source_final,"source_snapshot":cfg["source_snapshot"],
            "base_commit":cfg["base_commit"],"base_tree":cfg["base_tree"],
            "base_identity_scope":"Historical pinned research source lineage, not a newly fetched Git checkout",
            "original_source_snapshot":cfg["original_source_snapshot"],"source_delta":cfg["source_delta"],
            "archive_binding":cfg["archive_binding"],"source_provenance_kind":"EXISTING_AI395_PINNED_SOURCE_ZIP",
            "controls":seal["files"],"protected_before":before,"details":details,"partial_original_bytes":partial,
            "runs":runner.rows if runner else[],"subprocesses":len(runner.rows)if runner else 0,
            "rss_query_subprocesses":len(runner.query_rows)if runner else 0,
            "subprocess_count_scope":"subprocesses counts primary SSH commands; RSS queries counted separately",
            "work_phase":work_role,"reap_receipt":reap_role,
            "direct_children_reaped_and_groups_absent":clean,
            "reaping_scope":"Fresh owned Mac SSH/ps groups only; no historical fetch or remote-group claim",
            "old_fetch_cleanup":"UNKNOWN_UNCHANGED","Git_processes":0,"Rust_builds":0,"tests":0,
            "native_calls":0,"model_calls":0,"production_registration":False,"configuration_written":False,
            "automatic_retry":False,"remote_refs_changed":False,"wall_seconds":time.monotonic()-started,
            "finalization_windows":{"work":480,"reap":30,"post_audit":70,"receipt":20}}
        role=write_new(root/"STAGE_RESULT.json",canonical(result),1048576)
        request_role=None
        if passed:
            request={"host":"mac","executable":cfg["python"]["path"],
                "args":["-I","-B","-u",str(control/"qualify_mac.py"),"--stage-sha256",role["sha256"]],
                "cwd":str(root),"idempotency_key":cfg["qualification_key"],"timeout_seconds":2460}
            request_role=write_new(root/"UNEXECUTED_QUALIFICATION_REQUEST.json",canonical(request))
        print(canonical({"status":result["status"],"STAGE_RESULT":role,"unexecuted_qualification":request_role,
                         "Rust_builds":0}).decode(),end="");signal.alarm(0)
    return 0 if passed else 1
if __name__=="__main__":raise SystemExit(main())
