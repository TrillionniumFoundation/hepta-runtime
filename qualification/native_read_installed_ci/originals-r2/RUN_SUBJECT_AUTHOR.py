"""Run the unchanged declared subject/domain data author under a new explicit 90/3 constraint.
No prior subject author budget or native qualification is inherited.
"""
from __future__ import annotations
import argparse,hashlib,json,os,stat,sys,time,traceback,types
from pathlib import Path
ROOT=Path("/home/qq/hia-native-read-current-oracle-runtime-a79e-r1")
IO_REF=json.loads("{\"path\":\"/home/qq/hia-native-read-current-oracle-runtime-a79e-r1/RUN_IO_AUTHOR.py\",\"bytes\":19918,\"sha256\":\"574d622926ff4cd9166d8d3595a8874af76d16fb029905b5ff75b8a4fe354b0a\"}")
AUTHOR_REF=json.loads("{\"path\":\"/home/qq/hia-native-read-declared-subject-author-a79e-r1/source/author_declared_subject.py\",\"bytes\":15609,\"sha256\":\"8ea14fb2d36da6616b70b9635c669d94cebf904e6fb9b7597df75f1c23f2983a\"}")
B3_REF=json.loads("{\"path\":\"/home/qq/hia-native-read-final6f5b-b0a7-a79e-r1/source-preparation-r1/B3.image.bin\",\"bytes\":628108,\"sha256\":\"b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96\"}")

def require(ok,message):
    if not ok:raise ValueError(message)
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def data_pin(row):return {k:row[k]for k in("bytes","sha256")}
def closed(value,names,label):
    require(type(value)is dict and set(value)==set(names),"closed "+label+" required");return value
def stamp(s):return (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def initial(row):
    closed(row,("path","bytes","sha256"),"source reference")
    path=Path(row["path"]);require(path.is_absolute()and path.resolve(strict=True)==path,"canonical fixed source")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK);primary=None
    try:
        before=os.fstat(fd);require(stat.S_ISREG(before.st_mode)and before.st_nlink==1 and before.st_size==row["bytes"],"fixed source type/size")
        parts=[];left=before.st_size
        while left:
            b=os.read(fd,min(left,65536));require(bool(b),"fixed source truncated");parts.append(b);left-=len(b)
        raw=b"".join(parts)
        require(not os.read(fd,1)and pin(raw)==data_pin(row)and stamp(before)==stamp(os.fstat(fd))==stamp(path.lstat()),"fixed source pin/custody")
        return raw,stamp(before)
    except BaseException as e:primary=e;raise
    finally:
        try:os.close(fd)
        except BaseException as e:
            if primary is None:raise
            primary.add_note("bootstrap close: "+repr(e))
def module(raw,name,path):
    require(name not in sys.modules,"private module already present")
    m=types.ModuleType(name);m.__file__=str(path);sys.modules[name]=m
    exec(compile(raw,str(path),"exec",dont_inherit=True),m.__dict__);return m
def origin(m,name,path):
    require(sys.modules.get(name)is m and m.__name__==name and m.__file__==str(path),"private module origin differs")
def selected(h,inputs,row):
    closed(row,("path","bytes","sha256"),"selected input")
    return inputs.read(row["path"],data_pin(row))
def main():
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("--mode",choices=("domain","subject"),required=True)
    p.add_argument("--config",type=Path,required=True)
    p.add_argument("--config-sha256",required=True)
    a=p.parse_args();os.umask(0o077)
    io_raw,io_identity=initial(IO_REF)
    io=module(io_raw,"declared_data_original_io_observer",IO_REF["path"])
    helper_ref=io.CONFIG["helper"]
    helper_raw,helper_identity=initial(helper_ref)
    h=module(helper_raw,"declared_data_source_observer",helper_ref["path"])
    require(sys.flags.isolated and sys.dont_write_bytecode and sys.executable==h.PYTHON
        and not os.environ.get("PYTHONPYCACHEPREFIX"),"original isolated interpreter required")
    output=ROOT/("declared-"+a.mode+"-owner-r1")
    author_output=ROOT/("declared-"+a.mode+"-r1")
    require(output.parent.resolve(strict=True)==output.parent
        and not os.path.lexists(output) and not os.path.lexists(author_output),"new separate outputs required")
    output.mkdir(mode=0o700);(output/"temporary").mkdir(mode=0o700)
    inputs=h.Inputs();before=None;after={};owner=None;primary=None;started=time.monotonic_ns();directory=None
    report={"schema":"hepta.audit.declared-native-read-data-author-owner.v1","status":"STARTED","mode":a.mode,
        "commands":[],"evidence_errors":[],"new_data_author_seconds":90,"cleanup_seconds":3,
        "budget_origin":"new external pure-data call constraint",
        "subject_author_budget_inherited":False,"native_executed":False,"runtime_executed":False,
        "original_native_budgets_changed":False,"qualification_inherited":False,"release_qualified":False}
    def fail(label,error):
        nonlocal primary
        report["status"]="FAIL";report["evidence_errors"].append(label+": "+repr(error))
        if primary is None:primary=error
        else:primary.add_note(label+": "+repr(error))
    try:
        inputs.read(Path(__file__).absolute())
        selected(h,inputs,IO_REF);selected(h,inputs,helper_ref);selected(h,inputs,AUTHOR_REF)
        base_raw=selected(h,inputs,io.CONFIG["base"])
        context,core,runtime,core_rows,runtime_rows,phase=h.admit(h.decode(base_raw),inputs,output)
        expected=io.CONFIG["runtime"]
        require(phase is None and expected=={k:context["expected_runtime_"+k]for k in("commit","tree")},
            "actual fixed source pair required")
        report.update(core=h.CORE,runtime=expected,base_inputs=io.CONFIG["base"],
            author_source=AUTHOR_REF,source_rows={"core":h.pin(inputs.read(context["core_source_rows"])),
            "runtime":h.pin(inputs.read(context["runtime_source_rows"]))})
        config_raw=inputs.read(a.config)
        require(0<len(config_raw)<=65536 and h.digest(a.config_sha256,64)
            and pin(config_raw)["sha256"]==a.config_sha256,"independent bounded config pin required")
        c=h.decode(config_raw)
        closed(c,("schema","mode","output","source_observer","base_inputs","core_validator",
            "runtime_evidence","retained_b3","independent_domain","products"),"unchanged author configuration")
        require(c["schema"]=="hepta.audit.declared-native-read-subject-author-input.v1"
            and c["mode"]==a.mode and c["output"]==str(author_output)
            and c["source_observer"]==helper_ref and c["base_inputs"]==io.CONFIG["base"]
            and c["retained_b3"]==B3_REF,"frozen author selection differs")
        for key,root,rows,logical in (
            ("core_validator",core,core_rows,"hepta/hia_native_read_release_subject.py"),
            ("runtime_evidence",runtime,runtime_rows,"src/mcp/runtime/hia_native_read_evidence.py")):
            expected_row={"path":str(root/logical),**{k:rows[logical][k]for k in("bytes","sha256")}}
            require(c[key]==expected_row,"selected checker differs from independent complete source")
            raw=selected(h,inputs,c[key]);require(h.blob(raw)==rows[logical]["blob"],"checker Git blob differs")
        selected(h,inputs,B3_REF)
        if a.mode=="domain":
            require(c["independent_domain"]is None and c["products"]is None,
                "domain must be independent of reports/products")
        else:
            require(c["independent_domain"]["path"]==str(ROOT/"declared-domain-r1"/"EVIDENCE_DOMAIN.json"),
                "independently generated domain locator differs")
            selected(h,inputs,c["independent_domain"])
            products=closed(c["products"],("collection","installed_root","capsule","native_identity","reports"),
                "actual subject products")
            closed(products["reports"],("installation","capsule","ordinary_read"),"original component reports")
            for row in (products["collection"],products["capsule"],products["native_identity"],*products["reports"].values()):
                selected(h,inputs,row)
            root=Path(products["installed_root"])
            require(root.is_absolute()and root.resolve(strict=True)==root
                and stat.S_ISDIR(root.lstat().st_mode)and stat.S_IMODE(root.lstat().st_mode)==0o500
                and all(not root.is_relative_to(x)and not x.is_relative_to(root)for x in(core,runtime,output,author_output)),
                "canonical original installed root required")
            names=sorted(x.name for x in root.iterdir());require(len(names)==27,"original complete 27 installed files")
            directory=(root,h.stamp(root.lstat()),names)
            for name in names:inputs.read(root/name)
        report["config"]={"path":str(a.config),**pin(config_raw)}
        before={"core":h.snapshot(core,core_rows),"runtime":h.snapshot(runtime,runtime_rows)}
        h.save(output/"SOURCE_BEFORE.json",h.pretty(before))
        h.save(output/"DRIVER.py",inputs.read(Path(__file__).absolute()))
        h.save(output/"AUTHOR_CONFIG.original.json",config_raw)
        owner_raw=inputs.read(core/h.OWNER,h.OWNER_PIN)
        owner=module(owner_raw,"declared_data_original_owner",core/h.OWNER)
        validator,projection=io.owner90(selected(h,inputs,io.CONFIG["validator"]),h)
        report["owner_validator_projection"]=projection
        argv=[h.PYTHON,"-I","-B",AUTHOR_REF["path"]]
        env={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C","TZ":"UTC","PYTHONDONTWRITEBYTECODE":"1",
             "PYTHONPATH":str(core),"TMPDIR":str(output/"temporary"),
             "HEPTA_DECLARED_SUBJECT_AUTHOR_CONFIG":config_raw.decode("utf-8","strict")}
        stdout_path=output/"author.stdout";stderr_path=output/"author.stderr";receipt_path=output/"owner.json"
        command={"argv":argv,"cwd":str(core),"env":env,"qualification_seconds":90,"cleanup_seconds":3,"owner":None}
        report["commands"].append(command)
        call_primary=None;streams={}
        try:
            command["owner"]=owner.run_owned(argv,cwd=core,env=env,stdout_path=stdout_path,stderr_path=stderr_path,
                receipt_path=receipt_path,qualification_seconds=90,cleanup_seconds=3)
        except BaseException as error:call_primary=error
        finally:
            for label,path in (("stdout",stdout_path),("stderr",stderr_path),("owner",receipt_path),
                ("request",Path(str(receipt_path)+".request.json")),
                ("owner_stdout",Path(str(receipt_path)+".stdout.log")),
                ("owner_stderr",Path(str(receipt_path)+".stderr.log"))):
                try:
                    raw=inputs.read(path);streams[label]=raw;command["captured_"+label]={"path":str(path),**pin(raw)}
                except BaseException as error:
                    if call_primary is None:call_primary=error
                    else:call_primary.add_note(label+" preservation: "+repr(error))
        if call_primary is not None:raise call_primary
        require(streams["owner_stdout"]==streams["owner_stderr"]==b"","original supervisor diagnostics differ")
        validator(h,command["owner"],streams["owner"],streams["request"],argv,core,env,receipt_path,stdout_path,stderr_path)
        stdout,stderr=streams["stdout"],streams["stderr"]
        require(stderr==b"" and stdout.endswith(b"\n") and len(stdout.splitlines())==1,"complete original author completion")
        done=h.decode(stdout);closed(done,("status","report","products","error","evidence_errors"),"original completion")
        require(done["status"]=="PASS"and done["error"]is None and done["evidence_errors"]==[],
            "original declared author did not pass")
        closed(done["report"],("path","bytes","sha256"),"original report reference")
        require(done["report"]["path"]==str(author_output/"REPORT.json"),"original report location differs")
        author_raw=selected(h,inputs,done["report"]);author=h.decode(author_raw)
        require(author["schema"]=="hepta.audit.declared-native-read-subject-author.v1"
            and author["status"]=="PASS"and author["mode"]==a.mode
            and author["core"]==h.CORE and author["runtime"]==expected
            and author["source_rows"]==report["source_rows"]and author["source_observer"]==helper_ref
            and author["core_validator"]==c["core_validator"]and author["runtime_evidence"]==c["runtime_evidence"]
            and author["complete_source_unchanged"]is True and author["evidence_errors"]==[]
            and all(author[k]is False for k in("native_executed","runtime_owner_executed","release_authorized",
                "whole_worker_release_qualified","original_resource_limits_changed")),
            "complete actual original author result required")
        name="independent_domain"if a.mode=="domain"else"subject"
        leaf="EVIDENCE_DOMAIN.json"if a.mode=="domain"else"SUBJECT.json"
        require(type(author["products"])is dict and set(author["products"])=={name}
            and done["products"]==author["products"],"complete original output set differs")
        row=author["products"][name];require(row["path"]==str(author_output/leaf),"original output path")
        selected(h,inputs,row)
        if a.mode=="domain":require(author["domain_derived_from_reports"]is False,"domain origin differs")
        else:require(author["complete_installed_members"]==27 and author["native_owner_identities_checked_by_original_checker"]==21
            and author["native_business_calls_reexecuted"]is False and author["independent_domain"]==c["independent_domain"]
            and author["actual_products"]==c["products"],"actual subject complete input relationship differs")
        report.update(status="PASS",author_report=done["report"],products=author["products"])
    except BaseException as error:
        primary=error;report.update(status="FAIL",error={"type":type(error).__name__,
            "message":str(error),"traceback":traceback.format_exc()})

    finally:
        if primary is not None and (author_output/"REPORT.json").exists():
            try:
                retained=inputs.read(author_output/"REPORT.json")
                report["retained_author_report"]={"path":str(author_output/"REPORT.json"),**pin(retained)}
            except BaseException as error:fail("failed-author-report preservation",error)
        def check_directory():
            if directory is not None:
                path,identity,names=directory
                require(path.resolve(strict=True)==path and h.stamp(path.lstat())==identity
                    and sorted(x.name for x in path.iterdir())==names,"installed directory changed")
        actions=[("captured-inputs",inputs.recheck),("installed-directory",check_directory),
            ("io-source",lambda:require(initial(IO_REF)==(io_raw,io_identity),"original IO source changed")),
            ("io-origin",lambda:origin(io,"declared_data_original_io_observer",IO_REF["path"])),
            ("helper-source",lambda:require(initial(helper_ref)==(helper_raw,helper_identity),"helper source changed")),
            ("helper-origin",lambda:origin(h,"declared_data_source_observer",helper_ref["path"]))]
        if owner is not None:
            actions.append(("owner-origin",lambda:origin(owner,"declared_data_original_owner",core/h.OWNER)))
        if before is not None:
            actions.extend([("core-source",lambda:after.update(core=h.snapshot(core,core_rows))),
                ("runtime-source",lambda:after.update(runtime=h.snapshot(runtime,runtime_rows)))])
        for label,action in actions:
            try:
                action()
                if label=="core-source":require(after["core"]==before["core"],"complete Core changed")
                if label=="runtime-source":require(after["runtime"]==before["runtime"],"complete Runtime changed")
                report[label+"_after"]=True
            except BaseException as error:
                report[label+"_after"]=False;fail(label,error)
        report["complete_source_unchanged"]=before is not None and after==before
        if not report["complete_source_unchanged"]:fail("source closure",ValueError("complete original source did not close"))
        report["elapsed_ns"]=time.monotonic_ns()-started
        for name,produce in (("SOURCE_AFTER.json",lambda:h.pretty(after)),
            ("CAPTURED_INPUTS.json",lambda:h.pretty({p:pin(v[0])for p,v in inputs.captured.items()}))):
            try:h.save(output/name,produce())
            except BaseException as error:fail(name,error)
        try:
            raw=h.pretty(report);row=h.save(output/"REPORT.json",raw)
        except BaseException as error:
            if primary is None:primary=error
            else:primary.add_note("outer report save: "+repr(error))
        else:
            try:print(json.dumps({"status":report["status"],"mode":a.mode,
                "report":str(output/"REPORT.json"),**row},sort_keys=True),flush=True)
            except BaseException as error:
                if primary is None:primary=error
                else:primary.add_note("outer report print: "+repr(error))
    if primary is not None:raise primary
if __name__=="__main__":main()
