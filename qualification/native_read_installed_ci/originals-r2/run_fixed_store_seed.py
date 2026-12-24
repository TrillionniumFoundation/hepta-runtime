"""Observe the original seven Store seed calls under the fixed real Authority.

The previous ordinary phase is independently re-read through its frozen readers.
This external wrapper grants no Rust MCP, owner, or whole-release qualification.
"""
from __future__ import annotations
import argparse,ast,copy,hashlib,json,os,stat,sys,time,traceback,types
from pathlib import Path
SCHEMA="hepta.audit.native-read-fixed-store-observer.v1"
PLAN_SCHEMA=SCHEMA+".plan"
CORE={"commit":"c55348220e0195db2ba6c14cf171e3a92dbe392d","tree":"3ff1ad07a5a9665ce055f954b0fa3cc12295d8e1"}
RUNTIME={'commit': '3fd632b7da24959d0fffeff05c463baacfa9ffb5', 'tree': '4df53d2f528271dad507e17a804e91fb31d87c64'}
CHILD_PIN={'bytes': 36793, 'sha256': '4c5d2286856a108f39392addc0967f2a3889bab851c9959929cd7d4622b22227'}
MANIFEST_PIN={'bytes': 26340, 'sha256': '77536c23f1c75edb10debf02ed9a75125f06e439941b8b3bf40016dfbad1d66d'}
OWNER_VALIDATOR_PIN={'bytes': 47688, 'sha256': '218660113dfc6d98ccd80dd8efbcb71816e7b74654f8949d69752f28557a7a28'}
ORIGINAL_PYTHON="/home/qq/hia-mcp-cost-a79e-20261221/.venv/bin/python"
STATE_ROOT="/home/qq/hia-native-read-rust-mcp-a79e-r1/store"
AUTHORITY_PIN={"bytes":305,"sha256":"5be89e98ab0c492f8358a60f549aa6faef546152c2fc99d5c33e3390527e1ac7"}
PLAN_KEYS={"schema","core","runtime","reader_manifest","child","child_plan","ordinary_terminal","ordinary_terminal_read","owner_validator","output"}
READERS={"run_original_source_gate.py","run_original_component.py","run_original_inventory_install.py","run_original_capsule.py","capture_word_contract.py","run_original_word_launcher.py","run_original_word_install.py","run_original_word_capsule.py","run_original_word_worker.py"}
CASES=("store-initialize","artifact-put-text","artifact-get-text","artifact-put-binary","artifact-get-binary","store-seed-artifacts","store-reopen-artifacts")
def require(ok,message):
    if not ok:raise ValueError(message)
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def closed(value,keys,label):
    require(type(value) is dict and set(value)==set(keys),"closed "+label+" required")
    return value
def unique(items):
    result={}
    for k,v in items:require(k not in result,"duplicate JSON key");result[k]=v
    return result
def reject_constant(v):raise ValueError("nonfinite JSON "+v)
def decode(raw):return json.loads(raw,object_pairs_hook=unique,parse_constant=reject_constant)
def pretty(value):return (json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def data_pin(value):return {k:value[k] for k in ("bytes","sha256")}
def absolute(value):
    require(type(value) is str and value.startswith("/") and "\0" not in value
        and all(p not in ("",".","..") for p in value.split("/")[1:]),"canonical absolute path required")
    return Path(value)
def file_ref(value):
    closed(value,("path","bytes","sha256"),"file reference");absolute(value["path"])
    require(type(value["bytes"]) is int and 0<value["bytes"]<=64<<20
        and type(value["sha256"]) is str and len(value["sha256"])==64
        and all(c in "0123456789abcdef" for c in value["sha256"]),"bounded independent file pin required")
    return data_pin(value)
def stamp(s):return (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def capture(row):
    expected=file_ref(row);p=absolute(row["path"])
    require(p.parent.resolve(strict=True)==p.parent,"real canonical input parent required")
    fd=None;primary=None;result=None
    try:
        fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC);s=os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size==expected["bytes"],"exact single-link input required")
        chunks=[];remaining=s.st_size
        while remaining:
            b=os.read(fd,min(remaining,65536));require(bool(b),"input truncated");chunks.append(b);remaining-=len(b)
        raw=b"".join(chunks)
        require(not os.read(fd,1) and pin(raw)==expected and stamp(s)==stamp(os.fstat(fd))==stamp(p.lstat()),"input bytes/custody changed")
        result=(raw,stamp(s))
    except BaseException as e:primary=e
    finally:
        if fd is not None:
            try:os.close(fd)
            except BaseException as e:
                if primary is None:primary=e
                else:primary.add_note("capture close: "+repr(e))
    if primary is not None:raise primary
    return result
def save(path,raw):
    path=Path(path);require(not os.path.lexists(path) and path.parent.resolve(strict=True)==path.parent,"new evidence file required")
    fd=None;primary=None
    try:
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o400)
        view=memoryview(raw)
        while view:
            count=os.write(fd,view);require(count>0,"short evidence write");view=view[count:]
        os.fchmod(fd,0o400);os.fsync(fd)
    except BaseException as e:primary=e
    finally:
        if fd is not None:
            try:os.close(fd)
            except BaseException as e:
                if primary is None:primary=e
                else:primary.add_note("evidence close: "+repr(e))
    if primary is not None:raise primary
    return {"path":str(path),**pin(raw)}
def external(inputs,row):
    return inputs.read(absolute(row["path"]),file_ref(row))
def load_module(inputs,row,name):
    raw=external(inputs,row)
    require(name not in sys.modules,"private reader namespace already occupied")
    m=types.ModuleType(name);m.__file__=row["path"];sys.modules[name]=m
    try:exec(compile(raw,row["path"],"exec",dont_inherit=True),m.__dict__)
    except BaseException:
        sys.modules.pop(name,None);raise
    return m,raw
def validate_plan(value):
    closed(value,PLAN_KEYS,"seed observer plan")
    require(value["schema"]==PLAN_SCHEMA and value["core"]==CORE
        and type(RUNTIME) is dict and set(RUNTIME)=={"commit","tree"} and value["runtime"]==RUNTIME
        and type(CHILD_PIN) is dict,"explicit final Runtime/child binding not frozen")
    for name in ("reader_manifest","child","child_plan","ordinary_terminal","ordinary_terminal_read","owner_validator"):file_ref(value[name])
    require(data_pin(value["reader_manifest"])==MANIFEST_PIN and data_pin(value["child"])==CHILD_PIN
        and data_pin(value["owner_validator"])==OWNER_VALIDATOR_PIN,"fixed reader/child/owner-validation source differs")
    return absolute(value["output"])

def terminal(h, inputs, row, read_row, report_row, phase):
    value = h.decode(external(inputs,row))
    require(type(value) is dict and value.get("state")=="succeeded"
            and type(value.get("exit_code")) is int and value["exit_code"]==0
            and value.get("cancelled") is False and value.get("timed_out") is False
            and value.get("output_complete") is True and value.get("output_durable") is True
            and value.get("terminal_publication_confirmed") is True
            and type(value.get("job_id")) is str and value["job_id"], "original H terminal differs")
    observed = h.decode(external(inputs,read_row))
    require(type(observed) is dict and observed.get("job_id")==value["job_id"],
            "original H terminal and complete stream job differ")
    streams = {}
    for name in ("stdout","stderr"):
        stream = observed.get(name,{})
        require(type(stream) is dict and type(stream.get("text")) is str
                and type(stream.get("bytes_hex")) is str and stream.get("offset")==0
                and stream.get("eof") is True and type(stream.get("size")) is int
                and stream["size"]>=0 and stream.get("next_offset")==stream["size"],
                "complete original H stream required")
        raw = bytes.fromhex(stream["bytes_hex"])
        require(len(raw)==stream["size"] and raw.decode("utf-8","strict")==stream["text"],
                "original H stream bytes differ")
        require(value.get("log_bytes",{}).get(name)=={"seen":len(raw),"stored":len(raw)}
                and value.get("log_synced",{}).get(name) is True
                and value.get("log_truncated",{}).get(name) is False
                and value.get("log_errors",{}).get(name) is None,
                "original H terminal and stream retention differ")
        streams[name] = raw
    completion = h.decode(streams["stdout"])
    require(type(completion) is dict and set(completion)=={"status","phase","report","bytes","sha256"}
            and completion=={"status":"PASS","phase":phase,"report":report_row["path"],
                             **{k:report_row[k] for k in ("bytes","sha256")}}
            and streams["stderr"]==b"", "original H completion is not this producer report")
    return value


def module_origin(module, expected_name, expected_path):
    require(type(expected_name) is str and type(expected_path) is str
        and getattr(module,"__name__",None)==expected_name
        and getattr(module,"__file__",None)==expected_path
        and sys.modules.get(expected_name) is module,"private module namespace identity changed")

def owner_projection(raw):
    """Use the audited original owner validator for only original 20/150 owners."""
    require(pin(raw)==OWNER_VALIDATOR_PIN,"complete original owner-validator source differs")
    tree=ast.parse(raw)
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="validate_owner_receipts"]
    require(len(nodes)==1,"one original complete owner-validator required")
    old=nodes[0];require(not any(isinstance(n,ast.Name) and n.id=="seconds" for n in ast.walk(old)),"reserved owner budget name exists")
    new=copy.deepcopy(old);new.args.args.append(ast.arg(arg="seconds"))
    class Budget(ast.NodeTransformer):
        ordinary=0;nanoseconds=0
        def visit_Constant(self,n):
            if type(n.value) is int and n.value==20:
                self.ordinary+=1;return ast.copy_location(ast.Name(id="seconds",ctx=ast.Load()),n)
            if type(n.value) is int and n.value==20_000_000_000:
                self.nanoseconds+=1
                return ast.copy_location(ast.BinOp(left=ast.Name(id="seconds",ctx=ast.Load()),op=ast.Mult(),right=ast.Constant(1_000_000_000)),n)
            return n
    change=Budget();new=change.visit(new)
    require((change.ordinary,change.nanoseconds)==(2,1),"original owner-budget expressions differ")
    class Inverse(ast.NodeTransformer):
        def visit_BinOp(self,n):
            expected=ast.parse("seconds * 1000000000",mode="eval").body
            if ast.dump(n,include_attributes=False)==ast.dump(expected,include_attributes=False):
                return ast.copy_location(ast.Constant(20_000_000_000),n)
            return self.generic_visit(n)
        def visit_Name(self,n):
            if n.id=="seconds":return ast.copy_location(ast.Constant(20),n)
            return n
    restored=Inverse().visit(copy.deepcopy(new));restored.args.args.pop()
    require(ast.dump(restored,include_attributes=False)==ast.dump(old,include_attributes=False),"full owner-validator AST inverse differs")
    namespace={"closed":closed,"decode":decode,"need":require,"pin":pin,"json":json}
    module=ast.fix_missing_locations(ast.Module(body=[new],type_ignores=[]))
    exec(compile(module,"fixed-store-explicit-20-or-150-owner-projection","exec",dont_inherit=True),namespace)
    validator=namespace["validate_owner_receipts"]
    def check(h,returned,owner_raw,request_raw,argv,cwd,env,receipt,stdout,stderr,seconds):
        require(type(seconds) is int and seconds in (20,150),"only original 20 or 150 second owner allowed")
        return validator(h,returned,owner_raw,request_raw,argv,cwd,env,receipt,stdout,stderr,seconds)
    segment=ast.get_source_segment(raw.decode(),old).encode()
    return check,{"source":OWNER_VALIDATOR_PIN,"function":pin(segment),"original_budget":20,
        "explicit_allowed_budgets":[20,150],"cleanup_seconds":3,"changed_numeric_expressions":3,"complete_inverse_AST_equal":True}
def validate_command(h,inputs,check,folder,row,argv,cwd,env,label,seconds):
    require(type(row) is dict and row.get("label")==label and row.get("argv")==argv and row.get("cwd")==str(cwd)
        and row.get("env")==env and row.get("qualification_seconds")==seconds and row.get("cleanup_seconds")==3
        and row.get("evidence_errors")==[] and type(row.get("elapsed_ns")) is int and row["elapsed_ns"]>=0,
        "complete original invocation row differs")
    receipt=folder/(label+"-owner.json");stdout=folder/(label+".stdout");stderr=folder/(label+".stderr")
    owner_raw=inputs.read(receipt);request_raw=inputs.read(Path(str(receipt)+".request.json"))
    owner,request=check(h,row["owner"],owner_raw,request_raw,argv,cwd,env,receipt,stdout,stderr,seconds)
    streams={}
    for name,p in (("stdout",stdout),("stderr",stderr)):
        body=inputs.read(p)
        require(pin(body)==row.get(name) and body.decode("utf-8","strict")==row.get(name+"_text"),"complete original command stream differs")
        streams[name]=body
    for suffix in (".stdout.log",".stderr.log"):
        path=Path(str(receipt)+suffix);raw=inputs.read(path,pin(b""))
        require(raw==b"" and stat.S_IMODE(path.lstat().st_mode)==0o600,"original owner diagnostic stream differs")
    invocation=inputs.read(folder/(label+"-invocation.json"))
    expected={"argv":argv,"cwd":str(cwd),"env":env,"qualification_seconds":seconds,"cleanup_seconds":3}
    require(h.decode(invocation)==expected and h.pretty(expected)==invocation,"original invocation original differs")
    observed=inputs.read(folder/(label+"-observed.json"))
    require(h.decode(observed)==row and h.pretty(row)==observed,"original observer command row differs")
    return owner,request,streams
def seed_semantic_projection(raw,reader_pin):
    require(pin(raw)==reader_pin,"complete original ordinary semantic reader differs")
    tree=ast.parse(raw)
    found=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="semantic_observation"]
    require(len(found)==1,"one original semantic observer required")
    old=found[0];require(isinstance(old.body[0],ast.Expr) and isinstance(old.body[0].value,ast.Constant),"original function documentation differs")
    controls=ast.parse("controls=[]").body[0]
    require(ast.dump(old.body[1],include_attributes=False)==ast.dump(controls,include_attributes=False)
        and isinstance(old.body[2],ast.Assign) and len(old.body[2].targets)==1 and old.body[2].targets[0].id=="operator"
        and isinstance(old.body[3],ast.Expr) and isinstance(old.body[3].value,ast.Call)
        and isinstance(old.body[3].value.func,ast.Name) and old.body[3].value.func.id=="exact",
        "original semantic operator preface differs")
    stops=[i for i,n in enumerate(old.body) if isinstance(n,ast.FunctionDef) and n.name=="worker"]
    require(len(stops)==1 and stops[0]>4,"original seven-case semantic boundary differs")
    body=[copy.deepcopy(old.body[1]),*copy.deepcopy(old.body[4:stops[0]])]
    # All chosen statements remain exact, including original payloads, Store wire
    # queries, native outputs, strict row fields, and the two original controls.
    require(ast.dump(body[-1],include_attributes=False)==ast.dump(ast.parse(
        'controls.append({"name":"native-artifacts-published-and-committed","passed":True,"artifacts":references,"actual_rows":2})').body[0],include_attributes=False),
        "original second seed control boundary differs")
    new=copy.deepcopy(old);new.name="observe_seed_prefix";new.body=body+[ast.parse("return {'controls': controls, 'artifacts': references}").body[0]]
    require(all(ast.dump(x,include_attributes=False)==ast.dump(y,include_attributes=False)
        for x,y in zip(new.body[:-1],[old.body[1],*old.body[4:stops[0]]])),"original selected semantic statements changed")
    return ast.fix_missing_locations(ast.Module(body=[new],type_ignores=[])),{
        "source":reader_pin,"function":pin(ast.get_source_segment(raw.decode(),old).encode()),
        "original_selected_statement_count":len(body),"original_statement_AST_equal":True,
        "ordinary_operator_and_read_tail_selected":False,"native_execution":False}
def roots_safe(core,runtime,output,seed_output,word_roots):
    state=Path(STATE_ROOT)
    require(seed_output==output/"products","child output must be the fresh outer products directory")
    for target in (output,state,*word_roots.values()):
        require(target.is_absolute() and target.parent.resolve(strict=True)==target.parent
            and all(not target.is_relative_to(p) and not p.is_relative_to(target) for p in (core,runtime)),
            "fixed seed path overlaps immutable source")
    require(not output.is_relative_to(state) and not state.is_relative_to(output)
        and len(set(word_roots.values()))==2,"fixed state/output/original roots overlap")
    for p in word_roots.values():
        require(p.resolve(strict=True)==p and p.is_dir()
            and not state.is_relative_to(p) and not p.is_relative_to(state)
            and not output.is_relative_to(p) and not p.is_relative_to(output),"original product root overlaps new state/output")
    require(not os.path.lexists(state),"fixed Authority state must not already exist")
    parent=state.parent.lstat()
    require(stat.S_ISDIR(parent.st_mode) and parent.st_uid==os.getuid() and not stat.S_IMODE(parent.st_mode)&0o022,
        "fixed state parent must be privately owned")
def expected_env(core,temporary):
    return {"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C","TZ":"UTC",
        "PYTHONDONTWRITEBYTECODE":"1","PYTHONPATH":str(core),"TMPDIR":str(temporary)}


def validate_ordinary(h,modules,inputs,directories,plan,child_plan,context,core,runtime,core_rows,runtime_rows,phase,config_raw,source_rows,check,output):
    d=modules["run_original_word_worker.py"];wc=modules["run_original_word_capsule.py"]
    base=modules["run_original_capsule.py"];native=modules["run_original_component.py"]
    word=modules["run_original_word_launcher.py"];wi=modules["run_original_word_install.py"]
    report_ref=child_plan["ordinary_report"];raw=external(inputs,report_ref);record=h.decode(raw)
    terminal_record=terminal(h,inputs,plan["ordinary_terminal"],plan["ordinary_terminal_read"],report_ref,"ordinary")
    folder=Path(report_ref["path"]).parent;products=folder/"products"
    require(Path(report_ref["path"]).name=="REPORT.json" and h.pretty(record)==raw
        and record.get("schema")=="hepta.audit.declared-native-read-original-component.v1"
        and record.get("status")=="PASS" and record.get("phase")=="ordinary"
        and record.get("core")==CORE and record.get("runtime")==RUNTIME
        and record.get("binding")==pin(config_raw) and record.get("source_rows")==source_rows
        and record.get("source_files")=={"core":len(core_rows),"runtime":len(runtime_rows)}
        and record.get("package_map")==pin(inputs.read(context["package_map"]))
        and record.get("complete_source_unchanged") is True and record.get("evidence_errors")==[]
        and record.get("native_command_started") is True and record.get("native_execution_observed") is True
        and record.get("original_outer_seconds")==150 and record.get("cleanup_seconds")==3
        and all(record.get(k) is False for k in ("native_qualification_inherited","live_executed","whole_worker_release_qualified","release_qualified"))
        and all(record.get(k+"_after") is True for k in ("independent-inputs","component-directories","core-source","runtime-source","final-state")),
        "complete independently bound ordinary antecedent required")
    current_manifest=decode(external(inputs,plan["reader_manifest"]))
    readers=current_manifest["readers"]
    inputs.read(folder/"DRIVER.py",data_pin(readers["run_original_word_worker.py"]))
    expected_reader_sources={key:data_pin(readers[name]) for key,name in
        (("source","run_original_source_gate.py"),("native","run_original_component.py"),
         ("baseline","run_original_capsule.py"),("word","run_original_word_launcher.py"),
         ("install","run_original_word_install.py"),("capsule","run_original_word_capsule.py"))}
    require(record.get("observer_sources")==expected_reader_sources,"ordinary complete fixed reader closure differs")
    require(inputs.read(folder/"INPUTS.original.json")==config_raw
        and inputs.read(folder/"PHASE_INPUTS.original.json")==inputs.read(context["phase_inputs"])
        and inputs.read(folder/"CORE_SOURCE_ROWS.original.json")==inputs.read(context["core_source_rows"])
        and inputs.read(folder/"RUNTIME_SOURCE_ROWS.original.json")==inputs.read(context["runtime_source_rows"]),
        "ordinary original phase/source input bytes differ")
    for name in ("authors_report","source_controls_report","capsule_report","retained_compiler"):file_ref(record[name])
    selected=types.SimpleNamespace(authors_report=Path(record["authors_report"]["path"]),
        authors_report_sha256=record["authors_report"]["sha256"],
        source_report=Path(record["source_controls_report"]["path"]),source_report_sha256=record["source_controls_report"]["sha256"])
    require(d.prerequisites(h,wc,inputs,selected,context,phase,source_rows,RUNTIME,config_raw)=={
        "authors_report":record["authors_report"],"source_controls_report":record["source_controls_report"],
        "generated_programs":record["generated_programs"]},"ordinary original author/source prerequisites differ")
    manifest,mraw,fixtures,_fraw,authority,araw,_installation,iraw=d.admit_worker_manifests(h,wc,base,inputs,phase,core,core_rows,RUNTIME)
    parsers,projection,extensions,capsule_extensions=d.source_projection(h,wc,base,inputs,runtime,runtime_rows,authority,manifest)
    roots={k:Path(v) for k,v in child_plan["word_roots"].items()}
    require(record.get("original_component_roots")==child_plan["word_roots"],"ordinary actual product roots differ")
    compiler=Path(record["retained_compiler"]["path"])
    require(data_pin(record["retained_compiler"])==wc.B3,"original retained compiler bytes differ")
    inputs.read(compiler,wc.B3)
    predecessor=d.original_capsule(h,wc,base,native,word,wi,inputs,directories,Path(record["capsule_report"]["path"]),
        record["capsule_report"]["sha256"],context,phase,RUNTIME,source_rows,core_rows,runtime_rows,
        manifest,authority,araw,iraw,roots["read_set"],roots["capsule"],compiler,output,projection,capsule_extensions)
    require(predecessor["report"]==record["capsule_report"]
        and predecessor["native_observation"]==record.get("capsule_native_observation"),"ordinary predecessor original observations differ")
    fixture_pins=d.validate_current_fixtures(h,wi,fixtures,RUNTIME,manifest,predecessor["build"],predecessor["identity_raw"],predecessor["images"]["hia-agent-read-launcher"])
    require(fixture_pins==record.get("current_fixture_bytes"),"ordinary current complete fixture bytes differ")
    require(record.get("worker_manifest")=={"path":phase["files"]["WORD_READ_WORKER_INPUTS.json"]["path"],**pin(mraw)}
        and record.get("phase_inputs")=={"path":context["phase_inputs"],**pin(inputs.read(context["phase_inputs"]))}
        and record.get("pure_projection_source")==d.PRODUCER_PIN
        and record.get("pure_projection_functions")==list(d.PURE_FUNCTIONS),"ordinary original manifest/pure sources differ")
    built_raw=external(inputs,child_plan["ordinary_build"]);built=h.decode(built_raw)
    require(record.get("build")==child_plan["ordinary_build"] and child_plan["ordinary_build"]["path"]==str(products/"BUILD.json")
        and h.pretty(built)==built_raw and inputs.read(folder/"BUILD.json.original")==built_raw,"original ordinary BUILD lineage differs")
    require(type(record.get("commands")) is list and len(record["commands"])==1,"one complete ordinary command required")
    argv=h.module_argv(context,"qualify_word_read_worker",["--read-set-root",str(roots["read_set"]),"--capsule-root",str(roots["capsule"]),"--output",str(products)])
    validate_command(h,inputs,check,folder,record["commands"][0],argv,core,expected_env(core,folder/"native-temporary"),"native",150)
    observed,final_state=d.validate_build(h,wc,inputs,directories,built,phase,context,core_rows,runtime_rows,products,manifest,mraw,predecessor,parsers,extensions)
    require(observed==record.get("native_observation") and record.get("observed_native_call_count")==observed["native_call_count"],"ordinary complete native observations differ")
    return {"report":record,"build":built,"products":products,"manifest":manifest,"manifest_raw":mraw,
        "predecessor":predecessor,"parsers":parsers,"extensions":extensions,"final_state":final_state,
        "terminal_job_id":terminal_record["job_id"],"observation":observed}
def execute_child(h,owner,inputs,child_ref,child_plan_ref,core,output,report):
    temporary=output/"seed-temporary";temporary.mkdir(mode=0o700)
    argv=[h.PYTHON,"-I","-B",child_ref["path"],"--plan",child_plan_ref["path"],
        "--plan-bytes",str(child_plan_ref["bytes"]),"--plan-sha256",child_plan_ref["sha256"]]
    env=expected_env(core,temporary)
    invocation={"argv":argv,"cwd":str(core),"env":env,"qualification_seconds":150,"cleanup_seconds":3}
    save(output/"seed-invocation.json",h.pretty(invocation))
    row={**invocation,"label":"seed","owner":None,"evidence_errors":[]};report["commands"].append(row)
    receipt=output/"seed-owner.json";primary=None;started=time.monotonic_ns()
    try:
        row["owner"]=owner.run_owned(argv,cwd=core,env=env,stdout_path=output/"seed.stdout",stderr_path=output/"seed.stderr",
            receipt_path=receipt,qualification_seconds=150,cleanup_seconds=3)
    except BaseException as e:primary=e
    finally:
        row["elapsed_ns"]=time.monotonic_ns()-started
        for name in ("stdout","stderr"):
            try:
                raw,_=h.regular(output/("seed."+name),h.STREAM_LIMIT);row[name]=pin(raw);row[name+"_text"]=raw.decode("utf-8","strict")
            except BaseException as e:
                row["evidence_errors"].append(name+": "+repr(e))
                if primary is None:primary=e
                else:primary.add_note(name+" retention: "+repr(e))
        try:save(output/"seed-observed.json",h.pretty(row))
        except BaseException as e:
            if primary is None:primary=e
            else:primary.add_note("original seed owner observation: "+repr(e))
    if primary is not None:raise primary
    return row,argv,env


def validate_seed(h,d,wc,inputs,directories,child,seed,child_plan,ordinary,context,phase,core_rows,runtime_rows,source_rows,
                  products,projected_verify,semantic,check):
    manifest=ordinary["manifest"];mraw=ordinary["manifest_raw"];predecessor=ordinary["predecessor"];parsers=ordinary["parsers"]
    require(type(seed) is dict and seed.get("schema")==child.SCHEMA and seed.get("status")=="PASS" and seed.get("passed") is True
        and seed.get("core")==CORE and seed.get("runtime")==RUNTIME and seed.get("catalog")==h.CATALOG_PIN
        and seed.get("binding")==data_pin(child_plan["run_inputs"]) and seed.get("authority")==child_plan["authority"]
        and seed.get("state_root")==STATE_ROOT and seed.get("source_rows")==source_rows
        and seed.get("source_files")=={"core":len(core_rows),"runtime":len(runtime_rows)}
        and seed.get("phase_inputs")=={"path":context["phase_inputs"],**pin(inputs.read(context["phase_inputs"]))}
        and seed.get("phase")=="completed" and seed.get("native_seed_started") is True
        and seed.get("native_store_seed_completed") is True and seed.get("native_store_ready_observed") is True
        and seed.get("source_after") is True and seed.get("complete_source_unchanged") is True and seed.get("evidence_errors")==[]
        and seed.get("budgets")==d.BUDGETS and seed.get("source_manifest")==pin(mraw)
        and seed.get("complete_core_snapshot")==manifest["core_snapshot"] and seed.get("complete_core_source_files")==len(core_rows)
        and seed.get("original_producer_namespace_unchanged") is True
        and seed.get("original_component_roots")==child_plan["word_roots"]
        and all(seed.get(k) is False for k in (*h.FALSE_FIELDS,"ordinary_worker_executed","native_worker_stdio_invoked","runtime_provider_integrated",
            "python_store_used","python_worker_used","subject_issued","native_qualification_inherited","release_qualified","ordinary_read_tail_executed")),
        "complete actual seven-call child scope/source differs")
    require(seed.get("original_components")==manifest["components"] and seed.get("release_set")==manifest["release_set"]
        and seed.get("native_identity")==manifest["native_identity"] and seed.get("capsule")==manifest["capsule"]
        and seed.get("identity_bindings")==predecessor["identity"]["bindings"] and seed.get("installed_root")==str(predecessor["installed"]),
        "original installed 27/capsule identities differ")
    require(seed.get("antecedent",{}).get("report")==child_plan["ordinary_report"]
        and seed.get("antecedent",{}).get("build")==child_plan["ordinary_build"]
        and seed.get("antecedent",{}).get("native_calls")==len(ordinary["build"]["native_calls"])
        and seed.get("antecedent",{}).get("original_owner")==pin(inputs.read(ordinary["products"].parent/"native-owner.json")),
        "child ordinary antecedent differs")
    extensions={name:wc.source_pin(h,name,phase,core_rows,runtime_rows) for name in ordinary["extensions"]}
    require(seed.get("author_sources")==extensions,"child complete original 36-source closure differs")
    wc.loaded_sources(h,seed.get("loaded_repository_sources"),phase,core_rows,runtime_rows,extensions)
    for key in ("original-source-and-phase","captured-context-source-and-nine-data","captured-package-origin",
                "installed27-and-authority","producer-namespace","fixed-state-root","independent-inputs",
                "complete-core-source","complete-runtime-source"):
        require(seed.get(key+"_after") is True,"child original final check missing: "+key)
    for name,body in (("capsule.bin",predecessor["capsule"]),("native-identity.json",predecessor["identity_raw"])):
        raw,_=directories.member(products,name,pin(body),0o400);require(raw==body,"child captured authority copy differs")
    calls=seed.get("native_calls")
    require(type(calls) is list and len(calls)==7 and [r.get("case") for r in calls]==list(CASES)
        and seed.get("completed_native_processes")==7 and seed.get("completed_controls")==2,"exact seven original seed calls required")
    directories.directory(products/"calls")
    require(stat.S_IMODE((products/"calls").lstat().st_mode)==0o700 and {p.name for p in (products/"calls").iterdir()}==set(CASES),
        "closed seven native call directories required")
    at=0;verified=[]
    def invoke(case,mode,tool,data,digest):
        nonlocal at
        require(at<len(calls),"native prefix ended early");row=calls[at];at+=1
        code,out,err,observation=projected_verify(h,wc,inputs,directories,parsers,row,case,mode,tool,data,digest,
            products,predecessor["installed"],predecessor["images"],manifest,mraw,extensions,context)
        folder=products/"calls"/case;receipt=folder/"owner.json"
        original_request=inputs.read(folder/"request.json");rp=pin(original_request)
        argv=h.module_argv(context,"qualify_word_read_worker",["--observe-call",str(folder),"--request-sha256",rp["sha256"],"--request-bytes",str(rp["bytes"])])
        check(h,row["owner"],inputs.read(receipt),inputs.read(folder/"owner.json.request.json"),argv,folder,d.ENV,
            receipt,folder/"owner.stdout.bin",folder/"owner.stderr.bin",20)
        verified.append(observation);return code,out,err,row
    def publication(digest,body):
        raw,_=directories.member(Path(STATE_ROOT)/"artifacts",digest,pin(body),0o400)
        require(raw==body,"actual native artifact bytes differ")
    selected=semantic(h,parsers,seed,products,predecessor["installed"],manifest,predecessor["identity"],invoke,publication)
    require(at==7 and seed.get("controls")==selected["controls"],"both original seed controls differ")
    artifacts=selected["artifacts"]
    require({p.name for p in (Path(STATE_ROOT)/"artifacts").iterdir()}=={r["sha256"] for r in artifacts.values()},
        "native artifact namespace has extra or missing members")
    payloads={"text":b"Current native Read retained bytes.\n"*31,"binary":b"\x00HIA\xff"+bytes(range(64))}
    expected={name:{"reference":ref,"path":str(Path(STATE_ROOT)/"artifacts"/ref["sha256"]),**pin(payloads[name])} for name,ref in artifacts.items()}
    require(seed.get("actual_artifacts")==expected,"child full artifact references/contents differ")
    state_raw=inputs.read(products/"state-before-read.json")
    require(stat.S_IMODE((products/"state-before-read.json").lstat().st_mode)==0o600,"original state observation mode differs")
    state=d.state_snapshot(h,inputs,directories,Path(STATE_ROOT));d.validate_state_record(h,state)
    require(h.pretty(state)==state_raw and seed.get("original_state_record")==pin(state_raw)
        and seed.get("actual_state_snapshot")==pin(state_raw),"actual full Store tree differs from original prefix record")
    return {"native_call_count":7,"completed_controls":2,"processes":verified,"artifacts":expected,
        "controls":selected["controls"],"state_snapshot":pin(state_raw),"all_full_pipe_outputs_reconciled":True,
        "native_seconds":3,"owner_seconds":20,"cleanup_seconds":3,"runtime_owner_observed":False,
        "ordinary_worker_reexecuted":False,"runtime_provider_integrated":False,"whole_worker_release_qualified":False},state


def main():
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("--plan",required=True);p.add_argument("--plan-bytes",type=int,required=True);p.add_argument("--plan-sha256",required=True)
    a=p.parse_args();outer_ref={"path":a.plan,"bytes":a.plan_bytes,"sha256":a.plan_sha256}
    outer_raw,outer_stamp=capture(outer_ref);plan=decode(outer_raw);output=validate_plan(plan)
    require(sys.flags.isolated and sys.dont_write_bytecode and sys.executable==ORIGINAL_PYTHON
        and not os.environ.get("PYTHONPYCACHEPREFIX"),"original isolated interpreter selection required")
    manifest_raw,manifest_stamp=capture(plan["reader_manifest"]);reader_manifest=decode(manifest_raw)
    require(set(reader_manifest["readers"])==READERS and reader_manifest["source_test_methods"]==234
        and {k:reader_manifest["core"][k] for k in ("commit","tree")}==CORE,"complete current reader/Core manifest differs")
    helper_ref=reader_manifest["readers"]["run_original_source_gate.py"]
    helper_raw,helper_stamp=capture(helper_ref)
    name="fixed_store_outer_source_helper";require(name not in sys.modules,"helper namespace already occupied")
    h=types.ModuleType(name);h.__file__=helper_ref["path"];sys.modules[name]=h
    exec(compile(helper_raw,h.__file__,"exec",dont_inherit=True),h.__dict__)
    require(h.PYTHON==ORIGINAL_PYTHON and h.CORE==CORE,"original source helper identity differs")
    inputs=h.Inputs();module_rows=[(h,helper_ref,name)]
    for row,raw,identity in ((outer_ref,outer_raw,outer_stamp),(plan["reader_manifest"],manifest_raw,manifest_stamp),(helper_ref,helper_raw,helper_stamp)):
        inputs.captured[row["path"]]=(raw,identity)
    require(output.parent.resolve(strict=True)==output.parent and not os.path.lexists(output),"new outer evidence directory required")
    child_plan_raw=external(inputs,plan["child_plan"]);child_plan=decode(child_plan_raw)
    child,child_raw=load_module(inputs,plan["child"],"fixed_store_external_child_definition")
    module_rows.append((child,plan["child"],"fixed_store_external_child_definition"))
    require(pin(child_raw)==CHILD_PIN and child.CORE==CORE and child.RUNTIME==RUNTIME
        and child.HELPER_PIN==data_pin(helper_ref) and child.READER_PIN==data_pin(reader_manifest["readers"]["run_original_word_worker.py"]),
        "fixed child identities differ")
    products=child.validate_plan(child_plan)
    require(products==output/"products" and child_plan["source_helper"]==helper_ref
        and child_plan["ordinary_reader"]==reader_manifest["readers"]["run_original_word_worker.py"],"child helper/reader/output selection differs")
    config_raw=external(inputs,child_plan["run_inputs"]);config=h.decode(config_raw)
    for root_name in ("core_root","runtime_root"):
        root=Path(config["context"][root_name])
        require(not output.is_relative_to(root) and not root.is_relative_to(output),"new output overlaps immutable source")
    output.mkdir(mode=0o700)
    primary=None;before=None;ordinary=None;seed_state=None;directories=None;modules={"run_original_source_gate.py":h}
    started=time.monotonic_ns()
    report={"schema":SCHEMA,"status":"STARTED","phase":"fixed_store","core":CORE,"runtime":RUNTIME,
        "plan":outer_ref,"child":plan["child"],"child_plan":plan["child_plan"],"binding":pin(config_raw),
        "reader_manifest":plan["reader_manifest"],"commands":[],"evidence_errors":[],
        "native_command_attempted":False,"native_execution_observed":False,"original_outer_seconds":150,"cleanup_seconds":3,
        "original_call_owner_seconds":20,"native_seconds":3,"ordinary_worker_reexecuted":False,
        "runtime_provider_integrated":False,"runtime_owner_observed":False,"subject_issued":False,
        "native_qualification_inherited":False,"whole_worker_release_qualified":False,"release_qualified":False}
    try:
        context,core,runtime,core_rows,runtime_rows,phase=h.admit(config,inputs,output)
        require({k:context["expected_runtime_"+k] for k in ("commit","tree")}==RUNTIME and h.CORE==CORE
            and type(phase) is dict and phase["phase"]=="ordinary" and set(phase["files"])==set(child.SLOTS),"actual same-pair nine-slot ordinary input required")
        word_roots={k:Path(v) for k,v in child_plan["word_roots"].items()}
        roots_safe(core,runtime,output,products,word_roots)
        source_rows={"core":pin(inputs.read(context["core_source_rows"])),"runtime":pin(inputs.read(context["runtime_source_rows"]))}
        before={"core":h.snapshot(core,core_rows),"runtime":h.snapshot(runtime,runtime_rows)}
        report.update(source_rows=source_rows,source_files={"core":len(core_rows),"runtime":len(runtime_rows)},
            package_map=pin(inputs.read(context["package_map"])),authority=child_plan["authority"],
            fixed_state_root=STATE_ROOT,original_component_roots=child_plan["word_roots"])
        for name,raw in (("SOURCE_BEFORE.json",h.pretty(before)),("PLAN.original.json",outer_raw),
                         ("CHILD_PLAN.original.json",child_plan_raw),("INPUTS.original.json",config_raw),
                         ("DRIVER.py",inputs.read(Path(__file__).absolute()))):save(output/name,raw)
        for filename,row in reader_manifest["readers"].items():
            if filename=="run_original_source_gate.py":continue
            module,_=load_module(inputs,row,"fixed_store_outer_"+filename.removesuffix(".py"))
            modules[filename]=module;module_rows.append((module,row,module.__name__))
        d=modules["run_original_word_worker.py"];wc=modules["run_original_word_capsule.py"];directories=wc.Directories(h,inputs)
        owner_validator_raw=external(inputs,plan["owner_validator"]);check,owner_proof=owner_projection(owner_validator_raw)
        report["owner_validator_projection"]=owner_proof
        projection,projection_raw=load_module(inputs,child_plan["projection"],"fixed_store_original_function_projection")
        module_rows.append((projection,child_plan["projection"],"fixed_store_original_function_projection"))
        require(pin(projection_raw)==child.PROJECTION_PIN and projection.READER==data_pin(child_plan["ordinary_reader"])
            and projection.PRODUCER==child.PRODUCER_PIN and projection.STATE_ROOT==STATE_ROOT,"exact seed function projection identity differs")
        authority_raw=external(inputs,child_plan["authority"]);authority=child.validate_authority(authority_raw)
        require(data_pin(child_plan["authority"])==AUTHORITY_PIN,"original independent Authority differs")
        ordinary=validate_ordinary(h,modules,inputs,directories,plan,child_plan,context,core,runtime,core_rows,runtime_rows,phase,config_raw,source_rows,check,output)
        report["ordinary_antecedent"]={"report":child_plan["ordinary_report"],"build":child_plan["ordinary_build"],
            "terminal":plan["ordinary_terminal"],"terminal_read":plan["ordinary_terminal_read"],
            "job_id":ordinary["terminal_job_id"],"complete_native_observation":ordinary["observation"]}
        producer_raw=inputs.read(runtime/(h.PACKAGE+h.LOGICAL+"qualify_word_read_worker.py"),d.PRODUCER_PIN)
        require(data_pin(runtime_rows[h.PACKAGE+h.LOGICAL+"qualify_word_read_worker.py"])==d.PRODUCER_PIN,"complete original producer rows differ")
        reader_raw=external(inputs,child_plan["ordinary_reader"])
        projected=projection.prepare(producer_raw,reader_raw,authority["worker_state_root"])
        verify_namespace=dict(d.__dict__);verify_namespace.update(projected["globals"])
        exec(compile(projected["verify_ast"],"fixed-store-original-verify-call-state-coordinate","exec",dont_inherit=True),verify_namespace)
        semantic_ast,semantic_proof=seed_semantic_projection(reader_raw,data_pin(child_plan["ordinary_reader"]))
        semantic_namespace=dict(d.__dict__)
        exec(compile(semantic_ast,"fixed-store-original-seven-call-semantic-prefix","exec",dont_inherit=True),semantic_namespace)
        report.update(function_projection=projected["metadata"],semantic_projection=semantic_proof)
        owner_path=core/h.OWNER;owner_raw=inputs.read(owner_path,h.OWNER_PIN)
        require(data_pin(core_rows[h.OWNER])==h.OWNER_PIN,"independent original owner source row differs")
        owner,_=load_module(inputs,{"path":str(owner_path),**h.OWNER_PIN},"fixed_store_original_outer_owner")
        module_rows.append((owner,{"path":str(owner_path),**h.OWNER_PIN},"fixed_store_original_outer_owner"))
        report.update(native_command_attempted=True,native_execution_observed=None)
        row,argv,env=execute_child(h,owner,inputs,plan["child"],plan["child_plan"],core,output,report)
        _owner,_request,streams=validate_command(h,inputs,check,output,row,argv,core,env,"seed",150)
        seed_raw=inputs.read(products/"SEED.json");seed=h.decode(seed_raw)
        require(h.pretty(seed)==seed_raw and stat.S_IMODE((products/"SEED.json").lstat().st_mode)==0o400,"actual child report encoding/mode differs")
        completion=h.decode(streams["stdout"])
        require(completion=={"status":"PASS","passed":True,"seed":str(products/"SEED.json"),**pin(seed_raw)}
            and streams["stderr"]==b"","original child complete stdout does not bind this SEED")
        require(seed.get("plan")==plan["child_plan"] and seed.get("driver")==plan["child"]
            and inputs.read(products/"PLAN.original.json")==child_plan_raw
            and inputs.read(products/"RUN_INPUTS.original.json")==config_raw
            and seed.get("projection")==projected["metadata"],"child actual plan/source/function projection differs")
        observation,seed_state=validate_seed(h,d,wc,inputs,directories,child,seed,child_plan,ordinary,context,phase,core_rows,runtime_rows,source_rows,
            products,verify_namespace["verify_call"],semantic_namespace["observe_seed_prefix"],check)
        report.update(status="PASS",native_execution_observed=True,observed_native_call_count=7,
            seed={"path":str(products/"SEED.json"),**pin(seed_raw)},seed_observation=observation,
            artifacts=observation["artifacts"],original_installed_root=str(ordinary["predecessor"]["installed"]))
    except BaseException as e:
        primary=e;report.update(status="FAIL",error={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()})
    finally:
        def failed(label,error):
            nonlocal primary
            report["status"]="FAIL";report["evidence_errors"].append(label+": "+repr(error))
            if primary is None:primary=error
            else:primary.add_note(label+": "+repr(error))
        if report["native_command_attempted"]:
            for name in ("SEED.json","capsule.bin","native-identity.json","state-before-read.json","SOURCE_BEFORE.json","SOURCE_AFTER.json","CAPTURED_INPUTS.json"):
                try:
                    path=products/name
                    if not os.path.lexists(path):continue
                    raw=inputs.read(path);save(output/(name+".original"),raw)
                except BaseException as e:failed("child evidence "+name,e)
        after={};actions=[]
        if ordinary is not None:
            def ordinary_state():
                require(modules["run_original_word_worker.py"].state_snapshot(h,inputs,directories,ordinary["products"]/"state")==ordinary["final_state"],"ordinary original Store changed")
            actions.append(("ordinary-state",ordinary_state))
        if seed_state is not None:
            def fixed_state():
                require(modules["run_original_word_worker.py"].state_snapshot(h,inputs,directories,Path(STATE_ROOT))==seed_state,"fixed native Store changed after observation")
            actions.append(("fixed-state",fixed_state))
        for module,row,name in module_rows:
            actions.append(("reader-origin:"+name,lambda m=module,r=row,n=name:module_origin(m,n,r["path"])))
        actions.append(("independent-inputs",inputs.recheck))
        if directories is not None:actions.append(("all-original-directories",directories.recheck))
        if before is not None:
            actions.extend((("core-source",lambda:after.update(core=h.snapshot(core,core_rows))),
                            ("runtime-source",lambda:after.update(runtime=h.snapshot(runtime,runtime_rows)))))
        for name,action in actions:
            try:
                action()
                if name=="core-source":require(after["core"]==before["core"],"complete Core custody changed")
                if name=="runtime-source":require(after["runtime"]==before["runtime"],"complete Runtime custody changed")
                report[name+"_after"]=True
            except BaseException as e:report[name+"_after"]=False;failed(name,e)
        report["complete_source_unchanged"]=before is not None and after==before
        if not report["complete_source_unchanged"]:failed("complete-source",ValueError("full before/after closure did not complete"))
        report["elapsed_ns"]=time.monotonic_ns()-started
        for name,producer in (("SOURCE_AFTER.json",lambda:h.pretty(after)),
            ("CAPTURED_INPUTS.json",lambda:h.pretty({p:pin(v[0]) for p,v in inputs.captured.items()}))):
            try:save(output/name,producer())
            except BaseException as e:failed(name,e)
        if primary is not None:report["primary_notes"]=getattr(primary,"__notes__",[])
        try:
            row=save(output/"REPORT.json",h.pretty(report))
            print(json.dumps({"status":report["status"],"phase":"fixed_store","report":row["path"],**data_pin(row)},sort_keys=True),flush=True)
        except BaseException as e:
            if primary is None:primary=e
            else:primary.add_note("final fixed Store observation: "+repr(e))
    if primary is not None:raise primary
    require(report["status"]=="PASS","fixed Store seven original calls did not close")
if __name__=="__main__":main()
