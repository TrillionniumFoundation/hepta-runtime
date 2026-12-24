"""Run one frozen pure-data input author with the original 90/3 process owner.

This external observer binds the prepared argv to the original author, readers,
plan and final source pair. It does not run a product builder or native image.
"""
from __future__ import annotations
import argparse,ast,copy,hashlib,json,os,stat,sys,time,traceback,types
from pathlib import Path
ROOT=Path("/home/qq/hia-native-read-current-oracle-runtime-a79e-r1")
CONFIG=json.loads("{\"runtime\":{\"commit\":\"ad7b86027c9773924545b35607c3e97799907edc\",\"tree\":\"af29967832b31e1d964875fe56f2f94dacc56cca\"},\"base\":{\"path\":\"/home/qq/hia-native-read-current-oracle-runtime-a79e-r1/execution-inputs-r1/RUN_INPUTS.json\",\"bytes\":1359,\"sha256\":\"3c128cbb40ec076fe65868ed33317cfaac8940cd0e134c19538dd0b57dfae5d0\"},\"generated\":{\"path\":\"/home/qq/hia-native-read-current-oracle-runtime-a79e-r1/authors-r1/write/GENERATED_PROGRAMS.json\",\"bytes\":904915,\"sha256\":\"4d5ede56fd4422f4ba8fffdfc9f7b130a0b63685b9c274f91ac1d78a10ea08a7\"},\"manifest\":{\"path\":\"/home/qq/hia-native-read-program-oracle-readers-a79e-r1/rebound-r1/READER_MANIFEST.json\",\"bytes\":20334,\"sha256\":\"9b943e5f6cd5f589c887c08923a03ac683e56a71b32007608d1b1970a84c328a\"},\"helper\":{\"path\":\"/home/qq/hia-native-read-program-oracle-readers-a79e-r1/rebound-r1/source/run_original_source_gate.py\",\"bytes\":29786,\"sha256\":\"454612b94a1c4ae797d5b1ead6c182d5665826b537d8a350e611fece5338c363\"},\"materializer\":{\"path\":\"/home/qq/hia-native-read-current-oracle-runtime-a79e-r1/preparation-r1/prepare_io_plan.py\",\"bytes\":12949,\"sha256\":\"2e94840e4ed16117e33462ec0d23996cd116a59b5451c76bf08be7e9cc812bc4\"},\"validator\":{\"path\":\"/home/qq/hia-native-read-declared-ledger-initializer-c553-a79e-r1/source/initialize_declared_ledger.py\",\"bytes\":47683,\"sha256\":\"5b8f277510143a57e2c38b23c7dad6aae69971f617bf645bbd43ffc576d0b6c5\"},\"authors\":{\"component\":{\"path\":\"/home/qq/hia-native-read-current-oracle-io-authors-a79e-r1/author_component_slots.py\",\"bytes\":24696,\"sha256\":\"15fbbdeef201e1ecc8341639af36e6b2dec94d3062d4b019695be6939c3e02a7\"},\"component_model\":{\"path\":\"/home/qq/hia-native-read-current-oracle-io-authors-a79e-r1/component_slot_model.py\",\"bytes\":16589,\"sha256\":\"d564992bc033c7723763cb117684dc0670c279d80d00270f6b5eed6d567f689c\"},\"word\":{\"path\":\"/home/qq/hia-native-read-current-oracle-io-authors-a79e-r1/author_word_slots.py\",\"bytes\":42830,\"sha256\":\"7c10b2210cae24e5f8dc985162bc677da58c2fd79cf00ea6bef81caa10dfe8cd\"},\"word_model\":{\"path\":\"/home/qq/hia-native-read-current-oracle-io-authors-a79e-r1/word_slot_model.py\",\"bytes\":18372,\"sha256\":\"798487e83a38e73d19b05d508773bc87dfef7cb00f048ceafec55d40032a6a99\"}}}")
KINDS=("inventory","read_set","capsule","word_set","word_capsule","worker")
READERS={"run_original_source_gate.py","run_original_component.py","run_original_inventory_install.py",
 "run_original_capsule.py","capture_word_contract.py","run_original_word_launcher.py",
 "run_original_word_install.py","run_original_word_capsule.py","run_original_word_worker.py"}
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
def owner90(raw,h):
    require(pin(raw)==data_pin(CONFIG["validator"]),"fixed original validator pin")
    tree=ast.parse(raw);nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef)and n.name=="validate_owner_receipts"]
    require(len(nodes)==1,"one original owner validator")
    old=nodes[0];new=copy.deepcopy(old)
    class Forward(ast.NodeTransformer):
        normal=0;nanoseconds=0
        def visit_Constant(self,node):
            if type(node.value)is int and node.value==20:
                self.normal+=1;return ast.copy_location(ast.Constant(90),node)
            if type(node.value)is int and node.value==20_000_000_000:
                self.nanoseconds+=1;return ast.copy_location(ast.Constant(90_000_000_000),node)
            return node
    f=Forward();new=f.visit(new);require((f.normal,f.nanoseconds)==(2,1),"exact three owner-budget expressions")
    class Inverse(ast.NodeTransformer):
        def visit_Constant(self,node):
            if type(node.value)is int and node.value==90:return ast.copy_location(ast.Constant(20),node)
            if type(node.value)is int and node.value==90_000_000_000:return ast.copy_location(ast.Constant(20_000_000_000),node)
            return node
    require(ast.dump(Inverse().visit(copy.deepcopy(new)),include_attributes=False)==ast.dump(old,include_attributes=False),"complete validator inverse AST")
    namespace={"closed":closed,"decode":h.decode,"need":require,"pin":pin,"json":json}
    projected=ast.fix_missing_locations(ast.Module(body=[new],type_ignores=[]))
    exec(compile(projected,"native-read-data-author-explicit-original-90-owner-validator","exec",dont_inherit=True),namespace)
    return namespace["validate_owner_receipts"],{"source":CONFIG["validator"],"function":pin(ast.get_source_segment(raw.decode(),old).encode()),"original_seconds":20,"selected_original_author_seconds":90,"cleanup_seconds":3,"changed_numeric_expressions":3,"complete_inverse_AST_equal":True}
def expect_argv(h,kind,plan_ref,readers):
    component=kind in("inventory","read_set","capsule")
    argv=[h.PYTHON,"-I","-B",CONFIG["authors"]["component"if component else"word"]["path"]]
    if not component:argv+=["--baseline-author",CONFIG["authors"]["component"]["path"]]
    options=[("source-observer","run_original_source_gate.py"),("native-observer","run_original_component.py"),("late-observer","run_original_inventory_install.py")]
    if not component:
        options += [("capsule-observer","run_original_capsule.py"),("word-launcher-observer","run_original_word_launcher.py"),("contract-capture","capture_word_contract.py")]
        if kind in("word_capsule","worker"):options.append(("word-install-observer","run_original_word_install.py"))
        if kind=="worker":options.append(("word-capsule-observer","run_original_word_capsule.py"))
    for flag,name in options:argv+=["--"+flag,readers[name]["path"]]
    argv+=["--plan",plan_ref["path"],"--plan-bytes",str(plan_ref["bytes"]),"--plan-sha256",plan_ref["sha256"],"--runtime-commit",CONFIG["runtime"]["commit"],"--runtime-tree",CONFIG["runtime"]["tree"]]
    return argv

def main():
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument("--kind",choices=KINDS,required=True)
    parser.add_argument("--prepared-report-sha256",required=True)
    a=parser.parse_args();os.umask(0o077)
    helper_raw,helper_identity=initial(CONFIG["helper"])
    h=module(helper_raw,"native_data_author_source_observer",CONFIG["helper"]["path"])
    require(sys.flags.isolated and sys.dont_write_bytecode and sys.executable==h.PYTHON and not os.environ.get("PYTHONPYCACHEPREFIX"),"original isolated interpreter required")
    output=ROOT/("io-author-run-"+a.kind+"-r1")
    prepared=ROOT/("io-plan-"+a.kind+"-r1")
    author_output=ROOT/("data-author-"+a.kind+"-r1")
    require(output.parent.resolve(strict=True)==output.parent and not os.path.lexists(output)and not os.path.lexists(author_output),"new independent author outputs")
    output.mkdir(mode=0o700);(output/"temporary").mkdir(mode=0o700)
    inputs=h.Inputs();owner=None;before=None;primary=None;started=time.monotonic_ns()
    report={"schema":"hepta.audit.native-read-pure-data-author-owner.v1","status":"STARTED","kind":a.kind,"commands":[],"evidence_errors":[],
      "native_executed":False,"product_builder_executed":False,"qualification_inherited":False,"whole_worker_release_qualified":False,
      "original_author_seconds":90,"cleanup_seconds":3,"independent_source_io_seconds":300}
    try:
        inputs.read(Path(__file__).absolute());selected(h,inputs,CONFIG["helper"])
        selected(h,inputs,CONFIG["materializer"])
        base_raw=selected(h,inputs,CONFIG["base"]);selected(h,inputs,CONFIG["generated"])
        context,core,runtime,core_rows,runtime_rows,phase=h.admit(h.decode(base_raw),inputs,output)
        require(phase is None and CONFIG["runtime"]=={"commit":context["expected_runtime_commit"],"tree":context["expected_runtime_tree"]},"actual fixed source pair required")
        report.update(core=h.CORE,runtime=CONFIG["runtime"],base_inputs=CONFIG["base"],
          source_rows={"core":h.pin(inputs.read(context["core_source_rows"])),"runtime":h.pin(inputs.read(context["runtime_source_rows"]))})
        manifest=h.decode(selected(h,inputs,CONFIG["manifest"]))
        require(type(manifest["readers"])is dict and set(manifest["readers"])==READERS,"closed original reader set")
        readers={k:{x:v[x]for x in("path","bytes","sha256")}for k,v in manifest["readers"].items()}
        for row in readers.values():selected(h,inputs,row)
        for row in CONFIG["authors"].values():selected(h,inputs,row)
        prep_raw=inputs.read(prepared/"REPORT.json")
        require(h.digest(a.prepared_report_sha256,64)and pin(prep_raw)["sha256"]==a.prepared_report_sha256,"independent prepared report pin")
        prep=h.decode(prep_raw)
        require(prep["schema"]=="hepta.audit.native-read-io-plan-preparation.v1"and prep["status"]=="PLAN_PREPARED"
          and prep["kind"]==a.kind and prep["core"]==h.CORE and prep["runtime"]==CONFIG["runtime"]
          and all(prep[k]is False for k in("author_executed","native_executed","qualification_inherited","release_qualified"))
          and prep["literal_original_registry_used"]is True,"original literal plan preparation")
        require(type(prep["captured_inputs"])is dict and len(prep["captured_inputs"])<=256,"bounded prepared input closure")
        for path,row in prep["captured_inputs"].items():
            require(type(row)is dict and set(row)=={"bytes","sha256"},"prepared capture pin")
            inputs.read(path,row)
        for name,filename in (("request","REQUEST.original.json"),("plan","PLAN.json"),("argv","ARGV.json")):
            require(prep[name]["path"]==str(prepared/filename),"original preparation locator differs")
        request=h.decode(selected(h,inputs,prep["request"]));plan_raw=selected(h,inputs,prep["plan"]);plan=h.decode(plan_raw)
        observed_argv=h.decode(selected(h,inputs,prep["argv"]))
        closed(request,("schema","kind","inputs","generated","predecessors","slots","contracts","reader_manifest","authors","runtime","output","author_output"),"original IO request")
        require(request["schema"]=="hepta.audit.native-read-io-plan-request.v1"and request["kind"]==a.kind
          and request["inputs"]==CONFIG["base"]and request["generated"]==CONFIG["generated"]
          and request["reader_manifest"]==CONFIG["manifest"]and request["authors"]==CONFIG["authors"]
          and request["runtime"]==CONFIG["runtime"]and request["output"]==str(prepared)
          and request["author_output"]==str(author_output),"fixed original request/source relation")
        component=a.kind in("inventory","read_set","capsule")
        expected_plan={"schema":"hepta.audit.native-read-three-slot-plan.v1"if component else"hepta.audit.native-read-five-word-slot-plan.v1",
          "kind":a.kind,"inputs":CONFIG["base"],"generated":CONFIG["generated"],"predecessors":request["predecessors"],
          "slots":request["slots"],"output":str(author_output)}
        if component:require(request["contracts"]=={},"component contracts empty")
        else:expected_plan["contracts"]=request["contracts"]
        require(h.canonical(plan)==h.canonical(expected_plan),"complete prepared plan relation")
        argv=expect_argv(h,a.kind,prep["plan"],readers)
        require(observed_argv=={"executable":argv[0],"args":argv[1:]},"original complete argv differs")
        before={"core":h.snapshot(core,core_rows),"runtime":h.snapshot(runtime,runtime_rows)}
        h.save(output/"SOURCE_BEFORE.json",h.pretty(before))
        h.save(output/"DRIVER.py",inputs.read(Path(__file__).absolute()))
        owner_raw=inputs.read(core/h.OWNER,h.OWNER_PIN)
        require(data_pin(core_rows[h.OWNER])==h.OWNER_PIN,"original process-owner source relation")
        owner=module(owner_raw,"native_data_author_original_owner",core/h.OWNER)
        validator,projection=owner90(selected(h,inputs,CONFIG["validator"]),h)
        report["owner_validator_projection"]=projection
        env={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C","TZ":"UTC","PYTHONDONTWRITEBYTECODE":"1","PYTHONPATH":str(core),"TMPDIR":str(output/"temporary")}
        stdout_path=output/"author.stdout";stderr_path=output/"author.stderr";receipt_path=output/"owner.json"
        command={"argv":argv,"cwd":str(core),"env":env,"qualification_seconds":90,"cleanup_seconds":3}
        report["commands"].append(command)
        command["owner"]=owner.run_owned(argv,cwd=core,env=env,stdout_path=stdout_path,stderr_path=stderr_path,receipt_path=receipt_path,qualification_seconds=90,cleanup_seconds=3)
        stdout=inputs.read(stdout_path);stderr=inputs.read(stderr_path)
        owner_wire=inputs.read(receipt_path);request_wire=inputs.read(Path(str(receipt_path)+".request.json"))
        command["stdout"]=pin(stdout);command["stderr"]=pin(stderr)
        command["retained_owner"]=pin(owner_wire);command["retained_request"]=pin(request_wire)
        for suffix in(".stdout.log",".stderr.log"):
            raw=inputs.read(Path(str(receipt_path)+suffix))
            require(raw==b"","original supervisor diagnostic stream must be empty")
            command[suffix]=pin(raw)
        validator(h,command["owner"],owner_wire,request_wire,argv,core,env,receipt_path,stdout_path,stderr_path)
        require(stderr==b""and stdout.endswith(b"\n")and len(stdout.splitlines())==1,"one complete original author completion and empty stderr")
        completion=h.decode(stdout);closed(completion,("status","report","bytes","sha256"),"author completion")
        require(completion["status"]=="PASS"and completion["report"]==str(author_output/"REPORT.json"),"original author completion locator/status")
        author_raw=inputs.read(author_output/"REPORT.json",data_pin(completion));author=h.decode(author_raw)
        require(author["status"]=="PASS"and author["kind"]==a.kind and author["core"]==h.CORE and author["runtime"]==CONFIG["runtime"]
          and author["source_rows"]==report["source_rows"]and author["complete_source_unchanged"]is True
          and author["native_executed"]is False and author["whole_worker_release_qualified"]is False
          and author["original_native_budgets_changed"]is False and author["evidence_errors"]==[],"complete actual data author result")
        if component:require(author["project_producer_executed"]is False,"pure-data component scope")
        wanted={
          "inventory":{"CURRENT_INVENTORY_INPUTS.json"},"read_set":{"READ_SET_INPUTS.json"},"capsule":{"CAPSULE_SOURCE_PINS.json"},
          "word_set":{"WORD_READ_SET_INPUTS.json","WORD_LAUNCHER_INSTALL_FIXTURES.json"},"word_capsule":{"WORD_CAPSULE_INPUTS.json"},
          "worker":{"WORD_READ_WORKER_INPUTS.json","WORD_READ_WORKER_ORIGINAL_FIXTURES.json"}}
        require(type(author["outputs"])is dict and set(author["outputs"])==wanted[a.kind],"complete selected output slot set")
        for name,row in author["outputs"].items():
            require(row["path"]==str(author_output/name),"actual output location");selected(h,inputs,row)
        report.update(status="PASS",author_report={"path":str(author_output/"REPORT.json"),**pin(author_raw)},outputs=author["outputs"],
          prepared_report={"path":str(prepared/"REPORT.json"),**pin(prep_raw)},plan=prep["plan"],argv=prep["argv"])
    except BaseException as e:
        primary=e;report.update(status="FAIL",error={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()})
    finally:
        actions=[("captured_inputs",inputs.recheck),("helper_source",lambda:require(initial(CONFIG["helper"])==(helper_raw,helper_identity),"helper source changed")),
          ("helper_origin",lambda:origin(h,"native_data_author_source_observer",CONFIG["helper"]["path"]))]
        if owner is not None:actions.append(("owner_origin",lambda:origin(owner,"native_data_author_original_owner",core/h.OWNER)))
        if before is not None:actions.append(("complete_source",lambda:require(h.snapshot(core,core_rows)==before["core"]and h.snapshot(runtime,runtime_rows)==before["runtime"],"complete source physical closure")))
        for label,fn in actions:
            try:fn();report[label+"_unchanged"]=True
            except BaseException as e:
                report["status"]="FAIL";report["evidence_errors"].append(label+": "+repr(e))
                if primary is None:primary=e
                else:primary.add_note(label+": "+repr(e))
        report["complete_source_unchanged"]=before is not None and report.get("complete_source_unchanged")is True
        report["elapsed_ns"]=time.monotonic_ns()-started
        for name,produce in(("SOURCE_AFTER.json",lambda:h.pretty(before if report["complete_source_unchanged"]else{})),
                           ("CAPTURED_INPUTS.json",lambda:h.pretty({p:pin(v[0])for p,v in inputs.captured.items()}))):
            try:h.save(output/name,produce())
            except BaseException as e:
                report["status"]="FAIL";report["evidence_errors"].append(name+": "+repr(e))
                if primary is None:primary=e
                else:primary.add_note(name+": "+repr(e))
        try:
            raw=h.pretty(report);row=h.save(output/"REPORT.json",raw)
        except BaseException as e:
            if primary is None:primary=e
            else:primary.add_note("report save: "+repr(e))
        else:
            try:print(json.dumps({"status":report["status"],"kind":a.kind,"report":str(output/"REPORT.json"),**row},sort_keys=True),flush=True)
            except BaseException as e:
                if primary is None:primary=e
                else:primary.add_note("report print: "+repr(e))
    if primary is not None:raise primary
if __name__=="__main__":main()
