#!/usr/bin/env python3
"""Prepare explicit IO-author plans and argv; never execute a producer or qualify it."""
import ast, hashlib, json, os, pathlib, stat, sys

SCHEMA = "hepta.audit.native-read-io-plan-request.v1"
def require(ok, message):
    if not ok: raise ValueError(message)
def sha(raw): return hashlib.sha256(raw).hexdigest()
def wire(value): return (json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)+"\n").encode()
def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result
def decode(raw):
    return json.loads(raw, object_pairs_hook=unique, parse_constant=lambda v: (_ for _ in ()).throw(ValueError("nonfinite JSON")))
def stamp(s):
    return (s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def read(path):
    original_path=os.fspath(path)
    require(type(original_path) is str and not original_path.startswith("//") and original_path==os.path.normpath(original_path),"canonical literal input required")
    path = pathlib.Path(original_path)
    require(path.is_absolute() and path.parent.resolve(strict=True)==path.parent, "canonical input required")
    fd = os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    primary=None
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and 0<before.st_size<=64<<20, "bounded regular input required")
        parts=[];left=before.st_size
        while left:
            raw=os.read(fd,min(left,65536));require(bool(raw),"truncated input");parts.append(raw);left-=len(raw)
        require(not os.read(fd,1) and stamp(before)==stamp(os.fstat(fd))==stamp(path.lstat()),"input changed")
        return b"".join(parts),stamp(before)
    except BaseException as error:
        primary=error;raise
    finally:
        try: os.close(fd)
        except BaseException as cleanup:
            if primary is None: raise
            primary.add_note("input close failure: "+repr(cleanup))
def pin(raw): return {"bytes":len(raw),"sha256":sha(raw)}
def literal(node, names):
    if isinstance(node,ast.Constant): return node.value
    if isinstance(node,ast.Name): return names[node.id]
    if isinstance(node,(ast.List,ast.Tuple,ast.Set)):
        values=[literal(v,names) for v in node.elts]
        return set(values) if isinstance(node,ast.Set) else tuple(values) if isinstance(node,ast.Tuple) else values
    if isinstance(node,ast.Dict): return {literal(k,names):literal(v,names) for k,v in zip(node.keys,node.values)}
    if isinstance(node,ast.BinOp) and isinstance(node.op,ast.BitOr):
        left,right=literal(node.left,names),literal(node.right,names)
        require(type(left) is set and type(right) is set,"only literal set union admitted")
        return left|right
    if isinstance(node,ast.Call) and isinstance(node.func,ast.Name) and node.func.id=="set" and not(node.args or node.keywords): return set()
    raise ValueError("nonliteral selected registry expression")
def constants(raw, selected):
    result={}
    for node in ast.parse(raw).body:
        if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name) and node.targets[0].id in selected:
            name=node.targets[0].id;require(name not in result,"duplicate registry constant");result[name]=literal(node.value,result)
    require(set(result)==set(selected),"missing registry constants")
    return result
def save(path,raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o400)
    primary=None
    try:
        view=memoryview(raw)
        while view:
            count=os.write(fd,view);require(count>0,"short write");view=view[count:]
        os.fchmod(fd,0o400);os.fsync(fd)
    except BaseException as error:
        primary=error;raise
    finally:
        try: os.close(fd)
        except BaseException as cleanup:
            if primary is None: raise
            primary.add_note("output close failure: "+repr(cleanup))
    got,_=read(path);require(got==raw,"saved bytes differ")
    return {"path":str(path),**pin(raw)}
def main():
    require(len(sys.argv)==2,"one explicit request file required")
    request_raw,request_identity=read(sys.argv[1]);request=decode(request_raw)
    required={"schema","kind","inputs","generated","predecessors","slots","contracts","reader_manifest","authors","runtime","output","author_output"}
    require(type(request) is dict and set(request)==required and request["schema"]==SCHEMA,"closed plan request required")
    captured={}
    def pinned(row):
        require(type(row) is dict and set(row)=={"path","bytes","sha256"} and type(row["path"]) is str and type(row["bytes"]) is int and row["bytes"]>0 and type(row["sha256"]) is str and len(row["sha256"])==64,"closed external pin required")
        raw,identity=read(row["path"]);require(pin(raw)=={k:row[k] for k in ("bytes","sha256")},"input pin differs: "+row["path"])
        if row["path"] in captured: require(captured[row["path"]]==(raw,identity),"input changed between references")
        captured[row["path"]]=(raw,identity);return raw
    manifest=decode(pinned(request["reader_manifest"]))
    require(manifest["schema"]=="hepta.audit.native-read-final-reader-manifest.v1" and manifest["qualification_inherited"] is False,"independent reader manifest required")
    require(type(request["authors"]) is dict and set(request["authors"])=={"component","component_model","word","word_model"},"four author source pins required")
    sources={name:pinned(row) for name,row in request["authors"].items()}
    bindings={
        "SOURCE_PIN":"run_original_source_gate.py",
        "NATIVE_PIN":"run_original_component.py",
        "LATE_PIN":"run_original_inventory_install.py",
        "CAPSULE_PIN":"run_original_capsule.py",
        "WORD_LAUNCHER_PIN":"run_original_word_launcher.py",
        "WORD_INSTALL_PIN":"run_original_word_install.py",
        "WORD_CAPSULE_PIN":"run_original_word_capsule.py",
        "CAPTURE_PIN":"capture_word_contract.py"}
    require(type(manifest["readers"]) is dict and set(manifest["readers"])==set(bindings.values())|{"run_original_word_worker.py"},"exact original nine-reader set required")
    readers={name:{k:row[k] for k in ("path","bytes","sha256")} for name,row in manifest["readers"].items()}
    reader_raw={name:pinned(row) for name,row in readers.items()}
    component=constants(sources["component"],{"KINDS","SOURCE_PIN","NATIVE_PIN","LATE_PIN","MODEL_PIN"})
    word=constants(sources["word"],{"BASE_SLOTS","WORD_SET_SLOTS","KINDS","BASE_PIN","BASE_MODEL_PIN","MODEL_PIN",*bindings})
    for key,name in bindings.items():
        require(word[key]==pin(reader_raw[name]),"word reader relation differs: "+key)
        if key in component: require(component[key]==pin(reader_raw[name]),"component reader relation differs: "+key)
    require(component["MODEL_PIN"]==pin(sources["component_model"]) and word["BASE_MODEL_PIN"]==pin(sources["component_model"]) and word["BASE_PIN"]==pin(sources["component"]) and word["MODEL_PIN"]==pin(sources["word_model"]),"author/model relation differs")
    helper=constants(reader_raw["run_original_source_gate.py"],{"PYTHON","CORE"})
    require(helper["CORE"]=={k:manifest["core"][k] for k in ("commit","tree")},"reader Core identity differs")
    base=decode(pinned(request["inputs"]));pinned(request["generated"]);context=base["context"]
    require(base["schema"]=="hepta.hia.native-read-package-execution-inputs.v1" and context["phase_inputs"] is None and context["phase_inputs_sha256"] is None,"phase-free original base inputs required")
    require(type(request["runtime"]) is dict and set(request["runtime"])=={"commit","tree"} and all(type(v) is str and len(v)==40 and set(v)<=set("0123456789abcdef") for v in request["runtime"].values()),"explicit final Runtime identity required")
    for key in ("commit","tree"):
        require(context["expected_core_"+key]==helper["CORE"][key] and context["expected_runtime_"+key]==request["runtime"][key],"base source pair differs")
    kind=request["kind"];is_component=kind in component["KINDS"]
    require(is_component or kind in word["KINDS"],"unknown original author kind")
    if is_component:
        _,predecessor_names,slot_names=component["KINDS"][kind];contract_names=set()
    else:
        spec=word["KINDS"][kind];predecessor_names=spec["predecessors"];slot_names=spec["slots"];contract_names=spec["contracts"]
    for name,expected in (("predecessors",predecessor_names),("slots",slot_names),("contracts",contract_names)):
        require(type(request[name]) is dict and set(request[name])==expected,"original closed "+name+" set differs")
    for name,fields in (("predecessors",{"report","terminal","terminal_read"}),("slots",{"data","author_report"}),("contracts",{"report","terminal","terminal_read","inputs"})):
        for selected in request[name].values():
            require(type(selected) is dict and set(selected)==fields,"closed original selection required")
            for row in selected.values(): pinned(row)
    for author,model in (("component","component_model"),("word","word_model")):
        require(pathlib.Path(request["authors"][author]["path"]).with_name("component_slot_model.py" if author=="component" else "word_slot_model.py")==pathlib.Path(request["authors"][model]["path"]),"original sibling model locator differs")
    for field in ("output","author_output"):
        value=request[field]
        require(type(value) is str and not value.startswith("//") and value==os.path.normpath(value),"canonical literal output required")
    output=pathlib.Path(request["output"]);author_output=pathlib.Path(request["author_output"])
    for path in (output,author_output):
        require(path.is_absolute() and path.parent.resolve(strict=True)==path.parent and not os.path.lexists(path),"new external output required")
        for root in (pathlib.Path(context["core_root"]),pathlib.Path(context["runtime_root"])):
            require(not path.is_relative_to(root) and not root.is_relative_to(path),"output/source overlap")
    require(not output.is_relative_to(author_output) and not author_output.is_relative_to(output),"plan and author outputs overlap")
    plan={"schema":"hepta.audit.native-read-three-slot-plan.v1" if is_component else "hepta.audit.native-read-five-word-slot-plan.v1","kind":kind,"inputs":request["inputs"],"generated":request["generated"],"predecessors":request["predecessors"],"slots":request["slots"],"output":str(author_output)}
    if not is_component: plan["contracts"]=request["contracts"]
    raw=wire(plan);plan_path=output/"PLAN.json"
    selected_author=request["authors"]["component" if is_component else "word"]
    argv=[helper["PYTHON"],"-I","-B",selected_author["path"]]
    options=[("source-observer","run_original_source_gate.py"),("native-observer","run_original_component.py"),("late-observer","run_original_inventory_install.py")]
    if not is_component:
        argv+=["--baseline-author",request["authors"]["component"]["path"]]
        options+=[("capsule-observer","run_original_capsule.py"),("word-launcher-observer","run_original_word_launcher.py"),("contract-capture","capture_word_contract.py")]
        if kind in ("word_capsule","worker"): options.append(("word-install-observer","run_original_word_install.py"))
        if kind=="worker": options.append(("word-capsule-observer","run_original_word_capsule.py"))
    for flag,name in options: argv+=["--"+flag,readers[name]["path"]]
    argv+=["--plan",str(plan_path),"--plan-bytes",str(len(raw)),"--plan-sha256",sha(raw),"--runtime-commit",request["runtime"]["commit"],"--runtime-tree",request["runtime"]["tree"]]
    for path,(retained,identity) in captured.items():
        after,physical=read(path);require(after==retained and physical==identity,"captured input changed")
    after,identity=read(sys.argv[1]);require(after==request_raw and identity==request_identity,"request changed")
    output.mkdir(mode=0o700)
    original=save(output/"REQUEST.original.json",request_raw)
    plan_pin=save(plan_path,raw)
    argv_pin=save(output/"ARGV.json",wire({"executable":argv[0],"args":argv[1:]}))
    record={"schema":"hepta.audit.native-read-io-plan-preparation.v1","status":"PLAN_PREPARED","kind":kind,"request":original,"plan":plan_pin,"argv":argv_pin,"core":helper["CORE"],"runtime":request["runtime"],"literal_original_registry_used":True,"captured_inputs":{path:pin(value[0]) for path,value in sorted(captured.items())},"original_native_budgets_changed":False,"author_executed":False,"native_executed":False,"qualification_inherited":False,"release_qualified":False}
    result=save(output/"REPORT.json",wire(record))
    print(json.dumps({"status":record["status"],"report":result,"plan":plan_pin,"argv":argv_pin},sort_keys=True),flush=True)
if __name__=="__main__": main()
