"""Capture original word contracts from independently admitted source functions.

This source-only bridge executes no builder, future-slot module or native image.
The future module's complete source is captured; only its fixed original
zero-argument contract function is compiled into an external namespace.
"""
from __future__ import annotations
import argparse,ast,hashlib,importlib,json,os,sys,time,traceback,types
from pathlib import Path

OBSERVER_PIN={'bytes': 29786, 'sha256': 'f7dfbb32f24b75aeeea6c14e6ce8b09ba965fb01e7b9fa71ed0c7f82aa0dd543'}
ENTRY_PIN={"bytes":11666,"sha256":"a8f7b2f45f0251dad8e8cb50a6a13c25e09afc1be2a430fd68a9a35b3391ceed"}
CONTEXT_PIN={"bytes":52339,"sha256":"b129fa9e77b83811d2e128424d90505e4c9c6c920870483ef44aeb23ed0e367e"}
KINDS={
 "word_source":{"phase":"word_launcher","module":"build_word_launcher",
  "source":"install_word_read_set.py","function":"word_source_contract",
  "source_pin":{"bytes":42500,"sha256":"1636b63f4dbb9add3c3998b9a0dbb90d01b2eaf38ccf2d6f8c59cdfc9f4a9838"},
  "function_pin":{"bytes":943,"sha256":"4e4c53386fa0895884967c74e5567ec492dadb8cf8752e3d7fe1d9e2e00d91e9"},
  "output":"WORD_SOURCE_CONTRACT.json"},
 "file_resource":{"phase":"word_capsule","module":"build_word_capsule",
  "source":"qualify_word_read_worker.py","function":"file_resource_contract",
  "source_pin":{"bytes":61043,"sha256":"d45a8143cdece865893f49510eaaf182bff2c61d2503e6da91dbfeb0614fc679"},
  "function_pin":{"bytes":820,"sha256":"afa84fe22e06845d146b803662176f70f385aadac37dfd45acd06b7532c94cd9"},
  "output":"FILE_RESOURCE_CONTRACT.json"}}

def require(value,message):
    if not value:raise ValueError(message)

def pin(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}

def original_function(raw,filename,selection):
    require(type(raw) is bytes and pin(raw)==selection["source_pin"],"original full function source differs")
    text=raw.decode("utf-8","strict");tree=ast.parse(text,filename)
    nodes=[n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef))
           and n.name==selection["function"]]
    require(len(nodes)==1 and type(nodes[0]) is ast.FunctionDef,"unique original function required")
    node=nodes[0];a=node.args
    require(not(a.posonlyargs or a.args or a.vararg or a.kwonlyargs or a.kwarg or a.defaults or a.kw_defaults)
            and not node.decorator_list and node.returns is None and node.type_comment is None
            and not getattr(node,"type_params",()),"zero-argument undecorated original function required")
    segment=ast.get_source_segment(text,node).encode()
    require(pin(segment)==selection["function_pin"],"original function expression differs")
    return node,tree

def file_bytes(tree):
    nodes=[n for n in tree.body if isinstance(n,ast.Assign)
           and any(isinstance(t,ast.Name) and t.id=="FILE_BYTES" for t in n.targets)]
    require(len(nodes)==1 and len(nodes[0].targets)==1,"one original file-budget expression required")
    expected=ast.parse("(64 << 20) + 4096",mode="eval").body
    require(ast.dump(nodes[0].value,include_attributes=False)==ast.dump(expected,include_attributes=False),
            "original source file-budget expression differs")
    return (64 << 20)+4096

def call_original(node,tree,filename,kind,selected,admission):
    require(kind in KINDS,"unknown contract function selection")
    names={"__builtins__":{"list":list}} if kind=="word_source" else {"__builtins__":{}}
    if kind=="word_source":names.update(word_launcher=selected,admission=admission)
    else:names.update(capsule=selected,admission=admission,FILE_BYTES=file_bytes(tree))
    exec(compile(ast.Module(body=[node],type_ignores=[]),filename,"exec",dont_inherit=True),names)
    value=names[KINDS[kind]["function"]]()
    require(type(value) is dict,"original contract must be an object")
    return value

def source_helper(path):
    import stat
    path=Path(path);require(path.is_absolute() and path.resolve(strict=True)==path,"original helper path required")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    stamp=lambda v:(v.st_dev,v.st_ino,v.st_mode,v.st_uid,v.st_gid,v.st_nlink,v.st_size,v.st_mtime_ns,v.st_ctime_ns)
    try:
        st=os.fstat(fd);require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_size==OBSERVER_PIN["bytes"],"original helper file differs")
        parts=[];left=st.st_size
        while left:
            part=os.read(fd,min(left,65536));require(bool(part),"original helper truncated");parts.append(part);left-=len(part)
        raw=b"".join(parts)
        require(not os.read(fd,1) and pin(raw)==OBSERVER_PIN
            and stamp(st)==stamp(os.fstat(fd))==stamp(path.lstat()),"original helper custody differs")
    finally:os.close(fd)
    h=types.ModuleType("word_contract_source_observer");h.__file__=str(path);sys.modules[h.__name__]=h
    exec(compile(raw,str(path),"exec",dont_inherit=True),h.__dict__)
    return h

def admitted_context(h,inputs,context,runtime_rows,selected):
    runtime=Path(context["runtime_root"]);entry=runtime/h.ENTRY
    raw=inputs.read(entry,ENTRY_PIN)
    require({k:runtime_rows[h.ENTRY][k] for k in ("bytes","sha256")}==ENTRY_PIN,"fixed formal entry differs from complete Runtime")
    # A captured API namespace is not a module alias and is never registered.
    # The real context module is loaded by the original entry, unchanged.
    original={"__name__":"external_captured_package_entry_api","__file__":str(entry)}
    exec(compile(raw,str(entry),"exec",dont_inherit=True),original)
    fields=original["_INPUT_ARGUMENTS"];paths=original["_PATH_ARGUMENTS"]
    require(set(context)==set(fields),"closed formal source context required")
    values={name:(Path(context[name]) if name in paths and context[name] is not None else context[name]) for name in fields}
    parsed=argparse.Namespace(**values,module=selected,module_arguments=["--"])
    module=original["load_context_source"](parsed)
    bound,chosen,arguments=original["arguments"](module,parsed)
    require(chosen==selected and arguments==[],"formal source selection differs")
    ctx=module.PackageContext(bound)
    require(entry==ctx.runtime_root/module.BOOTSTRAP_FILES[1]
            and pin(inputs.read(ctx.runtime_root/module.BOOTSTRAP_FILES[0]))==CONTEXT_PIN,
            "formal original bootstrap sources differ")
    return module,ctx

def main():
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("--observer",type=Path,required=True)
    p.add_argument("--inputs",type=Path,required=True)
    p.add_argument("--inputs-sha256",required=True)
    p.add_argument("--runtime-commit",required=True)
    p.add_argument("--runtime-tree",required=True)
    p.add_argument("--kind",choices=tuple(KINDS),required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();h=source_helper(a.observer)
    require(sys.flags.isolated and sys.dont_write_bytecode and sys.executable==h.PYTHON
            and not os.environ.get("PYTHONPYCACHEPREFIX"),"original isolated no-bytecode interpreter required")
    output=a.output.absolute()
    require(output.parent.resolve(strict=True)==output.parent and not output.exists(),"new private output required")
    inputs=h.Inputs();raw=inputs.read(a.inputs)
    require(h.digest(a.inputs_sha256,64) and pin(raw)["sha256"]==a.inputs_sha256,"independent input pin differs")
    config=h.decode(raw)
    for name in ("core_root","runtime_root"):
        root=Path(config["context"][name])
        require(root.is_absolute() and root.resolve(strict=True)==root and not output.is_relative_to(root)
                and not root.is_relative_to(output),"output overlaps immutable source")
    output.mkdir(mode=0o700);started=time.monotonic_ns()
    report={"schema":"hepta.audit.native-read-word-contract-source.v1","status":"STARTED",
            "kind":a.kind,"native_executed":False,"builder_executed":False,
            "future_slot_module_imported":False,"release_qualified":False,"evidence_errors":[]}
    before=None;primary=None;module=None;ctx=None;finder=None;contract_raw=None
    original_path=list(sys.path)
    try:
        inputs.read(a.observer,OBSERVER_PIN)
        context,core,runtime,core_rows,runtime_rows,phase=h.admit(config,inputs,output)
        selection=KINDS[a.kind]
        expected={"commit":a.runtime_commit,"tree":a.runtime_tree}
        require(all(h.digest(v,40) for v in expected.values())
            and expected=={k:context["expected_runtime_"+k] for k in ("commit","tree")}
            and type(phase) is dict and phase["phase"]==selection["phase"],"independent same-source predecessor phase differs")
        report.update(core=h.CORE,runtime=expected,input=pin(raw),
            source_files={"core":len(core_rows),"runtime":len(runtime_rows)},
            source_rows={"core":pin(inputs.read(context["core_source_rows"])),
                         "runtime":pin(inputs.read(context["runtime_source_rows"]))},
            package_map=pin(inputs.read(context["package_map"])),phase=selection["phase"])
        before={"core":h.snapshot(core,core_rows),"runtime":h.snapshot(runtime,runtime_rows)}
        h.save(output/"SOURCE_BEFORE.json",h.pretty(before))
        h.save(output/"DRIVER.py",inputs.read(Path(__file__).absolute()))
        selected=h.MODULE+selection["module"]
        module,ctx=admitted_context(h,inputs,context,runtime_rows,selected)
        require(ctx.module_prefix==h.MODULE[:-1] and ctx.import_roots()==[str(core)],
                "independent map-v2 and unchanged Core-only imports required")
        ctx.recheck();module.activate(ctx)
        finder=module.CapturedPackageFinder(ctx);sys.meta_path.insert(0,finder)
        sys.path[:0]=ctx.import_roots()
        ctx.admit_loaded_package_sources()
        loaded=importlib.import_module(selected)
        require(Path(loaded.__file__)==ctx.source_path(ctx.module_source(selected)),"selected real module origin differs")
        admission=importlib.import_module("experiments.hia_native_worker_release_recovery_v1.source_admission")
        admission_name="experiments/hia_native_worker_release_recovery_v1/source_admission.py"
        require(Path(admission.__file__)==core/admission_name,"original Core admission origin differs")
        ctx.capture_source(admission_name)
        logical=h.LOGICAL+selection["source"]
        function_raw=ctx.capture_source(logical)
        require(pin(function_raw)==selection["source_pin"],"fixed full original function source differs")
        future=h.MODULE+selection["source"].removesuffix(".py")
        require(future not in sys.modules,"future-slot module must not be imported")
        node,tree=original_function(function_raw,str(ctx.source_path(logical)),selection)
        result=call_original(node,tree,str(ctx.source_path(logical)),a.kind,loaded,admission)
        require(future not in sys.modules,"contract evaluation imported its future-slot module")
        contract_raw=h.pretty(result);require(0<len(contract_raw)<=2<<20,"bounded original source contract required")
        report.update(selected_module=selected,function_source={"logical_path":logical,
            "repository_path":ctx.package_rows[logical]["repository_path"],**pin(function_raw)},
            function_name=selection["function"],function_expression=selection["function_pin"],
            source_function_calls=1,
            expected_original_source_reads=(3 if a.kind=="file_resource" else None),
            entry=ENTRY_PIN,context_source=CONTEXT_PIN,status="PASS")
    except BaseException as error:
        primary=error;report.update(status="FAIL",error={"type":type(error).__name__,
            "message":str(error),"traceback":traceback.format_exc()})
    finally:
        def failure(label,error):
            nonlocal primary
            report["status"]="FAIL";report["evidence_errors"].append(label+": "+repr(error))
            if primary is None:primary=error
            else:primary.add_note(label+": "+repr(error))
        if ctx is not None:
            for label,action in (
                ("loaded-source",lambda:report.update(loaded_sources=ctx.admit_loaded_package_sources())),
                ("formal-source",ctx.recheck)):
                try:action();report[label+"_after"]=True
                except BaseException as error:report[label+"_after"]=False;failure(label,error)
        if finder is not None:
            try:
                require(sys.meta_path and sys.meta_path[0] is finder
                    and sum(value is finder for value in sys.meta_path)==1,"captured source finder changed")
            except BaseException as error:failure("source-finder",error)
            finally:sys.meta_path[:]=[value for value in sys.meta_path if value is not finder]
        sys.path[:]=original_path
        after={}
        actions=[("independent-inputs",inputs.recheck)]
        if before is not None:
            actions.extend([
                ("core-source",lambda:after.update(core=h.snapshot(core,core_rows))),
                ("runtime-source",lambda:after.update(runtime=h.snapshot(runtime,runtime_rows)))])
        for label,action in actions:
            try:
                action()
                if label=="core-source":require(after["core"]==before["core"],"complete Core changed")
                if label=="runtime-source":require(after["runtime"]==before["runtime"],"complete Runtime changed")
                report[label+"_after"]=True
            except BaseException as error:report[label+"_after"]=False;failure(label,error)
        report["complete_source_unchanged"]=before is not None and after==before
        if not report["complete_source_unchanged"]:failure("source-closure",ValueError("complete source did not close"))
        if primary is None:
            try:
                require(contract_raw is not None and report["status"]=="PASS","actual contract was not produced")
                path=output/KINDS[a.kind]["output"]
                report["contract"]={"path":str(path),**h.save(path,contract_raw)}
            except BaseException as error:failure("contract-publication",error)
        for name,producer in (
            ("SOURCE_AFTER.json",lambda:h.pretty(after)),
            ("CAPTURED_INPUTS.json",lambda:h.pretty({name:h.pin(value[0]) for name,value in inputs.captured.items()}))):
            try:h.save(output/name,producer())
            except BaseException as error:failure(name,error)
        report["elapsed_ns"]=time.monotonic_ns()-started
        try:
            encoded=h.pretty(report);h.save(output/"REPORT.json",encoded)
            print(json.dumps({"status":report["status"],"kind":a.kind,"report":str(output/"REPORT.json"),
                              **pin(encoded)},sort_keys=True),flush=True)
        except BaseException as error:
            if primary is None:primary=error
            else:primary.add_note("report preservation: "+repr(error))
    if primary is not None:raise primary
    require(report["status"]=="PASS","original contract capture failed")

if __name__=="__main__":main()
