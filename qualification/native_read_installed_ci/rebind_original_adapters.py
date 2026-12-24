"""Rebind captured external observers; record the one explicit host identity predicate."""
import hashlib,os,stat,sys,types
from pathlib import Path
_COMMON=Path(__file__).absolute().with_name("ci_common.py")
_fd=os.open(_COMMON,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
_primary=None
try:
    _before=os.fstat(_fd)
    if not stat.S_ISREG(_before.st_mode)or _before.st_nlink!=1 or _before.st_size!=14129:raise ValueError("fixed common source shape")
    _raw=b""
    while len(_raw)<14129:
        _part=os.read(_fd,14129-len(_raw))
        if not _part:raise ValueError("short common source")
        _raw+=_part
    if os.read(_fd,1)or hashlib.sha256(_raw).hexdigest()!="0753fb036d401cf64bbb9fa0509751350df50fc1b1b4de6fce3fe3178cd6b34d":raise ValueError("fixed common source pin")
    _stamp=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    if _stamp(_before)!=_stamp(os.fstat(_fd))or _stamp(_before)!=_stamp(_COMMON.lstat()):raise ValueError("common source custody")
except BaseException as _error:_primary=_error;raise
finally:
    try:os.close(_fd)
    except BaseException as _error:
        if _primary is None:raise
        _primary.add_note("common source close: "+repr(_error))
C=types.ModuleType("_native_ci_common_"+Path(__file__).stem);C.__file__=str(_COMMON);C.__package__=""
sys.modules[C.__name__]=C
exec(compile(_raw,str(_COMMON),"exec",dont_inherit=True,optimize=0),C.__dict__)

import ast,json
READER_ORDER=("run_original_source_gate.py","run_original_component.py","run_original_inventory_install.py",
 "run_original_capsule.py","capture_word_contract.py","run_original_word_launcher.py",
 "run_original_word_install.py","run_original_word_capsule.py","run_original_word_worker.py")
def path_literal(path):return "Path("+repr(str(path))+")"
def pin_only(row):return {k:row[k]for k in("bytes","sha256")}
def fixed_store_host_projection(raw,host):
    C.require(host=="ci-original-producers","one explicit CI host identity")
    tree=ast.parse(raw)
    functions=[n for n in tree.body if isinstance(n,ast.FunctionDef)and n.name=="validate_authority"]
    C.require(len(functions)==1,"one original Authority validator")
    fn=functions[0];lines=raw.splitlines(keepends=True)
    before=b"".join(lines[:fn.lineno-1]);body=b"".join(lines[fn.lineno-1:fn.end_lineno]);after=b"".join(lines[fn.end_lineno:])
    old=b'value["host"]=="ai395"';new=('value["host"]=='+repr(host)).encode()
    C.require(body.count(old)==1 and new not in body,"one explicit original host predicate")
    projected=before+body.replace(old,new,1)+after
    C.require(projected.replace(new,old,1)==raw,"full Authority identity inverse differs")
    prior=ast.parse(raw);current=ast.parse(projected)
    before_nodes={n.name:ast.dump(n,include_attributes=False)for n in prior.body if isinstance(n,(ast.FunctionDef,ast.ClassDef))}
    after_nodes={n.name:ast.dump(n,include_attributes=False)for n in current.body if isinstance(n,(ast.FunctionDef,ast.ClassDef))}
    C.require(set(before_nodes)==set(after_nodes)and all(before_nodes[n]==after_nodes[n]for n in before_nodes if n!="validate_authority"),"other Authority functions changed")
    C.require(ast.dump(ast.parse(body.replace(old,new,1)),include_attributes=False)==
        ast.dump(ast.parse(b"".join(projected.splitlines(keepends=True)[fn.lineno-1:fn.end_lineno])),include_attributes=False),"identity projection extent")
    return projected,{"original":C.data_pin(raw),"projected":C.data_pin(projected),
      "function":"validate_authority","old_expression":old.decode(),"new_expression":new.decode(),
      "full_inverse_bytes_equal":True,"all_other_functions_unchanged":True,
      "scope":"fresh CI Authority host identity only; complete six fields and original independent bytes pin retained"}
def bind_initial(captures,assets,python,runtime,core,workspace,authority):
    workspace=C.absolute(str(workspace));out=workspace/"adapters";out.mkdir(mode=0o700)
    runtime=C.absolute(str(runtime));core=C.absolute(str(core));C.absolute(str(python))
    authority_raw=captures.reference(authority,cap=65536);auth=C.decode(authority_raw)
    C.closed(auth,("host","ssh_target","remote_state_dir","execution_mode","controller_state_dir","worker_state_root"),"actual CI authority")
    C.require(C.wire(auth)[:-1]==authority_raw,"canonical actual authority without LF")
    C.require(auth["host"]=="ci-original-producers"and auth["execution_mode"]=="operator","explicit disposable authority domain")
    state=str(C.absolute(auth["worker_state_root"]));pins={};files={};relations={}
    def original(name):
        row=assets[name];return captures.reference(row,cap=2<<20)
    def emit(name,explicit=None,host_projection=False):
        raw=original(name);changes=C.pin_changes(raw,pins)
        if explicit:changes.update(explicit)
        if changes:new,relation=C.metadata_rebind(raw,changes)
        else:new=raw;relation={"original":C.data_pin(raw),"projected":C.data_pin(raw),"changes":[],"full_inverse_bytes_equal":True,"all_other_AST_equal":True}
        if host_projection:
            new,host_relation=fixed_store_host_projection(new,auth["host"])
            relation["explicit_host_identity_projection"]=host_relation
            relation["all_function_bodies_unchanged"]=False
        files[name]=C.publish(out/name,new,0o400)
        captures.read(files[name]["path"],files[name],cap=2<<20)
        pins[C.sha(raw)]=(C.data_pin(raw),C.data_pin(new));relations[name]=relation
        return files[name]
    for name in READER_ORDER:
        emit(name,{"PYTHON":repr(str(python))}if name=="run_original_source_gate.py"else None)
    for name in("component_slot_model.py","word_slot_model.py","prepare_io_plan.py","author_declared_subject.py"):
        emit(name)
    emit("prepare_execution_inputs.py",{"OBSERVER":path_literal(files["run_original_source_gate.py"]["path"]),
      "CONTEXT":path_literal(runtime/"hia/authoring/native_read_declared_v1/package_context.py")})
    emit("RUN_FIRST_SEVEN_SOURCE.py",{"ROOT":path_literal(workspace),
      "OBSERVER":path_literal(files["run_original_source_gate.py"]["path"]),
      "PREPARER":path_literal(files["prepare_execution_inputs.py"]["path"])})
    emit("author_component_slots.py")
    emit("author_word_slots.py")
    emit("initialize_declared_ledger.py",{"SOURCE_OBSERVER":repr(files["run_original_source_gate.py"]["path"])})
    emit("fixed_store_projection.py",{"STATE_ROOT":repr(state)})
    emit("seed_fixed_store.py",{"AUTHORITY_PATH":repr(authority["path"]),
      "AUTHORITY_PIN":repr(pin_only(authority)),"STATE_ROOT":repr(state)},host_projection=True)
    oldmanifest=original("READER_MANIFEST.json");manifest=C.decode(oldmanifest)
    C.require(set(manifest["readers"])==set(READER_ORDER),"original nine-reader manifest")
    manifest["readers"]={name:files[name]for name in READER_ORDER}
    manifest["reader_source_destination"]=str(out)
    manifest["prepare_execution_inputs"]=files["prepare_execution_inputs.py"]
    manifest["context_reference"]={"path":str(runtime/"hia/authoring/native_read_declared_v1/package_context.py"),
      "bytes":52339,"sha256":"b129fa9e77b83811d2e128424d90505e4c9c6c920870483ef44aeb23ed0e367e"}
    manifest["core_source_rows"]={"path":str(workspace/"inputs"/"CORE_SOURCE_ROWS.json"),**C.CORE_ROWS_PIN}
    manifest["package_source_rows"]={"path":str(out/"PACKAGE_SOURCE_ROWS.json"),**pin_only(assets["PACKAGE_SOURCE_ROWS.json"])}
    manifest["io_author_rebind_inputs"]={"three_slot_author":files["author_component_slots.py"],
      "three_slot_model":files["component_slot_model.py"],"five_slot_author":files["author_word_slots.py"],
      "five_slot_model":files["word_slot_model.py"]}
    manifest["ci_rebinding"]={"original":assets["READER_MANIFEST.json"],"runtime":{k:C.RUNTIME[k]for k in("commit","tree")},
      "core":{k:C.CORE[k]for k in("commit","tree")},"identity_only":True,"qualification_inherited":False,
      "functions_changed":["seed_fixed_store.validate_authority host identity literal"],"authority":authority}
    C.require(manifest["source_test_methods"]==234 and manifest["source_modules"]==17
      and manifest["qualification_inherited"]is False,"original complete source-control inventory")
    files["READER_MANIFEST.json"]=C.publish(out/"READER_MANIFEST.json",C.pretty(manifest),0o400)
    files["PACKAGE_SOURCE_ROWS.json"]=C.publish(out/"PACKAGE_SOURCE_ROWS.json",original("PACKAGE_SOURCE_ROWS.json"),0o400)
    emit("run_fixed_store_seed.py",{"MANIFEST_PIN":repr(pin_only(files["READER_MANIFEST.json"])),
      "OWNER_VALIDATOR_PIN":repr(pin_only(files["initialize_declared_ledger.py"])),
      "ORIGINAL_PYTHON":repr(str(python)),"STATE_ROOT":repr(state),"AUTHORITY_PIN":repr(pin_only(authority))})
    report={"schema":"hepta.audit.native-read-ci-adapter-identity-rebinding.v1","status":"PASS",
      "runtime":{k:C.RUNTIME[k]for k in("commit","tree")},"core":{k:C.CORE[k]for k in("commit","tree")},
      "original_assets":assets,"files":files,"relations":relations,"all_other_function_bodies_unchanged":True,
      "explicit_function_identity_projection":["seed_fixed_store.validate_authority host identity literal"],
      "original_budgets_unchanged":True,"native_executed":False,"project_executed":False,
      "authority":authority,"private_workspace":str(workspace)}
    reportpin=C.publish(out/"REBIND_REPORT.json",C.pretty(report),0o400)
    captures.recheck()
    return {"workspace":str(workspace),"files":files,"report":reportpin,"original_assets":assets}
def bind_authors_after_generation(captures,selected,base,generated,compiler):
    files=dict(selected["files"]);workspace=Path(selected["workspace"]);out=workspace/"adapters-late";out.mkdir(mode=0o700)
    original=selected["original_assets"];relations={}
    config={"runtime":{k:C.RUNTIME[k]for k in("commit","tree")},"base":base,"generated":generated,
      "manifest":files["READER_MANIFEST.json"],"helper":files["run_original_source_gate.py"],
      "materializer":files["prepare_io_plan.py"],"validator":files["initialize_declared_ledger.py"],
      "authors":{"component":files["author_component_slots.py"],"component_model":files["component_slot_model.py"],
        "word":files["author_word_slots.py"],"word_model":files["word_slot_model.py"]}}
    for row in(base,generated,compiler):captures.reference(row,cap=64<<20)
    raw=captures.reference(original["RUN_IO_AUTHOR.py"],cap=65536)
    projected,relations["RUN_IO_AUTHOR.py"]=C.metadata_rebind(raw,{"ROOT":path_literal(workspace),"CONFIG":repr(config)})
    files["RUN_IO_AUTHOR.py"]=C.publish(out/"RUN_IO_AUTHOR.py",projected,0o400)
    raw=captures.reference(original["RUN_SUBJECT_AUTHOR.py"],cap=65536)
    projected,relations["RUN_SUBJECT_AUTHOR.py"]=C.metadata_rebind(raw,{"ROOT":path_literal(workspace),
      "IO_REF":repr(files["RUN_IO_AUTHOR.py"]),"AUTHOR_REF":repr(files["author_declared_subject.py"]),"B3_REF":repr(compiler)})
    files["RUN_SUBJECT_AUTHOR.py"]=C.publish(out/"RUN_SUBJECT_AUTHOR.py",projected,0o400)
    report={"schema":"hepta.audit.native-read-ci-late-author-rebinding.v1","status":"PASS","previous":selected["report"],
      "base":base,"generated":generated,"compiler":compiler,"files":{k:files[k]for k in("RUN_IO_AUTHOR.py","RUN_SUBJECT_AUTHOR.py")},
      "relations":relations,"all_function_bodies_unchanged":True,"original_budgets_unchanged":True,"native_executed":False}
    reportpin=C.publish(out/"REBIND_REPORT.json",C.pretty(report),0o400)
    captures.recheck()
    return {**selected,"files":files,"late_report":reportpin}
