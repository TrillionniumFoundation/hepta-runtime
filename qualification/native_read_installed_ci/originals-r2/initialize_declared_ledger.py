"""Prepare a real, independently bound NativeRead v3 ledger and initialize it once.

This observer selects existing Core entry points. It never synthesizes a Worker
subject, an owner/lease, a native image, or a successful producer receipt.
Candidate compilation and journal initialization are separate actual commands.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import sys
import time
import traceback
import types

SOURCE_OBSERVER = '/home/qq/hia-native-read-word-inline-readers-a79e-r1/source/run_original_source_gate.py'
SOURCE_OBSERVER_PIN = {'bytes': 29786, 'sha256': '248248ff333339db1e53c96367631181523ba89c15d2a06df58b67248d8f8c92'}
B3 = {"bytes":628108,"sha256":"b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96"}
HELPER = "tools/hia_native_read_release_ledger_helper.py"
BUILDER = "tools/build_hia_installed_release_ledger_candidate.py"
POLICY_SOURCE = "examples/hia_bootstrap/installed_release_ledger.hepta"
SUBJECT_VALIDATOR = "hepta/hia_native_read_release_subject.py"
PROTOCOL = "hepta/hia_installed_release_ledger_protocol.py"
RUNTIME_AUTHORITY = "src/mcp/runtime/hia_release_owner.rs"
MODULES = (
 "hepta.hia_loaded_source", "hepta.hia_native_admission_io",
 "hepta.hia_json_preflight_native", "hepta.hia_installed_release_ledger_protocol",
 "hepta.hia_installed_release_ledger_native", "hepta.hia_installed_release_journal",
 "hepta.hia_native_read_release_subject", "hepta.hia_native_read_release_journal",
 "hepta.hia_native_read_release_helper_ops")
AUTHORITY_FIELDS = ("host","ssh_target","remote_state_dir","execution_mode",
                    "controller_state_dir","worker_state_root")
CONFIG_SCHEMA = "hepta.hia.installed-release-ledger-helper-config.v3"
RESULT_SCHEMA = "hepta.hia.installed-release-ledger-helper-result.v3"
BUILD_SCHEMA = "hepta.audit.native-read-ledger-candidate-build.v1"
INITIALIZE_SCHEMA = "hepta.audit.native-read-ledger-initialization.v1"
PLAN_SCHEMA = "hepta.audit.native-read-ledger-input.v1"
COMMAND_SECONDS, CLEANUP_SECONDS, IO_SECONDS = 20, 3, 300
MAX_FILE = 64 << 20

def need(ok, message):
    if not ok:
        raise ValueError(message)

def closed(value, names, label):
    need(type(value) is dict and set(value) == set(names), "closed "+label+" required")
    return value

def pin(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}

def unique(items):
    result = {}
    for key, value in items:
        need(key not in result, "duplicate JSON field")
        result[key] = value
    return result

def invalid(value):
    raise ValueError("nonfinite JSON "+value)

def decode(raw):
    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)

def canonical(value, newline=True):
    return (json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False,
                       allow_nan=False)+("\n" if newline else "")).encode()

def digest(value):
    return (type(value) is str and len(value)==64 and value!="0"*64
            and all(c in "0123456789abcdef" for c in value))

def absolute(value):
    need(type(value) is str and value.startswith("/") and value!="/" and "\0" not in value
         and all(part not in ("",".","..") for part in value.split("/")[1:]),
         "canonical absolute operator path required")
    return Path(value)

def stamp(s):
    return tuple(getattr(s,k) for k in ("st_dev","st_ino","st_mode","st_uid","st_gid",
                                      "st_nlink","st_size","st_mtime_ns","st_ctime_ns"))

def ordinary(path, maximum=MAX_FILE):
    path = absolute(str(path))
    parent = os.open("/",os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
    fd = None
    primary = None
    try:
        parts = path.parts[1:]
        for part in parts[:-1]:
            previous = parent
            parent = os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC|os.O_NOFOLLOW,dir_fd=previous)
            # Own the new descriptor before closing the previous ancestor.
            os.close(previous)
        fd = os.open(parts[-1],os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
        first = os.fstat(fd)
        need(stat.S_ISREG(first.st_mode) and first.st_nlink==1 and 0<=first.st_size<=maximum,
             "bounded single-link regular input required")
        chunks, remaining = [], first.st_size
        while remaining:
            chunk = os.read(fd,min(65536,remaining)); need(bool(chunk),"input truncated")
            chunks.append(chunk); remaining -= len(chunk)
        need(not os.read(fd,1) and stamp(first)==stamp(os.fstat(fd))
             ==stamp(os.stat(parts[-1],dir_fd=parent,follow_symlinks=False)), "input custody changed")
        return b"".join(chunks), stamp(first)
    except BaseException as error:
        primary = error
        raise
    finally:
        errors = []
        for name,descriptor in (("file",fd),("parent",parent)):
            if descriptor is not None:
                try: os.close(descriptor)
                except BaseException as error: errors.append((name,error))
        if errors:
            if primary is not None:
                for name,error in errors: primary.add_note("ordinary "+name+" close: "+repr(error))
            else:
                first = errors[0][1]
                first.add_note("ordinary "+errors[0][0]+" close")
                for name,error in errors[1:]: first.add_note("ordinary "+name+" close: "+repr(error))
                raise first

def reference(row, label):
    closed(row,("path","bytes","sha256"),label)
    absolute(row["path"])
    need(type(row["bytes"]) is int and 0<=row["bytes"]<=MAX_FILE and digest(row["sha256"]),
         "typed complete "+label+" pin required")
    return {k:row[k] for k in ("bytes","sha256")}

def selected(inputs, row, label, maximum=MAX_FILE):
    expected = reference(row,label)
    need(expected["bytes"]<=maximum,label+" extent")
    return inputs.read(row["path"],expected)

def module(raw, name, path):
    need(name not in sys.modules,"captured module name already loaded")
    result=types.ModuleType(name); result.__file__=str(path)
    sys.modules[name]=result
    try:
        exec(compile(raw,str(path),"exec",dont_inherit=True),result.__dict__)
    except BaseException:
        sys.modules.pop(name,None)
        raise
    return result

def source_module(h, inputs, root, rows, name, module_name):
    row=rows[name]; path=root/name; raw=inputs.read(path,{k:row[k]for k in("bytes","sha256")})
    need(h.blob(raw)==row["blob"],"captured source Git blob differs")
    return module(raw,module_name,path)

def authority(raw, expected):
    need(pin(raw)==expected,"independent authority pin differs")
    value=closed(decode(raw),AUTHORITY_FIELDS,"captured Runtime Authority")
    need(canonical(value,False)==raw,"Runtime Authority must be canonical without LF")
    for key in AUTHORITY_FIELDS:
        need(type(value[key]) is str and value[key] and "\0" not in value[key],
             "complete captured authority string required")
    need(value["execution_mode"] in ("isolated","operator"),
         "captured Runtime ExecutionMode differs")
    for key in ("remote_state_dir","controller_state_dir","worker_state_root"):
        absolute(value[key])
    return value

def overlaps(left, right):
    a,b=absolute(str(left)),absolute(str(right))
    return a.is_relative_to(b) or b.is_relative_to(a)

def source_selection(h,inputs,core,core_rows,name):
    row=core_rows[name]; path=core/name
    raw=inputs.read(path,{k:row[k]for k in("bytes","sha256")})
    custody=inputs.captured[str(path)][1]
    need(h.blob(raw)==row["blob"] and not custody[2]&0o022
         and custody[3] in (0,os.geteuid()),"owned immutable source differs: "+name)
    return raw,{"path":str(path),"sha256":row["sha256"]}

def expected_domain(h, validator, core_rows, runtime_id):
    source={"core":h.CORE,
      "core_snapshot":pin(h.pretty({n:{k:r[k]for k in("bytes","sha256")}for n,r in core_rows.items()})),
      "retained_b3":B3,"catalog":h.CATALOG_PIN,
      "source_profiles":{name:dict(runtime_id)for name in validator.COMPONENTS}}
    return {"schema":validator.DECLARED_DOMAIN_SCHEMA,"profile":validator.DECLARED_DOMAIN_PROFILE,
      "source_prefix":validator.DECLARED_SOURCE_PREFIX,"source_files":len(core_rows),"source":source,
      "evidence":{name:{"schema":validator.DECLARED_REPORT_CONTRACTS[name][0],
        "profile":validator.DECLARED_REPORT_CONTRACTS[name][1],"producer":dict(runtime_id)}
        for name in validator.EVIDENCE_ORDER}}

def configuration(subject, domain, image, source, helper, modules, authority_sha256, journal_root):
    need(set(modules)==set(MODULES),"exact nine-module closure required")
    need(digest(authority_sha256),"independent Runtime authority digest required")
    result={"schema":CONFIG_SCHEMA,"subject":subject,"evidence_domain":domain,
      "policy_image":image,"policy_source":source,"helper":helper,"modules":modules,
      "authority_sha256":authority_sha256,"journal_root":str(absolute(journal_root))}
    names=[]
    for row in [subject,domain,image,source,helper,*modules.values()]:
        closed(row,("path","sha256"),"v3 source locator")
        absolute(row["path"]); need(digest(row["sha256"]),"complete v3 source pin")
        need(not overlaps(row["path"],journal_root),"journal overlaps immutable input")
        names.append(row["path"])
    need(len(set(names))==len(names),"v3 immutable locators alias")
    need(len(canonical(result))<=65536,"original v3 configuration extent")
    return result

# The complete captured entry is compiled once from this same payload. Its
# original __file__/argv remain intact; no path is reopened for its execution.
# Imports used by the candidate builder remain on the admitted complete Core.
BOOTSTRAP = r'''
import hashlib,json,sys
r=json.loads(sys.argv[1])
if set(r)!={"path","sha256","source","argv","core_root"}:
    raise ValueError("closed captured entry required")
raw=r["source"].encode("utf-8")
if hashlib.sha256(raw).hexdigest()!=r["sha256"] or r["argv"][0]!=r["path"]:
    raise ValueError("captured entry differs")
if not(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
    raise ValueError("original isolated interpreter required")
sys.path.insert(0,r["core_root"])
sys.argv=r["argv"]
exec(compile(raw,r["path"],"exec",dont_inherit=True,optimize=0),
     {"__name__":"__main__","__file__":r["path"],"__package__":None})
'''

def validate_owner_receipts(h, returned, owner_raw, request_raw, argv, cwd, env,
                            receipt_path, stdout_path, stderr_path):
    """Reconcile the original complete JSON with the two run_owned return fields."""
    schema = "hepta.hia.selfhost-process-owner.v1"
    owner_fields = {"schema","status","platform","supervisor_pid","parent_pid",
      "qualification_seconds","cleanup_seconds","subreaper_enabled","qualification_started",
      "qualification_pid","returncode","exit_observed_before_deadline","timed_out",
      "interrupted_signals","direct_and_adopted_children","events","event_overflow",
      "child_enumeration","historical_descendant_inventory_complete","cleanup",
      "request_sha256","implementation_sha256"}
    returned = closed(returned,owner_fields|{"receipt_sha256","supervisor_returncode"},
                      "original owner return")
    owner = closed(decode(owner_raw),owner_fields,"original retained owner")
    request_fields = {"schema","command","cwd","env","stdout_path","stderr_path","receipt_path",
      "parent_pid","started_ns","deadline_ns","qualification_seconds","cleanup_seconds",
      "implementation_sha256"}
    request = closed(decode(request_raw),request_fields,"original owner request")
    # This is the original process owner's wire codec, including its ASCII escapes.
    wire = lambda value: (json.dumps(value,sort_keys=True,separators=(",",":"),
                                     ensure_ascii=True,allow_nan=False)+"\n").encode()
    need(wire(owner)==owner_raw and wire(request)==request_raw,
         "original owner/request canonical bytes differ")
    need(wire(owner)==wire({k:v for k,v in returned.items()
                           if k not in ("receipt_sha256","supervisor_returncode")}),
         "original retained owner differs from returned owner")
    need(pin(owner_raw)["sha256"]==returned["receipt_sha256"]
      and pin(request_raw)["sha256"]==returned["request_sha256"],
      "original retained owner/request pin differs")
    need(h.completed(returned,20) and owner["schema"]==request["schema"]==schema
      and owner["implementation_sha256"]==request["implementation_sha256"]==h.OWNER_PIN["sha256"]
      and owner["platform"]=="linux" and owner["subreaper_enabled"] is True
      and owner["qualification_started"] is True and owner["interrupted_signals"]==[]
      and owner["historical_descendant_inventory_complete"] is False
      and owner["child_enumeration"]=="bounded kernel task list with PPID scan when absent; final kernel waitid ECHILD required",
      "original owner schema/source/completion differs")
    for row in (request,owner):
        need(type(row["qualification_seconds"]) is int and row["qualification_seconds"]==20
          and type(row["cleanup_seconds"]) is int and row["cleanup_seconds"]==3,
          "original exact 20/3 budget differs")
    need(type(returned["supervisor_returncode"]) is int and returned["supervisor_returncode"]==0
      and type(owner["returncode"]) is int and owner["returncode"]==0,
      "original exact successful exit codes differ")
    for key in ("supervisor_pid","parent_pid","qualification_pid"):
        need(type(owner[key]) is int and owner[key]>0,"original positive owner PID required")
    need(len({owner[k]for k in("supervisor_pid","parent_pid","qualification_pid")})==3
      and type(request["parent_pid"]) is int and request["parent_pid"]==owner["parent_pid"],
      "original supervisor/parent/child relation differs")
    need(wire(request["command"])==wire(argv) and request["cwd"]==str(cwd)
      and wire(request["env"])==wire(env)
      and request["receipt_path"]==str(receipt_path)
      and request["stdout_path"]==str(stdout_path) and request["stderr_path"]==str(stderr_path)
      and len({request[k]for k in("receipt_path","stdout_path","stderr_path")})==3,
      "closed original command and output locators differ")
    need(type(request["started_ns"]) is int and request["started_ns"]>0
      and type(request["deadline_ns"]) is int
      and request["deadline_ns"]==request["started_ns"]+20_000_000_000,
      "original absolute request deadline differs")
    cleanup = closed(owner["cleanup"],{"attempted","complete","observed_echild",
      "deadline_exceeded","leader_reaped","errors","started_ns","elapsed_ns",
      "remaining_direct_children"},"original owner cleanup")
    need(cleanup["attempted"] is True and cleanup["deadline_exceeded"] is False
      and type(cleanup["started_ns"]) is int and cleanup["started_ns"]>0
      and type(cleanup["elapsed_ns"]) is int and 0<=cleanup["elapsed_ns"]<3_000_000_000,
      "original complete cleanup timing differs")
    event_fields = {
      "qualification_started":{"kind","monotonic_ns","pid"},
      "qualification_exit_observed":{"kind","monotonic_ns","pid","si_code","si_status"},
      "owned_child_observed":{"kind","monotonic_ns","pid","ppid","pgid","sid","start_ticks"},
      "owned_child_sigkill":{"kind","monotonic_ns","pid","start_ticks"},
      "owned_child_reaped":{"kind","monotonic_ns","pid","start_ticks","returncode"}}
    events = owner["events"]
    need(type(events) is list and 3<=len(events)<=16384,"bounded complete original events required")
    times = []
    for event in events:
        need(type(event) is dict and event.get("kind") in event_fields
          and set(event)==event_fields[event["kind"]]
          and all(type(v) is int for k,v in event.items()if k!="kind")
          and event["pid"]>0,"original owner event shape differs")
        times.append(event["monotonic_ns"])
    need(times==sorted(times) and request["started_ns"]<=times[0]
      and times[-1]<=cleanup["started_ns"]+cleanup["elapsed_ns"],
      "original event/cleanup clock ordering differs")
    pid = owner["qualification_pid"]
    def only(kind):
        found=[e for e in events if e["kind"]==kind and e["pid"]==pid]
        need(len(found)==1,"unique original qualification event required: "+kind)
        return found[0]
    started,exited,reaped = (only(k)for k in
      ("qualification_started","qualification_exit_observed","owned_child_reaped"))
    need(started["monotonic_ns"]<=exited["monotonic_ns"]<request["deadline_ns"]
      and exited["monotonic_ns"]<=cleanup["started_ns"]<=reaped["monotonic_ns"]
      and exited["si_code"]==1 and exited["si_status"]==0 and reaped["returncode"]==0,
      "original qualification exit/reap/deadline differs")
    children = owner["direct_and_adopted_children"]
    need(type(children) is list and 1<=len(children)<=4096,"bounded original child identities required")
    for child in children:
        closed(child,("pid","ppid","pgid","sid","start_ticks"),"original child identity")
        need(all(type(v) is int and v>0 for v in child.values())
          and child["ppid"]==owner["supervisor_pid"],"original direct/adopted parent differs")
    qualified=[c for c in children if c["pid"]==pid and c["start_ticks"]==reaped["start_ticks"]]
    need(len(qualified)==1,"original qualification child identity differs")
    observed=only("owned_child_observed")
    need({k:observed[k]for k in qualified[0]}==qualified[0],
         "original qualification observation/reap identity differs")
    return owner,request

def owned_command(h, owner, inputs, output, core, raw, path, tail, label, report):
    payload={"path":str(path),"sha256":pin(raw)["sha256"],"source":raw.decode("utf-8"),
             "argv":[str(path),*tail],"core_root":str(core)}
    argv=[h.PYTHON,"-I","-S","-B","-c",BOOTSTRAP,canonical(payload).decode()]
    temporary=output/(label+"-temporary"); temporary.mkdir(mode=0o700)
    env={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C","TZ":"UTC",
         "PYTHONDONTWRITEBYTECODE":"1","TMPDIR":str(temporary)}
    receipt=output/(label+"-owner.json")
    row={"argv":argv,"cwd":str(core),"env":env,"qualification_seconds":COMMAND_SECONDS,
         "cleanup_seconds":CLEANUP_SECONDS,"owner":None,"evidence_errors":[]}
    report["commands"].append(row); primary=None
    h.save(output/(label+"-invocation.json"),h.pretty(row))
    started=time.monotonic_ns()
    try:
        row["owner"]=owner.run_owned(argv,cwd=core,env=env,stdout_path=output/(label+".stdout"),
          stderr_path=output/(label+".stderr"),receipt_path=receipt,
          qualification_seconds=COMMAND_SECONDS,cleanup_seconds=CLEANUP_SECONDS)
    except BaseException as error:
        primary=error
    finally:
        row["elapsed_ns"]=time.monotonic_ns()-started
        stream_paths={"stdout":output/(label+".stdout"),"stderr":output/(label+".stderr"),
          "owner_stdout":Path(str(receipt)+".stdout.log"),
          "owner_stderr":Path(str(receipt)+".stderr.log")}
        for stream,stream_path in stream_paths.items():
            try:
                stream_raw=inputs.read(stream_path)
                need(len(stream_raw)<=1<<20,"original command stream limit")
                row[stream]={"path":str(stream_path),**pin(stream_raw)}
            except BaseException as error:
                row["evidence_errors"].append(stream+": "+repr(error))
                if primary is None: primary=error
                else: primary.add_note("stream preservation: "+repr(error))
        try: h.save(output/(label+"-observed.json"),h.pretty(row))
        except BaseException as error:
            if primary is None: primary=error
            else: primary.add_note("owner observation: "+repr(error))
    if primary is not None: raise primary
    need(h.completed(row["owner"],COMMAND_SECONDS),"original 20+3 owner did not complete")
    rr=inputs.read(receipt); qr=inputs.read(Path(str(receipt)+".request.json"))
    actual,_=validate_owner_receipts(h,row["owner"],rr,qr,argv,core,env,receipt,
      output/(label+".stdout"),output/(label+".stderr"))
    need(actual["parent_pid"]==os.getpid(),"current original owner parent differs")
    need(inputs.read(Path(str(receipt)+".stdout.log"))==b""
      and inputs.read(Path(str(receipt)+".stderr.log"))==b"",
      "original owner diagnostic streams must be empty")
    row["owner_file"]={"path":str(receipt),**pin(rr)}
    row["request_file"]={"path":str(receipt)+".request.json",**pin(qr)}
    return inputs.read(output/(label+".stdout")),inputs.read(output/(label+".stderr"))

def policy_products(h,inputs,core,core_rows,products,compiler):
    products=absolute(str(products)); compiler_ref=reference(compiler,"explicit retained compiler")
    need(compiler_ref==B3,"retained compiler byte identity differs")
    compiler_raw=selected(inputs,compiler,"retained compiler",1<<20)
    source_raw=inputs.read(core/POLICY_SOURCE,{k:core_rows[POLICY_SOURCE][k]for k in("bytes","sha256")})
    names={"manifest":"manifest.json","build":"build.json","image":"installed-release-ledger.image.bin",
      "receipt":"installed-release-ledger.receipt.json","request":"installed-release-ledger.request.json",
      "stdout":"installed-release-ledger.stdout.log","stderr":"installed-release-ledger.stderr.log",
      "source_input":"installed-release-ledger.input.bin","output":"installed-release-ledger.output.bin"}
    raw={name:inputs.read(products/file)for name,file in names.items()}
    manifest=closed(decode(raw["manifest"]),("schema","source_sha256","image_path","image_sha256",
                                            "image_bytes","compiler_sha256"),"candidate manifest")
    build=closed(decode(raw["build"]),("schema","status","manifest","native_compile_receipt",
      "new_program_in_existing_cold_source_contract","candidate_semantic_qualification",
      "installed_worker_selection","whole_stack_closure"),"candidate build")
    expected_manifest={"schema":"hepta.hia.installed-release-ledger-candidate.v1",
      "source_sha256":pin(source_raw)["sha256"],"image_path":names["image"],
      "image_sha256":pin(raw["image"])["sha256"],"image_bytes":len(raw["image"]),
      "compiler_sha256":pin(compiler_raw)["sha256"]}
    need(manifest==expected_manifest and 0<len(raw["image"])<=1<<20,"complete candidate image manifest differs")
    need(build["schema"]=="hepta.hia.installed-release-ledger-candidate-build.v1"
      and build["status"]=="NATIVE_CANDIDATE_BUILT" and build["manifest"]==manifest,
      "original candidate builder result differs")
    for key in ("new_program_in_existing_cold_source_contract","candidate_semantic_qualification",
                "installed_worker_selection","whole_stack_closure"):
        need(build[key] is False,"candidate build scope changed")
    receipt=decode(raw["receipt"]); request=decode(raw["request"])
    need(receipt==build["native_compile_receipt"],"original compile receipt differs from build")
    expected_request={"format":"flat-x86-64","image":compiler["path"],"image_sha256":B3["sha256"],
      "source":str(products/names["source_input"]),"source_sha256":pin(source_raw)["sha256"],
      "capacity":1<<20,"workspace_size":1<<20,"workspace_fill":0,
      "output":str(products/names["output"])}
    need(request==expected_request and raw["source_input"]==source_raw,
         "original native compile request or complete source differs")
    need(raw["stderr"]==b"","native compilation emitted stderr")
    native=decode(raw["stdout"])
    need(type(native)is dict and all(receipt.get(k)==v for k,v in native.items()),
         "original native stdout differs from retained receipt")
    need(receipt.get("status")=="returned" and type(receipt.get("abi_status"))is int
      and receipt["abi_status"]==0 and type(receipt.get("core_u32"))is int
      and receipt["core_u32"]==len(raw["image"]) and receipt.get("source_unchanged")is True
      and receipt.get("forbidden_compiler_modules_loaded")==[]
      and receipt.get("case")=="installed-release-ledger"
      and receipt.get("input_sha256")==pin(source_raw)["sha256"]
      and type(receipt.get("input_bytes"))is int and receipt["input_bytes"]==len(source_raw)
      and receipt.get("artifact_sha256")==B3["sha256"] and receipt.get("format")=="flat-x86-64"
      and receipt.get("runner_sha256")==core_rows["tools/hia_selfhost_child.py"]["sha256"]
      and receipt.get("produced_image")==str(products/names["image"])
      and receipt.get("produced_bytes")==len(raw["image"])
      and receipt.get("produced_sha256")==pin(raw["image"])["sha256"],
      "complete original native compiler receipt differs")
    need(len(raw["image"])<=len(raw["output"])<=1<<20
      and raw["output"][:len(raw["image"])]==raw["image"],"native output prefix differs")
    refs={name:{"path":str(products/file),**pin(raw[name])}for name,file in names.items()}
    refs["compiler"]=dict(compiler)
    return refs,{"compile_receipt":pin(raw["receipt"]),"native_compile_observed":True,
      "original_native_seconds":20,"retained_compiler":B3,
      "cold_qualification_inherited":False,"policy_semantic_qualification":False}

def validate_result(value,config,domain,subject,config_pin):
    expected={
      "schema":RESULT_SCHEMA,"operation":"initialize_offline","status":"INITIALIZED",
      "evidence_domain":domain,"subject_sha256":config["subject"]["sha256"],
      "collection_sha256":subject["collection"]["sha256"],
      "worker_inventory_sha256":subject["installation"]["inventory_sha256"],
      "authority_sha256":config["authority_sha256"],"sequence":1,"phase":1,
      "current_reference":True,"rollback_reference":False,"state_bytes":320,
      "lease_sha256":None,"body_sha256":None,"job_sha256":None,"retained_lease":None,
      "changed":True,"pending_intent":False,"recovered_original_update":False,
      "process_launch_authorized":False,"installed_release_deletion_authorized":False,
      "config_sha256":config_pin,"helper_sha256":config["helper"]["sha256"],
      "policy_image_sha256":config["policy_image"]["sha256"],
      "policy_source_sha256":config["policy_source"]["sha256"],
      "module_sha256":{name:row["sha256"]for name,row in config["modules"].items()},
      "captured_sources_rechecked":True,"native_policy":True,
      "private_helper_deadline_seconds":15}
    closed(value,(*expected,"state_sha256"),"initial native helper result")
    need(all(type(value[k])is type(v) and value[k]==v for k,v in expected.items())
         and digest(value["state_sha256"]),"initial native ledger result differs")

def journal_snapshot(h,inputs,protocol,root,config,subject_raw,result):
    root=absolute(str(root)); initial=root.lstat()
    need(stat.S_ISDIR(initial.st_mode) and stat.S_IMODE(initial.st_mode)==0o700
      and initial.st_uid==os.geteuid() and root.resolve(strict=True)==root,
      "original owned private journal directory required")
    expected_names=["identity.json","ledger.bin","ledger.lock","subject.json"]
    need(sorted(p.name for p in root.iterdir())==expected_names,
         "initial journal has extra/missing state or an unresolved intent")
    raw={}
    for name in expected_names:
        path=root/name; raw[name]=inputs.read(path)
        s=inputs.captured[str(path)][1]
        need(stat.S_IMODE(s[2])==0o600 and s[3]==os.geteuid(),
             "original journal member is not private")
    need(raw["ledger.lock"]==b"" and raw["subject.json"]==subject_raw,
         "journal subject/lock differs")
    identity={"schema":protocol.SCHEMA,"subject_sha256":config["subject"]["sha256"],
      "collection_sha256":result["collection_sha256"],
      "worker_inventory_sha256":result["worker_inventory_sha256"],
      "authority_sha256":config["authority_sha256"],
      "policy_image_sha256":config["policy_image"]["sha256"],
      "policy_source_sha256":config["policy_source"]["sha256"]}
    need(raw["identity.json"]==canonical(identity),"journal complete identity differs")
    need(pin(raw["ledger.bin"])=={"bytes":320,"sha256":result["state_sha256"]},
         "original native journal state bytes differ")
    state=protocol.snapshot(raw["ledger.bin"])
    expected={"sequence":1,"phase":protocol.ACTIVE,"current_reference":True,
      "rollback_reference":False,"subject":identity["subject_sha256"],
      "collection":identity["collection_sha256"],
      "worker_inventory":identity["worker_inventory_sha256"],
      "authority":identity["authority_sha256"],"leases":[]}
    need(state==expected,"initial journal is not the exact zero-lease native state")
    need(stamp(root.lstat())==stamp(initial)
      and sorted(p.name for p in root.iterdir())==expected_names,"journal directory changed")
    return {"root":str(root),"directory_stamp":list(stamp(initial)),
      "files":{n:{"path":str(root/n),**pin(v)}for n,v in raw.items()},"state":state}

def subject_author_report(h,inputs,row,domain,subject,context):
    raw=selected(inputs,row,"subject author report")
    value=decode(raw)
    rid={"commit":context["expected_runtime_commit"],"tree":context["expected_runtime_tree"]}
    need(value.get("schema")=="hepta.audit.declared-native-read-subject-author.v1"
      and value.get("mode")=="subject" and value.get("status")=="PASS"
      and value.get("core")==h.CORE and value.get("runtime")==rid
      and value.get("source_rows")=={"core":pin(inputs.read(context["core_source_rows"])),
                                    "runtime":pin(inputs.read(context["runtime_source_rows"]))}
      and value.get("complete_source_unchanged")is True and value.get("evidence_errors")==[]
      and value.get("independent_domain")==domain and value.get("products",{}).get("subject")==subject
      and value.get("complete_installed_members")==27
      and value.get("native_owner_identities_checked_by_original_checker")==21,
      "actual same-source subject author report differs")
    for key in ("native_executed","runtime_owner_executed","release_authorized",
                "whole_worker_release_qualified","original_resource_limits_changed",
                "native_business_calls_reexecuted"):
        need(value.get(key)is False,"subject author scope differs")
    need(value.get("source_observer")=={"path":SOURCE_OBSERVER,**SOURCE_OBSERVER_PIN},
         "subject author used a different source observer")
    need(value.get("core_validator")=={"path":str(Path(context["core_root"])/SUBJECT_VALIDATOR),
         **pin(inputs.read(Path(context["core_root"])/SUBJECT_VALIDATOR))},
         "subject author Core validator differs")
    return value

def validate_prior_command(h,inputs,row,folder,core,builder_raw,compiler,products):
    payload={"path":str(core/BUILDER),"sha256":pin(builder_raw)["sha256"],
      "source":builder_raw.decode("utf-8"),"core_root":str(core),
      "argv":[str(core/BUILDER),"--compiler",compiler["path"],"--compiler-sha256",compiler["sha256"],
              "--source",str(core/POLICY_SOURCE),"--source-sha256",pin(inputs.read(core/POLICY_SOURCE))["sha256"],
              "--output",str(products)]}
    argv=[h.PYTHON,"-I","-S","-B","-c",BOOTSTRAP,canonical(payload).decode()]
    env={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C","TZ":"UTC",
         "PYTHONDONTWRITEBYTECODE":"1","TMPDIR":str(folder/"build-policy-temporary")}
    need(row.get("argv")==argv and row.get("cwd")==str(core) and row.get("env")==env
      and row.get("qualification_seconds")==20 and row.get("cleanup_seconds")==3
      and row.get("evidence_errors")==[],"prior policy invocation differs")
    expected_paths={"owner_file":folder/"build-policy-owner.json",
      "request_file":folder/"build-policy-owner.json.request.json",
      "stdout":folder/"build-policy.stdout","stderr":folder/"build-policy.stderr",
      "owner_stdout":folder/"build-policy-owner.json.stdout.log",
      "owner_stderr":folder/"build-policy-owner.json.stderr.log"}
    for key,path in expected_paths.items():
        need(row[key]["path"]==str(path),"prior policy receipt locator differs")
        selected(inputs,row[key],"prior policy "+key)
    owner_raw=inputs.read(expected_paths["owner_file"])
    request_raw=inputs.read(expected_paths["request_file"])
    need(inputs.read(expected_paths["owner_stdout"])==b""
      and inputs.read(expected_paths["owner_stderr"])==b"",
      "prior original owner diagnostic streams must be empty")
    validate_owner_receipts(h,row["owner"],owner_raw,request_raw,argv,core,env,
      expected_paths["owner_file"],expected_paths["stdout"],expected_paths["stderr"])

def complete_fence(h,core,core_rows,runtime,runtime_rows):
    started=time.monotonic()
    value={"core":h.snapshot(core,core_rows),"runtime":h.snapshot(runtime,runtime_rows)}
    elapsed=time.monotonic()-started
    need(elapsed<=IO_SECONDS,"independent source I/O fence exceeded 300 seconds")
    return value,elapsed

def load_observer():
    raw,custody=ordinary(SOURCE_OBSERVER,65536)
    need(pin(raw)==SOURCE_OBSERVER_PIN,"independent source observer pin differs")
    return module(raw,"declared_ledger_source_observer",SOURCE_OBSERVER),raw,custody

def source_rows_proof(h,inputs,context):
    return {"core":pin(inputs.read(context["core_source_rows"])),
            "runtime":pin(inputs.read(context["runtime_source_rows"]))}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("--action",choices=("build-policy","initialize"),required=True)
    p.add_argument("--inputs",required=True);p.add_argument("--inputs-sha256",required=True)
    p.add_argument("--output",required=True)
    a=p.parse_args(argv);os.umask(0o077)
    h,observer_raw,observer_stamp=load_observer()
    need(sys.flags.isolated and sys.dont_write_bytecode and sys.executable==h.PYTHON,
         "original isolated interpreter required")
    output=absolute(a.output)
    need(output.parent.resolve(strict=True)==output.parent and not os.path.lexists(output),
         "fresh canonical private observer output required")
    inputs=h.Inputs();inputs.read(SOURCE_OBSERVER,SOURCE_OBSERVER_PIN)
    plan_raw=inputs.read(a.inputs);need(digest(a.inputs_sha256)and pin(plan_raw)["sha256"]==a.inputs_sha256,
                                      "independent ledger plan pin differs")
    plan=decode(plan_raw)
    extra=("compiler",)if a.action=="build-policy"else(
      "domain","subject","subject_author_report","authority","policy_report","journal_root")
    closed(plan,("schema","action","base_inputs",*extra),"ledger plan")
    need(plan["schema"]==PLAN_SCHEMA and plan["action"]==a.action,"ledger plan action differs")
    base_raw=selected(inputs,plan["base_inputs"],"base execution inputs")
    base=decode(base_raw)
    context,core,runtime,core_rows,runtime_rows,phase=h.admit(base,inputs,output)
    need(phase is None,"ledger preparation requires the independently bound base source input")
    runtime_id={"commit":context["expected_runtime_commit"],"tree":context["expected_runtime_tree"]}
    output.mkdir(mode=0o700)
    report={"schema":BUILD_SCHEMA if a.action=="build-policy"else INITIALIZE_SCHEMA,
      "action":a.action,"status":"STARTED","core":h.CORE,"runtime":runtime_id,
      "source_rows":source_rows_proof(h,inputs,context),"base_inputs":plan["base_inputs"],
      "source_observer":{"path":SOURCE_OBSERVER,**SOURCE_OBSERVER_PIN},
      "commands":[],"products":{},"evidence_errors":[],"native_command_attempted":False,
      "native_execution_observed":False,"worker_process_started":False,
      "runtime_controller_owner_observed":False,"lease_acquired":False,
      "automatic_recovery":False,"process_launch_authorized":False,
      "installed_release_deletion_authorized":False,"whole_worker_release_qualified":False,
      "cold_qualification_inherited":False,"source_qualification_inherited":False,
      "original_command_seconds":20,"cleanup_seconds":3,"independent_source_io_seconds":300}
    before=None;primary=None;started=time.monotonic_ns()
    try:
        before,elapsed=complete_fence(h,core,core_rows,runtime,runtime_rows)
        report["source_before_seconds"]=elapsed
        h.save(output/"SOURCE_BEFORE.json",h.pretty(before))
        owner_raw,_=source_selection(h,inputs,core,core_rows,h.OWNER)
        need(pin(owner_raw)==h.OWNER_PIN,"original process owner pin differs")
        owner=module(owner_raw,"declared_ledger_original_process_owner",core/h.OWNER)
        if a.action=="build-policy":
            compiler=plan["compiler"];need(reference(compiler,"retained compiler")==B3,
                                           "explicit retained compiler required")
            selected(inputs,compiler,"retained compiler",1<<20)
            need(all(not overlaps(compiler["path"],x)for x in(core,runtime,output)),
                 "retained compiler overlaps source/output")
            builder_raw,_=source_selection(h,inputs,core,core_rows,BUILDER)
            source_raw,_=source_selection(h,inputs,core,core_rows,POLICY_SOURCE)
            products=output/"policy"
            tail=["--compiler",compiler["path"],"--compiler-sha256",compiler["sha256"],
              "--source",str(core/POLICY_SOURCE),"--source-sha256",pin(source_raw)["sha256"],
              "--output",str(products)]
            report.update(native_command_attempted=True,native_execution_observed=None)
            out,err=owned_command(h,owner,inputs,output,core,builder_raw,core/BUILDER,tail,"build-policy",report)
            need(err==b"","original candidate builder emitted stderr")
            refs,observed=policy_products(h,inputs,core,core_rows,products,compiler)
            need(decode(out)==decode(inputs.read(refs["build"]["path"])),"candidate builder stdout differs")
            report["products"]=refs;report["policy_observation"]=observed
            report.update(native_execution_observed=True,status="PASS")
        else:
            prior_raw=selected(inputs,plan["policy_report"],"actual policy build observer")
            prior=decode(prior_raw)
            need(prior.get("schema")==BUILD_SCHEMA and prior.get("status")=="PASS"
              and prior.get("core")==h.CORE and prior.get("runtime")==runtime_id
              and prior.get("base_inputs")==plan["base_inputs"] and prior.get("source_rows")==report["source_rows"]
              and prior.get("complete_source_unchanged")is True and prior.get("evidence_errors")==[]
              and prior.get("native_execution_observed")is True and len(prior.get("commands",[]))==1,
              "actual same-source policy build observer differs")
            prior_command=prior["commands"][0]
            need(h.completed(prior_command.get("owner",{}),20),"prior policy build owner did not complete")
            for key in ("owner_file","request_file","stdout","stderr"):
                selected(inputs,prior_command[key],"prior policy "+key)
            need(pin(inputs.read(prior_command["owner_file"]["path"]))["sha256"]
              ==prior_command["owner"]["receipt_sha256"]
              and pin(inputs.read(prior_command["request_file"]["path"]))["sha256"]
              ==prior_command["owner"]["request_sha256"],"prior policy owner/request pin differs")
            refs=prior["products"];closed(refs,("manifest","build","image","receipt","request","stdout",
              "stderr","source_input","output","compiler"),"prior policy products")
            for name,row in refs.items():selected(inputs,row,"actual policy "+name)
            products=Path(refs["build"]["path"]).parent
            actual_refs,policy_observation=policy_products(h,inputs,core,core_rows,products,refs["compiler"])
            need(actual_refs==refs,"complete prior policy product binding differs")
            prior_folder=Path(plan["policy_report"]["path"]).parent
            need(products==prior_folder/"policy","prior policy products outside original output")
            builder_raw,_=source_selection(h,inputs,core,core_rows,BUILDER)
            validate_prior_command(h,inputs,prior_command,prior_folder,core,builder_raw,refs["compiler"],products)
            need(decode(inputs.read(prior_command["stdout"]["path"]))==decode(inputs.read(refs["build"]["path"]))
              and inputs.read(prior_command["stderr"]["path"])==b"","prior candidate stdout/stderr differs")
            validator=source_module(h,inputs,core,core_rows,SUBJECT_VALIDATOR,"declared_ledger_subject")
            domain_raw=selected(inputs,plan["domain"],"independent domain",65536)
            subject_raw=selected(inputs,plan["subject"],"actual subject",1<<20)
            expected=expected_domain(h,validator,core_rows,runtime_id)
            need(domain_raw==validator.canonical(expected),"declaration differs from independent complete sources")
            subject=validator.validate_subject_in_domain(subject_raw,domain_raw,plan["domain"]["sha256"])
            subject_author_report(h,inputs,plan["subject_author_report"],plan["domain"],plan["subject"],context)
            authority_raw=selected(inputs,plan["authority"],"captured Runtime Authority",65536)
            actual_authority=authority(authority_raw,reference(plan["authority"],"authority"))
            # The current authority implementation itself remains an explicitly
            # captured member of the complete selected Runtime tree.
            authority_source=inputs.read(runtime/RUNTIME_AUTHORITY,
              {k:runtime_rows[RUNTIME_AUTHORITY][k]for k in("bytes","sha256")})
            need(h.blob(authority_source)==runtime_rows[RUNTIME_AUTHORITY]["blob"],"Runtime Authority source differs")
            journal=absolute(plan["journal_root"])
            need(journal.parent.resolve(strict=True)==journal.parent and not os.path.lexists(journal),
                 "offline initialization requires a new journal; no recovery/reuse")
            exclusions=[core,runtime,output,subject["installation"]["root"],
              actual_authority["worker_state_root"],actual_authority["controller_state_dir"]]
            exclusions += [v["path"]for v in(subject["capsule"],subject["native_identity"])]
            exclusions += [v["report"]["path"]for v in subject["evidence"].values()]
            need(all(not overlaps(journal,x)for x in exclusions),"journal overlaps source/state/evidence")
            helper_raw,helper=source_selection(h,inputs,core,core_rows,HELPER)
            _,policy_source=source_selection(h,inputs,core,core_rows,POLICY_SOURCE)
            modules={}
            for name in MODULES:
                _,modules[name]=source_selection(h,inputs,core,core_rows,name.replace(".","/")+".py")
            config=configuration(
              {k:plan["subject"][k]for k in("path","sha256")},
              {k:plan["domain"][k]for k in("path","sha256")},
              {k:refs["image"][k]for k in("path","sha256")},policy_source,helper,modules,
              pin(authority_raw)["sha256"],str(journal))
            config_raw=canonical(config);config_path=output/"LEDGER_CONFIG.json"
            need(all(config_path!=Path(row["path"])for row in
              [config["subject"],config["evidence_domain"],config["policy_image"],policy_source,helper,*modules.values()]),
              "configuration aliases immutable input")
            h.save(config_path,config_raw);inputs.read(config_path,pin(config_raw))
            tail=["--config",str(config_path),"--config-sha256",pin(config_raw)["sha256"],
                  "--declared-domain","--initialize-offline"]
            report["products"]["configuration"]={"path":str(config_path),**pin(config_raw)}
            report["authority"]={"input":plan["authority"],"value":actual_authority,
              "sha256":pin(authority_raw)["sha256"],"canonical_newline":False,
              "runtime_source":{"path":str(runtime/RUNTIME_AUTHORITY),**pin(authority_source)}}
            report["domain"]=plan["domain"];report["subject"]=plan["subject"]
            report["journal_root"]=str(journal)
            report["policy_report"]=plan["policy_report"]
            report.update(native_command_attempted=True,native_execution_observed=None)
            out,err=owned_command(h,owner,inputs,output,core,helper_raw,core/HELPER,tail,"initialize",report)
            need(err==b"","original declared helper emitted stderr")
            result=decode(out);need(canonical(result)==out,"original helper result is not canonical")
            validate_result(result,config,pin(domain_raw),subject,pin(config_raw)["sha256"])
            protocol=source_module(h,inputs,core,core_rows,PROTOCOL,"declared_ledger_protocol")
            journal_value=journal_snapshot(h,inputs,protocol,journal,config,subject_raw,result)
            report["journal"]=journal_value;report["helper_result"]=result
            report["policy_observation"]=policy_observation
            report.update(native_execution_observed=True,status="PASS")
    except BaseException as error:
        primary=error
        report.update(status="FAIL",error={"type":type(error).__name__,"message":str(error),
                                          "traceback":traceback.format_exc()})
    finally:
        def record_error(label,error):
            nonlocal primary
            report["status"]="FAIL";report["evidence_errors"].append(label+": "+repr(error))
            if primary is None:primary=error
            else:primary.add_note(label+": "+repr(error))
        try:
            inputs.recheck()
            need(ordinary(SOURCE_OBSERVER,65536)==(observer_raw,observer_stamp),"source observer changed")
        except BaseException as error:record_error("input recheck",error)
        if before is not None:
            try:
                after,elapsed=complete_fence(h,core,core_rows,runtime,runtime_rows)
                report["source_after_seconds"]=elapsed
                h.save(output/"SOURCE_AFTER.json",h.pretty(after))
                need(after==before,"complete source physical identity changed")
                report["complete_source_unchanged"]=True
            except BaseException as error:record_error("source after",error)
        try:
            inputs.recheck()
            if "journal" in report:
                j=report["journal"];root=Path(j["root"])
                need(list(stamp(root.lstat()))==j["directory_stamp"]
                  and sorted(p.name for p in root.iterdir())==sorted(j["files"]),
                  "initial journal directory changed before completion")
            need(ordinary(SOURCE_OBSERVER,65536)==(observer_raw,observer_stamp),"source observer changed at completion")
        except BaseException as error:record_error("final custody",error)
        report["wall_seconds"]=(time.monotonic_ns()-started)/1e9
        try:
            captures={n:{"pin":pin(raw),"physical":list(custody)}
                      for n,(raw,custody)in inputs.captured.items()}
            h.save(output/"CAPTURED_INPUTS.json",h.pretty(captures))
        except BaseException as error:record_error("captured inputs",error)
        result_row=None
        try:
            raw=h.pretty(report);result_row={"path":str(output/"REPORT.json"),**h.save(output/"REPORT.json",raw)}
        except BaseException as error:record_error("report preservation",error)
        try:
            print(json.dumps({"status":report["status"],"action":a.action,"report":result_row,
                  "products":report["products"],"native_execution_observed":report["native_execution_observed"]},
                  sort_keys=True),flush=True)
        except BaseException as error:record_error("completion stdout",error)
    if primary is not None:raise primary
    return 0

if __name__=="__main__":
    raise SystemExit(main())
