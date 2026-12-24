"""Bound the original author and helper source checks to two immutable source roots."""
from __future__ import annotations
import argparse
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import re
import stat
import sys
import time
import traceback
import types

CORE = {'commit': 'c55348220e0195db2ba6c14cf171e3a92dbe392d', 'tree': '3ff1ad07a5a9665ce055f954b0fa3cc12295d8e1'}
CORE_ROWS_PIN = {'bytes': 1183052, 'sha256': 'edcc4cebf0ca31c4bb7fd2036daee0151db8e5144f4f67dfcbbc0ad115c5e553'}
OVERLAY_ROWS_PIN = {'bytes': 18634, 'sha256': 'a9b4440c616a7134e3fa25a96d53a8f413de6de4dc16b85a2b1067931a51c103'}
CATALOG_PIN = {'bytes': 452436, 'sha256': 'a05277154cb444dafa2b986f53df6110a0949fbce15d2e0cf38e4c191ca76394'}
PYTHON = "/home/qq/hia-mcp-cost-a79e-20261221/.venv/bin/python"
OWNER = "tools/hia_selfhost_process_owner.py"
OWNER_PIN = {"bytes": 21476, "sha256": "415fc329ce3feae64dc6d3dc10aa1863a992d7b6ac1e83bc0df6a4fbaf72ceea"}
ENTRY = "hia/authoring/native_read_declared_v1/run_package.py"
PACKAGE = "hia/authoring/native_read_declared_v1/package/"
LOGICAL = "experiments/hia_native_worker_read_declared_v1/"
MODULE = 'hia_native_worker_read_declared_v1.'
FALSE_FIELDS = ("whole_worker_release_qualified", "ordinary_mcp_worker_qualified",
 "subject_publication_authorized", "cold_qualified", "installed_worker_qualified",
 "release_or_recovery_qualified", "final_release_pair_qualified")
INPUT_NAMES = ("core_root", "runtime_root", "core_source_rows", "core_source_rows_sha256",
 "expected_core_commit", "expected_core_tree", "runtime_source_rows", "runtime_source_rows_sha256",
 "expected_runtime_commit", "expected_runtime_tree", "package_map", "package_map_sha256",
 "phase_inputs", "phase_inputs_sha256")
GROUPS = {
 "request": (("test_request_build_source",7),("test_request_evidence_source",8),("test_request_import_source",11),("test_schema_source",7)),
 "business": (("test_business_source",11),), "store": (("test_store_source",6),),
 "artifact": (("test_artifact_source",10),), "carrier": (("test_carrier_source",9),),
 "collection": (("test_current_collection_source",20),), "launcher": (("test_current_launcher_source",8),),
 "inventory": (("test_current_inventory_source",18),), "install": (("test_current_read_set_source",14),),
 "capsule": (("test_current_capsule_source",11),), "word_launcher": (("test_launcher_word_io_source",25),),
 "word_install": (("test_word_read_set_source",20),), "word_capsule": (("test_word_capsule_source",14),),
 "ordinary": (("test_word_read_worker_source",35),)}
MAX_FILE = 64 << 20
STREAM_LIMIT = 1 << 20

def require(ok, message):
    if not ok:
        raise ValueError(message)

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()

def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False) + "\n").encode()

def pretty(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()

def unique(items):
    result = {}
    for key, value in items:
        require(key not in result, "duplicate JSON field")
        result[key] = value
    return result

def reject_constant(value):
    raise ValueError("nonfinite JSON: " + value)

def decode(raw):
    return json.loads(raw, object_pairs_hook=unique, parse_constant=reject_constant)

def stamp(value):
    return (value.st_dev,value.st_ino,value.st_mode,value.st_uid,value.st_gid,
            value.st_nlink,value.st_size,value.st_mtime_ns,value.st_ctime_ns)

def regular(path, limit=MAX_FILE):
    path = Path(path)
    require(path.is_absolute() and path.parent.resolve(strict=True) == path.parent, "canonical absolute file required")
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 <= before.st_size <= limit,
                "bounded single-link regular input required: " + str(path))
        parts, remaining = [], before.st_size
        while remaining:
            chunk = os.read(fd, min(65536, remaining))
            require(chunk, "input truncated")
            parts.append(chunk)
            remaining -= len(chunk)
        require(not os.read(fd,1) and stamp(before) == stamp(os.fstat(fd)) == stamp(path.lstat()), "input custody changed")
        return b"".join(parts), stamp(before)
    finally:
        os.close(fd)

def save(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o400)
    with os.fdopen(fd, "wb") as stream:
        require(stream.write(raw) == len(raw), "short evidence write")
        stream.flush()
        os.fsync(stream.fileno())
    return pin(raw)

def digest(value, length):
    return type(value) is str and len(value) == length and value != "0"*length and all(c in "0123456789abcdef" for c in value)

def relative(name):
    require(type(name) is str and name and not name.startswith("/") and "\0" not in name
            and all(p not in ("",".","..") for p in name.split("/")), "relative source name required")
    return name

def rows(value):
    if type(value) is list:
        require(all(type(r) is dict and set(r) == {"path","bytes","blob","mode","sha256"} for r in value), "closed row list required")
        names = [r["path"] for r in value]
        require(names == sorted(set(names)), "sorted unique source list required")
        value = {r["path"]:{k:r[k] for k in ("bytes","blob","mode","sha256")} for r in value}
    require(type(value) is dict and 0 < len(value) <= 100000 and list(value) == sorted(value), "sorted complete source map required")
    for name, row in value.items():
        relative(name)
        require(type(row) is dict and set(row) == {"bytes","blob","mode","sha256"}
                and type(row["bytes"]) is int and 0 <= row["bytes"] <= MAX_FILE
                and row["mode"] in ("100644","100755") and digest(row["blob"],40)
                and digest(row["sha256"],64), "closed source row differs")
    return value

def git_tree(entries):
    tree = {}
    for name, row in entries.items():
        node = tree
        path = relative(name).split("/")
        for part in path[:-1]:
            require(part not in node or type(node[part]) is dict, "source file/directory collision")
            node = node.setdefault(part,{})
        require(path[-1] not in node, "source path collision")
        node[path[-1]] = (row["mode"],row["blob"])
    def emit(node):
        chunks = []
        for name, value in sorted(node.items(),key=lambda item:(item[0]+("/" if type(item[1]) is dict else "")).encode()):
            mode, oid = ("40000",emit(value)) if type(value) is dict else value
            chunks.append(mode.encode()+b" "+name.encode()+b"\0"+bytes.fromhex(oid))
        raw = b"".join(chunks)
        return hashlib.sha1(b"tree "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
    return emit(tree)

def source_names(root):
    pending, result = [(root,"")], []
    while pending:
        parent, prefix = pending.pop()
        with os.scandir(parent) as entries:
            for item in entries:
                name = prefix+item.name
                if not prefix and item.name == ".git":
                    continue
                require(not item.is_symlink(), "source symlink refused: "+name)
                if item.is_dir(follow_symlinks=False):
                    pending.append((Path(item.path),name+"/"))
                else:
                    result.append(name)
    return sorted(result)

def snapshot(root, expected):
    require(source_names(root) == list(expected), "complete physical source membership differs")
    observed = {}
    for name, row in expected.items():
        raw, custody = regular(root/name)
        require(pin(raw) == {k:row[k] for k in ("bytes","sha256")} and blob(raw) == row["blob"]
                and ("100755" if custody[2]&0o111 else "100644") == row["mode"], "complete source differs: "+name)
        observed[name] = list(custody)
    return observed

def completed(v, budget):
    c=v.get("cleanup",{})
    return (v.get("status")=="OWNED_PROCESS_COMPLETED" and type(v.get("returncode")) is int and v["returncode"]==0
     and type(v.get("supervisor_returncode")) is int and v["supervisor_returncode"]==0
     and v.get("timed_out") is False and v.get("exit_observed_before_deadline") is True
     and v.get("qualification_seconds")==budget and v.get("cleanup_seconds")==3 and v.get("event_overflow") is False
     and c.get("complete") is True and c.get("observed_echild") is True and c.get("leader_reaped") is True
     and c.get("remaining_direct_children")==[] and c.get("errors")==[])

def module_argv(context, selected, tail):
    result = [PYTHON,"-I","-B",str(Path(context["runtime_root"])/ENTRY)]
    for name in INPUT_NAMES:
        if context[name] is not None:
            result.extend(("--"+name.replace("_","-"),str(context[name])))
    return result+["--module",MODULE+selected,"--",*tail]

def validate_suite(raw, expected):
    text = raw.decode("utf-8","strict")
    counts = re.findall(r"(?m)^Ran ([0-9]+) tests? in [0-9.]+s$",text)
    require(counts == [str(expected)] and re.search(r"(?m)^OK$",text)
            and not re.search(r"(?m)^(FAILED|ERROR|FAIL:|ERROR:|OK \()",text),
            "complete original unittest result/count differs")
    return {"tests":expected,"failures":0,"errors":0,"skipped":0}

class Inputs:
    def __init__(self):
        self.captured = {}
    def read(self, path, expected=None):
        path = Path(path)
        raw, custody = regular(path)
        require(expected is None or pin(raw) == expected, "independent input pin differs: "+str(path))
        previous = self.captured.get(str(path))
        require(previous is None or previous == (raw,custody), "repeated input capture changed")
        self.captured[str(path)] = (raw,custody)
        return raw
    def recheck(self):
        for name, before in self.captured.items():
            require(regular(Path(name)) == before, "independent input changed: "+name)

def admit(config, inputs, output):
    require(type(config) is dict and set(config) == {"schema","context","overlay_rows"}
            and config["schema"] == "hepta.hia.native-read-package-execution-inputs.v1", "closed execution input required")
    context = config["context"]
    require(type(context) is dict and set(context) == set(INPUT_NAMES), "closed entry input fields required")
    for name in INPUT_NAMES:
        if name not in ("phase_inputs","phase_inputs_sha256"):
            require(type(context[name]) is str and context[name], "explicit entry input required")
    require((context["phase_inputs"] is None) == (context["phase_inputs_sha256"] is None), "paired phase inputs required")
    core, runtime = Path(context["core_root"]), Path(context["runtime_root"])
    for root in (core,runtime):
        require(root.is_absolute() and root.resolve(strict=True) == root and root.is_dir(), "canonical source root required")
        require(not output.is_relative_to(root) and not root.is_relative_to(output), "output overlaps immutable source")
    require(not core.is_relative_to(runtime) and not runtime.is_relative_to(core), "source roots must be physically separate")
    core_id = {"commit":context["expected_core_commit"],"tree":context["expected_core_tree"]}
    runtime_id = {"commit":context["expected_runtime_commit"],"tree":context["expected_runtime_tree"]}
    require(core_id == CORE and all(digest(v,40) for v in runtime_id.values()), "independent source identity differs")
    require(context["core_source_rows_sha256"] == CORE_ROWS_PIN["sha256"], "fixed complete Core rows differ")
    core_raw = inputs.read(context["core_source_rows"],CORE_ROWS_PIN)
    runtime_raw = inputs.read(context["runtime_source_rows"])
    require(digest(context["runtime_source_rows_sha256"],64)
            and pin(runtime_raw)["sha256"] == context["runtime_source_rows_sha256"], "independent complete Runtime rows differ")
    core_rows, runtime_rows = rows(decode(core_raw)), rows(decode(runtime_raw))
    require(len(core_rows) == 4781 and sum(r["bytes"] for r in core_rows.values()) == 147949023
            and git_tree(core_rows) == CORE["tree"] and git_tree(runtime_rows) == runtime_id["tree"], "complete source tree differs")
    overlay = config["overlay_rows"]
    require(type(overlay) is dict and set(overlay) == {"path","bytes","sha256"}
            and {k:overlay[k] for k in ("bytes","sha256")} == OVERLAY_ROWS_PIN, "independent frozen 61-source overlay differs")
    overlay_raw = inputs.read(overlay["path"],OVERLAY_ROWS_PIN)
    overlay_rows = rows(decode(overlay_raw))
    require(len(overlay_rows) == 61 and all(runtime_rows.get(n) == r for n,r in overlay_rows.items()), "Runtime omits or changes frozen package source")
    mapped = {n.removeprefix(PACKAGE):{"repository_path":n,**r}
              for n,r in overlay_rows.items() if n.startswith(PACKAGE)}
    require(len(mapped) == 58 and not any(n.startswith(LOGICAL) for n in core_rows)
            and {n for n in runtime_rows if n.startswith(PACKAGE)} == {PACKAGE+n for n in mapped},
            "physical package source membership differs")
    mapping = {"schema":"hepta.hia.native-read-runtime-package-source.v2",
      "repository_path":PACKAGE,"logical_root":".","logical_prefix":LOGICAL,
      "module_prefix":MODULE[:-1],
      "module_projection":{name:(MODULE[:-1] if name == LOGICAL+"__init__.py" else MODULE+name[len(LOGICAL):-3])
                           for name in mapped if name.endswith(".py")},
      "runtime":{**runtime_id,"source_files":len(runtime_rows),"source_bytes":sum(r["bytes"] for r in runtime_rows.values()),
                 "source_rows":pin(runtime_raw)},"files":mapped}
    map_raw = inputs.read(context["package_map"])
    require(pin(map_raw)["sha256"] == context["package_map_sha256"] and canonical(mapping) == map_raw,
            "independent exact package map differs")
    phase = None
    if context["phase_inputs"] is not None:
        phase_raw = inputs.read(context["phase_inputs"])
        require(pin(phase_raw)["sha256"] == context["phase_inputs_sha256"] and len(phase_raw) <= 65536,
                "independent phase manifest differs")
        phase = decode(phase_raw)
        require(canonical(phase) == phase_raw and type(phase) is dict
                and set(phase) == {"schema","phase","core","runtime","package_map","files"}
                and phase["schema"] == "hepta.hia.native-read-package-phase-inputs.v1"
                and phase["core"] == core_id and phase["runtime"] == runtime_id and phase["package_map"] == pin(map_raw)
                and phase["phase"] in GROUPS and type(phase["files"]) is dict,
                "closed same-source phase input differs")
        for name,row in phase["files"].items():
            require(type(row) is dict and set(row) == {"path","bytes","sha256","blob","mode"}, "closed phase data row required")
            path = Path(row["path"])
            require(all(not path.is_relative_to(root) for root in (core,runtime,output)), "phase data overlaps source/output")
            raw = inputs.read(path,{k:row[k] for k in ("bytes","sha256")})
            require(blob(raw) == row["blob"] and row["mode"] == "100644"
                    and not path.stat().st_mode & 0o111, "phase data Git bytes/mode differ")
    return context, core, runtime, core_rows, runtime_rows, phase

def run_command(owner, inputs, output, context, selected, tail, budget, label, report):
    argv = module_argv(context,selected,tail)
    temporary = output/(label+"-temporary")
    temporary.mkdir(mode=0o700)
    env = {"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C","TZ":"UTC",
           "PYTHONDONTWRITEBYTECODE":"1","PYTHONPATH":context["core_root"],"TMPDIR":str(temporary)}
    invocation = {"argv":argv,"cwd":context["core_root"],"env":env,
                  "qualification_seconds":budget,"cleanup_seconds":3}
    save(output/(label+"-invocation.json"),pretty(invocation))
    row = {**invocation,"label":label,"owner":None,"evidence_errors":[]}
    report["commands"].append(row)
    primary = None
    started = time.monotonic_ns()
    receipt = output/(label+"-owner.json")
    try:
        row["owner"] = owner.run_owned(argv,cwd=Path(context["core_root"]),env=env,
            stdout_path=output/(label+".stdout"),stderr_path=output/(label+".stderr"),
            receipt_path=receipt,qualification_seconds=budget,cleanup_seconds=3)
    except BaseException as error:
        primary = error
    finally:
        row["elapsed_ns"] = time.monotonic_ns()-started
        for stream in ("stdout","stderr"):
            try:
                raw,_ = regular(output/(label+"."+stream),STREAM_LIMIT)
                row[stream] = pin(raw)
                row[stream+"_text"] = raw.decode("utf-8","strict")
            except BaseException as error:
                row["evidence_errors"].append(stream+": "+repr(error))
                if primary is None:
                    primary = error
                else:
                    primary.add_note(stream+" preservation: "+repr(error))
        try:
            save(output/(label+"-observed.json"),pretty(row))
        except BaseException as error:
            if primary is None:
                primary = error
            else:
                primary.add_note("command observation: "+repr(error))
    if primary is not None:
        raise primary
    require(completed(row["owner"],budget), "original owned source process did not complete: "+label)
    owner_raw = inputs.read(receipt)
    request_raw = inputs.read(Path(str(receipt)+".request.json"))
    require(pin(owner_raw)["sha256"] == row["owner"]["receipt_sha256"]
            and pin(request_raw)["sha256"] == row["owner"]["request_sha256"]
            and row["owner"]["implementation_sha256"] == OWNER_PIN["sha256"], "original owner bytes differ")
    request = decode(request_raw)
    require(request["command"] == argv and request["cwd"] == context["core_root"] and request["env"] == env
            and request["qualification_seconds"] == budget and request["cleanup_seconds"] == 3
            and request["deadline_ns"] == request["started_ns"] + int(budget*1e9), "owner request relation differs")
    return row

def main():
    parser = argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument("--inputs",type=Path,required=True)
    parser.add_argument("--inputs-sha256",required=True)
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--action",choices=("author-controls","authors","helper-controls"),required=True)
    parser.add_argument("--group",choices=tuple(GROUPS))
    parser.add_argument("--controls-report",type=Path)
    parser.add_argument("--controls-report-sha256")
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and sys.executable == PYTHON,
            "original isolated interpreter required")
    require(not os.environ.get("PYTHONPYCACHEPREFIX"), "ambient bytecode prefix refused")
    require(digest(args.inputs_sha256,64), "independent execution input pin required")
    output = args.output.absolute()
    require(output.parent.resolve(strict=True) == output.parent and not output.exists(), "new evidence directory required")
    require((args.group is not None) == (args.action == "helper-controls"), "explicit known helper group required")
    require((args.controls_report is None) == (args.controls_report_sha256 is None)
            and (args.controls_report is not None) == (args.action == "authors"),
            "actual prior author-controls report is required only for write/check")
    inputs = Inputs()
    pre_raw = inputs.read(args.inputs)
    require(pin(pre_raw)["sha256"] == args.inputs_sha256, "independent execution input differs")
    pre_value = decode(pre_raw)
    require(type(pre_value) is dict and type(pre_value.get("context")) is dict, "explicit source context required")
    for name in ("core_root","runtime_root"):
        root = Path(pre_value["context"][name])
        require(root.is_absolute() and root.resolve(strict=True) == root
                and not output.is_relative_to(root) and not root.is_relative_to(output),
                "evidence output overlaps an immutable source")
    output.mkdir(mode=0o700)
    started = time.monotonic_ns()
    before = None
    primary = None
    report = {"schema":"hepta.audit.declared-native-read-source-gate.v1","status":"STARTED",
              "action":args.action,"group":args.group,"commands":[],"evidence_errors":[],
              "source_controls_only":args.action != "authors","native_qualification":False,
              "native_qualification_inherited":False,"whole_worker_release_qualified":False,
              "release_qualified":False}
    try:
        config_raw = inputs.read(args.inputs)
        require(pin(config_raw)["sha256"] == args.inputs_sha256, "independent execution input differs")
        context, core, runtime, core_rows, runtime_rows, phase = admit(decode(config_raw),inputs,output)
        require((phase is None) == (args.action != "helper-controls")
                and (phase is None or phase["phase"] == args.group), "phase/group scope differs")
        report.update(core=CORE,runtime={"commit":context["expected_runtime_commit"],"tree":context["expected_runtime_tree"]},
            binding=pin(config_raw),core_source_rows=pin(inputs.read(context["core_source_rows"])),
            runtime_source_rows=pin(inputs.read(context["runtime_source_rows"])),
            source_files={"core":len(core_rows),"runtime":len(runtime_rows)},package_members=58,
            interpreter={"path":sys.executable,"version":sys.version,"jsonschema":importlib.metadata.version("jsonschema")})
        require(report["interpreter"]["jsonschema"] == "4.26.0", "original jsonschema environment differs")
        require(pin(inputs.read(core/"docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json")) == CATALOG_PIN,
                "complete current catalog differs")
        driver = inputs.read(Path(__file__).absolute())
        save(output/"DRIVER.py",driver)
        report["driver"] = pin(driver)
        save(output/"INPUTS.original.json",config_raw)
        save(output/"CORE_SOURCE_ROWS.original.json",inputs.read(context["core_source_rows"]))
        save(output/"RUNTIME_SOURCE_ROWS.original.json",inputs.read(context["runtime_source_rows"]))
        before = {"core":snapshot(core,core_rows),"runtime":snapshot(runtime,runtime_rows)}
        save(output/"SOURCE_BEFORE.json",pretty(before))
        entry_raw = inputs.read(runtime/ENTRY,{k:runtime_rows[ENTRY][k] for k in ("bytes","sha256")})
        report["entry"] = {"repository_path":ENTRY,**pin(entry_raw)}
        owner_raw = inputs.read(core/OWNER,OWNER_PIN)
        require({k:core_rows[OWNER][k] for k in ("bytes","sha256")} == OWNER_PIN, "original owner source differs")
        owner = types.ModuleType("hia_native_read_original_source_owner")
        owner.__file__ = str(core/OWNER)
        sys.modules[owner.__name__] = owner
        exec(compile(owner_raw,owner.__file__,"exec",dont_inherit=True),owner.__dict__)
        if args.action == "authors":
            control_raw = inputs.read(args.controls_report)
            require(digest(args.controls_report_sha256,64) and pin(control_raw)["sha256"] == args.controls_report_sha256,
                    "independent original controls report pin differs")
            controls = decode(control_raw)
            require(controls["schema"] == report["schema"] and controls["status"] == "PASS"
                    and controls["action"] == "author-controls" and controls["group"] is None
                    and controls["binding"] == report["binding"] and controls["core"] == report["core"]
                    and controls["runtime"] == report["runtime"] and controls["tests"] == 21
                    and controls["skipped"] == 0 and controls["complete_source_unchanged"] is True
                    and len(controls["commands"]) == 1 and completed(controls["commands"][0]["owner"],90),
                    "actual full 21 author controls required for this same source pair")
            report["controls"] = pin(control_raw)
            frozen = None
            for mode in ("write","check"):
                tail = ["--"+mode,"--evidence",str(output/mode)]
                if mode == "check":
                    tail += ["--expected-generated",str(output/"write/GENERATED_PROGRAMS.json"),
                             "--expected-generated-sha256",pin(frozen)["sha256"]]
                row = run_command(owner,inputs,output,context,"refresh_sources",tail,180,mode,report)
                require(row["stderr"]["bytes"] == 0, "source author wrote original stderr")
                original_raw = inputs.read(output/mode/"REPORT.json")
                original = decode(original_raw)
                generated = inputs.read(output/mode/"GENERATED_PROGRAMS.json")
                require(original["passed"] is True and original["mode"] == mode and original["core"] == CORE
                        and original["catalog"] == CATALOG_PIN and original["programs"] == 12
                        and original["schema_partitions"] == 2 and original["native_target_entries"] == 0
                        and original["source_after"] is True and original["generated_pins"] == pin(generated)
                        and all(original[k] is False for k in FALSE_FIELDS), "complete source-author relation differs")
                require(frozen is None or generated == frozen, "actual complete check output differs from write")
                frozen = generated if frozen is None else frozen
                row["original_report"] = pin(original_raw)
                row["generated_programs"] = pin(generated)
                require(snapshot(core,core_rows) == before["core"] and snapshot(runtime,runtime_rows) == before["runtime"],
                        "complete source changed after author")
            report.update(programs=12,schema_partitions=2,generated_programs=pin(frozen),
                          generated_path=str(output/"write/GENERATED_PROGRAMS.json"),
                          original_author_limit_seconds=180,original_owned_process_limit_seconds=180,cleanup_seconds=3)
        else:
            suites = (("test_source",21),) if args.action == "author-controls" else GROUPS[args.group]
            results = []
            for index,(selected,count) in enumerate(suites):
                row = run_command(owner,inputs,output,context,selected,["-v"],90,"source-"+str(index),report)
                if args.action == "author-controls":
                    require(row["stdout"]["bytes"] == 0, "unexpected original author-control stdout")
                result = validate_suite(row["stderr_text"].encode(),count)
                results.append({"module":MODULE+selected,**result})
                require(snapshot(core,core_rows) == before["core"] and snapshot(runtime,runtime_rows) == before["runtime"],
                        "complete source changed after original source controls")
            report.update(tests=sum(r["tests"] for r in results),skipped=0,suites=results,
                source_owner_seconds=90,cleanup_seconds=3,
                helper_observer_budget_is_new_source_only_envelope=args.action=="helper-controls",
                historical_helper_source_owner_budget_inherited=False)
        report["status"] = "PASS"
    except BaseException as error:
        primary = error
        report.update(status="FAIL",error={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()})
    finally:
        for label,action in (
            ("independent-inputs",inputs.recheck),
            ("complete-sources",lambda: require(before is not None
                and snapshot(core,core_rows)==before["core"] and snapshot(runtime,runtime_rows)==before["runtime"],
                "complete source after differs")),
        ):
            try:
                action()
                report[label+"_after"] = True
            except BaseException as error:
                report["status"] = "FAIL"
                report["evidence_errors"].append(label+": "+repr(error))
                if primary is None:
                    primary = error
                else:
                    primary.add_note(label+": "+repr(error))
        report["complete_source_unchanged"] = report.get("complete-sources_after") is True
        report["elapsed_ns"] = time.monotonic_ns()-started
        try:
            if report["complete_source_unchanged"]:
                save(output/"SOURCE_AFTER.json",pretty(before))
            save(output/"CAPTURED_INPUTS.json",pretty({name:pin(raw) for name,(raw,custody) in inputs.captured.items()}))
        except BaseException as error:
            report["status"] = "FAIL"
            report["evidence_errors"].append("preservation: "+repr(error))
            if primary is None:
                primary = error
            else:
                primary.add_note("preservation: "+repr(error))
        raw = pretty(report)
        try:
            save(output/"REPORT.json",raw)
            print(json.dumps({"status":report["status"],"report":str(output/"REPORT.json"),**pin(raw)},sort_keys=True),flush=True)
        except BaseException as error:
            if primary is None:
                primary = error
            else:
                primary.add_note("final report: "+repr(error))
    if primary is not None:
        raise primary
    require(report["status"] == "PASS", "source gate failed")

if __name__ == "__main__":
    main()
