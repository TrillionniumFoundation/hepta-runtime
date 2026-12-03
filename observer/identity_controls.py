# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Source-only diagnosis: actual R4 owner JSON and the unchanged three predicates."""
from __future__ import annotations
import ast
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import time

R4 = "e0a7312fbab4aa29a1af39f446678579ebb0a139"
OWNER_PIN = (132921, "ce8672b490ce7ded85cf0c3bde00989278ffa56330eb2ac89eddecd9be54fb87")
SOURCE_PIN = (28698, "6210a2ffeaf614f71573a324351d566af235962554c7cf242a3bbc9b77da3049")
TEST_PIN = (27314, "00cf78230beff1afb3b8e2714e4ced9d7b6095f93e54c6e8dc359fd47cda13b9")
PARTITION_PIN = (25745, "b607bdb400ff25f33a28b577f7e959cd8009d4f38221693abc2263802c11efb5")
OLD_LINE = "return {name: shell_profile.pin(shell_profile.ordinary(root, name)) for name in IMPLEMENTATIONS}"
NEW_LINE = "return {name: list(shell_profile.pin(shell_profile.ordinary(root, name))) for name in IMPLEMENTATIONS}"
STARTED = time.monotonic()
DEADLINE = STARTED + 300
OUT = Path("identity-output").absolute()

def require(ok, message):
    if not ok:
        raise ValueError(message)

def remaining():
    value = DEADLINE - time.monotonic()
    require(value > 0, "original 300 second source observer deadline exhausted")
    return value

def pin(raw):
    return (len(raw), hashlib.sha256(raw).hexdigest())

def encoded(value):
    return (json.dumps(value, sort_keys=True, allow_nan=False, separators=(",", ":")) + "\n").encode()

def unique_json(raw):
    def pairs(rows):
        result = {}
        for key, value in rows:
            require(key not in result, "duplicate JSON key")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)))

def save(name, value):
    raw = encoded(value)
    temp = OUT / (name + ".temporary")
    with temp.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temp, OUT / name)
    fd = os.open(OUT, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def snapshot(root):
    result = {}
    for path in sorted(root.rglob("*")):
        if ".git" in path.relative_to(root).parts:
            continue
        before = path.lstat()
        if stat.S_ISDIR(before.st_mode):
            continue
        require(stat.S_ISREG(before.st_mode) and not path.is_symlink(), "ordinary control input required")
        raw = path.read_bytes()
        after = path.lstat()
        fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
        require(all(getattr(before, key) == getattr(after, key) for key in fields), "input changed during read")
        result[str(path.relative_to(root))] = {"bytes":len(raw), "sha256":pin(raw)[1],
            "mode":stat.S_IMODE(before.st_mode),
            "stamp":{key:getattr(before,key) for key in fields}}
    return result

def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module

def predicate(module, text, message):
    function = next(node for node in ast.parse(text).body
                    if isinstance(node, ast.FunctionDef) and node.name == "verify_owners")
    calls = [node for node in ast.walk(function) if isinstance(node, ast.Call)
             and len(node.args) == 2 and isinstance(node.args[1], ast.Constant)
             and node.args[1].value == message]
    require(len(calls) == 1, "exact original predicate required")
    return compile(ast.Expression(calls[0].args[0]), module.__file__, "eval")

def accepted(code, module, owner, expected):
    started = [event for event in owner["events"] if event["kind"] == "started"]
    reaped = [event for event in owner["events"] if started
              and event["kind"] == "reaped" and event["pid"] == started[0]["pid"]]
    values = dict(owner=owner, expected_identity=expected, command=owner["command"],
                  started=started, reaped=reaped)
    try:
        return eval(code, module.__dict__, values) is True
    except (KeyError, TypeError, IndexError):
        return False

def leaves(value, path=()):
    if isinstance(value, dict):
        for key in sorted(value):
            yield from leaves(value[key], (*path, key))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from leaves(item, (*path, index))
    else:
        yield path, value

def changed(value):
    if type(value) is bool:
        return not value
    if type(value) is int:
        return value + 1
    if type(value) is str:
        return value + ".changed"
    return {"changed":True}

def alter(value, path, replacement=None, remove=False):
    result = copy.deepcopy(value)
    target = result
    for key in path[:-1]:
        target = target[key]
    if remove:
        if isinstance(target, list):
            target.pop(path[-1])
        else:
            del target[path[-1]]
    else:
        target[path[-1]] = replacement
    return result

def run_control(folder, label, args, expected_code):
    timeout = min(60, remaining())
    command = [sys.executable, "-I", "-B", ".github/scripts/test_hia_native_observer_pipeline.py", *args]
    began = time.monotonic()
    value = subprocess.run(command, cwd=folder, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    elapsed = time.monotonic() - began
    for name, raw in (("stdout",value.stdout), ("stderr",value.stderr)):
        (OUT / (label + "." + name)).write_bytes(raw)
    remaining()
    require(value.returncode == expected_code, label + " actual control exit differs")
    return {"command":command, "returncode":value.returncode, "seconds":elapsed,
            "timeout_seconds":60, "stdout":pin(value.stdout), "stderr":pin(value.stderr)}

def main():
    os.umask(0o077)
    OUT.mkdir(mode=0o700)
    base = Path("base").absolute()
    observer = Path(__file__).resolve().parent
    report = {"schema":"hepta.runtime.actual-owner-json-successor-controls.v1","status":"HOLD",
              "R4":R4,"original_current_gate_failure_preserved":True,
              "original_partition_owners_reexecuted":False,
              "whole_collector_or_native_qualified":False,
              "candidate_adopted_or_production_activated":False}
    try:
        require(subprocess.check_output(["git","-C",str(base),"rev-parse","HEAD"]).decode().strip() == R4,
                "exact original R4 source required")
        before = snapshot(base)
        save("base.before.json", before)
        report["base_before"] = {"files":len(before),"pin":pin(encoded(before))}
        source = (observer / "candidate/hia_native_observer_pipeline.py").read_bytes()
        tests = (observer / "candidate/test_hia_native_observer_pipeline.py").read_bytes()
        require(pin(source) == SOURCE_PIN and pin(tests) == TEST_PIN, "fixed two-file candidate differs")
        original = (base / ".github/scripts/hia_native_observer_pipeline.py").read_bytes()
        require(original.decode().count(OLD_LINE) == 1 and source.decode().count(NEW_LINE) == 1
                and source.decode().replace(NEW_LINE, OLD_LINE) == original.decode(),
                "only one implementation identity producer expression may change")
        partition_path = base / ".github/scripts/hia_native_partition.py"
        require(pin(partition_path.read_bytes()) == PARTITION_PIN, "original owner/verifier bytes changed")
        original_tests = (base / ".github/scripts/test_hia_native_observer_pipeline.py").read_bytes()
        def methods(raw):
            tree = ast.parse(raw)
            return {(cls.name, node.name):ast.dump(node, include_attributes=False)
                    for cls in tree.body if isinstance(cls, ast.ClassDef)
                    for node in cls.body if isinstance(node, ast.FunctionDef)}
        old_methods,new_methods = methods(original_tests),methods(tests)
        require(all(new_methods.get(key) == value for key,value in old_methods.items())
                and len(new_methods) == len(old_methods) + 1, "original test method changed")
        body = (observer / "actual-owner-readback.json").read_bytes()
        require(pin(body) == OWNER_PIN, "complete actual owner report differs")
        actual = unique_json(body)
        require(actual["status"] == "COMPLETE_ORIGINAL_OWNER_BYTES_REFUSAL_PRESERVED"
                and set(actual["owners"]) == {"view","system"}, "actual owner scope differs")
        sys.path.insert(0, str(base / ".github/scripts"))
        dispatcher = load(base / ".github/scripts/hia_native_observer_pipeline.py", "hia_native_observer_pipeline")
        partition = load(partition_path, "hia_native_partition_actual_control")
        historical = Path("/home/runner/work/_temp/hia-historical-public58")
        require(not historical.exists(), "fresh exact historical identity fixture required")
        historical.mkdir(mode=0o700)
        for name, required_hash in partition.HISTORICAL_PINS.items():
            data = (observer / "historical" / Path(name).name).read_bytes()
            require(pin(data)[1] == required_hash, "complete original historical identity input differs")
            destination = historical / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(data)
        historic_before = snapshot(historical)
        codes = {
            "ownership":predicate(partition, partition_path.read_text(),
                "current partition lacks actual quiescent successful ownership"),
            "launch":predicate(partition, partition_path.read_text(),
                "current owner did not launch the exact source-bound worker"),
            "wait":predicate(partition, partition_path.read_text(),
                "current worker has no successful actual wait or required cleanup signals")}
        old_implementation = dispatcher.implementation_identity
        node = next(node for node in ast.parse(source).body
                    if isinstance(node, ast.FunctionDef) and node.name == "implementation_identity")
        namespace = dict(dispatcher.__dict__)
        exec(compile(ast.Module(body=[node],type_ignores=[]), str(observer/"candidate/hia_native_observer_pipeline.py"),"exec"),namespace)
        candidate_function = namespace["implementation_identity"]
        rows = {}
        for group, record in actual["owners"].items():
            owner = record["original"]
            require(record["collector_copy_exact"] is True
                    and all(record["direct_predicates_excluding_collector_expected_identity"].values()),
                    "actual owner direct original condition failed")
            with dispatcher.PartitionBinding(partition,historical,["verify"],{},view_fixture_profile=True):
                old_expected = partition.identity(historical)
            require(unique_json(encoded(old_expected)) == owner["identity"]
                    and old_expected != owner["identity"], "original tuple/list defect not reproduced exactly")
            require(not accepted(codes["ownership"],partition,owner,old_expected),
                    "old original predicate unexpectedly accepted")
            dispatcher.implementation_identity = candidate_function
            try:
                with dispatcher.PartitionBinding(partition,historical,["verify"],{},view_fixture_profile=True):
                    expected = partition.identity(historical)
            finally:
                dispatcher.implementation_identity = old_implementation
            require(expected == owner["identity"] == owner["terminal_identity"],
                    "candidate JSON-native identity did not match the full actual receipt")
            require(all(accepted(code,partition,owner,expected) for code in codes.values()),
                    "full actual original ownership/launch/wait predicate refused")
            negative = []
            for field in ("identity","terminal_identity"):
                for path,value in leaves(owner[field]):
                    for missing in (False,True):
                        changed_owner = copy.deepcopy(owner)
                        changed_owner[field] = alter(owner[field],path,changed(value),remove=missing)
                        require(not accepted(codes["ownership"],partition,changed_owner,expected),
                                "mutated/missing complete identity was accepted")
                        negative.append(field + "/" + "/".join(map(str,path)) + (":missing" if missing else ":changed"))
            for path,value in [
                (("schema",),"other"),(("status",),"RUNNING"),(("error",),"late error"),
                (("interrupted_signal",),15),(("child_returncode",),False),(("child_returncode",),1),
                (("quiescent_before_cleanup",),False),(("cleanup","complete"),False),
                (("cleanup","observed_echild"),False),(("cleanup","remaining_children"),[123]),
                (("cleanup","errors"),["error"]),(("job_timeout_minutes",),16),
                (("job_timeout_minutes",),15.0),(("additional_qualification_seconds",),1),
                (("additional_qualification_seconds",),False),
                (("whole_runtime_replaced",),True),(("production_activated",),True)]:
                changed_owner=alter(owner,path,value)
                require(not accepted(codes["ownership"],partition,changed_owner,expected),
                        "original ownership refusal was weakened")
                negative.append("ownership/" + "/".join(path) + ":" + repr(value))
            for kind in ("missing","duplicate","nonzero","bool_return","before_start","cleanup_signal","interrupted"):
                changed_owner = copy.deepcopy(owner)
                events=changed_owner["events"]
                start=next(event for event in events if event["kind"]=="started")
                reaped=next(event for event in events if event["kind"]=="reaped" and event["pid"]==start["pid"])
                if kind=="missing": events.remove(reaped)
                elif kind=="duplicate": events.append(copy.deepcopy(reaped))
                elif kind=="nonzero": reaped["returncode"]=1
                elif kind=="bool_return": reaped["returncode"]=False
                elif kind=="before_start": reaped["at_ns"]=start["at_ns"]-1
                else: events.append({"kind":kind})
                require(not accepted(codes["wait"],partition,changed_owner,expected),
                        "original actual-wait refusal was weakened")
                negative.append("wait/" + kind)
            rows[group]={"old_tuple_refused":True,"candidate_list_full_original_predicates_pass":True,
                         "negative_cases":negative,"negative_count":len(negative),
                         "original_receipt_pin":pin(encoded(owner))}
        report["actual_receipt_controls"] = rows
        report["type_replay_scope"]="candidate identity function executed against exact original R4 files; this is not admission of old receipts under a new product source"
        require(snapshot(historical)==historic_before, "historical identity fixture changed")
        private=OUT/"private-controls"
        shutil.copytree(base,private,ignore=shutil.ignore_patterns(".git"))
        test_path=private/".github/scripts/test_hia_native_observer_pipeline.py"
        test_path.write_bytes(tests)
        report["old_producer_regression"] = run_control(private,"old-producer-regression",
            ["PartitionDispatch.test_complete_selected_owner_identity_survives_the_actual_json_receipt_roundtrip"],1)
        (private/".github/scripts/hia_native_observer_pipeline.py").write_bytes(source)
        candidate_before=snapshot(private)
        report["candidate_original_plus_regression"]=run_control(private,"candidate-29",[],0)
        require(snapshot(private)==candidate_before,"candidate component sources changed")
        report["candidate_before_after_equal"]=True
        save("candidate.inventory.json",candidate_before)
        report["candidate_source_manifest"]={"files":len(candidate_before),"pin":pin(encoded(candidate_before))}
        require(snapshot(base)==before,"original R4 source changed")
        after=snapshot(base)
        save("base.after.json",after)
        report["base_after"]={"files":len(after),"pin":pin(encoded(after))}
        report["original_all_methods_retained"]=True
        report["status"]="PASS_ACTUAL_OWNER_TYPE_REPLAY_AND_SOURCE_CONTROLS"
    except BaseException as error:
        report["error"]={"type":type(error).__name__,"message":str(error)}
        raise
    finally:
        report["seconds"]=time.monotonic()-STARTED
        save("report.json",report)
    remaining()
    print("HIA_OWNER_IDENTITY_RESULT "+json.dumps({
        "status":report["status"],"seconds":report["seconds"],
        "source_pin":SOURCE_PIN,"test_pin":TEST_PIN,
        "negative_counts":{k:v["negative_count"] for k,v in report["actual_receipt_controls"].items()},
        "old_regression_exit":report["old_producer_regression"]["returncode"],
        "candidate_exit":report["candidate_original_plus_regression"]["returncode"],
        "report_pin":pin((OUT/"report.json").read_bytes())},sort_keys=True),flush=True)
    remaining()
    import base64
    packet=(OUT/"report.json").read_bytes()
    text=base64.b64encode(packet).decode("ascii")
    pieces=[text[i:i+12000] for i in range(0,len(text),12000)]
    print("HIA_OWNER_IDENTITY_PACKET "+json.dumps({"pin":pin(packet),"parts":len(pieces)},sort_keys=True),flush=True)
    for index,piece in enumerate(pieces):
        print("HIA_OWNER_IDENTITY_PART "+str(index)+" "+piece,flush=True)
    remaining()

if __name__=="__main__":
    main()
