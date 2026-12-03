# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Retain actual explicit-profile controls; this does not run original FS gates."""
from __future__ import annotations
import ast, hashlib, json, os
from pathlib import Path
import re, signal, subprocess, sys, time

ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / "profile-control-evidence"
INPUTS = ROOT / "profile-control-inputs.json"
def pin(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def full_read():
    raw = subprocess.run(["git","-C",str(ROOT),"ls-files","-z"],check=True,capture_output=True,timeout=10).stdout
    names = [name.decode("utf-8","strict") for name in raw.split(b"\0") if name]
    result = {}
    for name in sorted(names):
        path = ROOT / name
        if path.resolve(strict=True) != path or not path.is_file() or path.stat().st_nlink != 1:
            raise ValueError("ordinary complete source required: " + name)
        before = path.stat()
        body = path.read_bytes()
        after = path.stat()
        stamp = lambda info: (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        if stamp(before) != stamp(after) or len(body) != before.st_size:
            raise ValueError("source changed during full read: " + name)
        result[name] = dict(pin(body),mode=before.st_mode & 0o777)
    return result
def write(name, raw):
    with (OUTPUT/name).open("xb") as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
def main():
    OUTPUT.mkdir(mode=0o700)
    before = full_read()
    expected = json.loads(INPUTS.read_bytes())
    for name, row in expected.items():
        if {key:before[name][key] for key in ("bytes","sha256")} != row:
            raise ValueError("complete execution input differs: " + name)
    test = ROOT / ".github/scripts/test_hia_native_filesystem_hex_profile.py"
    classes = [node for node in ast.parse(test.read_bytes()).body if isinstance(node,ast.ClassDef) and node.name=="Controls"]
    if len(classes)!=1:
        raise ValueError("one control class required")
    declared = sorted(node.name for node in classes[0].body if isinstance(node,ast.FunctionDef) and node.name.startswith("test_"))
    if len(declared)!=39 or len(set(declared))!=39:
        raise ValueError("complete 39-control source inventory required")
    argv=[sys.executable,"-I","-B",str(test),"--source",str(ROOT/"source"),
          "--preparation",str(ROOT/".github/scripts/hia_native_prepare.py"),
          "--qualifier",str(ROOT/"source/scripts/qualify_hia_runtime_native.py"),
          "--partition",str(ROOT/".github/scripts/hia_native_partition.py")]
    started=time.monotonic();timed_out=False;cleanup_error=None
    process=subprocess.Popen(argv,cwd=ROOT,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
    try:
        stdout,stderr=process.communicate(timeout=60)
    except subprocess.TimeoutExpired:
        timed_out=True
        try:os.killpg(process.pid,signal.SIGKILL)
        except ProcessLookupError:pass
        try:stdout,stderr=process.communicate(timeout=3)
        except subprocess.TimeoutExpired as error:
            stdout,stderr=error.stdout or b"",error.stderr or b""
            cleanup_error="control observer child or pipes did not terminate within 3 seconds"
    elapsed=time.monotonic()-started
    write("stdout",stdout);write("stderr",stderr)
    after=full_read()
    text=stderr.decode("utf-8","strict")
    frames=re.findall(r"^(test_[a-z0-9_]+) \(__main__\.Controls(?:\.(test_[a-z0-9_]+))?\) \.\.\.",text,re.M)
    observed=[first for first,second in frames]
    complete=all(not second or second==first for first,second in frames) and sorted(observed)==declared and len(observed)==len(set(observed)) and re.search(r"Ran 39 tests in [0-9.]+s\n\nOK\n",text) is not None
    passed=process.returncode==0 and not timed_out and cleanup_error is None and before==after and complete
    report={"schema":"hia.filesystem-hex-profile-controls.remote.v3","status":"PASS" if passed else "HOLD",
            "python":sys.version,"argv":argv,"exit_code":process.returncode,"timed_out":timed_out,
            "timeout_seconds":60,"cleanup_seconds":3,"cleanup_error":cleanup_error,
            "elapsed_seconds":elapsed,"source_before":before,"source_after":after,
            "all_source_bytes_unchanged":before==after,"complete_controls":complete,"control_count":39,
            "controls":declared,"stdout":pin(stdout),"stderr":pin(stderr),
            "original_scheduler_class_and_record_check_code_executed":True,
            "original_build_self_read_and_mapper_code_executed":True,
            "original_filesystem_gate_executed":False,"whole_pipeline_qualified":False,
            "original_42_counterexamples_executed":False,"original_two_relocations_executed":False,
            "production_activated":False}
    body=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode()
    write("report.json",body)
    print("HIA_FILESYSTEM_PROFILE_CONTROL_REPORT "+json.dumps(report,sort_keys=True,separators=(",",":")),flush=True)
    print(text,end="",flush=True)
    if not passed:raise SystemExit(1)
if __name__=="__main__":main()
