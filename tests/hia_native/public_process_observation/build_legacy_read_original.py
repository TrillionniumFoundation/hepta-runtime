#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
import argparse
import hashlib
import json
from pathlib import Path
import sys
import time
import traceback
from types import ModuleType

SUPPORT_SHA="834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60"

def main():
    parser=argparse.ArgumentParser()
    for name in ("runtime","rust-std","source","support","original-build-support","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    a=parser.parse_args()
    for name in vars(a):
        if name!="output":setattr(a,name,getattr(a,name).resolve(strict=True))
    a.output=a.output.absolute();a.output.mkdir(exist_ok=False)
    raw=a.support.read_bytes();assert hashlib.sha256(raw).hexdigest()==SUPPORT_SHA
    support=ModuleType("legacy_read_original_support");support.__file__=str(a.support)
    exec(compile(raw,str(a.support),"exec",dont_inherit=True),support.__dict__)
    guard=support.Guard();commands=support.Commands(a.output,guard)
    start=time.monotonic();report=dict(schema="runtime-legacy-read-original-construction-v1",status="FAIL",
        behavior_executed=False,public_route_qualified=False)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        guard.capture(a.support);guard.capture(Path(__file__));guard.capture(Path(sys.executable).resolve(strict=True))
        path=a.source/"legacy_read_original.py"
        original=support.module("legacy_read_original_source",path,guard.capture(path))
        binary,proof=original.build(a,guard,commands,support)
        support.write(a.output/"COMMANDS.json",commands.rows);guard.capture(a.output/"COMMANDS.json")
        assert json.loads((a.output/"COMMANDS.json").read_bytes())==commands.rows
        guard.recheck()
        report.update(status="PASS",original=proof,qualification_inputs=guard.identities(),all_inputs_terminal_reread=True)
    except BaseException:
        report["traceback"]=traceback.format_exc();raise
    finally:
        report["elapsed_seconds"]=time.monotonic()-start
        support.write(a.output/"RESULT.json",report)
        print(json.dumps(dict(status=report["status"],elapsed_seconds=report["elapsed_seconds"],behavior_executed=False)),flush=True)

if __name__=="__main__":
    sys.dont_write_bytecode=True
    main()
