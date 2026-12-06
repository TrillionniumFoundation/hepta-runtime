#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build the full original direct legacy-status oracle without executing a fixture."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import time
import traceback
from types import ModuleType

SUPPORT_SHA="834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60"
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","source","status5-source","rust-std","owner-source","status-source","read-source","output"):
        p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args()
    for name in ("runtime","source","status5_source","rust_std","owner_source","status_source","read_source"):
        setattr(a,name,getattr(a,name).resolve(strict=True))
    a.output=a.output.absolute();a.output.mkdir(mode=0o700)
    os.umask(0o022);started=time.monotonic()
    path=a.status5_source/"status_helpers_native_support.py";raw=path.read_bytes()
    assert hashlib.sha256(raw).hexdigest()==SUPPORT_SHA
    support=ModuleType("status_owner_Rust_build_support");support.__file__=str(path)
    exec(compile(raw,str(path),"exec",dont_inherit=True),support.__dict__)
    guard=support.Guard();commands=support.Commands(a.output,guard)
    result=dict(schema="hepta.runtime.legacy-status.original-Rust-build.v1",status="FAIL",behavior_executed=False)
    try:
        guard.capture(path);guard.capture(Path(__file__));guard.capture(Path(sys.executable).resolve(strict=True))
        author_path=a.owner_source/"author_observation_status_owner.py"
        author=support.module("status_owner_original_author",author_path,guard.capture(author_path))
        for name,digest in author.REFERENCES.items():
            assert support.pin(guard.capture(a.runtime/name))["sha256"]==digest,name
        for name,digest in author.STANDARD.items():
            assert support.pin(guard.capture(a.rust_std/name))["sha256"]==digest,name
        cap_path=a.status5_source/"author_observation_status_helpers.py"
        cap=support.module("status_owner_original_cap_author",cap_path,guard.capture(cap_path))
        for name,digest in cap.STANDARD.items():
            assert support.pin(guard.capture(a.rust_std/name))["sha256"]==digest,name
        helper_path=a.runtime/"authoring/public_process_v1/author_helper_process.py"
        helper=support.module("status_owner_helper_author",helper_path,guard.capture(helper_path))
        for row in helper.AUTHORITIES["rust_std"]:
            assert row["name"].startswith("std/src/")
            guard.capture(a.rust_std/row["name"][8:],dict(bytes=row["bytes"],sha256=row["sha256"]))
        read_path=a.read_source/"author_observation_legacy_read_owner.py"
        read=support.module("legacy_status_original_transport_author",read_path,guard.capture(read_path))
        for name,digest in read.REFERENCES.items():
            assert support.pin(guard.capture(a.runtime/name))["sha256"]==digest,name
        for name,digest in read.STANDARD.items():
            assert support.pin(guard.capture(a.rust_std/name))["sha256"]==digest,name
        original_path=a.source/"legacy_status_original.py"
        original=support.module("status_owner_Rust_original",original_path,guard.capture(original_path))
        binary,proof=original.build(a,guard,commands,support)
        support.write(a.output/"COMMANDS.json",commands.rows);guard.capture(a.output/"COMMANDS.json")
        assert json.loads((a.output/"COMMANDS.json").read_bytes())==commands.rows
        guard.recheck()
        result.update(status="PASS",original=proof,qualification_inputs=guard.identities(),
                      all_inputs_terminal_reread=True)
    except BaseException:
        result["traceback"]=traceback.format_exc();raise
    finally:
        result["elapsed_seconds"]=time.monotonic()-started
        support.write(a.output/"RESULT.json",result)
        print(json.dumps(dict(status=result["status"],elapsed_seconds=result["elapsed_seconds"],
                              behavior_executed=False)),flush=True)
if __name__=="__main__":
    sys.dont_write_bytecode=True
    main()
