#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Normal fixed Rust construction of the complete original helper admissions."""
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import sys
import time
import traceback
from types import ModuleType,SimpleNamespace

SUPPORT_SHA="834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60"
T="tests/hia_native/public_process_observation/"

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","rust-std","source","support","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    a=parser.parse_args()
    for name in ("runtime","rust_std","source","support"):setattr(a,name,getattr(a,name).resolve(strict=True))
    a.output=a.output.absolute();a.output.mkdir(mode=0o700);os.umask(0o022)
    raw=a.support.read_bytes();assert hashlib.sha256(raw).hexdigest()==SUPPORT_SHA
    support=ModuleType("legacy_env_original_bound_support");support.__file__=str(a.support)
    exec(compile(raw,str(a.support),"exec",dont_inherit=True),support.__dict__)
    guard=support.Guard();commands=support.Commands(a.output,guard);start=time.monotonic()
    report=dict(schema="hepta.runtime.legacy-status-helper-original-build.v1",status="FAIL",behavior_executed=False)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        guard.capture(a.support);guard.capture(Path(__file__));guard.capture(Path(sys.executable).resolve(strict=True))
        author=support.module("legacy_env_authority",a.source/"author_observation_legacy_status_helpers.py",
            guard.capture(a.source/"author_observation_legacy_status_helpers.py"))
        for name,digest in author.REFERENCES.items():assert support.pin(guard.capture(a.runtime/name))["sha256"]==digest,name
        for name,digest in author.STANDARD.items():assert support.pin(guard.capture(a.rust_std/name))["sha256"]==digest,name
        binding=a.runtime/(T+"qualify_binding.py")
        selected=support.selected_source(guard.capture(binding).decode(),("exact_item",))
        exact=support.module("legacy_env_exact_original_item",binding,selected).__dict__["exact_item"]
        # The original builder is preserved whole. Only the test-driver basename
        # changes; its original functions, dependency and toolchain gates do not.
        original=support.selected_source(raw.decode(),("rust_oracle",))
        old='args.source / "status_helpers_original_driver.rs"'
        new='args.source / "legacy_status_helpers_original_driver.rs"'
        assert original.count(old)==1
        derived=original.replace(old,new);assert derived.replace(new,old)==original
        namespace=dict(support.__dict__)
        module=support.module("legacy_env_original_rust_builder",a.support,derived,namespace)
        binary,proof=module.rust_oracle(a,guard,commands,exact)
        proof["complete_original_builder_inverse"]=dict(before=support.pin(original.encode()),after=support.pin(derived.encode()),
            sole_change="test-only driver basename",all_original_functions_and_rust_selection_unchanged=True)
        support.write(a.output/"COMMANDS.json",commands.rows);guard.capture(a.output/"COMMANDS.json")
        assert json.loads((a.output/"COMMANDS.json").read_bytes())==commands.rows
        guard.recheck();report.update(status="PASS",original=proof,all_inputs_terminal_reread=True,
            qualification_inputs=guard.identities(),driver=support.pin(guard.capture(a.source/"legacy_status_helpers_original_driver.rs")))
    except BaseException:
        report["traceback"]=traceback.format_exc();raise
    finally:
        report["elapsed_seconds"]=time.monotonic()-start;support.write(a.output/"RESULT.json",report)
        print(json.dumps(dict(status=report["status"],elapsed_seconds=report["elapsed_seconds"],behavior_executed=False)),flush=True)
if __name__=="__main__":
    sys.dont_write_bytecode=True
    main()
