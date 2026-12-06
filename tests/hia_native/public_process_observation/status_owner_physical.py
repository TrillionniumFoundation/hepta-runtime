#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Produce three real status snapshots with the unchanged bound transport oracle.

This is a selected physical-input producer, not a claim that the full upstream
snapshot qualification or the public Runtime route has been executed.
"""
import argparse
import ast
import hashlib
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import traceback
from types import SimpleNamespace

SUPPORT_SHA="834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60"
RELEASE_SHA="f74e025b897b6be7db7f1b907bd65f73c2201d832faff6b88b0d9a9d0bb44fbd"
SNAPSHOT_SHA="b4a273340032370f8bdaa38cab5dfb753d0b86897b5ff3218ad7c779dc8dcf1f"
OBSERVATION_SHA="2cd909281d259ffd22730dbec04702e264094b51ed0d431ee14284c38f67f3c9"

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","cold","prepare-build","release-support","status5-source","output"):
        p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args()
    for name in ("runtime","hepta","cold","prepare_build","release_support","status5_source"):
        setattr(a,name,getattr(a,name).resolve(strict=True))
    a.output=a.output.absolute();a.output.mkdir(mode=0o700);os.umask(0o022)
    started=time.monotonic();report=dict(schema="hepta.runtime.status-owner.physical-inputs.v1",status="FAIL",
        selected_physical_cases=3,complete_upstream_snapshot_gate_claimed=False,public_route_qualified=False)
    from types import ModuleType
    path=a.status5_source/"status_helpers_native_support.py";raw=path.read_bytes()
    assert hashlib.sha256(raw).hexdigest()==SUPPORT_SHA
    support=ModuleType("status_owner_physical_support");support.__file__=str(path)
    exec(compile(raw,str(path),"exec",dont_inherit=True),support.__dict__)
    guard=support.Guard();commands=support.Commands(a.output,guard);selectors={}
    def selected(path):
        path=Path(path);resolved=path.resolve(strict=True)
        assert path not in selectors or selectors[path]==resolved
        selectors[path]=resolved;guard.capture(resolved);return resolved
    try:
        guard.capture(path);guard.capture(Path(__file__));selected(sys.executable)
        original=guard.capture(a.release_support)
        assert support.pin(original)["sha256"]==RELEASE_SHA
        release=support.module("status_owner_physical_release_support",a.release_support,original)
        compiler_path=a.runtime/"scripts/public_hia_service_compiler.py"
        cm=support.module("status_owner_physical_compiler",compiler_path,guard.capture(compiler_path))
        cold_output=a.output/"cold-admission";cold_output.mkdir()
        compiler=cm.CurrentServiceCompiler(a.runtime,a.hepta,a.cold,cold_output)
        guard.capture(cold_output/"COMPILER_ADMISSION.json")
        prepare_guard=release.Guard()
        receipt,authority,products=release.capture_construction(
            SimpleNamespace(runtime=a.runtime,hepta=a.hepta,build=a.prepare_build),prepare_guard,compiler)
        for name,body in prepare_guard.files.items():assert guard.capture(name)==body
        observer=a.prepare_build/"native-observers/hia-job-observation"
        guard.capture(observer)
        runtime_source=a.runtime/"src/mcp/runtime/jobs.rs"
        guard.capture(runtime_source)
        upstream_path=a.hepta/"tools/qualify_hia_job_observation_status.py"
        upstream=guard.capture(upstream_path)
        assert support.pin(upstream)["sha256"]==SNAPSHOT_SHA
        helpers_path=a.hepta/"tools/qualify_hia_job_observation.py"
        helpers=guard.capture(helpers_path)
        assert support.pin(helpers)["sha256"]==OBSERVATION_SHA
        original_helpers=support.selected_source(helpers.decode(),("constant","write_bytes","write_json"))
        utility=support.module("status_owner_physical_original_helpers",helpers_path,original_helpers,dict(json=json))
        nodes=ast.parse(upstream).body
        run,=[node for node in nodes if isinstance(node,ast.FunctionDef) and node.name=="run"]
        full_run=ast.get_source_segment(upstream.decode(),run)
        marker="    check('detached-running', trace=True)\n"
        assert full_run.count(marker)==1
        prefix,tail=full_run.split(marker,1)
        assert prefix+marker+tail==full_run
        # The retained leaf corpus uses this fixed id. Both physical directory
        # and actual bound query change together; all original fixture/check
        # bodies and their assertions/timeouts otherwise remain byte-exact.
        assert prefix.count("'native-status'")==2
        derived=prefix.replace("'native-status'","'observation-01'")
        assert derived.replace("'observation-01'","'native-status'")==prefix
        calls="""
    for name, setup in (
        ('running-owner', None),
        ('terminal-before-witness', lambda r,j,q,m,st: (terminal(j,q,m),(j/'exit.witness.json').unlink())),
        ('terminal-witness-next-process', lambda r,j,q,m,st: terminal(j,q,m)),
    ):
        root,job,query=check(name,setup=setup)
        keep_case(name,root,job,query)
    return cases
"""
        program=derived+calls
        program_path=a.output/"physical_selected_original.py";program_path.write_text(program)
        guard.capture(program_path)
        common=support.selected_source(upstream.decode(),("FLAGS","frame","identity"))
        command_rows=[];case_rows=[]
        class Transport:
            @staticmethod
            def run(argv,**kwargs):
                assert kwargs.get("timeout")==15
                tool=selected(argv[0]);label="physical-"+str(len(command_rows))
                raw_input=kwargs.get("input");assert isinstance(raw_input,bytes)
                before=time.monotonic();done=subprocess.run(argv,**kwargs)
                row=dict(argv=list(map(str,argv)),selected_executable=str(tool),cwd=str(kwargs["cwd"]),
                    timeout_seconds=kwargs["timeout"],environment=kwargs["env"],returncode=done.returncode,
                    elapsed_seconds=time.monotonic()-before,
                    stdin=commands.evidence(label+".stdin",raw_input),
                    stdout=commands.evidence(label+".stdout",done.stdout),
                    stderr=commands.evidence(label+".stderr",done.stderr))
                command_rows.append(row);return done
        def keep_case(name,root,job,query):
            for stream in ("native.stdout","native.stderr","oracle.stdout","oracle.stderr"):
                body=guard.capture(root/stream)
                target=a.output/(name+"."+stream);target.write_bytes(body);guard.capture(target)
            guard.tree(root)
            if name=="terminal-before-witness":guard.absent(job/"exit.witness.json")
            case_rows.append(dict(case=name,query=query,fixture_root=str(root),
                actual_snapshot=support.pin(guard.capture(root/"native.stdout")),
                bound_python_snapshot=support.pin(guard.capture(root/"oracle.stdout"))))
        namespace=dict(os=os,Path=Path,json=json,hashlib=hashlib,struct=__import__("struct"),
            math=math,re=re,time=time,subprocess=Transport,constant=utility.constant,
            write_bytes=utility.write_bytes,write_json=utility.write_json,keep_case=keep_case)
        test=support.module("status_owner_selected_physical",program_path,common+program,namespace)
        py=selected("/usr/bin/python3")
        python_version=commands.run("physical-python-version",[py,"-I","-S","-c",
            "import sys;print(sys.version);print(sys.executable)"],timeout=30).decode()
        cases=test.run(observer,runtime_source,a.output/"physical")
        assert len(cases)==3 and all(row["semantic_match"] for row in cases)
        assert len(command_rows)==6
        support.write(a.output/"COMMANDS.json",command_rows);guard.capture(a.output/"COMMANDS.json")
        assert json.loads((a.output/"COMMANDS.json").read_bytes())==command_rows
        support.write(a.output/"SETUP_COMMANDS.json",commands.rows);guard.capture(a.output/"SETUP_COMMANDS.json")
        assert json.loads((a.output/"SETUP_COMMANDS.json").read_bytes())==commands.rows
        compiler._recheck();prepare_guard.recheck();guard.recheck()
        assert all(path.resolve(strict=True)==resolved for path,resolved in selectors.items())
        report.update(status="PASS",cases=cases,physical_inputs=case_rows,commands=command_rows,
            actual_product=products["products"]["hia-job-observation"],python_version=python_version,
            source_projection=dict(upstream_full=support.pin(upstream),original_run=support.pin(full_run.encode()),
                complete_original_fixture_terminal_check_prefix=support.pin(prefix.encode()),
                derived_prefix=support.pin(derived.encode()),driver=support.pin(calls.encode()),
                complete_selected_prefix_inverse_exact=True,only_fixture_job_id_rebound=True,
                original_python_and_native_each_timeout_seconds=15),
            whole_predecessor_construction=support.pin(guard.capture(a.prepare_build/"CONSTRUCTION.json")),
            complete_original_cold_admission=True,qualification_inputs=guard.identities(),
            all_inputs_terminal_reread=True)
    except BaseException:
        report["traceback"]=traceback.format_exc();raise
    finally:
        report["elapsed_seconds"]=time.monotonic()-started
        support.write(a.output/"RESULT.json",report)
        print(json.dumps(dict(status=report["status"],selected_physical_cases=3,
                              elapsed_seconds=report["elapsed_seconds"])),flush=True)
if __name__=="__main__":
    sys.dont_write_bytecode=True
    main()
