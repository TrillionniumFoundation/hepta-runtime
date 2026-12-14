#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare original C and native preflight at scripted mechanical boundaries.

This executable uses test-only HIA image and I/O callbacks. The separate
qualify_observation_preflight_native.py entry runs the unchanged installed
configuration, physical record/mkdir and original Rust comparisons.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
import traceback

P="authoring/public_process_v1/"
T="tests/hia_native/public_process_observation/"
SOURCES=(P+"observation_preflight_carrier.c",P+"observation_preflight_carrier.h",
    P+"observation_preflight_native_bridge.S",P+"observation_preflight_native_bridge.h",
    P+"statx_availability_native_bridge.S",P+"statx_metadata_native_bridge.h",
    P+"borrowed_bytes_carrier.h",T+"test_preflight_native_mechanical.c",
    T+"qualify_preflight_native_mechanical.py")
ORIGINAL_C="c53be40d6d5fc887544f7183bbcc4fbffe173451abd63c27181088ea8acffbb0"

def identity(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args();args.runtime=args.runtime.resolve(strict=True)
    args.output=args.output.absolute();args.output.mkdir();os.umask(0o077)
    result=dict(schema="hepta.runtime.preflight-native-mechanical.v1",status="FAIL",
        actual_hia_images_executed=False,installed_owner_qualified=False,public_route_qualified=False)
    captured={};commands=[]
    def capture(path):
        path=Path(path).absolute();raw=path.read_bytes()
        if path in captured:assert captured[path]==raw,("changed input",str(path))
        captured[path]=raw;return raw
    def run(label,argv,timeout):
        stdout=args.output/(label+".stdout");stderr=args.output/(label+".stderr")
        start=time.monotonic_ns()
        with stdout.open("xb") as out,stderr.open("xb") as err:
            completed=subprocess.run(list(map(str,argv)),stdin=subprocess.DEVNULL,stdout=out,stderr=err,timeout=timeout)
        row=dict(argv=list(map(str,argv)),exit_code=completed.returncode,timeout_seconds=timeout,
            elapsed_ns=time.monotonic_ns()-start,
            stdout=dict(path=str(stdout),identity=identity(capture(stdout))),
            stderr=dict(path=str(stderr),identity=identity(capture(stderr))))
        commands.append(row);assert completed.returncode==0,row
        return stdout.read_bytes()
    try:
        for name in ("LD_PRELOAD","LD_AUDIT","LD_LIBRARY_PATH","CPATH","C_INCLUDE_PATH","CPLUS_INCLUDE_PATH","LIBRARY_PATH","COMPILER_PATH","GCC_EXEC_PREFIX"):
            assert not os.environ.get(name),name
        sources={name:identity(capture(args.runtime/name)) for name in SOURCES}
        assert sources[P+"observation_preflight_carrier.c"]["sha256"]==ORIGINAL_C
        assert capture(Path(__file__))==capture(args.runtime/(T+Path(__file__).name))
        capture(Path(sys.executable).resolve(strict=True))
        selected=shutil.which("cc");assert selected
        compiler=Path(selected).resolve(strict=True);compiler_identity=identity(capture(compiler))
        version=run("compiler-version",[compiler,"-v"],30)
        tools={}
        for name in ("cc1","as","ld"):
            reported=run("compiler-tool-"+name,[compiler,"-print-prog-name="+name],30).strip().decode()
            actual=Path(reported) if "/" in reported else Path(shutil.which(reported))
            actual=actual.resolve(strict=True);tools[name]=dict(path=str(actual),identity=identity(capture(actual)))
        executable=args.output/"preflight-native-mechanical"
        argv=[compiler,"-std=c11","-O2","-Wall","-Wextra","-Werror","-I"+str(args.runtime/P),
            args.runtime/(P+"observation_preflight_carrier.c"),
            args.runtime/(P+"observation_preflight_native_bridge.S"),
            args.runtime/(P+"statx_availability_native_bridge.S"),
            args.runtime/(T+"test_preflight_native_mechanical.c"),"-o",executable]
        run("compile",argv,60);executable_identity=identity(capture(executable))
        stdout=run("compare",[executable],30)
        rows=[json.loads(line) for line in stdout.splitlines()]
        summary=rows[-1];cases=rows[:-1]
        assert summary==dict(status="PASS",comparison_cases=137,actual_hia_images_executed=False,installed_owner_qualified=False)
        assert len(cases)==137 and len({row["name"] for row in cases})==137
        assert all(row["status"]=="PASS" for row in cases)
        assert shutil.which("cc")==selected and Path(selected).resolve(strict=True)==compiler
        assert all(path.read_bytes()==raw for path,raw in captured.items())
        result.update(status="PASS",sources=sources,
            compiler=dict(selected=selected,resolved=str(compiler),identity=compiler_identity),compiler_tools=tools,
            executable=dict(path=str(executable),identity=executable_identity),cases=cases,summary=summary,
            commands=commands,inputs={str(path):identity(raw) for path,raw in captured.items()},
            source_selected_tools_and_evidence_terminal_reread=True,
            original_C_carrier_compiled_without_source_edits=True,
            full_view_trace_result_and_retained_child_bytes_compared=True,
            actual_shared_anchor_used=True,metadata_and_mkdir_callbacks_are_test_only=True)
    except BaseException:
        result.update(error=traceback.format_exc(),commands=commands,
            captured_inputs={str(path):identity(raw) for path,raw in captured.items()})
        raise
    finally:
        (args.output/"RESULT.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(dict(status="PASS",comparison_cases=len(cases),output=str(args.output))),flush=True)

if __name__=="__main__":main()
