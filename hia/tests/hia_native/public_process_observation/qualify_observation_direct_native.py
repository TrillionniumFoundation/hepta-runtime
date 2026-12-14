#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Mechanical ABI gate for the new start and the exact original lifecycle."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import traceback

sys.path.insert(0,str(Path(__file__).resolve().parent))
import preflight_native_support as support

ORIGINAL=dict(bytes=14829,sha256="4b21c0c839227e4eca9b8cdd54078259005d68c8478b106363ec9ab95cc5872f")
P,T=support.P,support.T
FILES=(P+"observation_direct_native_bridge.S",P+"observation_direct_native_bridge.h",
    T+"observation_direct_test_actor.c",T+"observation_direct_test_actor.S",
    T+"qualify_observation_direct_native.py",T+"preflight_native_support.py")
CONSTANTS=b"""/* Only the test actor jump table has these offsets. */
.equ RS_LIBRARY_ORIGIN,0
.equ RS_LIBRARY_MEMORY,4096
.equ RS_START,0
.equ RS_SUBMIT,32
.equ RS_CAPTURE,64
.equ RS_RELEASE,96
.equ RS_SHUTDOWN,128
.equ RS_JOIN,160
"""

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("source-root","original-read-bridge","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args();args.source_root=args.source_root.resolve(strict=True)
    args.original_read_bridge=args.original_read_bridge.resolve(strict=True)
    args.output=args.output.absolute();args.output.mkdir()
    result=dict(schema="hepta.runtime.observation-direct-native-mechanical.v1",status="FAIL")
    try:
        guard=support.Guard();sources={name:guard.capture(args.source_root/name) for name in FILES}
        assert guard.capture(Path(__file__))==sources[T+Path(__file__).name]
        assert guard.capture(Path(support.__file__))==sources[T+"preflight_native_support.py"]
        original=guard.capture(args.original_read_bridge,ORIGINAL)
        new=sources[P+"observation_direct_native_bridge.S"]
        combined=CONSTANTS+original+b"\n"+new
        assert combined[len(CONSTANTS):len(CONSTANTS)+len(original)]==original
        assert combined[len(CONSTANTS)+len(original)+1:]==new
        assembly=args.output/"test-combined.S";assembly.write_bytes(combined);guard.capture(assembly)
        build=support.Build(args.output,guard);binary=args.output/"direct-mechanical"
        build.run("compile-mechanical",[build.tools["cc"],"-std=c11","-O2","-fno-pie","-no-pie",
            "-Wl,-z,noexecstack","-I",args.source_root/P,assembly,
            args.source_root/(T+"observation_direct_test_actor.c"),
            args.source_root/(T+"observation_direct_test_actor.S"),"-o",binary],120)
        guard.capture(binary)
        raw=build.run("run-mechanical",[binary],30)
        rows=[json.loads(line) for line in raw.splitlines()];assert rows and all(row["status"]=="PASS" for row in rows)
        assert len({row["case"] for row in rows})==len(rows)
        build.recheck();guard.recheck()
        result.update(status="PASS",cases=rows,case_count=len(rows),original_read_bridge=ORIGINAL,
            sources={name:support.pin(data) for name,data in sources.items()},
            combined_source=support.pin(combined),complete_original_lifecycle_bytes_unchanged=True,
            exact_original_prefix_offset=len(CONSTANTS),exact_original_prefix_bytes=len(original),
            exact_new_suffix_offset=len(CONSTANTS)+len(original)+1,
            executable=dict(path=str(binary),identity=support.pin(binary.read_bytes())),
            commands=build.rows,tools=build.selections,qualification_inputs=guard.identities(),
            all_inputs_terminal_reread=True,test_actor_endpoints=True,
            original_actor_executed=False,actual_hia_image_executed=False,
            invalid_nul_queue_order_qualified=False,public_route_qualified=False)
    except BaseException:
        result["traceback"]=traceback.format_exc();raise
    finally:support.write(args.output/"RESULT.json",result)
    print(json.dumps(dict(status="PASS",cases=result["case_count"],actual_actor=False)),flush=True)

if __name__=="__main__":main()
