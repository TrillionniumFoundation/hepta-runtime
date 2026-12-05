#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run the unchanged D2c current compiler constructor for one private module.

This is a development build entry. It does not qualify behavior, replace a
public graph or start a new cold chain. All sixty physical phase archives and
journals, the whole original source closure and capacities remain mandatory.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys
import time
import traceback
import types

def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}

def encode(value):
    return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()

def main(args):
    out=args.output.absolute();out.mkdir(mode=0o700,parents=True,exist_ok=False)
    report={'schema':'hepta.runtime.current-process-component.build.v1','passed':False,
            'new_cold_started':False,'native_behavior_qualified':False,'whole_public_routes_qualified':False}
    start=time.monotonic_ns()
    try:
        adapter_path=args.runtime/'scripts/public_hia_service_compiler.py'
        adapter_raw=adapter_path.read_bytes()
        assert pin(adapter_raw)=={'bytes':19868,'sha256':'9855d8deb83301fd6486addfd21469c30e7af268048ad5610a69c9c6c8910576'}
        profile_path=args.runtime/'native/public_hia_service_compiler.json';profile_raw=profile_path.read_bytes()
        assert pin(profile_raw)=={'bytes':734,'sha256':'a0ababc671a60ff3780a2168b86b81bd40b05f21f8eef17c0cc3a2b6921ea915'}
        source=args.input.read_bytes();composition_raw=args.composition.read_bytes();composition=json.loads(composition_raw)
        assert composition['source']==pin(source)
        adapter=types.ModuleType('original_current_component_compiler');adapter.__file__=str(adapter_path)
        exec(compile(adapter_raw,str(adapter_path),'exec'),adapter.__dict__)
        area=out/'current';area.mkdir(mode=0o700)
        compiler=adapter.CurrentServiceCompiler(args.runtime,args.hepta,args.cold,area)
        manifest=compiler.compile(args.name,args.input,standalone=None,buffer_profile='history.v1')
        compiler._recheck()
        assert adapter_path.read_bytes()==adapter_raw and profile_path.read_bytes()==profile_raw
        assert args.input.read_bytes()==source and args.composition.read_bytes()==composition_raw
        meta=json.loads(manifest.read_bytes())
        report.update(passed=True,original_complete_cold_admission_executed=True,
            compiler_dependency=compiler.identity,source=pin(source),composition=pin(composition_raw),
            manifest={'path':str(manifest),**pin(manifest.read_bytes())},
            image=pin((manifest.parent/meta['image']).read_bytes()),
            adapter=pin(adapter_raw),profile=pin(profile_raw),
            python={'executable':sys.executable,'version':sys.version})
    except BaseException:
        report['failure']=traceback.format_exc();raise
    finally:
        report['elapsed_ns']=time.monotonic_ns()-start;(out/'RESULT.json').write_bytes(encode(report))
    print(json.dumps(report,sort_keys=True))

if __name__=='__main__':
    sys.dont_write_bytecode=True
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','hepta','cold','input','composition','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--name',required=True)
    main(parser.parse_args())
