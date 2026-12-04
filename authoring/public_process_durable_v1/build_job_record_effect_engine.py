#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Independently assemble the closed engine; no assembler is used by HIA.

This development witness fixes every byte and export. The generated HIA
packer returns these complete bytes under an atomic fixed output contract.
Actual owner/descriptor qualification is deliberately a separate operation.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess

EXPORTS=['process_job_record_effect_'+n for n in ('create','step','child_ack','destroy')]

def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}

def encode(value):
    return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()

def main(args):
    source=args.source.resolve(strict=True);raw=source.read_bytes()
    out=args.output.absolute();out.mkdir(mode=0o700,parents=True,exist_ok=False)
    (out/'engine.S').write_bytes(raw)
    commands=[];tools={}
    def run(argv):
        executable=Path(shutil.which(argv[0])).resolve(strict=True)
        tools[str(executable)]=pin(executable.read_bytes())
        result=subprocess.run(argv,cwd=out,env=dict(os.environ,LC_ALL='C',LANG='C'),
                              capture_output=True,timeout=30)
        index=len(commands)
        (out/f'{index:02d}.stdout').write_bytes(result.stdout)
        (out/f'{index:02d}.stderr').write_bytes(result.stderr)
        commands.append({'argv':argv,'env':{'LC_ALL':'C','LANG':'C'},'returncode':result.returncode,
                         'stdout':pin(result.stdout),'stderr':pin(result.stderr)})
        assert result.returncode==0,commands[-1]
        return result.stdout
    run(['as','--64','--fatal-warnings','-o','engine.o','engine.S'])
    relocation=run(['readelf','-rW','engine.o']).decode()
    assert 'There are no relocations in this file.' in relocation
    names=run(['nm','--defined-only','--numeric-sort','engine.o']).decode()
    offsets={}
    for line in names.splitlines():
        m=re.fullmatch(r'([0-9a-fA-F]+)\s+T\s+(\w+)',line)
        if m:offsets[m[2]]=int(m[1],16)
    assert set(offsets)==set(EXPORTS) and offsets[EXPORTS[0]]==0
    run(['objcopy','-O','binary','-j','.text','engine.o','engine.bin'])
    flat=(out/'engine.bin').read_bytes()
    assert flat and len(flat)<65536 and all(0<=v<len(flat) for v in offsets.values())
    packet=struct.pack('<8s7Q',b'HPJEPK01',64+len(flat),len(flat),
                       *(offsets[n] for n in EXPORTS),0)+flat
    record={'schema':'hepta.runtime.job-record-effect-engine.code.v1',
        'source':pin(raw),'flat':pin(flat),'flat_hex':flat.hex(),'packet':pin(packet),
        'exports':offsets,'no_relocations':True,'context_bytes':4096,
        'borrowed_directory_never_closed':True,'child_operation':7,
        'child_is_complete_original_hia_job_record_decoder':True,
        'owner_workspace_minimum':142606336,'owner_workspace_maximum':268435456,
        'record_limit':4194304,'child_output_offset':8388608,'child_output_capacity':134217728,
        'public_descriptors_accepted':False,'actual_descriptor_effects_qualified':False,
        'whole_public_routes_qualified':False}
    assert source.read_bytes()==raw
    (out/'engine.packet').write_bytes(packet)
    (out/'job_record_effect_engine_code.json').write_bytes(encode(record))
    witness={'schema':'hepta.runtime.job-record-effect-engine.assembly.v1',
        'source':pin(raw),'object':pin((out/'engine.o').read_bytes()),
        'flat':pin(flat),'packet':pin(packet),'commands':commands,'tools':tools,
        'code_record':pin(encode(record)),'source_terminal_stable':True,
        'assembly_complete':True,'native_owner_effects_qualified':False}
    (out/'BUILD.json').write_bytes(encode(witness))
    print(json.dumps({k:witness[k] for k in ('source','flat','packet','code_record','assembly_complete')},sort_keys=True))

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    main(parser.parse_args())
