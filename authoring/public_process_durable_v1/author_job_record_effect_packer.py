#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the HIA-only fixed JobRecord effect-engine byte packer.

Independent assembly remains a development witness. No installed assembler,
interpreter or policy fallback participates in emitting or running this code.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys

def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}

def author_text(packet):
    pieces=[]
    calls=[]
    for i,start in enumerate(range(0,len(packet),512)):
        chunk=packet[start:start+512]
        lines=[f'def part_{i}(o:mutbuf) -> u64:']
        for at in range(0,len(chunk)//8*8,8):
            lines.append(f'    put(o,{start+at},{int.from_bytes(chunk[at:at+8],"little")})')
        for at in range(len(chunk)//8*8,len(chunk)):
            lines.append(f'    store(o,{start+at},{chunk[at]})')
        lines.append('    return 0')
        pieces.append('\n'.join(lines))
        calls.append(f'    part_{i}(o)')
    entry=['def entry(s:readbuf,o:mutbuf,w:mutbuf) -> u32:',
           '    if length(s)!=24:','        return INVALID',
           '    if load(s,0)!=REQUEST or load(s,8)!=1 or load(s,16)!=0:',
           '        return INVALID',f'    if length(o)<{len(packet)}:',
           '        return CAPACITY',*calls,f'    return {len(packet)}']
    return '\n\n'.join(['\n'.join(entry),*pieces])+'\n'

def main(args):
    root=args.runtime.resolve(strict=True);here=Path(__file__).resolve().parent
    paths=[here/'job_record_effect_engine.S',here/'job_record_effect_engine_code.json',
           Path(__file__).resolve(),root/'authoring/public_publication_v1/source_support.py',
           root/'native/process_params.hepta',root/'native/process_params_composition.json',
           root/'native/process_job_record_reader.hepta',root/'native/process_record.hepta']
    captured={p:p.read_bytes() for p in paths};code=json.loads(captured[paths[1]])
    assert code['schema']=='hepta.runtime.job-record-effect-engine.code.v1'
    assert code['source']==pin(captured[paths[0]]) and code['no_relocations']
    flat=bytes.fromhex(code['flat_hex']);assert pin(flat)==code['flat']
    exports=['process_job_record_effect_'+n for n in ('create','step','child_ack','destroy')]
    assert set(code['exports'])==set(exports) and code['exports'][exports[0]]==0
    assert len(flat)<65536 and all(0<=code['exports'][n]<len(flat) for n in exports)
    packet=struct.pack('<8s7Q',b'HPJEPK01',64+len(flat),len(flat),
                       *(code['exports'][n] for n in exports),0)+flat
    assert pin(packet)==code['packet']
    assert pin(captured[paths[3]])=={'bytes':10613,'sha256':'2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8'}
    assert pin(captured[paths[6]])=={'bytes':52164,'sha256':'78b927303b0a58ed0d5d926896dcd3ee11d48629bb47faa599088227369a51b9'}
    assert pin(captured[paths[7]])=={'bytes':269394,'sha256':'b5e3b417efafb5fd1f8fc539e22559f589f5ba7ece8af759fb92a4f3ae9cc55b'}
    spec=importlib.util.spec_from_file_location('job_record_effect_packer_support',paths[3])
    support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
    api=support.tools(args.hepta.resolve(strict=True))
    composition=json.loads(captured[paths[5]])
    assert pin(captured[paths[4]])==composition['source']
    roots={name:composition['aliases'][name] for name in ('load','put')}
    pseudo=author_text(packet)
    source,aliases,proof=support.compile_new(api,captured[paths[4]],roots,pseudo,
        {'INVALID':0xffffffff,'CAPACITY':0xfffffffe,'REQUEST':int.from_bytes(b'HPJEPQ01','little')},
        'runtime_process_job_record_effect_packer_v1')
    proof.update(schema='hepta.runtime.job-record-effect-packer.v1',aliases=aliases,
        input_files={str(p.relative_to(root)):pin(b) for p,b in captured.items()},
        authored_input=pin(pseudo.encode()),flat=code['flat'],packet=code['packet'],
        exports=code['exports'],private_borrowed_directory=True,
        fixed_original_child_source=pin(captured[paths[7]]),
        unchanged_owner_source=pin(captured[paths[6]]),
        atomic_capacity_refusal=True,root_path_or_public_descriptor_input=False,
        whole_public_routes_qualified=False,installed_gateway_qualified=False,
        native_compiled=False,native_executed=False)
    for p,b in captured.items():assert p.read_bytes()==b
    out=args.output.absolute();out.mkdir(mode=0o700,parents=True,exist_ok=False)
    (out/'process_job_record_effect_packer.hepta').write_bytes(source)
    (out/'process_job_record_effect_packer_composition.json').write_bytes(support.ENCODE(proof))
    (out/'job_record_effect_packer.pseudo').write_text(pseudo)
    print(json.dumps({k:proof[k] for k in ('source','functions','blocks','operations','packet','whole_public_routes_qualified')},sort_keys=True))

if __name__=='__main__':
    sys.dont_write_bytecode=True
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','hepta','output'):parser.add_argument('--'+name,type=Path,required=True)
    main(parser.parse_args())
