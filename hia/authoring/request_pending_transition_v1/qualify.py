#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Prepare and execute source-bound native metadata transition qualification."""
if not __debug__:
    raise SystemExit('optimized Python disables required development checks')

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import random
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
MASK = (1 << 64) - 1
Q = lambda *values: struct.pack('<' + 'Q' * len(values), *(value & MASK for value in values))
PIN = lambda raw: {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def check(ok, message):
    if not ok:
        raise ValueError(message)


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def record(*, request=b'\x11'*32, owner=b'\x22'*32, tool=b'host_list', state=0,
           accepted=(123,0), elapsed=None, stamp=None):
    if stamp is None:
        stamp = (11,22,0o100600,1000,1,512,7,8,9,10)
    return request + owner + Q(len(tool)) + tool.ljust(64,b'\0') + Q(state,*accepted,
                 int(elapsed is not None),0 if elapsed is None else elapsed,*stamp)


def transition(new, old=None, key=None):
    return b'HAPD0001' + Q(1, int(old is not None), 0) + (new[:32] if key is None else key) + new + (bytes(256) if old is None else old)


def cases():
    rows=[]
    def add(name,raw):
        rows.append({'name':name,'wire_hex':raw.hex()})
    for old_state in range(3):
        old=record(state=old_state,elapsed=None if old_state==0 else 23)
        add(f'identical-{old_state}',transition(old,old))
        for new_state in range(3):
            new=record(state=new_state,elapsed=None if new_state==0 else 23)
            add(f'state-{old_state}-{new_state}',transition(new,old))
            changed=bytearray(new);struct.pack_into('<Q',changed,176,99)
            add(f'stamp-state-{old_state}-{new_state}',transition(bytes(changed),old))
        for field,kwargs in [('owner',{'owner':b'\x33'*32}),('tool',{'tool':b'file_info'}),
                             ('time-low',{'accepted':(124,0)}),('time-high',{'accepted':(123,1)}),
                             ('elapsed',{'elapsed':24}),('request',{'request':b'\x55'*32})]:
            opts={'state':old_state,'elapsed':None if old_state==0 else 23};opts.update(kwargs)
            new=record(**opts);add(f'changed-{field}-{old_state}',transition(new,old))
        for offset in range(176,256,8):
            new=bytearray(old);struct.pack_into('<Q',new,offset,0)
            add(f'stamp-{old_state}-{offset}',transition(bytes(new),old))
    for state in range(3):
        for size in (1,64):
            new=record(state=state,tool=b'a'*size,accepted=(MASK,MASK),elapsed=MASK)
            add(f'new-{state}-{size}',transition(new))
            add(f'key-refusal-{state}-{size}',transition(new,key=b'\x44'*32))
    rng=random.Random(20261220)
    for index in range(160):
        old_state=rng.randrange(3);new_state=rng.randrange(3)
        name=bytes(rng.choice(b'abcxyz_') for _ in range(rng.randint(1,64)))
        common={'request':rng.randbytes(32),'owner':rng.randbytes(32),'tool':name,
                'accepted':(rng.getrandbits(64),rng.getrandbits(64))}
        old=record(**common,state=old_state,elapsed=rng.choice((None,0,MASK,index)))
        new=record(**common,state=new_state,elapsed=rng.choice((None,0,MASK,index)))
        if index%5==0:
            changed=bytearray(new);changed[32]^=1;new=bytes(changed)
        if index%7==0:
            changed=bytearray(new);changed[144]^=1;new=bytes(changed)
        add(f'generated-transition-{index:03}',transition(new,old))
    priors=(0,1,(1<<63)-1,1<<63,(1<<63)+1,MASK-1,MASK)
    changes=(-(1<<63),-(1<<63)+1,-2,-1,0,1,2,(1<<63)-2,(1<<63)-1)
    for p in priors:
        for c in changes:
            add(f'count-{p}-{c}',b'HAPC0001'+Q(1,p,c))
    for index in range(128):
        prior=rng.getrandbits(64);change=rng.randint(-(1<<63),(1<<63)-1)
        add(f'generated-count-{index:03}',b'HAPC0001'+Q(1,prior,change))
    return rows


def prepare(root, output):
    output.mkdir(parents=True,exist_ok=False)
    author=load(HERE/'author.py','pending_author')
    original,transition_body,count_body=author.source_blocks(root)
    text=original.decode();start=text.index('fn state_key(record: &Record) -> Result<Vec<u8>> {')
    end=text.index('\n}',text.index('fn tool_key(record: &Record)',start))+2
    key_functions=text[start:end]
    template=(HERE/'oracle_template.rs').read_text()
    check(all(template.count(marker)==1 for marker in ('/* ORIGINAL_KEY_FUNCTIONS */','/* ORIGINAL_CHANGED_COUNT */','/* ORIGINAL_TRANSITION */')),'oracle insertion markers changed')
    oracle=template.replace('/* ORIGINAL_KEY_FUNCTIONS */',key_functions).replace('/* ORIGINAL_CHANGED_COUNT */',count_body).replace('/* ORIGINAL_TRANSITION */',transition_body)
    check(transition_body in oracle and count_body in oracle and key_functions in oracle,'original business bodies were changed')
    (output/'oracle.rs').write_text(oracle)
    rows=cases();(output/'cases.json').write_text(json.dumps(rows,sort_keys=True,indent=2)+'\n')
    payload=b''.join(struct.pack('<I',len(bytes.fromhex(row['wire_hex'])))+bytes.fromhex(row['wire_hex']) for row in rows)
    (output/'oracle-input.bin').write_bytes(payload)
    metadata={'schema':'hepta.runtime.request-pending-transition.oracle-inputs.v1','original_source':PIN(original),
              'original_transition':PIN(transition_body.encode()),'original_changed_count':PIN(count_body.encode()),
              'original_key_functions':PIN(key_functions.encode()),'unchanged_production_bodies':True,
              'oracle_adapter':PIN(oracle.encode()),'cases':len(rows),'input':PIN(payload)}
    (output/'PREPARED.json').write_text(json.dumps(metadata,sort_keys=True,indent=2)+'\n')
    print(json.dumps(metadata,sort_keys=True),flush=True)


def observe(root, folder, image, wire, capacity):
    """Use the existing guarded application observer, retaining every mutable byte."""
    runner=root/'hia/authoring/public_network_inspect_v1/application_probe.py'
    source=folder/'native.input.bin';source.write_bytes(wire)
    output=folder/'native.output.bin';workspace=folder/'native.workspace.bin'
    request={'format':'flat-x86-64-application-v1','source':str(source),
             'source_sha256':PIN(wire)['sha256'],'image':str(image),
             'image_sha256':PIN(image.read_bytes())['sha256'],'output':str(output),
             'workspace':str(workspace),'capacity':capacity,'workspace_size':31}
    request_path=folder/'native.request.json'
    request_path.write_text(json.dumps(request,sort_keys=True)+'\n')
    process=subprocess.run([sys.executable,'-I','-B',str(runner),str(request_path)],
                           capture_output=True,timeout=30)
    (folder/'native.stdout').write_bytes(process.stdout)
    (folder/'native.stderr').write_bytes(process.stderr)
    check(process.returncode==0,'guarded application observer failed: '+str(folder))
    seen=json.loads(process.stdout)
    (folder/'native.receipt.json').write_text(json.dumps(seen,sort_keys=True,indent=2)+'\n')
    check(seen['sealed_read_execute_image'] and seen['readonly_source']
          and seen['inaccessible_buffer_boundary_pages'],'application observer lost memory protections')
    return seen,output.read_bytes()


def oracle(root, prepared, rustc, output):
    """Compile the retained production body with the pinned original Rust owner."""
    author=load(HERE/'author.py','pending_author')
    original,body,count=author.source_blocks(root)
    meta=json.loads((prepared/'PREPARED.json').read_text())
    source=(prepared/'oracle.rs').read_bytes();wire=(prepared/'oracle-input.bin').read_bytes()
    check(meta['original_source']==PIN(original),'oracle original source differs')
    check(meta['original_transition']==PIN(body.encode()) and meta['original_changed_count']==PIN(count.encode()),'oracle original bodies differ')
    check(meta['oracle_adapter']==PIN(source) and meta['input']==PIN(wire),'oracle retained inputs differ')
    check(body.encode() in source and count.encode() in source,'oracle omitted original business bodies')
    version=subprocess.run([str(rustc),'-Vv'],capture_output=True,timeout=10,check=True)
    check(version.stdout.startswith(b'rustc 1.95.0 ('),'oracle requires original Rust 1.95.0')
    output.mkdir(parents=True,exist_ok=False)
    binary=output/'oracle'
    build=subprocess.run([str(rustc),'--edition=2021','-C','opt-level=0','-C','overflow-checks=yes',
                          str(prepared/'oracle.rs'),'-o',str(binary)],capture_output=True,timeout=60)
    (output/'build.stdout').write_bytes(build.stdout);(output/'build.stderr').write_bytes(build.stderr)
    check(build.returncode==0,'original Rust oracle compilation failed')
    executed=subprocess.run([str(binary)],input=wire,capture_output=True,timeout=30)
    (output/'oracle-output.bin').write_bytes(executed.stdout);(output/'oracle.stderr').write_bytes(executed.stderr)
    check(executed.returncode==0 and len(executed.stdout)==meta['cases']*64,'original Rust oracle failed')
    check(author.source_blocks(root)[0]==original and (prepared/'oracle.rs').read_bytes()==source
          and (prepared/'oracle-input.bin').read_bytes()==wire,'oracle source or inputs changed during execution')
    receipt={'schema':'hepta.runtime.request-pending-transition.rust-oracle.v1','status':'PASS',
             'source_root':str(root),'rustc_version':version.stdout.decode(),'source_owner':PIN(original),
             'oracle_source':PIN(source),'oracle_binary':PIN(binary.read_bytes()),'input':PIN(wire),
             'output':PIN(executed.stdout),'cases':meta['cases'],'original_owner_unchanged':True}
    (output/'ORACLE.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True),flush=True)


def native(root,hepta,prepared,output):
    output.mkdir(parents=True,exist_ok=False)
    sys.path.insert(0,str(hepta))
    from tools.qualify_hia_selfhost import build_seed,compile_stage,SOURCE
    compiler_source=SOURCE.read_bytes();compiler=output/'compiler';compiler.mkdir()
    image,seed=build_seed(compiler,compiler_source)
    generations=[]
    previous=None
    for label in ('B1','B2','B3'):
        image,receipt=compile_stage(compiler,label,image,compiler_source,image_format='seed-shared' if label=='B1' else 'flat-x86-64',workspace_fill=0x5a if label=='B3' else 0)
        raw=image.read_bytes()
        check(receipt['status']=='returned' and receipt['abi_status']==0 and receipt['source_unchanged'],'native compiler generation failed')
        check(receipt['forbidden_compiler_modules_loaded']==[],'native generation imported compiler')
        if previous is not None:check(raw==previous,'native compiler fixed point changed')
        previous=raw;generations.append({'label':label,'image':PIN(raw),'receipt':receipt})
    source=root/'hia/native/request_pending_transition_v1.hepta'
    component,receipt=compile_stage(compiler,'pending-transition',image,source.read_bytes())
    check(receipt['status']=='returned' and receipt['abi_status']==0 and receipt['source_unchanged'],'native component compile failed')
    rows=json.loads((prepared/'cases.json').read_text());outputs=[];observations=[]
    for index,row in enumerate(rows):
        folder=output/f'case-{index:04}';folder.mkdir()
        wire=bytes.fromhex(row['wire_hex'])
        seen,raw=observe(root,folder,component,wire,113)
        check(seen['status']=='returned' and seen['abi_status']==0 and seen['core_u32']==64 and seen['source_unchanged'],'native transition failed: '+row['name'])
        check(seen['forbidden_compiler_modules_loaded']==[] and raw[64:]==b'\xa5'*49,'native caller output changed outside result')
        check((folder/'native.workspace.bin').read_bytes()==b'\x5a'*31,'native transition touched workspace')
        outputs.append(raw[:64]);observations.append({'name':row['name'],'input':PIN(wire),'output':PIN(raw),'observation':PIN((folder/'native.receipt.json').read_bytes())})
    controls=[]
    base=transition(record(),record())
    for size in (0,1,7,8,15,16,31,32,63,64,319,320,575,577):
        controls.append((f'input-length-{size}',base[:size] if size<=len(base) else base+b'\0',113,0xffffffff))
    for offset,value in ((0,0),(8,2),(16,2),(24,1),(128,0),(128,65),(200,3),(224,2),(256,1<<32),(264,1<<32)):
        raw=bytearray(base);struct.pack_into('<Q',raw,offset,value);controls.append((f'invalid-word-{offset}-{value}',bytes(raw),113,0xffffffff))
    for offset,value in ((136,65),(145,1)):
        raw=bytearray(base);raw[offset]=value;controls.append((f'invalid-tool-{offset}',bytes(raw),113,0xffffffff))
    for cap in (0,1,7,8,31,63):controls.append((f'short-output-{cap}',base,cap,0xfffffffe))
    for index,(name,wire,capacity,code) in enumerate(controls):
        folder=output/f'control-{index:03}';folder.mkdir()
        seen,raw=observe(root,folder,component,wire,capacity)
        check(seen['status']=='returned' and seen['abi_status']==0 and seen['core_u32']==code and seen['source_unchanged'],'native ABI refusal differs: '+name)
        check(raw==b'\xa5'*capacity and (folder/'native.workspace.bin').read_bytes()==b'\x5a'*31,'ABI refusal changed caller bytes: '+name)
    (output/'native-output.bin').write_bytes(b''.join(outputs))
    report={'schema':'hepta.runtime.request-pending-transition.native.v1','status':'NATIVE_COMPLETE_COMPARISON_PENDING',
            'native_calls':len(rows)+len(controls),'semantic_calls':len(rows),'abi_controls':len(controls),
            'source':PIN(source.read_bytes()),'image':PIN(component.read_bytes()),'compiler_source':PIN(compiler_source),
            'seed_receipt':seed,'generations':generations,'component_receipt':receipt,
            'input':PIN((prepared/'oracle-input.bin').read_bytes()),'native_outputs':PIN(b''.join(outputs)),
            'observer':PIN((root/'hia/authoring/public_network_inspect_v1/application_probe.py').read_bytes()),
            'observations':observations,'development_compiler_only':True,'cold_qualified':False,
            'public_route_qualified':False,'whole_runtime_replaced':False,'production_activated':False,
            'old_stack_removal_qualified':False}
    (output/'NATIVE.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps({k:report[k] for k in ('status','native_calls','semantic_calls','abi_controls','source','image')},sort_keys=True),flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('mode',choices=('prepare','oracle','native','compare'))
    for name in ('runtime','hepta','prepared','output','oracle','oracle-receipt','rustc'):
        parser.add_argument('--'+name,type=Path)
    args=parser.parse_args()
    check(sys.flags.isolated and sys.dont_write_bytecode,'use -I -B')
    if args.mode=='prepare':prepare(args.runtime.resolve(strict=True),args.output)
    elif args.mode=='oracle':oracle(args.runtime.resolve(strict=True),args.prepared.resolve(strict=True),args.rustc.resolve(strict=True),args.output)
    elif args.mode=='native':native(args.runtime.resolve(strict=True),args.hepta.resolve(strict=True),args.prepared.resolve(strict=True),args.output)
    else:
        report=json.loads((args.output/'NATIVE.json').read_text())
        prepared=json.loads((args.prepared/'PREPARED.json').read_text())
        receipt=json.loads(args.oracle_receipt.read_text())
        oracle_raw=args.oracle.read_bytes();native_raw=(args.output/'native-output.bin').read_bytes()
        check(receipt['status']=='PASS' and receipt['original_owner_unchanged'],'original Rust oracle did not pass')
        check(receipt['rustc_version'].startswith('rustc 1.95.0 ('),'original Rust compiler pin changed')
        check(receipt['source_owner']==prepared['original_source'],'original Rust owner differs')
        check(receipt['oracle_source']==prepared['oracle_adapter']==PIN((args.prepared/'oracle.rs').read_bytes()),'original Rust oracle source differs')
        check(receipt['input']==prepared['input']==report['input']==PIN((args.prepared/'oracle-input.bin').read_bytes()),'original Rust oracle input differs')
        check(receipt['output']==PIN(oracle_raw) and receipt['cases']==prepared['cases']==report['semantic_calls'],'original Rust output identity differs')
        check(oracle_raw==native_raw and len(oracle_raw)==64*report['semantic_calls'],'unchanged Rust/native full responses differ')
        report.update(status='PASS',original_rust_full_byte_comparisons=report['semantic_calls'],oracle_outputs=PIN(oracle_raw),oracle_receipt=receipt)
        (args.output/'RESULT.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
        print(json.dumps({k:report[k] for k in ('status','native_calls','original_rust_full_byte_comparisons','abi_controls','source','image')},sort_keys=True))


if __name__=='__main__':
    sys.dont_write_bytecode=True
    main()
