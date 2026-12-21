"""Pinned research compiler and complete-page foreign-buffer qualification."""
import ctypes
import hashlib
import json
import mmap
import os
from pathlib import Path
import platform
import struct
import sys
import time

SOURCE = Path('/tmp/bbec3217471b-native-row/public_tree/experiments/weight/hia_fixed_q147_rows_20261221_v1')
COMPILER = Path('/tmp/bbec3217471b-native-row/compiler_archive/compiler')
QUALIFIER = Path('/tmp/bbec3217471b-native-row/public_tree/experiments/weight/hia_fixed_q147_rows_actual_20261221_bbec')


def need(condition, message):
    if not condition:
        raise ValueError(message)


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def save(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True, allow_nan=False)+'\n')


def configure_sources():
    need(sys.byteorder == 'little' and platform.machine() == 'x86_64' and
         platform.system() == 'Linux' and ctypes.sizeof(ctypes.c_void_p) == 8,
         'Reviewed Linux x86_64 LP64 environment')
    need(os.confstr('CS_GNU_LIBC_VERSION') == 'glibc 2.41', 'Reviewed fenv layout')
    need(not any(k.startswith('HEPTA_HIA_') for k in os.environ), 'No compiler gate override')
    reuse=json.loads((SOURCE/'REUSE_SOURCE_MAP.json').read_text())
    sources=json.loads((SOURCE/'SOURCE_READY.json').read_text())['files']
    for root, entries in [(COMPILER,reuse['compiler']['compiler_files']),(SOURCE,sources)]:
        for item in entries:
            raw=(root/item['path']).read_bytes()
            need(len(raw)==item['bytes'] and sha(raw)==item['sha256'], 'Immutable input: '+item['path'])
    sys.path[:0]=[str(SOURCE/'source'),str(COMPILER),str(QUALIFIER)]
    return {'compiler':reuse['compiler'], 'retained_sources':sources,
            'qualifier_sha256':sha((QUALIFIER/'qualify_rows.py').read_bytes()),
            'platform':platform.platform(),'python':sys.version,
            'compiler_modified':False,'production_profile_modified':False}


def build(source_bytes, target, cap, directory, pinned):
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine,compile_program_machine
    directory=Path(directory)
    (directory/'program.hepta').write_bytes(source_bytes)
    program=assemble_program(source_bytes)
    machine=emit_program_machine(program,foreign_buffer_exports=((target,cap),))
    need(machine.implementation_sha256==pinned['compiler']['compiler_implementation_sha256'],
         'Pinned compiler implementation')
    need(machine.exports==(target,), 'Only the requested foreign-buffer entry is exported')
    commands=[];library=directory/'native.so'
    receipt=compile_program_machine(machine,program=program,output=library,linker='/usr/bin/ld',
                 timeout_seconds=20,command_log=commands,parent_death_guard=True)
    save(directory/'BUILD.json',receipt);save(directory/'LINK_COMMANDS.json',commands)
    need(set(receipt['binary_inventory']['unresolved_imports']) <= {'abort','memset'},
         'No external floating routine or host solver')
    (directory/'program.core.json').write_bytes(program.canonical_bytes)
    (directory/'native.o').write_bytes(machine.object_bytes)
    handle=ctypes.CDLL(str(library),mode=os.RTLD_NOW|os.RTLD_LOCAL)
    return handle, {'artifact_sha256':sha(library.read_bytes()),'artifact_bytes':library.stat().st_size,
                    'source_sha256':sha(source_bytes),'unresolved_imports':receipt['binary_inventory']['unresolved_imports']}


def execute(fn, arrays, readonly, expected_status, expected_arrays, directory, ordinal, name):
    """Preserve caller MXCSR and compare every byte of each mapped page."""
    from qualify_rows import Fenv
    need(len(arrays)==len(readonly)==len(expected_arrays),'Buffer contract cardinality')
    directory=Path(directory)/('case_%03d'%ordinal);directory.mkdir()
    libc=ctypes.CDLL(None,use_errno=True)
    libc.mprotect.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int]
    libc.mprotect.restype=ctypes.c_int
    maps=[];addresses=[];original=[]
    for raw,ro in zip(arrays,readonly):
        extent=((len(raw)+64+mmap.PAGESIZE-1)//mmap.PAGESIZE)*mmap.PAGESIZE
        region=mmap.mmap(-1,extent,prot=mmap.PROT_READ|mmap.PROT_WRITE)
        region[:]=b'\xcc'*extent;region[32:32+len(raw)]=raw
        address=ctypes.addressof(ctypes.c_ubyte.from_buffer(region))
        maps.append(region);addresses.append(address);original.append(bytes(region))
        if ro:need(libc.mprotect(address,extent,mmap.PROT_READ)==0,'Read-only input mprotect')
    spans=[(address,address+len(region)) for address,region in zip(addresses,maps)]
    need(all(b<=c or d<=a for i,(a,b) in enumerate(spans) for c,d in spans[i+1:]),'Disjoint buffers')
    arguments=tuple(v for address,raw in zip(addresses,arrays) for v in (address+32,len(raw)))
    fenv=Fenv();original_env=fenv.get();requested=0x1f80 if ordinal%2==0 else 0xffc0
    changed=bytearray(original_env);struct.pack_into('<I',changed,28,requested);fenv.set(bytes(changed))
    before_env=fenv.get()
    result={'name':name,'expected_status':expected_status,'native_returned':False,'passed':False,
            'mxcsr_requested':requested}
    for i,raw in enumerate(original):(directory/('before_%d.bin'%i)).write_bytes(raw)
    save(directory/'CALL.json',result)
    try:
        wall,cpu=time.perf_counter_ns(),time.process_time_ns()
        returned=fn(*arguments)
        cpu=time.process_time_ns()-cpu;wall=time.perf_counter_ns()-wall
        after_env=fenv.get();after=[bytes(region) for region in maps]
        payloads=[raw[32:32+len(old)] for raw,old in zip(after,arrays)]
        expected_pages=[old[:32]+expected+old[32+len(expected):]
                        for old,expected in zip(original,expected_arrays)]
        result.update(native_returned=True,actual_u64=returned,native_cpu_ns=cpu,native_wall_ns=wall,
                      complete_pages_match=after==expected_pages,
                      readonly_inputs_unchanged=all(after[i]==original[i] for i,ro in enumerate(readonly) if ro),
                      mxcsr_before=struct.unpack_from('<I',before_env,28)[0],
                      mxcsr_after=struct.unpack_from('<I',after_env,28)[0],
                      payload_sha256=[sha(raw) for raw in payloads],
                      fenv_before=before_env.hex(),fenv_after=after_env.hex())
        for i,(raw,expected) in enumerate(zip(after,expected_arrays)):
            (directory/('after_%d.bin'%i)).write_bytes(raw)
            (directory/('expected_%d.bin'%i)).write_bytes(expected)
        need(returned==expected_status and returned>>32==0,'Full u64 ABI return')
        need(result['complete_pages_match'] and result['readonly_inputs_unchanged'],'Complete mapped pages and canaries')
        need(result['mxcsr_before']==result['mxcsr_after']==requested,'Caller MXCSR preserved')
        result['passed']=True
        return result,payloads
    finally:
        fenv.set(original_env);restored=fenv.get()
        result['mxcsr_restored_to_original']=restored[28:32]==original_env[28:32]
        save(directory/'CALL.json',result)
        for region in maps:region.close()
