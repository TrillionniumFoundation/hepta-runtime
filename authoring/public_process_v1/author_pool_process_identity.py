#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author process_identity and its exact fixed Rust/Linux file-read semantics."""
import argparse
import hashlib
import json
from pathlib import Path
from types import ModuleType

HERE=Path(__file__).resolve().parent
PREFIX='public_process_pool_process_identity_v1'
PINS={
 'authoring/public_publication_v1/source_support.py':'2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8',
 'native/host_processes_config_native_jobs.hepta':'e6f2f6bbb8cc9a53b0033798430c95543fdbc97fd4fc04265db722dfb387c14f',
 'native/host_processes_config_native_jobs_composition.json':'28341febce0a59614064674385ff8a1fd7016dce0e98f2a438258677839ec2c1',
 'src/mcp/runtime/ssh_observation_pool.rs':'6449eacab5a3a1c74fa9ba52b665e9b5a91ac32b2692cd1f215e928321bde14a',
}
STD_PINS={
 'std/src/fs.rs':'bac06d50380e9bc8e7a95a89d209cd9aabe0970e4ec589e5d265ccc44a70f9c4',
 'std/src/sys/fs/unix.rs':'77c6419ee048c348d9ed4bef226ce6ceb735d6077d0eb9f6bcac0ef46fa7b86d',
 'std/src/io/mod.rs':'6dc2214a87c8f1b1b90c99f1a447ce76e7dfcf0c762fc46b9432343525491fdf',
 'std/src/io/error.rs':'2b819a8de1ded4b90133bb8d72e3187b849513fad324ed800e32d1eb831b3c82',
 'std/src/sys/fd/unix.rs':'2ee7c01303945c9ab29c6d6269b07d7c244f6d6e689e3de2c2acc72cddf3415a',
 'std/src/sys/io/mod.rs':'1f6128e52b7c9f53cb3b958158220689b1b6d27c3be13ee64ccb7e22057897e0',
 'core/src/str/mod.rs':'07c46d0464ad0fc29ca043a85b4922360ce7a7548f6a0d0221be0be105060a91',
 'core/src/str/iter.rs':'88858f9fa60fe17d5d2277035d4df4b6805c5a46986b19efd61cb6759b78656e',
 'core/src/num/mod.rs':'6cc32b5143b27ad7691df0ebef327bbf8f4aaae9f07e37636f3ad27872d1aac7',
 'core/src/num/error.rs':'a23ba07dde946d94b4d83c1db614427944e449e71df6c0d74f726bff00b99358',
 'alloc/src/raw_vec/mod.rs':'76011c902ab137f3c1ab91432133d1f4ff6038e33fa60bf62a5e325bd12981a4',
 'alloc/src/vec/mod.rs':'11ae2680d2cd4b58528ef608c1a3a3607fb0a20dc9f4bfd21d0a2d270b9cf572',
 'core/src/alloc/layout.rs':'5e21c6d2e7e4374f9d3daec4a29f2cd1624bfc1e893e9f5c8f52c85aa5f89017',
}
TEXTS={
 2:('std/src/io/error.rs','stream did not contain valid UTF-8'),
 3:('runtime','observation child stat unavailable'),
 4:('runtime','observation child birth unavailable'),
 5:('core/src/num/error.rs','cannot parse integer from empty string'),
 6:('core/src/num/error.rs','invalid digit found in string'),
 7:('core/src/num/error.rs','number too large to fit in target type'),
 8:('std/src/io/error.rs','out of memory'),
}

def literals():
    functions=[];dispatch=['def literal(o:mutbuf,at:u64,code:u64) -> u64:']
    for index,(_,text) in TEXTS.items():
        raw=text.encode();lines=[f'def literal_{index}(o:mutbuf,at:u64) -> u64:'];at=0
        while at+8<=len(raw):
            lines.append(f'    put(o,at+{at},{int.from_bytes(raw[at:at+8],"little")})');at+=8
        lines.extend(f'    store(o,at+{i},{raw[i]})' for i in range(at,len(raw)))
        lines.append(f'    return {len(raw)}');functions.append('\n'.join(lines))
        dispatch.extend((f'    if code=={index}:',f'        return literal_{index}(o,at)'))
    dispatch.append('    return 0');return '\n\n'.join((*functions,'\n'.join(dispatch)))

def original_items(pool):
    first=b'#[derive(Clone, Debug, PartialEq, Eq)]\nstruct ProcessIdentity {'
    last=b'\nstruct OwnedChild {'
    assert pool.count(first)==pool.count(last)==1
    a=pool.index(first);b=pool.index(last);assert a<b
    return pool[a:b],dict(first_byte=a,last_byte=b)

def derive(runtime,hepta,rust_library):
    inputs={n:(runtime/n).read_bytes() for n in PINS}
    standard={n:(rust_library/n).read_bytes() for n in STD_PINS}
    assert all(hashlib.sha256(raw).hexdigest()==PINS[n] for n,raw in inputs.items())
    assert all(hashlib.sha256(raw).hexdigest()==STD_PINS[n] for n,raw in standard.items())
    original,interval=original_items(inputs['src/mcp/runtime/ssh_observation_pool.rs'])
    for _,(source,text) in TEXTS.items():
        assert text.encode() in (original if source=='runtime' else standard[source])
    sp='authoring/public_publication_v1/source_support.py'
    support=ModuleType('pool_process_identity_author_support');support.__file__=str(runtime/sp)
    exec(compile(inputs[sp],support.__file__,'exec',dont_inherit=True),support.__dict__)
    baseline=inputs['native/host_processes_config_native_jobs.hepta']
    composition=json.loads(inputs['native/host_processes_config_native_jobs_composition.json'])
    assert composition['source']==support.identity(baseline)
    roots={name:composition['names'][name] for name in ('valid_utf8','put')}
    roots['load']=composition['names']['read64']
    constants=dict(INVALID=0xffffffff,SHORT=0xfffffffe,CALL=0xfffffff0,GROW=0xffffffd0,RESOURCE=0xfffffffc,
        MAXIMUM=(1<<64)-1,LIMIT=(1<<63)-1,NEGATIVE_ERRNO=(1<<64)-4095,INTERRUPTED=(1<<64)-4,NO_MEMORY=(1<<64)-12,
        ACTION=256,SHADOW=384,SAVED=512,PATH=544,METADATA=640,PROBE=896,ERROR=1024,ERRIN=1536,CHILD=2048,DATA=4096)
    for name,word in dict(REQUEST='HPOIQ001',RESPONSE='HPOIR001',STATE='HPOIS001',EFFECT='HPOIX001',ACK='HPOIA001',
        METADATA_RESPONSE='PJRSMR01',ERRNO_REQUEST='HMDERQ01',ERRNO_RESPONSE='HMDERR01',GROW_MAGIC='HGRWS002').items():
        constants[name]=support.WORD(word)
    constants.update({name:i for i,name in enumerate(('P_OPEN','P_HINT','P_ALLOC','P_READ','P_CLOSE','P_EXE','P_UID','P_ERRNO','P_TERMINAL'),1)})
    path=HERE/'pool_process_identity.pseudo';pseudo=path.read_bytes()
    raw,aliases,proof=support.compile_new(support.tools(hepta),baseline,roots,pseudo.decode()+'\n\n'+literals(),constants,
        'runtime_public_process_pool_process_identity_v1')
    assert all((runtime/n).read_bytes()==v for n,v in inputs.items())
    assert all((rust_library/n).read_bytes()==v for n,v in standard.items())
    assert path.read_bytes()==pseudo
    proof.update(schema='hepta.runtime.pool-process-identity-author.v1',aliases=aliases,
        author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo),original_references=PINS,
        fixed_standard_library=STD_PINS,complete_original_process_identity=support.identity(original),original_interval=interval,
        request_header_bytes=32,response_header_bytes=128,response_logical_return=128,full_extent_is_u64=True,
        original_metadata_hint_calls_retained=True,original_read_to_end_capacity_and_probe_sequence_retained=True,
        original_full_utf8_error_priority=True,original_last_delimiter_and_exact_ascii_whitespace=True,
        original_checked_u64_parse_invalid_digit_precedes_same_iteration_overflow=True,
        original_open_and_read_eintr_retry=True,original_close_not_retried=True,
        no_artificial_stat_or_argv_byte_limit=True,same_process_metadata_anchor_required=True,
        mechanical_resource_is_not_a_Rust_semantic_error=True,identity_behavior_qualified=False,
        owned_child_qualified=False,public_pool_qualified=False,whole_runtime_qualified=False)
    return raw,support.ENCODE(proof),pseudo

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','hepta','rust-library','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();data=derive(a.runtime.resolve(strict=True),a.hepta.resolve(strict=True),a.rust_library.resolve(strict=True))
    a.output.mkdir(mode=0o700,parents=True,exist_ok=False)
    for suffix,raw in zip(('.hepta','_composition.json','.pseudo'),data,strict=True):(a.output/(PREFIX+suffix)).write_bytes(raw)
    print(json.dumps(dict(status='PASS',source=dict(bytes=len(data[0]),sha256=hashlib.sha256(data[0]).hexdigest()))))

if __name__=='__main__':main()
