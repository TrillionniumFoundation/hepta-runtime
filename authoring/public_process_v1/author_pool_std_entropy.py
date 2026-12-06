#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author the fixed Rust/Linux HashMap entropy policy from complete inputs."""
import argparse
import hashlib
import json
from pathlib import Path
from types import ModuleType

HERE=Path(__file__).resolve().parent
PREFIX='public_process_pool_std_entropy_v1'
RUNTIME_PINS={
    'authoring/public_publication_v1/source_support.py':'2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8',
    'native/extract_body_adapter.hepta':'eaf02170ba525dcae0be7d6fb6735b8ec78513c8fbf1ff66e9eeca7a016a0964',
    'native/extract_body_adapter_composition.json':'15863e3f24fc01e24071484fc8fff428a622815a1d582768cc5c6c657225a64b',
}
RUST_PINS={
    'std/src/sys/random/linux.rs':'a35f347a072df13548621dc8ce3b0e7daf96b202d799f622d169158dd1ea3f21',
    'std/src/hash/random.rs':'16961c552c3dc2b0415b752923af74dbafaf1dde780bda205acae30c64247984',
    'std/src/fs.rs':'bac06d50380e9bc8e7a95a89d209cd9aabe0970e4ec589e5d265ccc44a70f9c4',
    'std/src/io/mod.rs':'6dc2214a87c8f1b1b90c99f1a447ce76e7dfcf0c762fc46b9432343525491fdf',
    'std/src/sync/once_lock.rs':'7d8fdb47c28498eb28407402488b630c86734ca1f682892f9d05edd12a746d43',
    'std/src/sys/fs/unix.rs':'77c6419ee048c348d9ed4bef226ce6ceb735d6077d0eb9f6bcac0ef46fa7b86d',
    'std/src/sys/fd/unix.rs':'2ee7c01303945c9ab29c6d6269b07d7c244f6d6e689e3de2c2acc72cddf3415a',
    'std/src/sys/sync/once/futex.rs':'8d69ffa8d055bcc2f9dcde784b4f163fb1e0087837ac48cc65e49b597803f729',
    'std/src/sys/pal/unix/futex.rs':'7a3649b2fea96ff61773a91aee306e08ed35c552fe7a2f4d6deac47361a27785',
    'std/src/sys/pal/unix/mod.rs':'4a0fe2ece40299f70a5c4a028154c36d318153d2da3d72b88e0e578454ba6c83',
    'std/src/sys/pal/unix/weak/mod.rs':'05ad90cd8408bd351535235f55e2b97b3259fe0eb764c7bb4c76af889309fbed',
    'std/src/sys/pal/unix/weak/syscall.rs':'0f9c4e63d9f15b2486e8c0a9af89c4c2ad88fcad7c1a5127a95d8031e13ec2d3',
    'std/src/sys/pal/unix/weak/weak_linkage.rs':'e79493505702cbe6a647bdcbc6e728c50ed3353d2ea46e8ffcfb922e202c0b15',
}
def pin(raw):
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())

def derive(runtime,hepta,rust_library):
    inputs={}
    for root,table in ((runtime,RUNTIME_PINS),(rust_library,RUST_PINS)):
        for name,digest in table.items():
            path=root/name;raw=path.read_bytes();assert pin(raw)['sha256']==digest,path
            inputs[str(path)]=raw
    sp=runtime/'authoring/public_publication_v1/source_support.py'
    support=ModuleType('pool_std_entropy_author_support');support.__file__=str(sp)
    exec(compile(inputs[str(sp)],str(sp),'exec',dont_inherit=True),support.__dict__)
    baseline=inputs[str(runtime/'native/extract_body_adapter.hepta')]
    composition=json.loads(inputs[str(runtime/'native/extract_body_adapter_composition.json')])
    assert composition['source']==support.identity(baseline)
    roots={name:composition['aliases'][name] for name in ('load','get','put')}
    constants=dict(INVALID=0xffffffff,SHORT=0xfffffffe,CALL=0xfffffff0,
        MAXIMUM=(1<<64)-1,ACTION=256,SHADOW=384,SOURCE=512,DATA=1024,WORK_BYTES=4096)
    for name,text in dict(REQUEST='HPRSEQ01',RESPONSE='HPRSER01',STATE='HPRSES01',
        EFFECT='HPRSEX01',ACK='HPRSEA01').items():constants[name]=support.WORD(text)
    phases=('P_AVAILABLE','P_FLAGS','P_GETRANDOM','P_DISABLE_FLAGS','P_DISABLE_GETRANDOM',
        'P_DEVICE','P_ONCE','P_OPEN','P_COMMIT','P_POISON','P_READ','P_TERMINAL')
    constants.update({name:i for i,name in enumerate(phases,1)})
    pseudo=(HERE/'pool_std_entropy.pseudo').read_bytes()
    raw,aliases,proof=support.compile_new(support.tools(hepta),baseline,roots,pseudo.decode(),constants,
        'runtime_public_process_pool_std_entropy_v1')
    assert all(Path(path).read_bytes()==before for path,before in inputs.items())
    assert (HERE/'pool_std_entropy.pseudo').read_bytes()==pseudo
    proof.update(schema='hepta.runtime.pool-std-entropy-author.v1',aliases=aliases,
        author=pin(Path(__file__).read_bytes()),pseudo=pin(pseudo),input_pins={p:pin(b) for p,b in inputs.items()},
        request_bytes=64,response_bytes=80,work_bytes=4096,action_offset=256,action_bytes=128,
        only_HashMap_fixed_16_byte_insecure_domain=True,shared_process_std_entropy_anchor_required=True,
        generic_secure_fill_qualified=False,panic_unwinding_or_final_presentation_qualified=False,
        actual_entropy_syscalls_qualified=False,public_pool_qualified=False,whole_scheduler_qualified=False)
    return raw,support.ENCODE(proof),pseudo

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','hepta','rust-library','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();parts=derive(a.runtime.resolve(strict=True),a.hepta.resolve(strict=True),a.rust_library.resolve(strict=True))
    a.output.mkdir(mode=0o700)
    for suffix,raw in zip(('.hepta','_composition.json','.pseudo'),parts):(a.output/(PREFIX+suffix)).write_bytes(raw)
    print(json.dumps(dict(status='PASS',source=pin(parts[0]),composition=pin(parts[1]))))

if __name__=='__main__':main()
