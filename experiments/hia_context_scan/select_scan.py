# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Agent-side selection for one exact paired-byte task. No result execution or installation."""
from argparse import ArgumentParser
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
from statistics import median
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
BUNDLE = '0814b87b036a8aedd4a5e95dcc4bf589ef4266dd60b5cb000bd2871cd03672a9'
TARGET = 'x86_64-unknown-linux-gnu'
P1 = 'dad17aa3aa2c06b28ca89d37a70436404fbf0306754be66f9ff571c2e8e2aed7'
MASK = '2b3798807f781773e14f3c25ee966539de1ae05ffe500ce8846af721220b5c1d'
FLAGS = {'avx512f', 'avx512bw', 'popcnt'}


def require(ok, why):
    if not ok:
        raise ValueError(why)


def identity(data):
    return sha256(data).hexdigest()


def read(path, digest):
    data = path.read_bytes()
    require(identity(data) == digest, 'wrong file identity: '+str(path))
    return data


def target():
    require(platform.system() == 'Linux' and platform.machine() == 'x86_64', 'host')
    cpu = Path('/proc/cpuinfo').read_text().splitlines()
    models = {x.split(':',1)[1].strip() for x in cpu if x.startswith('model name')}
    flags = [set(x.split()) for x in cpu if x.startswith('flags')]
    return (next(iter(models)) if len(models)==1 else None, set.intersection(*flags) if flags else set())


def select(job, evidence, host):
    require(isinstance(job,dict) and set(job)=={'context','action','width'}, 'fields')
    require(job['context'] in ['files','stream','snippets'], 'context')
    require(job['action'] in ['propose','baseline','rollback'], 'action')
    n = job['width']
    require(type(n) is int and n in (1,2,4), 'width')
    if job['action'] != 'propose':
        return job['action']
    if evidence['model'] != host[0] or not FLAGS.issubset(host[1]):
        return 'no_matching_cpu'
    case = evidence['cases'][job['context']]
    if case['selected'] != f'v{n}':
        return 'not_calibrated'
    t, s = case['ns'][f'v{n}'], case['ns']['p1']
    require(len(t)==len(s)==20 and all(type(x) is int and x>0 for x in t+s), 'records')
    wins = sum(a < b for a,b in zip(t,s))
    require(wins==case['wins'] and median(t)/median(s)==case['median_ratio'], 'audit')
    return 'accept' if wins>=16 and median(t)*100<=median(s)*95 else 'insufficient_gain'


def load(a):
    read(a.server, 'be1e783b05c2a5852fb4c9e0df3a049222404ca3bde0dd156a1f127cd6899741')
    read(a.server.parent/'SHA256SUMS', '19c154697f1f9f947d3de3f2f656d3f6be639c89147bc3039ceb0c67dd6c15fb')
    read(a.server.parent/'session/server', '23951c86b74327178042f6ef26904988e98bca888eada4066ba4cf538d0fdaa4')
    read(a.server.parent/'session/bin/hia-all','21b29fee067e4f9b6d88c1f8a52c8a2396fcc11919a80e11f541aaa3832d1cdc')
    read(a.hepta/'tools/hia_agent_native_transport.py','86c100d949c1740f040e2aa3759b2709a0e5fb153a6c9860931fc67720e06dc4')
    read(a.inventory/'receive.py','56ab85ee458687c18d351b007460876e01ded7a88242d0ac3e8fa80035f5e22b')
    read(a.experiments/'hia_scan_model/result.json','99450e9d6327f66f36423390c2aa51188d6dccc3bcf5192631fd2274881f3ebd')
    read(a.experiments/'hia_mask_model/result.json','5f1d65663b6970a5448411c31c6ef0d21c8f58b1da9b5dc3caaa98e968907f84')
    folder = a.experiments/'hia_mask_scan'
    products = json.loads(read(folder/'products.json','2bc4dc9e55e332a6947be70486bb8226fa97fe7c09cb2f4cd82a243b63e28b11'))
    program = read(folder/'mask.hepta','5b1353189fc46771947129958c209e2eea3f4154fa26d3062279ebc12e336a58')
    source = read(a.source,'00226eacc72933da08b0562669e3b70e6ee5fa152f9d5cb659b9fc8bc801a4b4')
    evidence = json.loads(read(HERE/'calibration.json','d42eaba6b416254b38422d4aa23b9861ab1435ebbefcbdd16a53d39e68aa1ede'))
    return source, program, {r['words']:r for r in products['samples']}, evidence



def controls(evidence):
    cpu = (evidence['model'], FLAGS)
    good = dict(context='files', action='propose', width=4)
    require(select(good,evidence,cpu)=='accept', 'calibration')
    for flag in FLAGS:
        require(select(good,evidence,(cpu[0],FLAGS-{flag}))=='no_matching_cpu',flag)
    require(select(good,evidence,('other',FLAGS))=='no_matching_cpu','model')
    weak = json.loads(json.dumps(evidence))
    inputs = weak['cases']['files']
    inputs['ns']['v4'] = inputs['ns']['p1']
    inputs.update(wins=0,median_ratio=1)
    require(select(good,weak,cpu)=='insufficient_gain','null effect')
    for job in [dict(good,width=True),dict(good,context='missing'),dict(good,action='launch'),
                dict(good,unknown=True),dict(good,width=3)]:
        try:
            select(job,evidence,cpu)
        except ValueError:
            continue
        raise ValueError('invalid job accepted')


def execute(a, jobs):
    source, program, expected, evidence = load(a)
    controls(evidence)
    sys.path[:0] = [str(a.hepta), str(a.inventory)]
    from tools.hia_agent_native_transport import MCPStdio
    from receive import assemble_bytes
    decisions, host = [], target()
    with tempfile.TemporaryDirectory() as tmp, MCPStdio(
            [str(a.server)],cwd=tmp,env={'PATH':''},timeout=120) as c:
        names = {t['name'] for t in c.list_tools()}
        require(names=={'hia_inventory_'+k for k in ['describe','assemble','read']}, 'catalog')
        desc = c.rpc('tools/call',{'name':'hia_inventory_describe','arguments':{}})['structuredContent']
        require(desc['toolchain_sha256']==BUNDLE and len(desc['examples'])==8,'discovery')
        seed = dict(mode='exports',source=source.decode('ascii'),exports=['both'],max_bytes_per_buffer=65535)
        backend = Path(tmp)/'mask'
        active = P1
        for job in jobs:
            decision = select(job,evidence,host)
            before = active
            current,_ = assemble_bytes(c.rpc,seed,BUNDLE)
            require(identity(current)==P1, 'fallback identity')
            if decision=='accept':
                if not backend.exists():
                    image,_ = assemble_bytes(c.rpc,dict(mode='exec-wide',source=program.decode('ascii')),BUNDLE)
                    require(identity(image)==MASK, 'trusted compiler')
                    backend.write_bytes(image)
                    backend.chmod(0o500)
                read(backend,MASK)
                n = job['width']
                request = b'HIAVEC01'+bytes((n,10))+source
                # Only the reviewed, pinned HIA tool runs. The result is data.
                proc = subprocess.run([backend],input=request,capture_output=True,env={},timeout=20)
                obj = proc.stdout
                want = expected[n]
                require(proc.returncode==0 and not proc.stderr and len(obj)==want['elf_bytes']
                        and identity(obj)==want['sha256'],'candidate identity')
                current = obj
            active = identity(current)
            record = dict(job=job,reason=decision,previous=before,active=active,bytes=len(current))
            if a.object_hex:
                record['bytes_hex'] = current.hex()
            decisions.append(record)
        require(not c.stderr(),'transport diagnostics')
    require(c.process.returncode==0,'server exit')
    return dict(schema='hepta.hia.context-scan.v1',target=TARGET,model=host[0],
        features=sorted(FLAGS.intersection(host[1])),requests=c.counter,source=identity(source),
        decisions=decisions,object_execution=False,installation=False,model_invocation=False)


if __name__=='__main__':
    p = ArgumentParser()
    for key in ['hepta','experiments','server','source']:
        p.add_argument('--'+key,type=lambda s:Path(s).resolve(strict=True),required=True)
    p.add_argument('--inventory', type=Path,default=HERE.parent/'hia_text_inventory_mcp')
    p.add_argument('--object-hex',action='store_true')
    opts = p.parse_args()
    opts.inventory = opts.inventory.resolve(strict=True)
    os.umask(0o077)
    payload = sys.stdin.buffer.read(4097)
    require(len(payload)<=4096, 'job size')
    jobs = json.loads(payload)
    require(isinstance(jobs,list) and 1<=len(jobs)<=12,'job count')
    print(json.dumps(execute(opts,jobs),indent=2,sort_keys=True))

