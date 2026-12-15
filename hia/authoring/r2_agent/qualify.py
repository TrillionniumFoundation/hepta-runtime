# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run three real Worker profiles in an empty, independently enrolled installation."""
from pathlib import Path
import json,os,sys,subprocess,tempfile,uuid
from author_config import sha,write,need,NEW
from author_profile import REL,PROFILES
from serve import admitted
BASE=Path(__file__).resolve().parent

def run(hepta,home,root,policy,pin,out):
    need(not out.exists(),'use new output directory')
    out.mkdir(mode=0o700)
    sys.path.insert(0,str(hepta))
    from tools.hia_pair_qualify import endpoint,summarize,observe
    from tools.hia_agent_native_qualification import Session,scripted_loop,exhaustive_u8_workload,add_program
    base=[sys.executable,'-I','-B',str(BASE/'serve.py'),'--release',str(home),
        '--policy',str(policy),'--policy-sha256',pin]
    def command(profile):return base+['--root',str(root),'--profile',profile,'--sha256',REL]
    result=dict(catalog=NEW,release=REL,policy=pin,schema='hia.r2.gateway-session.v1',
        production=False,external_calls=False)
    # Only startup reads are performed on this negative control.
    try:admitted(home,root,policy,'0'*64)
    except ValueError as e:need('binding mismatch' in str(e),'unrelated refusal')
    else:raise AssertionError('wrong policy accepted')
    result['wrong_pin_refused']=True
    token='trial/'+uuid.uuid4().hex
    with endpoint(command('direct'),out) as client:
        v=scripted_loop(Session(client,prefix=token),target_slot=token)
        summary=summarize(client)
        need(set(summary['calls'])==set(client.tools),'all twelve operations')
        result['direct']=summary
        saved=[r for r in client.records if r['tool']=='hia_slot_status']
        result['slot']=[r['current'] for r in v['slot_status']]
    print('direct complete',flush=True)
    with endpoint(command('direct'),out) as client:
        result['restart']=observe(client,saved,v,token+'/after-restart')
    print('restart complete',flush=True)
    with endpoint(command('selfhost'),out) as client:
        s=Session(client,prefix=token+'/selfhost')
        s.freeze(exhaustive_u8_workload())
        p=add_program()
        p.update(schema='hepta.hia.program.v8',exports=['transform'])
        candidate=s.import_program(p)
        receipt=s.verify(candidate)['verification_receipt']
        emitted=s.emit(candidate,receipts=[receipt],kind='object')
        obj=s.read(emitted['native_artifact'])
        need(obj.startswith(b'\x7fELF') and emitted['codegen_backend']=='hia-selfhost'
            and emitted['linker_used'] is False,'selfhost routing')
        checks=s.encoding(candidate,emitted)['checks']
        need(checks and all(r['status']=='proved' for r in checks),'object check')
        result['selfhost']=dict(**summarize(client),sha256=sha(obj),bytes=len(obj),
            backend=emitted['codegen_backend'],encoding_checked=True)
    print('selfhost complete',flush=True)
    with tempfile.TemporaryDirectory() as folder:
        shim=Path(folder)/'endpoint'
        shim.write_text('#!/usr/bin/python3 -I\nimport sys,os\nargs='+repr(base)+'+sys.argv[1:]\nos.execv(args[0],args)\n')
        shim.chmod(0o700)
        def cli(program,*args):
            return subprocess.check_output([sys.executable,'-B',str(home/'tools'/program),
                *args,'--root',str(root),'--sha256',REL],timeout=280,cwd=home)
        cli('hia_project.py','--preview',*sorted((home/'examples').glob('preview-*.hepta')),'--output',out/'source')
        cli('hia_pair_compile.py',out/'source/core.json','--entry','entry','--server',shim,
            '--server-sha256',sha(shim.read_bytes()),'--check-elf','--output',out/'typed')
    typed=json.loads((out/'typed/result.json').read_bytes())
    need(typed['catalog']==NEW and typed['offline_check'] and
        typed['image_sha256']==sha((out/'typed/linked.elf').read_bytes()),'typed result')
    result['typed']={k:typed[k] for k in ['catalog','tools','image_sha256','image_bytes','offline_check']}
    result['typed']['executed']=False
    print('typed complete',flush=True)
    write(out/'report.json',result)

if __name__=='__main__':
    run(*[Path(p).resolve(strict=True) for p in sys.argv[1:5]],sys.argv[5],Path(sys.argv[6]).resolve())
