#!/usr/bin/env python3
"""Reproduce every combined HIA, metadata, build recipe and mechanical product."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[2]
PIN=lambda b:{'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
ENC=lambda j:(json.dumps(j,sort_keys=True,indent=2)+'\n').encode()
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source',type=Path,default=ROOT)
    parser.add_argument('--hepta',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();root=args.source.resolve(strict=True);hepta=args.hepta.resolve(strict=True)
    output=args.output.absolute();output.mkdir(parents=True,exist_ok=False)
    sys.path.insert(0,str(root/'scripts'))
    import public_filebytes_build as boundary
    profile=boundary.profiles(root)
    source_names=set(boundary.source_paths(root))
    source_names.update('native/'+stem+suffix for stem in (
        'config_current_filebytes_owner_span','config_identity_current_filebytes',
        'config_json_current_filebytes_span','config_validation_current_filebytes_span',
        'public_current_filebytes_frontend','filebytes_gateway_combined')
        for suffix in ('.hepta','_composition.json'))
    source_names.update(['scripts/public_nine_build.py','scripts/hia_native_runtime_mcp_build.py',
                         'tests/hia_native/test_combined_config_source.py'])
    def snapshot():
        result={}
        for name in sorted(source_names):
            raw,mode=boundary.read_source(root,name);result[name]={'mode':mode,**PIN(raw)}
        return result
    before=snapshot();processes=[];products={};views={}
    for domain in ('current','filebytes'):
        view=output/(domain+'-source')
        boundary.materialize(root,domain,view)
        checked=boundary.original_source_check(view,profile['domains'][domain])
        views[domain]=view
        with (output/(domain+'-source-check.json')).open('xb') as stream:stream.write(ENC(checked))
    def run(label,script,*arguments):
        command=[sys.executable,'-I','-B',str(script),*map(str,arguments)]
        started=time.monotonic()
        with (output/(label+'.stdout')).open('xb') as stdout,(output/(label+'.stderr')).open('xb') as stderr:
            p=subprocess.run(command,cwd=root,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,check=False)
        receipt={'label':label,'command':command,'returncode':p.returncode,'seconds':time.monotonic()-started,
                 'stdout':PIN((output/(label+'.stdout')).read_bytes()),'stderr':PIN((output/(label+'.stderr')).read_bytes())}
        (output/(label+'.process.json')).write_bytes(ENC(receipt));processes.append(receipt)
        if p.returncode!=0 or receipt['stderr']['bytes']:
            raise ValueError('normal author failed: '+label)
    def compare(generated,names):
        for name in names:
            actual=(generated/name).read_bytes();installed,mode=boundary.read_source(root,name)
            if actual!=installed:raise ValueError('authored product differs from installed source: '+name)
            if name in products:raise ValueError('combined product has duplicate authors: '+name)
            products[name]={'mode':mode,**PIN(actual)}
    config=output/'config'
    run('config',root/'authoring/public_current_filebytes_config/author.py',
        '--source',root,'--hepta',hepta,'--output',config)
    config_report=json.loads((config/'preparation-report.json').read_bytes())
    compare(config,[p for p in config_report['files'] if p.startswith('native/')])
    run('config-source-controls',root/'tests/hia_native/test_combined_config_source.py',
        '--source',root,'--hepta',hepta,'--generated',config,'--report',output/'config-source-controls.json')
    frontend=output/'frontend'
    run('frontend',root/'authoring/public_current_filebytes_frontend/author_frontend.py',
        '--original',views['current'],'--hepta',hepta,'--output',frontend)
    compare(frontend,['native/public_current_filebytes_frontend.hepta','native/public_current_filebytes_frontend_composition.json'])
    gateway=output/'gateway';gateway.mkdir()
    gateway_inputs=['authoring/public_filebytes_combined_v1/author.py','authoring/public_filebytes_combined_v1/gateway.pseudo',
                    'native/filebytes_gateway_v3.hepta','native/filebytes_gateway_v3_composition.json',
                    'authoring/public_filebytes_v3/author.py','authoring/public_filebytes_v3/gateway.pseudo',
                    'authoring/public_publication_v1/source_support.py']
    for name in gateway_inputs:
        raw,mode=boundary.read_source(root,name);path=gateway/name;path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(raw);path.chmod(0o755 if mode=='100755' else 0o644)
    run('gateway',gateway/'authoring/public_filebytes_combined_v1/author.py','--source',gateway,'--hepta',hepta)
    compare(gateway,['native/filebytes_gateway_combined.hepta','native/filebytes_gateway_combined_composition.json'])
    build_output=output/'build-recipe'
    run('build-recipe',root/'authoring/public_current_filebytes_build/author.py',
        '--current',views['current'],'--filebytes',views['filebytes'],'--output',build_output)
    compare(build_output,['scripts/public_nine_build.py','scripts/hia_native_runtime_mcp_build.py'])
    mechanical=output/'mechanical'
    run('mechanical',root/'authoring/runtime_filebytes_mechanical_v1/author.py',
        '--current-source',views['current'],'--filebytes-source',views['filebytes'],'--output',mechanical)
    mechanical_names=[p.relative_to(mechanical).as_posix() for p in sorted((mechanical/'scripts').iterdir()) if p.suffix=='.S']
    if len(mechanical_names)!=12:raise ValueError('complete mechanical product extent differs')
    fallback=output/'read-fallback'
    run('read-fallback',root/'authoring/runtime_read_fallback_v1/author.py',
        '--mechanical',mechanical,'--source',root,'--output',fallback)
    compare(mechanical,[name for name in mechanical_names if name!='scripts/runtime_mcp_task_ssh.S'])
    compare(fallback,['scripts/runtime_mcp_task_ssh.S','authoring/public_filebytes_combined_v1/rebuild_all.py'])
    if len(products)!=27:raise ValueError('combined authored product extent differs')
    for domain,view in views.items():boundary.original_source_check(view,profile['domains'][domain])
    after=snapshot()
    if before!=after:raise ValueError('source changed during combined author reproduction')
    report={'schema':'hepta.runtime.combined-filebytes-author-reproduction.v1','status':'PASS',
            'all_installed_product_bytes_equal':True,'source_before_after_equal':True,
            'original_source_views_verified':True,'source_files':before,'products':products,'product_count':len(products),
            'processes':processes,'source_reference_controls':PIN((output/'config-source-controls.json').read_bytes()),
            'native_compiled':False,'native_executed':False,'whole_runtime_qualified':False}
    (output/'REPRODUCTION.json').write_bytes(ENC(report))
    print(json.dumps({'status':'PASS','products':len(products),'original_source_counts':[1539,615],
                      'source_before_after_equal':True,'native_executed':False}))
if __name__=='__main__':main()
