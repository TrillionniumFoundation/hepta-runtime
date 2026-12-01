# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Reproduce the REA generation over its complete unchanged predecessor.

The prior 1742-source generation is materialized and checked independently.
Its original authors then reproduce their 27 products before the six new HIA
authors reproduce all twelve installed products. This is source evidence;
it never substitutes for current native execution or public-route tests.
"""
from pathlib import Path
import hashlib,importlib.util,json,os,subprocess,sys,time
AUTHOR='authoring/rea_verify_generation_v1'
PROFILE=AUTHOR+'/GENERATION.json'
PROFILE_BYTES=145472
PROFILE_SHA256='fa2b612f87be3c13a6460edf3c8cc4d0dac59d7073548a3afb64cffe13833222'
PREVIOUS_COMMIT='572f8d3060fa49306ea852450934551a17b3fd81'
PREVIOUS_BINDING={'bytes':502241,'sha256':'1daab7bb0ca01b63bf1883a7c16fa31732395cf16c4a7f6a861c706f0b6a2477'}
PREVIOUS_SOURCE_COUNT=1742
ORIGINAL_HELPER={'bytes':19028,'sha256':'5fa7cac162794d7add2b13a90d9a18c13a90834086fd1426a5dedae1bea77b04'}
def require(ok,message):
    if not ok:raise ValueError(message)
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def encode(value):return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
def unique(pairs):
    result={}
    for k,v in pairs:
        require(k not in result,'duplicate source authority field: '+k);result[k]=v
    return result
def original(root):
    path=Path(root)/'scripts/public_filebytes_build.py';raw=path.read_bytes()
    require(pin(raw)==ORIGINAL_HELPER,'unchanged original source reader differs')
    spec=importlib.util.spec_from_file_location('_rea_complete_original_source_reader',path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    require(pin(module.read_source(root,'scripts/public_filebytes_build.py')[0])==ORIGINAL_HELPER,
            'original source reader changed during loading')
    return module
def profile(root):
    old=original(root);raw,mode=old.read_source(root,PROFILE)
    require(pin(raw)=={'bytes':PROFILE_BYTES,'sha256':PROFILE_SHA256} and mode=='100644',
            'fixed REA generation authority differs')
    data=json.loads(raw,object_pairs_hook=unique)
    require(data['schema']=='hepta.runtime.rea-verify-source-generation.v1'
            and data['baseline_commit']==PREVIOUS_COMMIT
            and data['baseline_binding']==PREVIOUS_BINDING
            and data['baseline_source_count']==PREVIOUS_SOURCE_COUNT,
            'complete predecessor generation differs')
    require(data['baseline_binding_path']==AUTHOR+'/baseline/native/runtime_mcp_sources.json',
            'predecessor binding physical path differs')
    binding_raw,binding_mode=old.read_source(root,data['baseline_binding_path'])
    require(pin(binding_raw)==PREVIOUS_BINDING and binding_mode=='100644',
            'complete predecessor binding differs')
    binding=json.loads(binding_raw,object_pairs_hook=unique)
    require(binding['schema']=='hepta.runtime.public-source-closure.v2'
            and len(binding['sources'])==PREVIOUS_SOURCE_COUNT,
            'predecessor binding source extent differs')
    require(set(data['baseline_modes'])==set(binding['sources'])
            and set(data['changed_baseline_inputs'])==set(data['changed_current_inputs'])
            and set(data['changed_baseline_inputs'])<=set(binding['sources']),
            'complete predecessor mode or changed-source domain differs')
    files={}
    for name,identity in sorted(binding['sources'].items()):
        old.canonical(name)
        mode=data['baseline_modes'][name]
        require(mode in ('100644','100755'),'predecessor source mode differs')
        physical=name
        if name in data['changed_baseline_inputs']:
            row=data['changed_baseline_inputs'][name]
            physical=AUTHOR+'/baseline/'+name
            require(row=={'physical':physical,'mode':mode,**identity},
                    'complete predecessor inverse differs: '+name)
        files[name]={'physical':physical,'mode':mode,**identity}
    files['native/runtime_mcp_sources.json']={
        'physical':data['baseline_binding_path'],'mode':'100644',**PREVIOUS_BINDING}
    products=data['native_products'];authors=data['native_authors']
    require(len(products)==12 and len(set(products))==12 and len(authors)==6,
            'complete six-author/twelve-product generation differs')
    supplied=[]
    for row in authors:
        old.canonical(row['script'])
        require(row['root_option'] in ('--source','--runtime','--source-root') and len(row['products'])==2
                and row['output_directory'] in ('','native'),
                'native author invocation profile differs')
        require(row['script'].startswith('authoring/') and row['script'].endswith('.py'),
                'native author script is outside source domain')
        supplied.extend(row['products'])
    require(sorted(supplied)==sorted(products),'native author product partition differs')
    for name in products:
        old.canonical(name);require(name.startswith('native/'),'native product path differs')
    return data,{'commit':PREVIOUS_COMMIT,'source_count':PREVIOUS_SOURCE_COUNT,
                 'binding':PREVIOUS_BINDING,'files':files}
def inventory(root,previous):
    return original(root).inventory(root,previous)
def verify_current(root):
    old=original(root);raw,mode=old.read_source(root,'native/runtime_mcp_sources.json')
    require(mode=='100644','current source binding mode differs')
    data=json.loads(raw,object_pairs_hook=unique)
    require(data['schema']=='hepta.runtime.public-source-closure.v2'
            and len(data['sources'])>PREVIOUS_SOURCE_COUNT,'current source generation is incomplete')
    seen={}
    for name,expected in sorted(data['sources'].items()):
        body,mode=old.read_source(root,name)
        require(pin(body)==expected,'current complete source differs: '+name)
        seen[name]={'mode':mode,**pin(body)}
    return {'binding':pin(raw),'files':seen}
def materialize_previous(root,destination):
    root=Path(root).resolve(strict=True);destination=Path(destination).absolute()
    data,previous=profile(root);old=original(root);before=inventory(root,previous)
    require(destination.parent.resolve(strict=True)==destination.parent,'predecessor view parent is not physical')
    destination.mkdir(mode=0o700,exist_ok=False)
    for name,row in sorted(previous['files'].items()):
        raw,mode=old.read_source(root,row['physical'])
        require(pin(raw)=={k:row[k] for k in ('bytes','sha256')} and mode==row['mode'],
                'predecessor source changed before materialization')
        target=destination/name;target.parent.mkdir(parents=True,exist_ok=True)
        with target.open('xb') as output:output.write(raw)
        target.chmod(0o755 if mode=='100755' else 0o644)
    old.verify_view(destination,previous)
    require(inventory(root,previous)==before,'predecessor changed during complete materialization')
    return previous
def admit(root,previous_view=None):
    root=Path(root).resolve(strict=True);data,previous=profile(root)
    before=inventory(root,previous);old=original(root)
    for name,row in data['changed_current_inputs'].items():
        raw,mode=old.read_source(root,name)
        require({'mode':mode,**pin(raw)}==row,'current authored transition differs: '+name)
    if previous_view is not None:
        old.verify_view(Path(previous_view),previous)
    require(inventory(root,previous)==before,'complete predecessor changed during admission')
    return {'generation':{'bytes':PROFILE_BYTES,'sha256':PROFILE_SHA256},
            'baseline_commit':PREVIOUS_COMMIT,'baseline_binding':PREVIOUS_BINDING,
            'baseline_source_count':PREVIOUS_SOURCE_COUNT,
            'changed_baseline_inputs':sorted(data['changed_baseline_inputs']),
            'complete_predecessor_byte_and_mode_inverse':True}
def source_paths(root):
    data,previous=profile(root);old=original(root)
    paths={PROFILE,'scripts/rea_verify_source_reproduction.py',*data['native_products'],
           *(row['physical'] for row in previous['files'].values()),
           *data['original_rust_inputs']}
    for directory_name in sorted({AUTHOR,*(str(Path(row['script']).parent) for row in data['native_authors'])}):
        old.canonical(directory_name);directory=Path(root)/directory_name
        require(directory.is_dir() and directory.resolve()==directory,'native author directory is not physical')
        paths.update(path.relative_to(root).as_posix() for path in directory.rglob('*')
                     if path.is_file() and '__pycache__' not in path.parts)
    return sorted(paths)
def reproduce_sources(root,hepta,folder):
    root=Path(root).resolve(strict=True);hepta=Path(hepta).resolve(strict=True)
    folder=Path(folder).resolve(strict=True);old=original(root)
    data,previous=profile(root);before=verify_current(root);transition=admit(root)
    for name,expected in data['original_rust_inputs'].items():
        raw,mode=old.read_source(root,name)
        require({'mode':mode,**pin(raw)}==expected,'original Rust source differs: '+name)
    out=folder/'rea-source-reproduction';out.mkdir(mode=0o700,exist_ok=False)
    view=out/'previous-source';materialize_previous(root,view)
    original_check=old.original_source_check(view,previous)
    previous_folder=out/'previous-author';previous_folder.mkdir()
    previous_receipt=old.reproduce_sources(view,hepta,previous_folder)
    prior_raw=Path(previous_receipt['path']).read_bytes();prior=json.loads(prior_raw)
    require(prior['status']=='PASS' and prior['product_count']==27 and len(prior['products'])==27
            and prior['all_installed_product_bytes_equal']
            and prior['source_before_after_equal'] and prior['original_source_views_verified'],
            'unchanged predecessor authors did not reproduce their products')
    # The complete original author receipt is retained and admitted unchanged.
    authored=[];product_identities={}
    for index,row in enumerate(data['native_authors']):
        destination=out/('native-author-'+str(index))
        command=[sys.executable,'-I','-B',str(root/row['script']),row['root_option'],str(root),
                 '--hepta',str(hepta),'--output',str(destination)]
        stdout=out/('author-'+str(index)+'.stdout');stderr=out/('author-'+str(index)+'.stderr')
        start=time.monotonic()
        with stdout.open('xb') as output,stderr.open('xb') as errors:
            result=subprocess.run(command,cwd=root,stdin=subprocess.DEVNULL,stdout=output,stderr=errors,check=False)
        process={'command':command,'returncode':result.returncode,'seconds':time.monotonic()-start,
                 'stdout':pin(stdout.read_bytes()),'stderr':pin(stderr.read_bytes())}
        (out/('author-'+str(index)+'.process.json')).write_bytes(encode(process))
        require(result.returncode==0 and process['stderr']['bytes']==0,
                'current native author failed; complete streams retained: '+row['script'])
        product_paths={name:(str(Path(row['output_directory'])/Path(name).name) if row['output_directory'] else Path(name).name)
                       for name in row['products']}
        actual=sorted(p.relative_to(destination).as_posix() for p in (destination/row['output_directory']).iterdir() if p.is_file())
        require(actual==sorted(product_paths.values()),'native author installed product extent differs')
        for name in row['products']:
            expected,mode=old.read_source(root,name);generated,generated_mode=old.read_source(destination,product_paths[name])
            require(expected==generated and mode==generated_mode=='100644',
                    'complete native authored product differs: '+name)
            product_identities[name]=pin(expected)
        authored.append({'script':row['script'],'process':process,'products':row['products'],
                         'output_directory':row['output_directory'],'product_paths':product_paths})
    old.verify_view(view,previous)
    require(old.original_source_check(view,previous)==original_check,'predecessor source check changed after reproduction')
    require(verify_current(root)==before and admit(root,view)==transition,'complete source changed during reproduction')
    report={'schema':'hepta.runtime.rea-verify-source-reproduction.v1','status':'PASS',
            'generation':transition,'previous_source':str(view),'previous_source_check':original_check,
            'previous_author_reproduction':previous_receipt,'native_authors':authored,
            'native_products':product_identities,'native_product_count':len(product_identities),
            'all_installed_product_bytes_equal':True,'source_before_after_equal':True,
            'original_source_views_verified':True,'current_source_binding':before['binding'],
            'current_source_count':len(before['files']),'native_executed':False,
            'public_route_qualified':False,'whole_runtime_replaced':False}
    raw=encode(report);path=out/'REPRODUCTION.json'
    with path.open('xb') as output:output.write(raw)
    return {'path':str(path),**pin(raw)}
