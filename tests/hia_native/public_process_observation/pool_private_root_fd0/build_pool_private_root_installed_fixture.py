#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Append Root/entropy to the complete actual 175-image installed Profile graph."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import time
import traceback
from types import ModuleType

SUPPORT='834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60'
PRIOR='851761cd490468c9a5d7b1b1a5eb3b26c614990a04d92fa228eb19422d05ca3d'
MANIFEST='4abbd5e34a5770a8d5018bf8c88734be1e7487ed43acc8d85168828d6b1044fa'
BUILDER='4009c206bd40765aa118e142feb0d5c0c088d4ed85398572b1d7e73719f55887'

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('prior','images','profile-images','prior-source','source','support','hepta','output'):
        p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args()
    for name,value in vars(a).items():setattr(a,name,value.absolute() if name=='output' else value.resolve(strict=True))
    a.output.mkdir(mode=0o700);os.umask(0o022)
    tmp=a.output/'tmp';tmp.mkdir(mode=0o700);os.environ['TMPDIR']=str(tmp)
    raw=a.support.read_bytes();assert hashlib.sha256(raw).hexdigest()==SUPPORT
    support=ModuleType('private_root_pack_custody');support.__file__=str(a.support)
    exec(compile(raw,str(a.support),'exec',dont_inherit=True),support.__dict__)
    guard=support.Guard();commands=support.Commands(a.output,guard);started=time.monotonic()
    result=dict(schema='hepta.runtime.pool-private-root-installed-fixture-build.v1',status='FAIL',
        private_root_behavior_qualified=False,public_pool_qualified=False,whole_runtime_qualified=False,fd0_test_transport_only=True)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        guard.capture(a.support);guard.capture(Path(__file__));guard.capture(Path(sys.executable).resolve(strict=True))
        path=a.prior_source/'build_pool_profile_installed_fixture.py';raw=guard.capture(path)
        assert support.pin(raw)['sha256']==BUILDER
        original=support.module('private_root_original_profile_builder',path,raw)
        prior=original.admit_prior(a.prior/'RESULT.json',support,guard,PRIOR)
        images=original.admit_prior(a.images/'RESULT.json',support,guard)
        profile=original.admit_prior(a.profile_images/'RESULT.json',support,guard)
        assert images['schema']=='hepta.runtime.pool-private-root-images.v1' and set(images['components'])=={'root','entropy'}
        assert set(profile['components'])==set(original.ROLES)
        for name in ('pool_profile_native_support.h','pool_profile_capability_native_bridge.h','pool_profile_directory_native_bridge.h'):
            assert guard.capture(Path(images['source'])/name)==guard.capture(Path(profile['source'])/name)
        manifest_paths=[Path(k) for k,v in prior['inputs'].items() if v['sha256']==MANIFEST]
        assert len(manifest_paths)==1
        manifest=json.loads(guard.capture(manifest_paths[0]));source_root=Path(manifest['source_root'])
        guard.tree(source_root)
        old_paths=list(map(Path,prior['pack']['image_sources']));assert len(old_paths)==175
        assert old_paths[:148]==list(map(Path,manifest['pack']['image_sources']))
        assert old_paths[148:158]==[Path(profile['components'][name]['image']) for name in original.ROLES]
        old_raw=[guard.capture(path) for path in old_paths]
        pp=a.prior_source/'pool_profile_installed_fixture_projection.py'
        before_projection=support.module('root_prior_unit_projection',pp,guard.capture(pp))
        projection_path=a.source/'pool_private_root_fixture_projection.py'
        projection=support.module('root_fixture_projection',projection_path,guard.capture(projection_path))
        extension=guard.capture(a.source/'pool_private_root_fixture.S')
        prefix,prefix_proof=projection.derive(guard.capture(a.prior/'combined.S'),extension)
        units=[]
        for name in ('pool_private_root_native_bridge','pool_entropy_native_bridge'):
            row=images['translations'][name];assert row['replay_identical'] is True
            units.append(guard.capture(Path(row['assembly']),row['compiler_output']))
        combined,composition=projection.append_units(prefix,units,before_projection)
        (a.output/'combined.S').write_bytes(combined);guard.capture(a.output/'combined.S')
        support.write(a.output/'SOURCE_PROJECTION.json',dict(prefix=prefix_proof,composition=composition,
            combined=support.pin(combined),original_175_images_and_all_previous_functions_retained=True))
        guard.capture(a.output/'SOURCE_PROJECTION.json')
        commands.run('assemble',['as','--64','-o',a.output/'bridge.o',a.output/'combined.S'],timeout=60)
        new_symbols=original.symbols(guard.capture(a.output/'bridge.o'))
        old_object=guard.capture(a.prior/'bridge.o')
        old_symbols=original.symbols(old_object);old_globals=original.symbols(old_object,globals_only=True)
        tables_count=dict(original.TABLES,pool_capability_fixture_images=10)
        tables={name:{} for name in tables_count};configuration={};mapped=[]
        for kind,at,index in prior['pack']['fixed_patches']:
            assert 0<=index<175
            selected=old_paths[index]
            if kind==2:
                keys=[n for n,v in old_symbols.items() if n.endswith('_call_displacement') and v+256==at]
                selected_names=keys if len(keys)==1 else [n for n in keys if n in old_globals]
                assert len(selected_names)==1,(at,keys,selected_names)
                name=selected_names[0]
                assert all(new_symbols[alias]==new_symbols[name] for alias in keys)
                configuration[name.removesuffix('_call_displacement')]=selected
                target=256+new_symbols[name]
            else:
                assert kind==1
                keys=[name for name,slots in tables_count.items() if 0<=at-256-old_symbols[name]<slots*8 and (at-256-old_symbols[name])%8==0]
                assert len(keys)==1,(at,keys)
                name=keys[0];slot=(at-256-old_symbols[name])//8
                assert slot not in tables[name];tables[name][slot]=selected
                target=256+new_symbols[name]+slot*8
            mapped.append([kind,target,index])
        kwargs={}
        for name,key in (('runtime_text_create_images','create_images'),('runtime_text_body_images','body_images'),
            ('runtime_authority_images','authority_images'),('runtime_batch_body_images','batch_images'),
            ('runtime_extract_body_images','extract_images'),('pool_capability_fixture_images','pool_profile_images')):
            assert set(tables[name])==set(range(tables_count[name]))
            kwargs[key]=[tables[name][i] for i in range(tables_count[name])]
        view_slots=manifest['view_table'];assert set(tables['runtime_grow_view_images'])==set(range(len(view_slots)))
        view_images={}
        for i,name in enumerate(view_slots):
            image=tables['runtime_grow_view_images'][i]
            assert name not in view_images or view_images[name]==image
            view_images[name]=image
        additions=[Path(images['components'][role]['image']) for role in ('root','entropy')]
        for role,path in zip(('root','entropy'),additions,strict=True):guard.capture(path,images['components'][role]['image_identity'])
        physical={path:['retained_'+str(i)] for i,path in enumerate(old_paths)}
        assert len(physical)==175
        for role,path in zip(('root','entropy'),additions,strict=True):
            assert path not in physical;physical[path]=['pool_private_'+role]
        root_images=additions+[Path(profile['components'][role]['image']) for role in ('policy','directory','metadata','error_text')]
        root_indices=[175,176]+[old_paths.index(path) for path in root_images[2:]]
        assert root_indices==[175,176,154,152,157,156]
        pack_path=a.prior/'text_editor_create_private_pack_profile.py'
        pack_source=guard.capture(pack_path).decode()
        before='*,create_images,body_images,authority_images,batch_images,extract_images,pool_profile_images):'
        after='*,create_images,body_images,authority_images,batch_images,extract_images,pool_profile_images,pool_root_images):'
        assert pack_source.count(before)==1
        new_pack=pack_source.replace(before,after)
        needle='    raw_images=[image.read_bytes() for image in ordered]\n'
        addition=("    if len(pool_root_images)!=6:raise ValueError('private Root table differs')\n"
            "    for slot,image in enumerate(pool_root_images):patches.append((1,256+symbols['pool_private_root_fixture_images']+slot*8,indices[image]))\n")
        assert new_pack.count(needle)==1
        new_pack=new_pack.replace(needle,addition+needle)
        assert new_pack.replace(addition+needle,needle).replace(after,before)==pack_source
        pack_copy=a.output/'text_editor_create_private_pack_root.py';pack_copy.write_text(new_pack);guard.capture(pack_copy)
        sys.path.insert(0,str(source_root/'scripts'))
        native_path=source_root/'scripts/hia_native_build.py'
        native_module=support.module('root_original_native_build',native_path,guard.capture(native_path))
        native=native_module.NativeBuild(a.hepta,a.output/'native-build')
        pack=support.module('root_original_packer',pack_copy,guard.capture(pack_copy))
        def execute(out,label,argv,timeout):
            stdout=commands.run(label,argv,cwd=source_root,timeout=timeout);row=commands.rows[-1]
            (out/(label+'.stdout')).write_bytes(stdout)
            (out/(label+'.stderr')).write_bytes(guard.capture(Path(row['stderr']['path'])))
            guard.capture(out/(label+'.stdout'));guard.capture(out/(label+'.stderr'));return row
        elf,link,packed,processes=pack.pack(a.output,native,physical,configuration,tables['grow_fixture_images'],
            view_images,view_slots,execute,source_root,**kwargs,pool_root_images=root_images)
        assert [list(row) for row in packed['fixed_patches']]==mapped+[[1,256+new_symbols['pool_private_root_fixture_images']+i*8,index] for i,index in enumerate(root_indices)]
        assert packed['image_sources']==list(map(str,old_paths+additions))
        for i,raw in enumerate(old_raw+[guard.capture(path) for path in additions]):
            offset=packed['image_offsets'][i];assert elf[offset:offset+len(raw)]==raw
        executable=a.output/'pool-private-root-installed-fixture.elf';executable.write_bytes(elf);executable.chmod(0o500);guard.capture(executable)
        headers=commands.run('headers',['readelf','-lW',executable],timeout=30)
        assert b'INTERP' not in headers and b'RWE' not in headers and b'GNU_STACK' in headers
        native._recheck()
        for imported in tuple(sys.modules.values()):
            filename=getattr(imported,'__file__',None)
            if filename and Path(filename).is_file():
                path=Path(filename).resolve(strict=True)
                if path.is_relative_to(source_root) or path.is_relative_to(a.hepta) or path.is_relative_to(a.source) or path.is_relative_to(a.prior_source):guard.capture(path)
        guard.tree(a.output/'native-build')
        for filename in ('link.input.bin','linked-prefix.elf','link.receipt.json','pack.input.bin','pack.output.bin','pack.workspace.bin','pack.receipt.json'):guard.capture(a.output/filename)
        support.write(a.output/'COMMANDS.json',commands.rows)
        assert json.loads(guard.capture(a.output/'COMMANDS.json'))==commands.rows
        guard.recheck()
        result.update(status='PASS',executable=str(executable),executable_identity=support.pin(elf),
            original_physical_members=175,additional_private_root_members=2,all_original_images_whole_bytes_preserved=True,
            prior_report=support.pin(guard.capture(a.prior/'RESULT.json')),root_table_indices=root_indices,
            source_projection=support.pin(guard.capture(a.output/'SOURCE_PROJECTION.json')),
            packer_whole_inverse_exact=True,original_linker_and_packer_executed=True,link=link,pack=packed,
            inputs=guard.identities(),all_inputs_terminal_reread=True,
            query_serial_scope='same original single fixture thread; no public worker coordination claim')
    except BaseException:
        result['traceback']=traceback.format_exc();raise
    finally:
        result['elapsed_seconds']=time.monotonic()-started
        support.write(a.output/'RESULT.json',result)
        print(json.dumps(dict(status=result['status'],elapsed=result['elapsed_seconds'])),flush=True)

if __name__=='__main__':
    sys.dont_write_bytecode=True
    main()
