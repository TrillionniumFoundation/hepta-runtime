#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Whole original Root fixture builder inverse, append three real Core images."""
import argparse
import ast
import hashlib
from pathlib import Path
import sys
from types import ModuleType

ORIGINAL='226a3f1ead25cf50f0b5c5724a3da4a75eb682d67a47b944e8129ff7563a730b'

def derive(raw):
    assert hashlib.sha256(raw).hexdigest()==ORIGINAL
    before=raw.decode();edits=[];text=before
    def change(old,new):
        nonlocal text
        assert text.count(old)==1,old
        text=text.replace(old,new);edits.append(dict(before=old,after=new))
    change('import os\n','import os\nimport shlex\nimport shutil\n')
    change("PRIOR='851761cd490468c9a5d7b1b1a5eb3b26c614990a04d92fa228eb19422d05ca3d'",
        "PRIOR='591854426fe16a8cd3f633b2e0a33b47a676be65ee4b0d315fb302f5ed5ee43f'")
    change("('prior','images','profile-images','prior-source','source','support','hepta','output')",
        "('prior','images','agent-images','profile-images','prior-source','source','support','hepta','output')")
    change("schema='hepta.runtime.pool-private-root-installed-fixture-build.v1'",
        "schema='hepta.runtime.pool-core-installed-fixture-build.v1'")
    change('        guard.capture(a.support);guard.capture(Path(__file__));guard.capture(Path(sys.executable).resolve(strict=True))',
        '        guard.capture(a.support);guard.capture(Path(__file__));guard.capture(Path(sys.executable).resolve(strict=True))\n'
        '        guard.capture(_CORE_WRAPPER);assert guard.capture(Path(__file__))==_CORE_BUILDER\n'
        "        support.write(a.output/'BUILDER_PROJECTION.json',_CORE_PROOF);guard.capture(a.output/'BUILDER_PROJECTION.json')")
    change("images=original.admit_prior(a.images/'RESULT.json',support,guard)",
        "images=original.admit_prior(a.images/'RESULT.json',support,guard,'ef3c761cfc44e3be6362dbeae0f42532aad7eae3530267ebbaa32a8c2e732f54')\n"
        "        agent=original.admit_prior(a.agent_images/'RESULT.json',support,guard,'2504ca3bb728af25557d686a3793fa930202dbf2bffbfd57a99847c7a9c8dc1b')")
    change("assert images['schema']=='hepta.runtime.pool-private-root-images.v1' and set(images['components'])=={'root','entropy'}",
        "assert images['schema']=='hepta.runtime.pool-core-native-images.v1' and set(images['components'])=={'core','validation'}\n"
        "        assert set(agent['components'])=={'agent','directory','policy','sha_stream','error_text','metadata'}")
    change('assert len(old_paths)==175','assert len(old_paths)==177')
    change("projection_path=a.source/'pool_private_root_fixture_projection.py'","projection_path=a.source/'pool_core_fixture_projection.py'")
    change("extension=guard.capture(a.source/'pool_private_root_fixture.S')","extension=guard.capture(a.source/'pool_core_installed_fixture.S')")
    change("for name in ('pool_private_root_native_bridge','pool_entropy_native_bridge'):",
        "for name in ('pool_validation_native_bridge','pool_core_verification_native_bridge'):")
    change("units.append(guard.capture(Path(row['assembly']),row['compiler_output']))",
        "units.append((guard.capture(Path(row['assembly']),row['compiler_output']),True))")
    change('        combined,composition=projection.append_units(prefix,units,before_projection)',
        "        row=agent['translations']['pool_agent_snapshot_native_bridge'];assert row['replay_identical'] is True\n"
        "        units.append((guard.capture(Path(row['assembly']),row['compiler_output']),True))\n"
        "        units.append((guard.capture(Path(images['getter_assembly']),images['getter_identity']),False))\n"
        "        units.append((guard.capture(Path(images['source'])/'pool_core_raw_clone.S'),False))\n"
        "        cc=Path(shutil.which('cc')).resolve(strict=True);guard.capture(cc)\n"
        "        commands.run('fixture-cc-version',[cc,'--version'],timeout=30)\n"
        "        for tool in ('cc1','collect2'):\n"
        "            actual=commands.run('fixture-cc-'+tool,[cc,'-print-prog-name='+tool],timeout=30)\n"
        "            guard.capture(Path(actual.decode().strip()).resolve(strict=True))\n"
        "        fixture=a.source/'pool_core_installed_fixture.c';guard.capture(fixture)\n"
        "        flags=['-std=c11','-O2','-ffreestanding','-fno-builtin','-fPIC','-fno-stack-protector',\n"
        "            '-fno-asynchronous-unwind-tables','-fno-unwind-tables','-fno-ident','-fno-tree-loop-distribute-patterns','-fno-tree-slp-vectorize',\n"
        "            '-Wall','-Wextra','-Werror','-Wno-unused-function','-I'+images['source']]\n"
        "        dependencies=commands.run('fixture-dependencies',[cc,*flags,'-M','-MT','hia_input',fixture],timeout=30).decode().replace('\\\\\\n',' ')\n"
        "        assert dependencies.startswith('hia_input:')\n"
        "        for path in shlex.split(dependencies.split(':',1)[1]):guard.capture(Path(path).resolve(strict=True))\n"
        "        compiled=[]\n"
        "        for index in range(2):\n"
        "            target=a.output/('pool_core_installed_fixture-'+str(index)+'.S')\n"
        "            commands.run('fixture-compile-'+str(index),[cc,*flags,'-S',fixture,'-o',target],timeout=60)\n"
        "            compiled.append(guard.capture(target))\n"
        "        assert compiled[0]==compiled[1];units.append((compiled[0],True))\n"
        '        combined,composition=projection.append_units(prefix,units,before_projection)')
    change('original_175_images_and_all_previous_functions_retained=True','original_177_images_and_all_previous_functions_retained=True')
    change('tables_count=dict(original.TABLES,pool_capability_fixture_images=10)',
        'tables_count=dict(original.TABLES,pool_capability_fixture_images=10,pool_private_root_fixture_images=6)')
    change('assert 0<=index<175','assert 0<=index<177')
    change("('runtime_extract_body_images','extract_images'),('pool_capability_fixture_images','pool_profile_images')):",
        "('runtime_extract_body_images','extract_images'),('pool_capability_fixture_images','pool_profile_images'),\n"
        "            ('pool_private_root_fixture_images','pool_root_images')):")
    old="""        additions=[Path(images['components'][role]['image']) for role in ('root','entropy')]
        for role,path in zip(('root','entropy'),additions,strict=True):guard.capture(path,images['components'][role]['image_identity'])
        physical={path:['retained_'+str(i)] for i,path in enumerate(old_paths)}
        assert len(physical)==175
        for role,path in zip(('root','entropy'),additions,strict=True):
            assert path not in physical;physical[path]=['pool_private_'+role]
        root_images=additions+[Path(profile['components'][role]['image']) for role in ('policy','directory','metadata','error_text')]
        root_indices=[175,176]+[old_paths.index(path) for path in root_images[2:]]
        assert root_indices==[175,176,154,152,157,156]
"""
    new="""        additions=[Path(images['components'][role]['image']) for role in ('core','validation')]+[Path(agent['components']['agent']['image'])]
        for role,path in zip(('core','validation'),additions[:2],strict=True):guard.capture(path,images['components'][role]['image_identity'])
        guard.capture(additions[2],agent['components']['agent']['image_identity'])
        physical={path:['retained_'+str(i)] for i,path in enumerate(old_paths)}
        assert len(physical)==177
        for role,path in zip(('core','validation','agent'),additions,strict=True):
            assert path not in physical;physical[path]=['pool_core_'+role]
        core_images=additions+[Path(profile['components'][role]['image']) for role in ('directory','policy','sha_stream','error_text','metadata')]
        for role,path in zip(('directory','policy','sha_stream','error_text','metadata'),core_images[3:],strict=True):
            assert guard.capture(path)==guard.capture(Path(agent['components'][role]['image']),agent['components'][role]['image_identity'])
        core_indices=[177,178,179]+[old_paths.index(path) for path in core_images[3:]]
        assert core_indices==[177,178,179,152,154,155,156,157]
"""
    change(old,new)
    change("a.prior/'text_editor_create_private_pack_profile.py'","a.prior/'text_editor_create_private_pack_root.py'")
    change("before='*,create_images,body_images,authority_images,batch_images,extract_images,pool_profile_images):'",
        "before='*,create_images,body_images,authority_images,batch_images,extract_images,pool_profile_images,pool_root_images):'")
    change("after='*,create_images,body_images,authority_images,batch_images,extract_images,pool_profile_images,pool_root_images):'",
        "after='*,create_images,body_images,authority_images,batch_images,extract_images,pool_profile_images,pool_root_images,pool_core_images):'")
    change("len(pool_root_images)!=6:raise ValueError('private Root table differs')","len(pool_core_images)!=8:raise ValueError('private Core table differs')")
    change("enumerate(pool_root_images):patches.append((1,256+symbols['pool_private_root_fixture_images']+slot*8,indices[image]))",
        "enumerate(pool_core_images):patches.append((1,256+symbols['pool_core_fixture_images']+slot*8,indices[image]))")
    change("pack_copy=a.output/'text_editor_create_private_pack_root.py'","pack_copy=a.output/'text_editor_create_private_pack_core.py'")
    change('**kwargs,pool_root_images=root_images)','**kwargs,pool_core_images=core_images)')
    change("new_symbols['pool_private_root_fixture_images']+i*8,index] for i,index in enumerate(root_indices)",
        "new_symbols['pool_core_fixture_images']+i*8,index] for i,index in enumerate(core_indices)")
    change("a.output/'pool-private-root-installed-fixture.elf'","a.output/'pool-core-installed-fixture.elf'")
    change('original_physical_members=175,additional_private_root_members=2','original_physical_members=177,additional_core_members=3')
    change('root_table_indices=root_indices','core_table_indices=core_indices')
    change("query_serial_scope='same original single fixture thread; no public worker coordination claim'",
        "query_serial_scope='actual Core workers and owner share the same installed engine lease; old selectors reject while Core lives; no public coordination claim',\n"
        "            core_behavior_qualified=False,private_scheduler_capability=True")
    restored=text
    for row in reversed(edits):
        assert restored.count(row['after'])==1,row['after'];restored=restored.replace(row['after'],row['before'])
    assert restored==before;ast.parse(text)
    pin=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
    return text.encode(),dict(original=pin(raw),projection=pin(text.encode()),changes=edits,whole_inverse_exact=True)

def main():
    parser=argparse.ArgumentParser(add_help=False);parser.add_argument('--root-builder',type=Path,required=True)
    args,remaining=parser.parse_known_args();builder=args.root_builder.resolve(strict=True)
    raw=builder.read_bytes();projected,proof=derive(raw)
    module=ModuleType('pool_core_original_installed_packer');module.__file__=str(builder)
    module._CORE_WRAPPER=Path(__file__).resolve();module._CORE_BUILDER=raw;module._CORE_PROOF=proof
    exec(compile(projected,str(builder),'exec',dont_inherit=True),module.__dict__)
    sys.argv=[str(Path(__file__)),*remaining];module.main()

if __name__=='__main__':
    sys.dont_write_bytecode=True;main()
