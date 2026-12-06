#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Append private Profile calls to the complete original installed graph."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import sys
import time
import traceback
from types import ModuleType

SUPPORT = "834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60"
PRIOR_REPORT = "b595416d05eb82492f9087b4d91091346681922622f0dce49a00766d06d558c4"
PRIOR_MANIFEST = "4abbd5e34a5770a8d5018bf8c88734be1e7487ed43acc8d85168828d6b1044fa"
ROLES = ("capability", "specification", "file", "resolution", "directory", "hosts",
         "policy", "sha_stream", "error_text", "metadata")
TABLES = {"grow_fixture_images": 98, "runtime_grow_view_images": 19,
    "runtime_text_create_images": 7, "runtime_text_body_images": 12,
    "runtime_authority_images": 9, "runtime_batch_body_images": 14,
    "runtime_extract_body_images": 14}

def symbols(raw, globals_only=False):
    assert raw[:6] == b"\x7fELF\x02\x01"
    shoff = struct.unpack_from("<Q",raw,40)[0]
    count = struct.unpack_from("<H",raw,60)[0]
    sections=[struct.unpack_from("<IIQQQQIIQQ",raw,shoff+i*64) for i in range(count)]
    names=sections[struct.unpack_from("<H",raw,62)[0]]
    text=raw[names[4]:names[4]+names[5]]
    labels=[text[h[0]:text.index(0,h[0])].decode() for h in sections]
    text_index=labels.index(".text")
    allocated=[(labels[i],h[2]) for i,h in enumerate(sections) if h[2]&2 and h[5]]
    assert allocated==[(".text",6)],allocated
    result={}
    for h in sections:
        if h[1]!=2:continue
        names=sections[h[6]];strings=raw[names[4]:names[4]+names[5]]
        for at in range(h[4],h[4]+h[5],24):
            name,info,other,section,value,size=struct.unpack_from("<IBBHQQ",raw,at)
            if section==text_index and (not globals_only or info >> 4 == 1):
                key=strings[name:strings.index(0,name)].decode()
                assert key not in result or result[key]==value
                result[key]=value
    return result

def admit_prior(path, support, guard, expected=None):
    raw=guard.capture(path)
    if expected:assert support.pin(raw)["sha256"]==expected
    report=json.loads(raw)
    assert report["status"]=="PASS" and report["all_inputs_terminal_reread"] is True
    for filename,row in report["inputs"].items():
        data=guard.capture(Path(filename),{key:row[key] for key in ("bytes","sha256")})
        assert guard.files[Path(filename)]==row,filename
    return report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("prior", "images", "current-config", "hepta", "source", "support", "output"):
        parser.add_argument("--"+name,type=Path,required=True)
    a=parser.parse_args()
    for name in ("prior","images","current_config","hepta","source","support"):
        setattr(a,name,getattr(a,name).resolve(strict=True))
    a.output=a.output.absolute();a.output.mkdir(mode=0o700);os.umask(0o022)
    temp=a.output/"tmp";temp.mkdir(mode=0o700);os.environ["TMPDIR"]=str(temp)
    raw=a.support.read_bytes();assert hashlib.sha256(raw).hexdigest()==SUPPORT
    support=ModuleType("pool_capability_link_custody");support.__file__=str(a.support)
    exec(compile(raw,str(a.support),"exec",dont_inherit=True),support.__dict__)
    guard=support.Guard();commands=support.Commands(a.output,guard);started=time.monotonic()
    result=dict(schema="hepta.runtime.pool-profile-installed-fixture-build.v1",status="FAIL",
        full_profile_behavior_qualified=False,actual_installed_query_qualified=False,public_pool_qualified=False)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        guard.capture(a.support);guard.capture(Path(__file__));guard.capture(Path(sys.executable).resolve(strict=True))
        prior=admit_prior(a.prior/"RESULT.json",support,guard,PRIOR_REPORT)
        images=admit_prior(a.images/"RESULT.json",support,guard)
        assert set(images["components"])==set(ROLES)
        current=admit_prior(a.current_config/"RESULT.json",support,guard)
        assert current["schema"]=="hepta.runtime.pool-current-config-construction.v1"
        assert current["complete_current_config_members"]==17
        manifest_path=Path(prior["original_fixture_manifest"])
        raw=guard.capture(manifest_path);assert support.pin(raw)["sha256"]==PRIOR_MANIFEST
        manifest=json.loads(raw);base=manifest_path.parent
        source_root=Path(manifest["source_root"])
        guard.tree(source_root)
        assert manifest["physical_images"]==148 and len(manifest["pack"]["image_sources"])==148
        assert manifest["actual_fixture_private_selectors"] is not None
        config_names=[row[0] for row in current["rows"]]
        assert len(config_names)==17 and config_names==manifest["config_table"]
        assert set(current["components"])==set(config_names)
        projection_path=a.source/"pool_profile_installed_fixture_projection.py"
        projection=support.module("pool_profile_full_fixture_projection",projection_path,guard.capture(projection_path))
        extension=guard.capture(a.source/"pool_profile_installed_fixture.S")
        prefix,prefix_proof=projection.derive_fixture(guard.capture(base/"combined.S"),extension)
        fresh_source=Path(images["source"])
        units=[]
        for stem in ("pool_profile_file_native_bridge","pool_system_resolution_native_bridge",
                     "pool_profile_directory_native_bridge","pool_profile_capability_native_bridge"):
            row=images["translations"][stem]
            raw=guard.capture(Path(row["assembly"]),row["compiler_output"])
            assert row["replay_identical"] is True
            units.append((raw,True))
        for name in ("statx_availability_native_bridge.S","statx_metadata_native_bridge.S",
                     "pool_profile_installed_query_bridge.S"):
            units.append((guard.capture(fresh_source/name),False))
        combined,composition_proof=projection.compose(prefix,units)
        path=a.output/"combined.S";path.write_bytes(combined);guard.capture(path)
        support.write(a.output/"SOURCE_PROJECTION.json",dict(prefix=prefix_proof,composition=composition_proof,
            combined=support.pin(combined),production_source_units_unchanged=True))
        guard.capture(a.output/"SOURCE_PROJECTION.json")
        commands.run("assemble",["as","--64","-o",a.output/"bridge.o",path],timeout=60)
        obj=guard.capture(a.output/"bridge.o")
        new_symbols=symbols(obj)
        old_object=guard.capture(base/"bridge.o")
        old_symbols=symbols(old_object)
        old_global_symbols=symbols(old_object,globals_only=True)
        old_sources=list(map(Path,manifest["pack"]["image_sources"]))
        old_raw=[guard.capture(path) for path in old_sources]
        replacements={}; config_proof=[]; source_differences=[]
        for ordinal,name in enumerate(config_names):
            indexes=[i for i,value in enumerate(manifest["physical_image_members"]) if value==name]
            assert len(indexes)==1,(name,indexes)
            index=indexes[0]; row=current["components"][name]
            image=Path(row["image"])
            guard.capture(image,row["image_identity"])
            before=[value for value in manifest["members"] if value["name"]==name]
            assert len(before)==1
            before=before[0]
            assert before["image_sha256"]==support.pin(old_raw[index])["sha256"]
            assert row["buffer_profile"]==before["buffer_profile"]=="history.v1"
            if before["source_sha256"]!=row["source_identity"]["sha256"]:
                source_differences.append(name)
            replacements[index]=(image,158+ordinal)
            config_proof.append(dict(name=name,original_index=index,current_index=158+ordinal,
                original_source=before["source"],original_source_sha256=before["source_sha256"],
                current_source=row["source"],current_source_identity=row["source_identity"],
                original_image=str(old_sources[index]),original_image_identity=support.pin(old_raw[index]),
                current_image=str(image),current_image_identity=row["image_identity"]))
        assert source_differences==["json","validation","identity"],source_differences
        source_images={name:Path(images["components"][name]["image"]) for name in ROLES}
        for name,path in source_images.items():
            guard.capture(path,images["components"][name]["image_identity"])
        physical={path:[name] for path,name in zip(old_sources,manifest["physical_image_members"],strict=True)}
        for name,path in source_images.items():
            assert path not in physical
            physical[path]=["pool_profile_"+name]
        for name in config_names:
            image=Path(current["components"][name]["image"])
            assert image not in physical
            physical[image]=["pool_current_config_"+name]
        configuration={};tables={name:{} for name in TABLES};mapped=[]; reconfigured=[]
        for kind,at,index in manifest["pack"]["fixed_patches"]:
            assert 0<=index<148
            selected,selected_index=replacements.get(index,(old_sources[index],index))
            if index in replacements:
                reconfigured.append(dict(kind=kind,original_patch=at,original_index=index,current_index=selected_index))
            if kind==2:
                keys=[name for name,value in old_symbols.items() if name.endswith("_call_displacement") and value+256==at]
                exported=keys if len(keys)==1 else [name for name in keys if name in old_global_symbols]
                assert len(exported)==1,(at,keys,exported)
                name=exported[0]
                assert all(new_symbols[alias]==new_symbols[name] for alias in keys),(at,keys)
                configuration[name.removesuffix("_call_displacement")]=selected
                target=256+new_symbols[name]
            else:
                assert kind==1
                keys=[name for name,slots in TABLES.items() if 0<=at-256-old_symbols[name]<slots*8 and (at-256-old_symbols[name])%8==0]
                assert len(keys)==1,(at,keys)
                name=keys[0];slot=(at-256-old_symbols[name])//8
                assert slot not in tables[name]
                tables[name][slot]=selected
                target=256+new_symbols[name]+slot*8
            mapped.append([kind,target,selected_index])
        assert set(row["original_index"] for row in reconfigured)==set(replacements)
        kwargs={}
        for name,key in (("runtime_text_create_images","create_images"),("runtime_text_body_images","body_images"),
                         ("runtime_authority_images","authority_images"),("runtime_batch_body_images","batch_images"),
                         ("runtime_extract_body_images","extract_images")):
            assert set(tables[name])==set(range(TABLES[name]))
            kwargs[key]=[tables[name][i] for i in range(TABLES[name])]
        view_slots=manifest["view_table"];view_images={}
        assert set(tables["runtime_grow_view_images"])==set(range(len(view_slots)))
        for i,name in enumerate(view_slots):
            image=tables["runtime_grow_view_images"][i]
            assert name not in view_images or view_images[name]==image
            view_images[name]=image
        pack_path=source_root/"scripts/text_editor_create_private_pack.py"
        pack_source=guard.capture(pack_path).decode()
        before="*,create_images,body_images,authority_images,batch_images,extract_images):"
        after="*,create_images,body_images,authority_images,batch_images,extract_images,pool_profile_images):"
        assert pack_source.count(before)==1
        new_pack=pack_source.replace(before,after)
        needle="    raw_images=[image.read_bytes() for image in ordered]\n"
        addition=("    if len(pool_profile_images)!=10:raise ValueError('private Profile table differs')\n"
                  "    for slot,image in enumerate(pool_profile_images):patches.append((1,256+symbols['pool_capability_fixture_images']+slot*8,indices[image]))\n")
        assert new_pack.count(needle)==1
        new_pack=new_pack.replace(needle,addition+needle)
        assert new_pack.replace(addition+needle,needle).replace(after,before)==pack_source
        pack_copy=a.output/"text_editor_create_private_pack_profile.py";pack_copy.write_text(new_pack);guard.capture(pack_copy)
        sys.path.insert(0,str(source_root/"scripts"))
        native_module=support.module("pool_profile_original_native_build",source_root/"scripts/hia_native_build.py",
            guard.capture(source_root/"scripts/hia_native_build.py"))
        native=native_module.NativeBuild(a.hepta,a.output/"native-build")
        pack=support.module("pool_profile_complete_original_packer",pack_copy,guard.capture(pack_copy))
        def execute(out,label,argv,timeout):
            stdout=commands.run(label,argv,cwd=source_root,timeout=timeout)
            row=commands.rows[-1]
            (out/(label+".stdout")).write_bytes(stdout)
            (out/(label+".stderr")).write_bytes(guard.capture(Path(row["stderr"]["path"])))
            guard.capture(out/(label+".stdout"));guard.capture(out/(label+".stderr"))
            return row
        elf,link,packed,processes=pack.pack(a.output,native,physical,configuration,tables["grow_fixture_images"],
            view_images,view_slots,execute,source_root,**kwargs,pool_profile_images=list(source_images.values()))
        assert [list(row) for row in packed["fixed_patches"]]==mapped+[[1,256+new_symbols["pool_capability_fixture_images"]+i*8,148+i] for i in range(10)]
        assert packed["image_sources"][:148]==list(map(str,old_sources))
        assert packed["image_sources"][148:158]==list(map(str,source_images.values()))
        assert packed["image_sources"][158:]==[current["components"][name]["image"] for name in config_names]
        for ordinal,name in enumerate(config_names):
            raw=guard.capture(Path(current["components"][name]["image"]))
            offset=packed["image_offsets"][158+ordinal]
            assert elf[offset:offset+len(raw)]==raw
        support.write(a.output/"CURRENT_CONFIGURATION.json",dict(
            schema="hepta.runtime.pool-installed-current-configuration.v1",members=config_proof,
            complete_current_selection=current["current_public_selection"],
            original_selection_source=current["original_selection_source"],
            complete_config_members=17,source_differences=source_differences,patches=reconfigured,
            all_original_images_retained_as_full_bytes=True,old_configuration_behavior_claimed=False,
            private_selectors_only=True,public_runtime_behavior_qualified=False))
        guard.capture(a.output/"CURRENT_CONFIGURATION.json")
        for i,raw in enumerate(old_raw):
            offset=packed["image_offsets"][i]
            assert elf[offset:offset+len(raw)]==raw
        executable=a.output/"pool-profile-installed-fixture.elf";executable.write_bytes(elf);executable.chmod(0o500);guard.capture(executable)
        headers=commands.run("headers",["readelf","-lW",executable],timeout=30)
        assert b"INTERP" not in headers and b"RWE" not in headers and b"GNU_STACK" in headers
        native._recheck()
        for module in tuple(sys.modules.values()):
            filename=getattr(module,"__file__",None)
            if filename and Path(filename).is_file():
                path=Path(filename).resolve(strict=True)
                if path.is_relative_to(source_root) or path.is_relative_to(a.hepta):guard.capture(path)
        guard.tree(a.output/"native-build")
        for filename in ("link.input.bin","linked-prefix.elf","link.receipt.json","pack.input.bin",
                         "pack.output.bin","pack.workspace.bin","pack.receipt.json"):
            guard.capture(a.output/filename)
        support.write(a.output/"COMMANDS.json",commands.rows)
        assert json.loads(guard.capture(a.output/"COMMANDS.json"))==commands.rows
        guard.recheck()
        result.update(status="PASS",executable=str(executable),executable_identity=support.pin(elf),
            original_physical_members=148,additional_profile_members=10,additional_current_config_members=17,
            all_original_images_whole_bytes_preserved=True,
            current_configuration=support.pin(guard.capture(a.output/"CURRENT_CONFIGURATION.json")),
            current_config_report=support.pin(guard.capture(a.current_config/"RESULT.json")),
            old_configuration_behavior_claimed=False,
            source_projection=support.pin(guard.capture(a.output/"SOURCE_PROJECTION.json")),
            packer_whole_inverse_exact=True,original_linker_and_packer_executed=True,
            link=link,pack=packed,inputs=guard.identities(),all_inputs_terminal_reread=True,
            query_serial_scope="sole original fixture owner thread; external public coordination not qualified")
    except BaseException:
        result["traceback"]=traceback.format_exc()
        raise
    finally:
        result["elapsed_seconds"]=time.monotonic()-started
        support.write(a.output/"RESULT.json",result)
        print(json.dumps(dict(status=result["status"],elapsed=result["elapsed_seconds"])),flush=True)

if __name__=="__main__":
    sys.dont_write_bytecode=True
    main()
