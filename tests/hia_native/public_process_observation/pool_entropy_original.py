#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Whole getrandom source modules with only an explicit test libc IO seam."""
import ast
import json
import os
from pathlib import Path
import tomllib

BUILD_SUPPORT="249494e0f165fb2308c0f3754b17b556525c2398d8bbd6daa015fbd30078d8f7"

def derive(args,guard,support):
    author=support.module("entropy_source_author",args.source/"author_pool_entropy.py",guard.capture(args.source/"author_pool_entropy.py"))
    references={};modules=[];projections=[]
    for name in ("error","util","util_libc","lazy","use_file","linux_android_with_fallback"):
        path=args.getrandom/"src"/(name+".rs");raw=guard.capture(path);text=raw.decode()
        if name!="util":assert support.pin(raw)["sha256"]==author.DEPENDENCY_PINS["getrandom/src/"+name+".rs"]
        else:assert support.pin(raw)["sha256"]=="e2c1b86ea97ca5c61d562182890cbe24c7eaa37ff8945c17fcfa665b767da1b0"
        cooked=text
        if name in ("error","util_libc","use_file","linux_android_with_fallback"):
            position=text.index("use ")
            inserted="use crate::scripted_libc as libc;\n"
            cooked=text[:position]+inserted+text[position:]
            assert cooked[:position]+cooked[position+len(inserted):]==text
            projections.append(dict(module=name,offset=position,inserted=inserted,whole_inverse_exact=True))
        module_name="imp" if name=="linux_android_with_fallback" else name
        modules.append("mod "+module_name+" {\n"+cooked+"\n}\n")
        references[name]=dict(original=support.pin(raw),derived=support.pin(cooked.encode()))
    binding_path=args.runtime/"tests/hia_native/public_process_observation/qualify_binding.py"
    raw=guard.capture(binding_path);assert support.pin(raw)["sha256"]=="6ec2f84404b56bc3795bcee5dc0d9dc4871d2f3c8884488927106c3625446126"
    body=support.selected_source(raw.decode(),("exact_item",));exact=support.module("entropy_original_items",binding_path,body).exact_item
    library=guard.capture(args.getrandom/"src/lib.rs");assert support.pin(library)["sha256"]==author.DEPENDENCY_PINS["getrandom/src/lib.rs"]
    functions="\n\n".join(exact(library.decode(),anchor) for anchor in (
        "pub fn getrandom(dest:","pub fn getrandom_uninit(dest:"))
    original=guard.capture(args.source/"pool_entropy_original_driver.rs").decode();driver=original
    replacements=(("ORIGINAL_MODULES","\n".join(modules)),("ORIGINAL_PUBLIC_FUNCTIONS",functions))
    for before,after in replacements:
        assert driver.count(before)==1;driver=driver.replace(before,after)
    inverse=driver
    for before,after in reversed(replacements):
        assert inverse.count(after)==1;inverse=inverse.replace(after,before)
    assert inverse==original
    return driver.encode(),b"// No helper process used by this entropy oracle.\n",dict(
        complete_original_getrandom_modules=references,explicit_test_libc_import_projections=projections,
        original_public_functions=support.pin(functions.encode()),driver=support.pin(original.encode()),
        driver_whole_inverse_exact=True,actual_original_atomics_and_pthread_mutex=True,
        scripted_IO_is_test_only=True,physical_uses_unmodified_ring_crate=True)

def build(args,guard,commands,support):
    path=args.original_build_support;raw=guard.capture(path);assert support.pin(raw)["sha256"]==BUILD_SUPPORT
    node,=[n for n in ast.parse(raw).body if isinstance(n,ast.FunctionDef) and n.name=="build"]
    body=ast.get_source_segment(raw.decode(),node)
    anchor='    manifest=output/"Cargo.toml"\n'
    inserted='    selected_versions.update({"ring":"0.17.14","getrandom":"0.2.17","cfg-if":"1.0.5"})\n'
    assert body.count(anchor)==1
    derived=body.replace(anchor,inserted+anchor)
    assert derived.replace(inserted+anchor,anchor)==body
    module=support.module("entropy_original_build",path,derived,dict(derive=derive,Path=Path,os=os,json=json,tomllib=tomllib))
    binary,proof=module.build(args,guard,commands,support)
    proof.update(original_build_source=support.pin(raw),original_build_function=support.pin(body.encode()),
        derived_build_function=support.pin(derived.encode()),build_projection=dict(anchor=anchor,inserted=inserted,whole_inverse_exact=True),
        package_name_is_retained_test_builder_name=True)
    return binary,proof
