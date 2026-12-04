#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build the complete unchanged Rust JobRecord reader as a test reference.

The fixture only chooses the directory and reports the original result. No
reader instruction, descriptor check, decoding path or identity check is edited.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import tomllib


def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}


PREFIX=b'''use anyhow::{bail,Context,Result};
use serde::{Deserialize,Serialize};
use std::fs::OpenOptions;
use std::io::Read;
use std::path::Path;
const MAX_JOB_RECORD_BYTES: u64 = 4 * 1024 * 1024;
'''
SUFFIX=b'''
job_record_reader!(read_record_at_into, JobRecord);
fn hex(raw:&[u8])->String {
    use std::fmt::Write;
    let mut out=String::new();
    for byte in raw {write!(&mut out,"{byte:02x}").unwrap();}
    out
}
fn main()->Result<()> {
    let args:Vec<String>=std::env::args().collect();
    anyhow::ensure!(args.len()==3,"directory and expected identity required");
    anyhow::ensure!(valid_name(&args[2]),"invalid job id");
    let path=Path::new(&args[1]).join(format!("{}.json",args[2]));
    let result=read_record_at_into(&path,&args[2],&mut Vec::new());
    let reply=match result {
        Ok(value)=>serde_json::json!({"ok":true,"compact_hex":hex(&serde_json::to_vec(&value)?)}),
        Err(error)=>{
            let number=error.chain().find_map(|e|e.downcast_ref::<std::io::Error>().and_then(|e|e.raw_os_error()));
            serde_json::json!({"ok":false,"error":error.to_string(),"errno":number})
        }
    };
    println!("{}",reply);
    Ok(())
}
'''


def build(args):
    root=args.runtime.resolve(strict=True)
    author=Path(__file__).resolve().with_name('author_job_record_reader.py')
    spec=importlib.util.spec_from_file_location('_original_job_record_reader_source',author)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    jobs=(root/'src/mcp/runtime/jobs.rs').read_bytes()
    config=(root/'src/mcp/runtime/config.rs').read_bytes()
    original=(root/'authoring/process_owner_v1/reference-record/src/original.rs').read_bytes()
    fragments=module.original_fragments(jobs,config)
    mode,remaining=original.split(b'macro_rules! job_record_schema {',1)
    if mode.rstrip() not in config:
        raise ValueError('original ExecutionMode definition changed')
    schema=b'macro_rules! job_record_schema {'+remaining
    if schema.split(b'fn default_launch_state()',1)[0].rstrip() not in jobs:
        raise ValueError('original complete JobRecord schema changed')
    fragments['record_schema']=original
    raw=PREFIX+b'\n'+b'\n'.join(fragments.values())+b'\n'+SUFFIX
    lock=(root/'Cargo.lock').read_bytes()
    packages=tomllib.loads(lock.decode())['package']
    selected={}
    for name in ('anyhow','libc','serde','serde_json'):
        versions=[p for p in packages if p['name']==name]
        if len(versions)!=1:
            raise ValueError('ambiguous original dependency '+name)
        selected[name]=versions[0]['version']
    manifest='[package]\nname="hia-original-job-record-reader"\nversion="0.0.0"\nedition="2021"\n\n[dependencies]\n'
    for name,version in selected.items():
        if name=='serde':
            manifest+=f'{name}={{version="={version}",features=["derive"]}}\n'
        elif name=='serde_json':
            manifest+=f'{name}={{version="={version}",features=["float_roundtrip","raw_value"]}}\n'
        else:
            manifest+=f'{name}="={version}"\n'
    output=args.output.absolute();output.mkdir(mode=0o700,parents=True,exist_ok=False)
    (output/'src').mkdir(mode=0o700)
    (output/'src/main.rs').write_bytes(raw)
    (output/'Cargo.toml').write_text(manifest)
    for name,value in fragments.items():(output/(name+'.original.rs')).write_bytes(value)
    argv=['cargo','build','--offline','--release','--manifest-path',str(output/'Cargo.toml')]
    with (output/'build.stdout').open('xb') as out,(output/'build.stderr').open('xb') as err:
        result=subprocess.run(argv,cwd=output,stdout=out,stderr=err,timeout=300)
    report={'schema':'hepta.runtime.original-job-record-reader.build.v1',
        'original_files':{'jobs.rs':pin(jobs),'config.rs':pin(config),'schema.rs':pin(original),'Cargo.lock':pin(lock)},
        'complete_unmodified_fragments':{name:pin(value) for name,value in fragments.items()},
        'reference_source':pin(raw),'dependency_versions':selected,
        'build':{'argv':argv,'returncode':result.returncode},'runtime_owner':False}
    if result.returncode==0:
        actual_lock=(output/'Cargo.lock').read_bytes()
        original_packages={(p['name'],p['version']):p for p in packages}
        for row in tomllib.loads(actual_lock.decode())['package']:
            if row['name']=='hia-original-job-record-reader':continue
            old=original_packages[(row['name'],row['version'])]
            if row.get('checksum')!=old.get('checksum') or row.get('source')!=old.get('source'):
                raise ValueError('original dependency identity changed')
        report.update(binary=pin((output/'target/release/hia-original-job-record-reader').read_bytes()),
            cargo_lock=pin(actual_lock),all_reference_dependencies_match_original_lock=True)
    (output/'BUILD.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    if result.returncode:
        raise RuntimeError('original reference failed: '+str(output/'build.stderr'))
    if (root/'src/mcp/runtime/jobs.rs').read_bytes()!=jobs or (root/'src/mcp/runtime/config.rs').read_bytes()!=config:
        raise ValueError('original Runtime source changed')
    return report


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    print(json.dumps(build(parser.parse_args()),sort_keys=True))
