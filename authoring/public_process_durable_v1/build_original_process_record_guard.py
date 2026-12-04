#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build unchanged record-binding functions with explicit admitted-value fixtures.

The configuration and load_record functions supply a previously admitted typed
record and one configured host. They perform no filesystem or config loading.
This reference qualifies only the original binding decisions after those steps.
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


PREFIX=b'''use anyhow::{bail,Result};
use serde::{Deserialize,Serialize};
use std::io::Read;
use std::sync::OnceLock;
'''
FIXTURE=b'''
#[derive(Debug,Deserialize)]
struct FixtureHost {ssh_target:String,remote_state_dir:String,execution_mode:ExecutionMode}
#[derive(Debug,Deserialize)]
struct FixtureConfig {name:String,host:FixtureHost}
impl FixtureConfig {
    fn host(&self,name:&str)->Result<&FixtureHost> {
        if name!=self.name {bail!("fixture has no configured host")}
        Ok(&self.host)
    }
}
#[derive(Debug,Deserialize)]
struct Case {operation:u64,record:JobRecord,config:FixtureConfig,requested_host:String}
struct ProcessRefParams {host:String,job_id:String}
static FIXTURE:OnceLock<Case>=OnceLock::new();
fn runtime_config()->Result<&'static FixtureConfig> {Ok(&FIXTURE.get().unwrap().config)}
fn load_record(id:&str)->Result<JobRecord> {
    let record=&FIXTURE.get().unwrap().record;
    anyhow::ensure!(id==record.id,"fixture record identity changed");
    Ok(record.clone())
}
'''
SUFFIX=b'''
fn main()->Result<()> {
    let mut input=String::new();std::io::stdin().read_to_string(&mut input)?;
    let case:Case=serde_json::from_str(&input)?;
    FIXTURE.set(case).map_err(|_|anyhow::anyhow!("fixture initialized twice"))?;
    let case=FIXTURE.get().unwrap();
    let result=match case.operation {
        1=>admit_observation_only_reuse(&case.record),
        2=>verify_host_binding(&case.record,&case.config.host.ssh_target,&case.config.host.remote_state_dir),
        3=>check_ref(&ProcessRefParams{host:case.requested_host.clone(),job_id:case.record.id.clone()}).map(|_|()),
        _=>bail!("invalid fixture operation")
    };
    let error=result.as_ref().err().map(|value|value.to_string());
    let code=match error.as_deref() {
        None=>0,
        Some(value) if value.starts_with("durable launch outcome indeterminate:")=>3,
        Some("unknown durable job launch state; no replay permitted")=>4,
        Some("durable job host binding changed; remote operation requires independent reconciliation")=>5,
        Some("host binding changed; refusing to operate an old job")=>6,
        Some(value) if value.starts_with("job `")=>7,
        Some("fixture has no configured host")=>8,
        Some(value)=>bail!("unexpected original error: {value}")
    };
    println!("{}",serde_json::json!({"ok":result.is_ok(),"code":code,"error":error}));
    Ok(())
}
'''


def build(args):
    root=args.runtime.resolve(strict=True)
    author=Path(__file__).resolve().with_name('author_process_record_guard.py')
    spec=importlib.util.spec_from_file_location('_original_record_binding_source',author)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    jobs=(root/'src/mcp/runtime/jobs.rs').read_bytes()
    config=(root/'src/mcp/runtime/config.rs').read_bytes()
    schema=(root/'authoring/process_owner_v1/reference-record/src/original.rs').read_bytes()
    if pin(schema)!={'bytes':1164,'sha256':'d351aed7093e0df935fc09e6112d09811ab192756614ed116ea3e2c637c42156'}:
        raise ValueError('original complete record schema changed')
    mode,tail=schema.split(b'macro_rules! job_record_schema {',1)
    if mode.rstrip() not in config or (b'macro_rules! job_record_schema {'+tail).split(b'fn default_launch_state()',1)[0].rstrip() not in jobs:
        raise ValueError('current original record schema/enum changed')
    fragments=module.original_fragments(jobs)
    raw=PREFIX+schema+FIXTURE+b'\n'.join(fragments.values())+SUFFIX
    lock=(root/'Cargo.lock').read_bytes();packages=tomllib.loads(lock.decode())['package']
    selected={}
    for name in ('anyhow','serde','serde_json'):
        rows=[row for row in packages if row['name']==name]
        if len(rows)!=1:raise ValueError('ambiguous original dependency '+name)
        selected[name]=rows[0]['version']
    manifest='[package]\nname="hia-original-process-record-guard"\nversion="0.0.0"\nedition="2021"\n\n[dependencies]\n'
    for name,version in selected.items():
        if name=='serde':manifest+=f'{name}={{version="={version}",features=["derive"]}}\n'
        elif name=='serde_json':manifest+=f'{name}={{version="={version}",features=["float_roundtrip","raw_value"]}}\n'
        else:manifest+=f'{name}="={version}"\n'
    out=args.output.absolute();out.mkdir(mode=0o700,parents=True,exist_ok=False)
    (out/'src').mkdir(mode=0o700)
    (out/'src/main.rs').write_bytes(raw);(out/'Cargo.toml').write_text(manifest)
    (out/'schema.original.rs').write_bytes(schema)
    for name,value in fragments.items():(out/(name+'.original.rs')).write_bytes(value)
    argv=['cargo','build','--offline','--release','--manifest-path',str(out/'Cargo.toml')]
    with (out/'build.stdout').open('xb') as stdout,(out/'build.stderr').open('xb') as stderr:
        result=subprocess.run(argv,cwd=out,stdout=stdout,stderr=stderr,timeout=300)
    report={'schema':'hepta.runtime.original-process-record-guard.build.v1',
        'original_files':{'jobs.rs':pin(jobs),'config.rs':pin(config),'schema.rs':pin(schema),'Cargo.lock':pin(lock)},
        'complete_unmodified_fragments':{name:pin(value) for name,value in fragments.items()},
        'reference_source':pin(raw),'dependency_versions':selected,
        'build':{'argv':argv,'returncode':result.returncode},'runtime_owner':False,
        'fixture_config_and_already_loaded_record_only':True,'registry_effects_qualified':False}
    if result.returncode==0:
        actual=(out/'Cargo.lock').read_bytes();original={(p['name'],p['version']):p for p in packages}
        for row in tomllib.loads(actual.decode())['package']:
            if row['name']=='hia-original-process-record-guard':continue
            old=original[(row['name'],row['version'])]
            if row.get('checksum')!=old.get('checksum') or row.get('source')!=old.get('source'):
                raise ValueError('original dependency identity changed')
        report.update(binary=pin((out/'target/release/hia-original-process-record-guard').read_bytes()),
            cargo_lock=pin(actual),all_reference_dependencies_match_original_lock=True)
    (out/'BUILD.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    if result.returncode:raise RuntimeError('original reference build failed: '+str(out/'build.stderr'))
    if (root/'src/mcp/runtime/jobs.rs').read_bytes()!=jobs or (root/'src/mcp/runtime/config.rs').read_bytes()!=config:
        raise ValueError('current original source changed')
    return report


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
    print(json.dumps(build(parser.parse_args()),sort_keys=True))
