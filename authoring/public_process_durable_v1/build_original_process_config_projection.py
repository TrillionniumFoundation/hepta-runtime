#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build exact original HostConfig types and configured-name lookup observations.

The container has the original first three fields only. It is a typed-value
fixture, not RuntimeConfig startup, installed-owner admission or native-image
custody. All HostConfig/native_jobs types and methods and host() remain exact.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tomllib


def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}


PREFIX=b'''use anyhow::{anyhow,bail,Context,Result};
use serde::{Deserialize,Serialize};
use std::collections::BTreeMap;
use std::path::{Path,PathBuf};
use std::io::Read;
mod original {
use super::*;
'''
SUFFIX=b'''
#[derive(Deserialize)]
struct Case {config:RuntimeConfig,host:String}
fn main()->Result<()> {
    let mut input=String::new();std::io::stdin().read_to_string(&mut input)?;
    let case:Case=serde_json::from_str(&input)?;
    let value=match case.config.host(&case.host) {
        Err(error)=>serde_json::json!({"ok":false,"error":error.to_string()}),
        Ok(host)=>{
            let roles:Vec<_>=match &host.native_jobs {
                None=>Vec::new(),
                Some(entries)=>entries.roles().into_iter().map(|(role,pin)|
                    serde_json::json!({"role":role,"executable":pin.executable,"sha256":pin.sha256})).collect(),
            };
            serde_json::json!({"ok":true,"host_key":case.host,
                "state_dir":case.config.state_dir.to_str().context("fixture path is not UTF8")?,
                "execution_mode":host.execution_mode,"platform":host.platform,
                "ssh_target":host.ssh_target,"remote_state_dir":host.remote_state_dir,
                "allow_execute":host.allow_execute,"allow_pty":host.allow_pty,
                "allow_write":host.allow_write,"allow_job_network":host.allow_job_network,
                "allow_detached_fallback":host.allow_detached_fallback,
                "native_jobs_present":host.native_jobs.is_some(),"roles":roles})
        }
    };
    println!("{}",serde_json::to_string(&value)?);
    Ok(())
}
'''


def build(args):
    root=args.runtime.resolve(strict=True)
    config=(root/'src/mcp/runtime/config.rs').read_bytes()
    start=b'#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]'
    stop=b'#[derive(Debug, Clone, Deserialize, Serialize)]\npub struct RuntimeConfig'
    types=config[config.index(start):config.index(stop)]
    boundary=b'\t/// Named administrator-owned model workers; absent disables all weight tools.'
    fields=config[config.index(stop):config.index(boundary)]
    at=config.index(b'fn default_state_dir() -> PathBuf {')
    default=config[at:config.index(b'\n}',at)+2]
    at=config.index(b'\tpub fn host(&self, name: &str) -> Result<&HostConfig> {')
    host=config[at:config.index(b'\n\t}',at)+3]
    fragments={'host_types':types,'runtime_fixture_fields':fields,
               'default_state_dir':default,'host_lookup':host}
    assert config.count(types)==1 and b'pub native_jobs: Option<NativeJobEntries>' in types
    raw=PREFIX+types+fields+b'}\n'+default+b'\nimpl RuntimeConfig {\n'+host+b'\n}\n}\nuse original::RuntimeConfig;\n'+SUFFIX
    generator=Path(__file__).read_bytes()
    lock=(root/'Cargo.lock').read_bytes();packages=tomllib.loads(lock.decode())['package']
    selected={}
    for name in ('anyhow','serde','serde_json'):
        rows=[row for row in packages if row['name']==name]
        if len(rows)!=1:raise ValueError('ambiguous original dependency '+name)
        selected[name]=rows[0]['version']
    manifest='[package]\nname="hia-original-process-config-projection"\nversion="0.0.0"\nedition="2021"\n\n[dependencies]\n'
    for name,version in selected.items():
        if name=='serde':manifest+=f'{name}={{version="={version}",features=["derive"]}}\n'
        elif name=='serde_json':manifest+=f'{name}={{version="={version}",features=["float_roundtrip","raw_value"]}}\n'
        else:manifest+=f'{name}="={version}"\n'
    out=args.output.absolute();out.mkdir(mode=0o700,parents=True,exist_ok=False)
    (out/'src').mkdir(mode=0o700)
    (out/'src/main.rs').write_bytes(raw);(out/'Cargo.toml').write_text(manifest)
    for name,value in fragments.items():(out/(name+'.original.rs')).write_bytes(value)
    argv=['cargo','build','--offline','--release','--manifest-path',str(out/'Cargo.toml')]
    with (out/'build.stdout').open('xb') as stdout,(out/'build.stderr').open('xb') as stderr:
        result=subprocess.run(argv,cwd=out,stdout=stdout,stderr=stderr,timeout=300)
    report={'schema':'hepta.runtime.original-process-config-projection.build.v1',
        'original_files':{'config.rs':pin(config),'Cargo.lock':pin(lock)},
        'complete_unmodified_fragments':{name:pin(value) for name,value in fragments.items()},
        'reference_source':pin(raw),'generator':pin(generator),'dependency_versions':selected,
        'build':{'argv':argv,'returncode':result.returncode},'runtime_owner':False,
        'typed_runtime_container_fixture_only':True,'whole_startup_admission_qualified':False}
    if result.returncode==0:
        actual=(out/'Cargo.lock').read_bytes();original={(p['name'],p['version']):p for p in packages}
        for row in tomllib.loads(actual.decode())['package']:
            if row['name']=='hia-original-process-config-projection':continue
            old=original[(row['name'],row['version'])]
            if row.get('checksum')!=old.get('checksum') or row.get('source')!=old.get('source'):
                raise ValueError('original dependency identity changed')
        report.update(binary=pin((out/'target/release/hia-original-process-config-projection').read_bytes()),
            cargo_lock=pin(actual),all_reference_dependencies_match_original_lock=True)
    (out/'BUILD.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    if result.returncode:raise RuntimeError('original reference build failed: '+str(out/'build.stderr'))
    if (root/'src/mcp/runtime/config.rs').read_bytes()!=config or (root/'Cargo.lock').read_bytes()!=lock or Path(__file__).read_bytes()!=generator:
        raise ValueError('current original source changed')
    return report


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
    print(json.dumps(build(parser.parse_args()),sort_keys=True))
