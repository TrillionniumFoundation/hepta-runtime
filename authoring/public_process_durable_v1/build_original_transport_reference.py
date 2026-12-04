#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build the byte-exact original pure payload functions as a test oracle.

Only the artifact source is a declared fixture. Original string/integer binding,
payload, digest and helper extent functions are copied without edits. This
program is qualification support; it is never installed as a Runtime owner.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tomllib

PREFIX = r'''
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::{self, BufRead};
use std::sync::Arc;
thread_local! {
    static FIXTURES: RefCell<BTreeMap<String,(String,Arc<[u8]>)>> = RefCell::new(BTreeMap::new());
}
fn artifact_pin(name: &str) -> Result<String> {
    FIXTURES.with(|cell| cell.borrow().get(name).map(|v|v.0.clone())).context("missing declared artifact fixture")
}
fn artifact(name: &str, expected: &str) -> Result<Arc<[u8]>> {
    let item=FIXTURES.with(|cell|cell.borrow().get(name).cloned()).context("missing declared artifact fixture")?;
    ensure!(item.0==expected,"fixture pin changed");
    Ok(item.1)
}
fn unhex(text: &str) -> Result<Vec<u8>> {
    ensure!(text.len()%2==0,"odd fixture hex");
    (0..text.len()).step_by(2).map(|at|Ok(u8::from_str_radix(&text[at..at+2],16)?)).collect()
}
fn hex(raw: &[u8]) -> String {
    let mut text=String::with_capacity(raw.len()*2);
    for byte in raw { use std::fmt::Write; write!(&mut text,"{byte:02x}").unwrap(); }
    text
}
'''

SUFFIX = r'''
fn main() -> Result<()> {
    for line in io::stdin().lock().lines() {
        let line=line?; if line.is_empty(){continue;}
        let case:Value=serde_json::from_str(&line)?;
        let fixtures=case["artifacts"].as_object().context("missing fixture map")?;
        let mut selected=BTreeMap::new();
        for (name,row) in fixtures {
            selected.insert(name.clone(),(row["pin"].as_str().context("fixture pin")?.to_owned(),
                Arc::<[u8]>::from(unhex(row["hex"].as_str().context("fixture image")?)?)));
        }
        FIXTURES.with(|cell| *cell.borrow_mut()=selected);
        let request=&case["request"];
        let result=match case["kind"].as_u64().context("kind")? {
            1 => observation_payload(request,false),
            2 => observation_payload(request,true),
            3 => cancel_payload(request),
            _ => Err(anyhow::anyhow!("unknown qualification operation")),
        };
        let output=match result {
            Ok(raw)=>json!({"case_id":case["case_id"],"ok":true,"payload_hex":hex(&raw)}),
            Err(error)=>json!({"case_id":case["case_id"],"ok":false,"error":error.to_string()}),
        };
        println!("{}",serde_json::to_string(&output)?);
    }
    Ok(())
}
'''


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def build(runtime, output):
    original = (runtime / 'src/mcp/runtime/native_jobs.rs').read_bytes()
    if pin(original) != {'bytes':13232,'sha256':'7694bc766af2bdc6f6827ea497e566eafa0c397a8638a4588f0fbd72c1794e56'}:
        raise ValueError('whole original transport changed')
    def between(start, end):
        if original.count(start) != 1 or original.count(end) != 1:
            raise ValueError('original function boundary differs')
        left=original.index(start); right=original.index(end, left)
        return original[left:right]
    fragments = {
        'helper.rs': between(b'fn helper(', b'pub(super) fn admit('),
        'pure_payload_functions.rs': between(b'fn string', b'const NATIVE_SUBMIT_FLAGS:'),
    }
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    (output/'src').mkdir(mode=0o700)
    for name, raw in fragments.items():
        (output/name).write_bytes(raw)
    combined=PREFIX.encode()+b'\n'+b'\n'.join(fragments.values())+b'\n'+SUFFIX.encode()
    (output/'src/main.rs').write_bytes(combined)
    (output/'original-native_jobs.rs').write_bytes(original)
    packages=tomllib.loads((runtime/'Cargo.lock').read_text())['package']
    versions={}
    for name in ('anyhow','serde_json'):
        found=[p['version'] for p in packages if p['name']==name]
        if len(found)!=1: raise ValueError('ambiguous original dependency '+name)
        versions[name]=found[0]
    manifest='[package]\nname = "hia-process-native-payload-original"\nversion = "0.0.0"\nedition = "2021"\n\n[dependencies]\n'
    manifest+=''.join(name+' = "='+version+'"\n' for name,version in versions.items())
    (output/'Cargo.toml').write_text(manifest)
    argv=['cargo','build','--offline','--release','--manifest-path',str(output/'Cargo.toml')]
    with (output/'build.stdout').open('xb') as stdout,(output/'build.stderr').open('xb') as stderr:
        result=subprocess.run(argv,cwd=output,stdout=stdout,stderr=stderr,timeout=300)
    receipt={'schema':'hepta.runtime.process-native-payload.original-reference.v1','original':pin(original),
        'original_functions':{name:pin(raw) for name,raw in fragments.items()},
        'original_function_bytes_unmodified':True,'fixture_artifacts_only':True,
        'runtime_owner':False,'build':{'argv':argv,'returncode':result.returncode},
        'reference_source':pin(combined),'dependency_versions':versions}
    if result.returncode==0:
        receipt['binary']=pin((output/'target/release/hia-process-native-payload-original').read_bytes())
        receipt['cargo_lock']=pin((output/'Cargo.lock').read_bytes())
    (output/'BUILD.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    if result.returncode:
        raise RuntimeError('original reference build failed; see '+str(output/'build.stderr'))
    if (runtime/'src/mcp/runtime/native_jobs.rs').read_bytes()!=original:
        raise ValueError('original source changed while building reference')
    return receipt


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    print(json.dumps(build(args.runtime.resolve(strict=True),args.output.absolute()),sort_keys=True))
