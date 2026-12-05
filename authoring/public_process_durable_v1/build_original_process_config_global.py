#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Observe original typed state_dir before host lookup, without startup claims.

Reuse the complete original type/method fragments and locked dependencies from
the preceding independently built typed-value oracle. Only its observation
wrapper changes; the original RuntimeConfig fixture remains its first 3 fields.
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

def main(args):
    original=args.original.resolve(strict=True);out=args.output.absolute()
    frozen={}
    def read(path,expected=None):
        raw=path.read_bytes()
        if expected is not None:assert pin(raw)==expected
        frozen[path]=raw;return raw
    before=json.loads(read(original/'BUILD.json'))
    assert before['all_reference_dependencies_match_original_lock']
    assert before['typed_runtime_container_fixture_only']
    source=read(original/'src/main.rs',before['reference_source'])
    for name,wanted in before['complete_unmodified_fragments'].items():
        value=read(original/(name+'.original.rs'),wanted);assert source.count(value)==1
    marker=b'#[derive(Deserialize)]\nstruct Case {config:RuntimeConfig,host:String}'
    assert source.count(marker)==1
    prefix=source[:source.index(marker)]
    suffix=b'''fn main()->Result<()> {
    let mut input=String::new();std::io::stdin().read_to_string(&mut input)?;
    let config:RuntimeConfig=serde_json::from_str(&input)?;
    let value=serde_json::json!({"state_dir":config.state_dir.to_str().context("fixture path is not UTF8")?,
                               "host_count":config.hosts.len()});
    println!("{}",serde_json::to_string(&value)?);
    Ok(())
}
'''
    generated=prefix+suffix
    assert all(generated.count(frozen[original/(name+'.original.rs')])==1
               for name in before['complete_unmodified_fragments'])
    manifest=read(original/'Cargo.toml');lock=read(original/'Cargo.lock',before['cargo_lock'])
    assert b'name="hia-original-process-config-projection"' in manifest
    out.mkdir(mode=0o700,parents=True,exist_ok=False);(out/'src').mkdir(mode=0o700)
    (out/'src/main.rs').write_bytes(generated);(out/'Cargo.toml').write_bytes(manifest);(out/'Cargo.lock').write_bytes(lock)
    for name in before['complete_unmodified_fragments']:
        (out/(name+'.original.rs')).write_bytes(frozen[original/(name+'.original.rs')])
    argv=['cargo','build','--offline','--locked','--release','--manifest-path',str(out/'Cargo.toml')]
    with (out/'build.stdout').open('xb') as stdout,(out/'build.stderr').open('xb') as stderr:
        result=subprocess.run(argv,cwd=out,stdout=stdout,stderr=stderr,timeout=300)
    report={'schema':'hepta.runtime.original-process-config-global.build.v1',
        'runtime_owner':False,'typed_runtime_container_fixture_only':True,
        'whole_startup_admission_qualified':False,'original_reference_build':pin(frozen[original/'BUILD.json']),
        'complete_unmodified_fragments':before['complete_unmodified_fragments'],
        'reference_source':pin(generated),'observation_wrapper':pin(suffix),
        'original_prefix_exact':pin(prefix),'cargo_lock':pin(lock),
        'build':{'argv':argv,'returncode':result.returncode}}
    if result.returncode==0:
        assert (out/'Cargo.lock').read_bytes()==lock
        report.update(binary=pin((out/'target/release/hia-original-process-config-projection').read_bytes()),
                      all_reference_dependencies_match_original_lock=True)
    for path,raw in frozen.items():assert path.read_bytes()==raw
    report['input_files']={str(p):pin(b) for p,b in frozen.items()}
    (out/'BUILD.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    assert result.returncode==0,'original global-value observer build failed'
    print(json.dumps(report,sort_keys=True))

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('original','output'):parser.add_argument('--'+name,type=Path,required=True)
    main(parser.parse_args())
