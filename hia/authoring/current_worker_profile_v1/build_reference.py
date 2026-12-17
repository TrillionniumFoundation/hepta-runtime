#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Verify and materialize the frozen original Rust pure profile oracle.

Only a small Cargo project is prepared; Cargo and products are not executed.
Original types, deserialization derives, defaults and the complete predicate
are copied unchanged. Host projection and the JSONL adapter are harness code.
"""
if not __debug__:
    raise SystemExit('run without -O/-OO')
import argparse
import hashlib
import json
from pathlib import Path
import sys
import tomllib

HERE=Path(__file__).resolve().parent
COMMIT='1babe7d310838ebcf39cb786300f72d9d169a6b3'
SOURCE_SHA='ffab7c92cddf3b87f44f4fb58120e449d40383c950938e2fb44ad7b4c4bdf7d1'
LOCK_SHA='96285da1660e2c5db0fea074f562abd1dc62cbb60791e93ea47550010f437ef5'
ORIGINAL_LOCK_SHA='7a46c5fb93f6995659d264aad32ca153f0b0867e7bf713e00a7f710270fa81c9'
RUNTIME_BLOBS={
    'src/mcp/hia_provider.rs':'c95dc84fa595b084bed9431a0425e75a6740c759',
    'src/mcp/runtime/config.rs':'5a56b470e567436de5dc0df00606465e28ca4646',
    'src/mcp/rea_provider.rs':'8e3f9b19321a2d26c7a6469debb2f28becdaf70d',
    'src/mcp/hia_tool_catalog.json':'3a3d4f3100a3a4d1091f7af806da1049e5ccb18a'}

def require(ok,message):
    if not ok:raise ValueError(message)
def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def git_blob(raw):return hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()

def verify_lock(raw,original_raw):
    require(pin(raw)['sha256']==LOCK_SHA,'oracle lock changed')
    require(pin(original_raw)['sha256']==ORIGINAL_LOCK_SHA,'retained dependency lock changed')
    selected=tomllib.loads(raw.decode())['package']
    original=tomllib.loads(original_raw.decode())['package']
    identity=lambda p:(p['name'],p['version'],p.get('source'),p.get('checksum'))
    originals={identity(p):p for p in original}
    registry=[p for p in selected if p.get('source')]
    require(len(registry)==12,'dependency closure size differs')
    def resolve(label,packages):
        parts=label.split(' ');name=parts[0];version=parts[1] if len(parts)>1 else None
        found=[p for p in packages if p['name']==name and (version is None or p['version']==version)]
        require(len(found)==1,'ambiguous lock dependency '+label)
        return identity(found[0])
    for package in registry:
        key=identity(package);require(key in originals,'dependency identity changed')
        before={resolve(label,original) for label in originals[key].get('dependencies',[])}
        after={resolve(label,selected) for label in package.get('dependencies',[])}
        require(before==after,'dependency targets changed for '+package['name'])
    return dict(selected_registry_packages=12,source=pin(original_raw),versions_and_checksums_unchanged=True)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    originals={};bindings={}
    for path,expected in RUNTIME_BLOBS.items():
        raw=(args.runtime/path).read_bytes();require(git_blob(raw)==expected,'Runtime input differs: '+path)
        originals[path]=raw;bindings[path]={**pin(raw),'git_blob':expected}
    retained=(HERE/'reference/oracle/ORIGINAL_SOURCE.json').read_bytes()
    require(pin(retained)['sha256']=='cbb657a83f4bf8cf83aec112c579f154f9b1c1bdc0b80a64c13fbd9badafa8a8','retained source provenance differs')
    old=json.loads(retained)
    source=(HERE/'reference/oracle/src/main.rs').read_bytes()
    require(pin(source)['sha256']==SOURCE_SHA,'frozen pure Rust harness differs')
    markers={
        'provider':('src/mcp/hia_provider.rs',b'const SELFHOST_SCALAR_SHARED_DELIVERY:'),
        'platform':('src/mcp/runtime/config.rs',b'#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]\n#[serde(rename_all = "snake_case")]\npub enum Platform'),
        'host':('src/mcp/runtime/config.rs',b'\tpub fn host(&self, name: &str)'),
        'valid_name':('src/mcp/runtime/config.rs',b'pub fn valid_name(value: &str)'),
        'sha256':('src/mcp/rea_provider.rs',b'pub(crate) fn is_sha256(value: &str)'),
        'path':('src/mcp/rea_provider.rs',b'pub(crate) fn absolute_normal_path(value: &str)'),
    }
    for name,(path,marker) in markers.items():
        raw=originals[path];require(raw.count(marker)==1,'ambiguous original segment '+name)
        at=raw.index(marker);piece=raw[at:at+old['segments'][name]['bytes']]
        require(pin(piece)==old['segments'][name],'original segment identity differs: '+name)
        require(source.count(piece)==1,'complete unchanged original fragment absent: '+name)
    catalog=pin(originals['src/mcp/hia_tool_catalog.json'])['sha256']
    require(source.count(('"'+catalog+'"').encode())==1,'oracle catalog binding differs')
    lock=(HERE/'reference/oracle/Cargo.lock').read_bytes()
    relation=verify_lock(lock,(HERE/'reference/original-oracle-Cargo.lock').read_bytes())
    cargo=(HERE/'reference/oracle/Cargo.toml').read_bytes()
    require(pin(cargo)['sha256']=='100428f8acec19b15359866c0657482c223de8ebb51c8a94870a76f5e56e2ae6','Cargo source differs')
    proof=dict(schema='hepta.runtime.current-worker-profile.original-rust-source.v2',runtime_commit=COMMIT,
        author=pin(Path(__file__).read_bytes()),source=pin(source),runtime_inputs=bindings,
        segments=old['segments'],cargo_lock=pin(lock),cargo_lock_relation=relation,
        complete_original_segments_unchanged=True,scope='HiaWorkerProfile Deserialize and validate_profile; selected-host pure policy projection',
        materialized_from_frozen_pure_harness=True,complete_runtime_loader_executed=False,
        original_predicate_executed=False,HIA_native_executed=False)
    args.output.mkdir(parents=True,exist_ok=False);(args.output/'src').mkdir()
    (args.output/'src/main.rs').write_bytes(source);(args.output/'Cargo.toml').write_bytes(cargo);(args.output/'Cargo.lock').write_bytes(lock)
    (args.output/'ORIGINAL_SOURCE.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n')
    print(json.dumps(dict(source=proof['source'],segments=proof['segments'],cargo_lock_relation=relation),sort_keys=True))

if __name__=='__main__':
    sys.dont_write_bytecode=True
    main()
