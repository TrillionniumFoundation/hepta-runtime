#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Reproduce the request-only oracle bridge from the unchanged shared Rust recipe."""
import argparse,hashlib,json,shutil,subprocess,sys
from pathlib import Path

BASE_MANIFEST_SHA256='8a0b362c54f188e815ed3e352cc5ae24899da5ebd86e7f1d6fa8188a8a2c08f0'
NOTE='\n## Request validation bridge\n\nThis separate recipe appends request_oracle_entry. Its request operation calls unchanged validate_request, sha256 and analysis_identity, with the unchanged report prelude identity comparison. It does not replace the frozen reference oracle. All original source files, all 23 source-map tests and the pinned 110 dependency versions remain unchanged. Mode 0 observes scalar validation; mode 1 also observes the two identities and expected-analysis comparison. Other operations still call the original oracle bridge.\n'
def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def require(ok,message):
    if not ok: raise ValueError(message)
def main():
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,'isolated -I -B required')
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('oracle-base','output'):
        p.add_argument('--'+name,type=Path,required=True)
    for name in ('runtime','cargo','cargo-home'):
        p.add_argument('--'+name,type=Path)
    p.add_argument('--prepare-only',action='store_true')
    a=p.parse_args()
    base=a.oracle_base.resolve(strict=True)
    raw=(base/'publication-manifest.json').read_bytes()
    require(pin(raw)['sha256']==BASE_MANIFEST_SHA256,'shared original oracle manifest differs')
    original=json.loads(raw)
    before={}
    for name,expected in original['files'].items():
        path=(base/name).resolve(strict=True)
        require(path.is_relative_to(base),'base recipe leaves its directory')
        before[name]=path.read_bytes()
        require(pin(before[name])==expected,'base recipe input differs: '+name)
    a.output.mkdir(parents=True,exist_ok=False)
    package=a.output/'oracle-package'
    package.mkdir()
    for name,data in before.items():
        dest=package/name
        dest.parent.mkdir(parents=True,exist_ok=True)
        dest.write_bytes(data)
    appendix=(Path(__file__).resolve().parent/'request-oracle-bridge.rs').read_bytes()
    parent=package/'adapter/parent-visibility.rs.append'
    parent.write_bytes(parent.read_bytes()+appendix)
    main_rs=package/'adapter/main.rs'
    text=main_rs.read_text()
    old='mcp::rea_source_map::oracle_entry(&input)'
    require(text.count(old)==1,'original observation dispatcher differs')
    main_rs.write_text(text.replace(old,'mcp::rea_source_map::request_oracle_entry(&input)'))
    readme=package/'README.md'
    readme.write_text(readme.read_text()+NOTE)
    manifest=dict(original)
    manifest['files']={name:pin((package/name).read_bytes()) for name in original['files']}
    manifest['request_bridge']={'original_prefix_unchanged':True,'appendix':pin(appendix),
                                'operation':'request','modes':[0,1]}
    (package/'publication-manifest.json').write_text(json.dumps(manifest,sort_keys=True,indent=2)+'\n')
    for name,data in before.items():
        require((base/name).read_bytes()==data,'base recipe changed during preparation')
    if a.prepare_only:
        print(json.dumps({'status':'PREPARED','package':str(package),
            'manifest':pin((package/'publication-manifest.json').read_bytes()),
            'native_executed':False,'original_tests_run':False},sort_keys=True))
        return
    require(a.runtime is not None and a.cargo is not None,'--runtime and --cargo required for build')
    command=[sys.executable,'-I','-B',str(package/'build_oracle.py'),'--runtime',str(a.runtime),
             '--cargo',str(a.cargo),'--output',str(a.output/'oracle-build')]
    if a.cargo_home is not None:
        command += ['--cargo-home',str(a.cargo_home)]
    result=subprocess.run(command,check=False)
    raise SystemExit(result.returncode)
if __name__=='__main__':
    main()
