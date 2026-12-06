#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Copy exact published Core sources to a new owned layout; execute no gate."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--runtime',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();runtime=a.runtime.resolve(strict=True);out=a.output.absolute()
    assert out.parent.resolve(strict=True)==out.parent and not os.path.lexists(out)
    bound={}
    pin=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
    def capture(path):
        assert path.resolve(strict=True)==path
        before=path.lstat();assert stat.S_ISREG(before.st_mode)
        data=path.read_bytes();after=path.lstat()
        fields=('st_dev','st_ino','st_mode','st_uid','st_gid','st_nlink','st_size','st_mtime_ns','st_ctime_ns')
        meta={k:getattr(after,k) for k in fields}
        assert meta=={k:getattr(before,k) for k in fields}
        row=dict(identity=pin(data),metadata=meta)
        if str(path) in bound:assert bound[str(path)]==row
        bound[str(path)]=row;return data
    source=Path(__file__).resolve();capture(source)
    manifest=json.loads(capture(source.parent/'pool_core_recovery/SOURCE_LAYOUT.json'))
    assert set(manifest)=={'schema','members','bundle_members','qualification_claimed'}
    assert manifest['schema']=='hepta.runtime.pool-core-source-layout.v1' and manifest['qualification_claimed'] is False
    planned={}
    for target,row in manifest['members'].items():
        name=Path(target);old=Path(row['source'])
        assert not name.is_absolute() and '..' not in name.parts
        assert not old.is_absolute() and '..' not in old.parts
        raw=capture(runtime/old);assert pin(raw)==row['identity'];planned[target]=raw
    bundle=json.loads(planned['core-source-bundle-v4.json'])
    assert bundle['schema']=='hepta.runtime.pool-core-source-bundle.v1'
    assert set(bundle['files'])==set(manifest['bundle_members'])
    for name,relative in manifest['bundle_members'].items():
        path=Path(relative);assert not path.is_absolute() and '..' not in path.parts
        raw=capture(runtime/path)
        assert raw==bundle['files'][name]['text'].encode() and pin(raw)==bundle['files'][name]['identity']
    out.mkdir(mode=0o700)
    for target,raw in planned.items():
        path=out/target;path.parent.mkdir(parents=True,exist_ok=True)
        with path.open('xb') as stream:stream.write(raw)
        path.chmod(0o644);assert path.read_bytes()==raw
    for name in list(bound):capture(Path(name))
    result=dict(schema='hepta.runtime.pool-core-source-layout-result.v1',status='PASS',
        source=str(runtime),source_files=bound,materialized_files={p:pin(b) for p,b in planned.items()},
        component_or_reference_gate_executed=False,new_repository_layout_execution_qualified=False,
        historical_gate_recovered=False,public_pool_qualified=False,whole_runtime_qualified=False,cloud_ci_qualified=False)
    (out/'RESULT.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(json.dumps(dict(status='PASS',materialized_files=len(planned),component_or_reference_gate_executed=False)),flush=True)

if __name__=='__main__':main()
