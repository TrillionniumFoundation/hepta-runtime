#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Copy the explicitly pinned repository files to the original qualification layout.

This is data preparation only. It does not compile or qualify the new layout.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat

def pin(raw):
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())

def capture(path):
    path=path.absolute();before=path.lstat()
    assert stat.S_ISREG(before.st_mode) and path.resolve(strict=True)==path
    raw=path.read_bytes();after=path.lstat()
    fields=('st_dev','st_ino','st_mode','st_nlink','st_size','st_mtime_ns','st_ctime_ns')
    assert all(getattr(before,n)==getattr(after,n) for n in fields)
    return raw,dict(**pin(raw),mode=stat.S_IMODE(before.st_mode),identity={n:getattr(before,n) for n in fields})

def relative(value):
    p=Path(value);assert value and not p.is_absolute() and all(v not in ('','.','..') for v in p.parts)
    return p

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--runtime',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--layout',type=Path,default=Path(__file__).with_name('pool_command_spawn_source_layout.json'))
    a=p.parse_args();a.runtime=a.runtime.resolve(strict=True);a.layout=a.layout.resolve(strict=True);a.output=a.output.absolute()
    assert not a.output.exists();a.output.mkdir(mode=0o700)
    layout_raw,layout_meta=capture(a.layout);layout=json.loads(layout_raw)
    assert layout['schema']=='hia.pool-command-spawn.repository-layout.v1'
    inputs={str(a.layout):layout_meta};copies=[];seen=set()
    for row in layout['files']:
        source=a.runtime/relative(row['path']);assert str(source) not in seen;seen.add(str(source))
        raw,meta=capture(source);assert pin(raw)=={k:row[k] for k in ('bytes','sha256')}
        assert meta['mode']==row['mode'];inputs[str(source)]=meta
        if row['destination'] is None:continue
        target=a.output/relative(row['destination']);target.parent.mkdir(parents=True,exist_ok=True)
        with target.open('xb') as stream:stream.write(raw)
        target.chmod(row['mode']);copied,target_meta=capture(target)
        assert copied==raw and target_meta['identity']['st_nlink']==1
        assert (meta['identity']['st_dev'],meta['identity']['st_ino'])!=(target_meta['identity']['st_dev'],target_meta['identity']['st_ino'])
        copies.append(dict(source=str(source),path=str(target),**target_meta))
    assert str(Path(__file__).resolve(strict=True)) in inputs
    for path,meta in inputs.items():assert capture(Path(path))[1]==meta
    for row in copies:
        _,meta=capture(Path(row['path']));assert meta=={k:row[k] for k in ('bytes','sha256','mode','identity')}
    result=dict(schema='hia.pool-command-spawn.repository-layout-result.v1',status='PASS',
        inputs=inputs,copies=copies,all_inputs_terminal_reread=True,independent_copies=True,
        data_preparation_only=True,qualification_reexecuted=False,new_layout_behavior_qualified=False,
        public_pool_qualified=False,whole_runtime_qualified=False)
    out=a.output/'RESULT.json';out.write_text(json.dumps(result,sort_keys=True,indent=2,allow_nan=False)+'\n')
    print(json.dumps(dict(status='PASS',inputs=len(inputs),copies=len(copies),data_preparation_only=True)))

if __name__=='__main__':main()
