#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Verify and copy the published std entropy source layout; never execute it."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat


def identity(path):
    st=path.lstat();assert stat.S_ISREG(st.st_mode) and not path.is_symlink()
    raw=path.read_bytes();after=path.lstat()
    fields=('st_dev','st_ino','st_mode','st_nlink','st_size','st_mtime_ns','st_ctime_ns')
    before={k:getattr(st,k) for k in fields};assert before=={k:getattr(after,k) for k in fields}
    return raw,dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),identity=before)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();root=args.runtime.resolve(strict=True);out=args.output.absolute()
    here=Path(__file__).resolve();layout_path=here.with_name('std_entropy_source_layout.json')
    layout_raw,layout_identity=identity(layout_path);layout=json.loads(layout_raw)
    assert layout['schema']=='hia.runtime.std-entropy.source-layout.v1'
    script_raw,script_identity=identity(here)
    out.mkdir(mode=0o700);os.umask(0o077);rows=[];originals={}
    for group,entries in layout['groups'].items():
        assert group and '/' not in group and group not in ('.','..')
        target=out/group;target.mkdir(mode=0o700)
        names=set()
        for entry in entries:
            name=entry['name'];relative=Path(entry['path'])
            assert name and '/' not in name and name not in ('.','..') and name not in names;names.add(name)
            assert not relative.is_absolute() and '..' not in relative.parts
            path=root/relative;assert path.resolve(strict=True).is_relative_to(root)
            raw,seen=identity(path);assert {k:seen[k] for k in ('bytes','sha256')}=={k:entry[k] for k in ('bytes','sha256')}
            if path in originals:assert originals[path]==seen
            originals[path]=seen
            copy=target/name
            with copy.open('xb') as stream:stream.write(raw)
            actual,copied=identity(copy);assert actual==raw
            assert copied['identity']['st_nlink']==1 and (copied['identity']['st_dev'],copied['identity']['st_ino'])!=(seen['identity']['st_dev'],seen['identity']['st_ino'])
            rows.append(dict(group=group,name=name,source=str(path),source_identity=seen,
                copy=str(copy),copy_identity=copied))
    for path,before in originals.items():assert identity(path)[1]==before
    assert identity(layout_path)==(layout_raw,layout_identity)
    assert identity(here)==(script_raw,script_identity)
    result=dict(schema='hia.runtime.std-entropy.source-layout-copy.v1',status='PASS',
        data_copy_only=True,product_or_qualification_executed=False,new_layout_execution_qualified=False,
        independent_regular_copies=True,all_source_bytes_and_metadata_terminal_equal=True,
        source_files=len(originals),copy_count=len(rows),groups=len(layout['groups']),
        script=script_identity,layout=layout_identity,files=rows)
    encoded=json.dumps(result,sort_keys=True,indent=2).encode()+bytes([10]);(out/'RESULT.json').write_bytes(encoded)
    print(json.dumps(dict(status='PASS',source_files=len(originals),copies=len(rows),groups=len(layout['groups']),
        report_bytes=len(encoded),report_sha256=hashlib.sha256(encoded).hexdigest())),flush=True)


if __name__=='__main__':main()
