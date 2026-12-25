# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Seal a new build revision; prior source/result archives remain immutable."""
import argparse
import ast
import json
from pathlib import Path
import shutil
import zipfile
import generate
from contract import pin

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--attempt',required=True,type=int);a=ap.parse_args()
    here=Path(__file__).resolve().parent
    previous=json.loads((here/'FREEZE.json').read_bytes())
    number=a.attempt-1;hist=here/'history'/('build%04d'%number);hist.mkdir(parents=True,exist_ok=True)
    old=hist/'FREEZE.json'
    if old.exists():assert old.read_bytes()==(here/'FREEZE.json').read_bytes()
    else:shutil.copyfile(here/'FREEZE.json',old)
    outputs=Path('/tmp')/('wsp-factored-batch-7b12-v2-build%04d'%number)
    if outputs.exists():
        for p in outputs.iterdir():
            if p.name in ('INTENT.json','RESULT.json','TRACEBACK.txt','STRUCTURAL_BUDGET.json'):
                dest=hist/p.name
                if dest.exists():assert dest.read_bytes()==p.read_bytes()
                else:shutil.copyfile(p,dest)
    for p in here.glob('*.py'):ast.parse(p.read_text())
    source,bounds=generate.build_source();(here/'GENERATED.hia').write_text(source)
    (here/'LOOP_BOUNDS.json').write_text(json.dumps(bounds,sort_keys=True,indent=2)+'\n')
    names=['contract.py','generate.py','bound.py','build.py','freeze.py','CONTRACT.zh.md','GENERATED.hia','LOOP_BOUNDS.json']
    previous['attempt']='build-%04d'%a.attempt;previous['files']={n:pin((here/n).read_bytes()) for n in names}
    (here/'FREEZE.json').write_text(json.dumps(previous,sort_keys=True,indent=2)+'\n')
    archive=here/('WSP_20261225_factored_batch_v2_build%04d_source.zip'%a.attempt)
    with zipfile.ZipFile(archive,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for name in names+['FREEZE.json']:z.write(here/name,name)
        for p in sorted((here/'history').rglob('*')):
            if p.is_file():z.write(p,p.relative_to(here).as_posix())
    receipt={'archive':pin(archive.read_bytes()),'freeze':pin((here/'FREEZE.json').read_bytes()),'phase':'frozen_pre_build','native_calls':0,'model_or_DP_calls':0,'attempt':a.attempt}
    (here/('SOURCE_ARCHIVE_RECEIPT_%04d.json'%a.attempt)).write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt))

if __name__=='__main__':main()
