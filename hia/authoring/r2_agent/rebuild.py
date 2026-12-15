# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Recreate the two candidate native configuration owners and R2 gateway."""
import sys,argparse,subprocess,json
from pathlib import Path
from author_config import sha,write,need,B3
ROOT=Path(__file__).resolve().parent
def compare(gateway,source):
    drift={}
    files={}
    for old in sorted(source.iterdir()):
        new=gateway/old.name
        lhs,rhs=old.read_bytes(),new.read_bytes()
        files[old.name]=dict(original=sha(lhs),built=sha(rhs))
        if lhs==rhs:continue
        need(old.suffix=='.json' and old.stem.endswith(('0','85')),'gateway byte mismatch '+old.name)
        a,b=json.loads(lhs),json.loads(rhs)
        need(a.keys()==b.keys(),'receipt fields differ')
        diff=sorted(k for k in a if a[k]!=b[k])
        need(set(diff)<=set(['native_elapsed_ns','wall_elapsed_ns','produced_image']),'receipt data changed')
        drift[old.name]=diff
    need(len([k for k in files if k.endswith('.bin')])==4,'4 native images')
    return dict(files=files,nonsemantic_receipt_fields=drift)
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('release','runtime','compiler','hepta','out'):p.add_argument('--'+k,type=Path,required=True)
    a=p.parse_args()
    out=a.out.resolve()
    out.mkdir(mode=0o700)
    runtime,home,compiler,hepta=[path.resolve(strict=True) for path in [a.runtime,a.release,a.compiler,a.hepta]]
    need(sha(compiler.read_bytes())==B3,'B3')
    def call(*args):
        subprocess.run([sys.executable,'-B',ROOT/args[0],*args[1:]],check=True)
    common=['--runtime',runtime,'--hepta',hepta,'--compiler',compiler]
    call('author_config.py',*common,'--out',out/'native')
    call('compare_native.py','--runtime',runtime,'--release',home,'--images',out/'native','--out',out/'cases')
    call('author_gateway.py',*common,'--out',out/'gateway')
    call('selector.py',hepta,runtime,compiler,out/'gateway')
    result=compare(out/'gateway',home/'gateway/images')
    write(out/'gateway.json',result)
    print('all configuration and gateway byte checks complete')
if __name__=='__main__':main()
