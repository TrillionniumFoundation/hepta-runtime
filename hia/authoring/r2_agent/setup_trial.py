# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Create and verify a new local R2 installation. No path to existing state."""
from pathlib import Path
import argparse,sys,subprocess,tempfile
from author_config import need,sha
from author_profile import REL
from runtime_config import RELEASE_LIST
HERE=Path(__file__).resolve().parent
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ['release','compiler','hepta','out']:p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--exercise',action='store_true',help='perform a real adoption and rollback inside the new private installation')
    a=p.parse_args()
    home=a.release.resolve(strict=True)
    out=a.out.resolve()
    need(sha((home/'SHA256SUMS').read_bytes())==RELEASE_LIST,'incorrect R2 package')
    for row in (home/'SHA256SUMS').read_text().splitlines():
        pin,k=row.split('  ')
        need((home/k).resolve()==home/k and sha((home/k).read_bytes())==pin,k)
    out.mkdir(mode=0o700)
    install=out/'install'
    policy=out/'policy'
    def run(*args,timeout=600):
        return subprocess.check_output([sys.executable,'-B',*map(str,args)],timeout=timeout,text=True)
    run(home/'tools/hia_pair_release.py',home/'bundle','--root',install,'--sha256',REL)
    pin=run(HERE/'author_profile.py',a.hepta,a.compiler,home,install,policy).strip()
    need(pin==sha((policy/'binding.json').read_bytes()),'binding changed')
    if a.exercise:
        print(run(HERE/'qualify.py',a.hepta,home,install,policy,pin,out/'acceptance'),file=sys.stderr,flush=True)
    print(pin)
if __name__=='__main__':main()
