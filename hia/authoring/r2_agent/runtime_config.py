# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Release validation shared by the isolated enrollment and stdio launcher."""
from pathlib import Path
import re,sys,json,hashlib
from author_config import need,sha,NEW,B3
from author_profile import REL,WORKER,PROFILES,frame
RELEASE_LIST='279d3c40b9424e04210ed55bf92d669731cf57bc5d870f1d187324eff01c0b89'
def read(p):return json.loads(p.read_bytes())
def validate(home,root):
    sums=(home/'SHA256SUMS').read_bytes()
    need(sha(sums)==RELEASE_LIST,'release identity')
    for line in sums.decode().splitlines():
        pin,path=line.split('  ')
        f=home/path
        need(f.resolve()==f and f.is_file() and sha(f.read_bytes())==pin,'release member '+path)
    sys.path[:0]=[str(home/'tools'),str(home/'gateway')]
    from hia_pair_release import check,typed_pins
    import check_pair
    marker=(root/'selected.json').read_bytes()
    record=json.loads(marker)
    need(record['release']==REL and re.fullmatch('release-[a-z0-9_]+',record['folder']),'selection')
    bindir=root/record['folder']/'bin'
    check(home/'bundle',REL)
    check(bindir,REL)
    installed=dict(direct=read(bindir/'pins.json'),selfhost=read(bindir/'selfhost-pins.json'),
                  typed=typed_pins(bindir))
    need(read(bindir/'installed-typed.json')==installed['typed'],'typed binding')
    need(len({x['backend_sha256'] for x in installed.values()})==3 and
         all(x['worker_sha256']==WORKER and x['catalog_sha256']==NEW for x in installed.values()),
         'Worker installation')
    return sha(marker),installed,check_pair

def tuples(raw,installed):
    need(raw['release']==REL and set(raw['observed'])==set(PROFILES) and raw['writes_to_slots'] is False
        and raw['activation_authorized'] is False,'observation scope')
    pairs={}
    for profile in PROFILES:
        modes=raw['observed'][profile]
        row=modes['hia']
        need(set(modes)=={'python','rust','hia'},'transport')
        for mode in modes.values():
            need(mode['catalog']==NEW and mode['tools']==12 and mode['worker']==WORKER and
                mode['backend']==installed[profile]['backend_sha256'] and mode['guidance']>0 and
                mode['semantics']==row['semantics'],'nonmatching deployment')
        pairs[profile]=[row['backend'],row['semantics']]
    return pairs
