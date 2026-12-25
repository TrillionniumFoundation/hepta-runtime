# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Quiescent private recovery archive; no new native or model execution."""
import argparse
import fcntl
import json
from pathlib import Path
import sqlite3
import zipfile
from contract import pin

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--through',type=int,required=True);a=ap.parse_args()
    here=Path(__file__).resolve().parent;freeze=json.loads((here/'ACTUAL_FREEZE.json').read_bytes());run=Path(freeze['run_root'])
    slots=[]
    try:
        for j in range(freeze['maximum_parallel_cases']):
            f=(run/('execution-slot-%d.lock'%j)).open('a+b');fcntl.flock(f.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB);slots.append(f)
        cases=[]
        for j in range(a.through+1):
            root=run/('case%02d'%j);r=json.loads((root/'RESULT.json').read_bytes());s=json.loads((root/'START.json').read_bytes())
            assert r['completed'] and r['lease_released'] and s['freeze']==pin((here/'ACTUAL_FREEZE.json').read_bytes())
            cases.append({'case':j,'result':pin((root/'RESULT.json').read_bytes()),'native_calls':r['native_calls_range'][0],'states':r['full_state_equalities']})
        admission=json.loads(Path(freeze['admission_result_path']).read_bytes());state=Path(admission['state_root'])
        databases=[x for x in state.iterdir() if x.suffix in ('.db','.sqlite','.sqlite3')]
        assert databases,'persistent owner database missing'
        for dbpath in databases:
            db=sqlite3.connect('file:'+str(dbpath)+'?mode=ro',uri=True)
            assert db.execute('PRAGMA integrity_check').fetchone()==('ok',)
            tables={x[0] for x in db.execute('SELECT name FROM sqlite_master WHERE type="table"')}
            if 'leases' in tables:assert db.execute('SELECT COUNT(*) FROM leases WHERE active=1').fetchone()[0]==0
            db.close()
        archive=here/('WSP_20261225_factored_batch_v2_actual0002_through%02d_private.zip'%a.through)
        manifest={}
        with zipfile.ZipFile(archive,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
            paths=[]
            for j in range(a.through+1):
                base=run/('case%02d'%j);paths.extend((f,'cases/case%02d/'%j+f.relative_to(base).as_posix()) for f in base.rglob('*') if f.is_file())
            paths.extend((f,'hia-state/'+f.relative_to(state).as_posix()) for f in state.rglob('*') if f.is_file())
            paths.extend((here/n,'source/'+n) for n in ['ACTUAL_FREEZE.json','ACTUAL_OWNER_BINDING.json','ACTUAL_MANIFEST.json','actual.py','contract.py','admit.py','synthetic.py','native.py'])
            for f,name in sorted(paths,key=lambda x:x[1]):manifest[name]=pin(f.read_bytes());z.write(f,name)
            z.writestr('RECOVERY_MANIFEST.json',json.dumps(manifest,sort_keys=True,indent=2)+'\n')
        receipt={'schema':'hepta.factored-batch.quiescent-checkpoint.v1','through_case':a.through,'archive':pin(archive.read_bytes()),'cases':cases,'active_leases':0,'database_integrity':'ok','new_native_or_model_calls':0,'restore_scope':'private evidence recovery; restoring or moving a live authority requires separate current-owner checks','historic_v1_status':'UNKNOWN_NO_REPLAY'}
        (here/('CHECKPOINT_%02d.json'%a.through)).write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt))
    finally:
        for f in slots:f.close()

if __name__=='__main__':main()
