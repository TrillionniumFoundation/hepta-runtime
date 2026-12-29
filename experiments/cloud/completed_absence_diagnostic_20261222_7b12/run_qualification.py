"""Run isolated existing/new unit tests; no production paths or cloud calls."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import sqlite3
import subprocess
import sys
import time


def pin(path):
    raw=path.read_bytes()
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--source',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();args.output.mkdir(parents=True,exist_ok=False)
    manifest=json.loads((args.source/'SOURCE_CLOSURE.json').read_text())
    for row in manifest['files']:
        assert pin(args.source/row['path'])=={'bytes':row['bytes'],'sha256':row['sha256']}
    start=time.perf_counter();before=resource.getrusage(resource.RUSAGE_CHILDREN);groups=[]
    specifications=[('colab',['test_completed_absence','test_cleanup_unstarted','test_scoped_profiles'],50),
                    ('router',['test_completed_absence_router','test_hepta_compute'],47)]
    for name,modules,expected in specifications:
        command=[sys.executable,'-B','-E','-s','-m','unittest',*modules,'-v']
        result=subprocess.run(command,cwd=args.source/'tools/cloud-compute'/name,capture_output=True,timeout=60)
        stdout=args.output/(name+'.stdout.log');stderr=args.output/(name+'.stderr.log')
        stdout.write_bytes(result.stdout);stderr.write_bytes(result.stderr)
        match=re.search(rb'Ran (\d+) tests? in ',result.stderr)
        count=int(match[1]) if match else 0
        groups.append({'name':name,'command':command,'exit_code':result.returncode,'tests':count,
                       'expected_tests':expected,'passed':result.returncode==0 and count==expected,
                       'stdout':pin(stdout),'stderr':pin(stderr)})
    after=resource.getrusage(resource.RUSAGE_CHILDREN)
    receipt={'schema':'hepta.completed-absence.isolated-qualification.v1','source_manifest':pin(args.source/'SOURCE_CLOSURE.json'),
             'status':'passed' if all(x['passed'] for x in groups) else 'failed','groups':groups,
             'tests':sum(x['tests'] for x in groups),'wall_seconds':time.perf_counter()-start,
             'child_cpu_seconds':after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,
             'python':sys.version,'sqlite':sqlite3.sqlite_version,'pid':os.getpid(),
             'live_ledger_reads':0,'live_cloud_calls':0,'production_mutations':0,'scientific_runs':0,
             'test_scope':'temporary synthetic journals, SQLite ledgers, cache files and fake provider; no production deployment'}
    (args.output/'QUALIFICATION.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True));return 0 if receipt['status']=='passed' else 1


if __name__=='__main__':raise SystemExit(main())
