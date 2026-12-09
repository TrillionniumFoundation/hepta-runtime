"""Exercise each real main-source loader at its actual open boundary."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

HERE = 'authoring/main_runtime_composition/'
PATHS = {
    'relation': HERE + 'read_relation.py',
    'prepare': '.github/scripts/hia_native_prepare.py',
    'compose': HERE + 'compose.py',
    'configuration': 'authoring/public_observation_composition/author_configuration.py',
}
CHILD = r'''
from pathlib import Path
import io, json, os, sys, types
from unittest.mock import patch
source, root = Path(sys.argv[1]), Path(sys.argv[2])
kind, name, race = sys.argv[3:]
paths = {
 'relation':'authoring/main_runtime_composition/read_relation.py',
 'prepare':'.github/scripts/hia_native_prepare.py',
 'compose':'authoring/main_runtime_composition/compose.py',
 'configuration':'authoring/public_observation_composition/author_configuration.py'}
owner = types.ModuleType('observed_main_capture_' + kind)
owner.__file__ = str(source / paths[kind])
exec(compile(Path(owner.__file__).read_bytes(), owner.__file__, 'exec', dont_inherit=True), owner.__dict__)
target = root / name
changed = False
raw_io_open, raw_os_open = io.open, os.open
def replace(path):
 global changed
 if race == 'yes' and isinstance(path, (str, bytes, os.PathLike)) and Path(os.fsdecode(path)) == target and not changed:
  target.unlink(); os.mkfifo(target, 0o644); changed = True
  print('REAL_FIFO_REPLACEMENT_AT_OPEN', flush=True)
def io_open(path, *args, **kwargs):
 replace(path)
 return raw_io_open(path, *args, **kwargs)
def os_open(path, *args, **kwargs):
 replace(path)
 return raw_os_open(path, *args, **kwargs)
try:
 with patch.object(io, 'open', io_open), patch.object(os, 'open', os_open):
  if kind == 'relation': answer = owner.read(root, name, {})
  elif kind == 'prepare': answer = owner.regular(root, name)
  elif kind == 'compose': answer = owner.reader(root)
  else: answer = owner._main_config_reader(root)
except (ValueError, OSError) as error:
 print(json.dumps({'outcome':'rejected','error_type':type(error).__name__,'error':str(error),'replacement_executed':changed}),flush=True)
else:
 print(json.dumps({'outcome':'returned','replacement_executed':changed}),flush=True)
if race == 'yes': assert changed, 'the real file-open cut was never reached'
'''


def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),
            'git_blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--expect', choices=('blocked','rejected'), required=True)
    args = parser.parse_args()
    source = args.source.resolve(strict=True)
    originals = {name:(source/path).read_bytes() for name,path in PATHS.items()}
    rows=[]
    selected = [('relation','source'),('prepare','source'),
                ('compose',HERE+'rust_inputs.json'),('compose',HERE+'read_relation.py'),
                ('configuration',HERE+'rust_inputs.json'),('configuration',HERE+'read_relation.py')]
    for kind,name in selected:
        with tempfile.TemporaryDirectory(prefix='hia-main-capture-chain-') as directory:
            root=Path(directory).resolve()
            for relative in (HERE+'rust_inputs.json',HERE+'read_relation.py'):
                path=root/relative;path.parent.mkdir(parents=True,exist_ok=True)
                path.write_bytes((source/relative).read_bytes());path.chmod(0o644)
            if name=='source':
                (root/name).write_bytes(b'original main input\x00\xff');(root/name).chmod(0o644)
            row={'entry':kind,'target':name,'source':pin(originals[kind])}
            for race in ('no','yes'):
                started=time.monotonic()
                try:
                    result=subprocess.run([sys.executable,'-I','-B','-c',CHILD,str(source),str(root),kind,name,race],
                                          capture_output=True,timeout=3)
                    observed={'timed_out':False,'returncode':result.returncode,
                              'stdout':result.stdout.decode(),'stderr':result.stderr.decode()}
                except subprocess.TimeoutExpired as error:
                    observed={'timed_out':True,'observer_deadline_seconds':3,
                              'stdout':(error.stdout or b'').decode(),'stderr':(error.stderr or b'').decode()}
                observed['elapsed_seconds']=time.monotonic()-started
                if race=='no':
                    assert not observed['timed_out'] and observed['returncode']==0, observed
                    assert json.loads(observed['stdout'])['outcome']=='returned'
                    row['ordinary_file']=observed
                else:
                    assert 'REAL_FIFO_REPLACEMENT_AT_OPEN' in observed['stdout'],observed
                    if args.expect=='blocked': assert observed['timed_out'],observed
                    else:
                        assert not observed['timed_out'] and observed['returncode']==0,observed
                        assert json.loads(observed['stdout'].splitlines()[-1])['outcome']=='rejected',observed
                    row['actual_fifo_substitution']=observed
            rows.append(row)
    assert all((source/PATHS[name]).read_bytes()==raw for name,raw in originals.items())
    result={'schema':'hepta.runtime.main-capture-chain-open-controls.v1',
            'expected_result':args.expect,'entry_points':4,'actual_open_cuts':len(rows),
            'source_unchanged_during_run':True,'current_product_qualified':False,
            'regular_filesystem_hard_io_deadline_proved':False,'controls':rows}
    args.output.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print(json.dumps({'expect':args.expect,'actual_open_cuts':len(rows),'status':'PASS'}))


if __name__=='__main__':main()
