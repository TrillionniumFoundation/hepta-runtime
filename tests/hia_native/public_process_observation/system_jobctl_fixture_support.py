#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Read only the six privileged files of one already-terminal, owned jobctl fixture."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

READER = r'''
import hashlib,json,os,pathlib,re,stat,sys
assert os.geteuid()==0 and len(sys.argv)==1
request=json.load(sys.stdin);job=request['job_id'];rows=request['inputs']
assert re.fullmatch(r'hia-2c241863-[A-Za-z0-9_-]+',job)
registry=pathlib.Path('/var/lib/hepta-runtime-jobctl')/job
state=pathlib.Path('/var/lib/private')/('hepta-job-'+job)
allowed={str(registry/name):1048576 for name in ('record.json','spec.json')}
allowed.update({str(state/name):1048576 for name in ('exit.json','exit.witness')})
allowed.update({str(state/name):16777216 for name in ('stdout.log','stderr.log')})
assert isinstance(rows,dict) and set(rows)==set(allowed)
result={}
for name,expected in sorted(rows.items()):
 p=pathlib.Path(name);assert p.resolve(strict=True)==p
 fd=os.open(p,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_NONBLOCK)
 try:
  before=os.fstat(fd);assert stat.S_ISREG(before.st_mode) and before.st_size<=allowed[name]
  chunks=[];total=0
  while True:
   raw=os.read(fd,65536)
   if not raw:break
   chunks.append(raw);total+=len(raw);assert total<=allowed[name]
  after=os.fstat(fd)
  stamp=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
  assert stamp(before)==stamp(after) and total==after.st_size
  raw=b''.join(chunks)
  actual=dict(path=name,bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),mode=after.st_mode&0o777,
      uid=after.st_uid,gid=after.st_gid,dev=after.st_dev,ino=after.st_ino,mtime_ns=after.st_mtime_ns,
      ctime_ns=after.st_ctime_ns,nlink=after.st_nlink)
  assert actual==expected,('owned fixture changed',name)
  result[name]=actual
 finally:os.close(fd)
print(json.dumps(dict(status='PASS',job_id=job,inputs=result,read_only=True),sort_keys=True))
'''


class SystemFixture:
    def __init__(self, root, output, guard):
        self.output, self.guard = Path(output), guard
        self.report_path = Path(root) / 'RESULT.json'
        raw = guard.capture(self.report_path)
        value = json.loads(raw)
        assert value['schema'] == 'runtime-owned-system-read-fixture-v2'
        for field in ('actual_owned_job_terminal', 'actual_systemd_dynamic_user',
                      'all_captured_inputs_terminal_reread', 'private_policy_namespace_only',
                      'shared_helper_unchanged'):
            assert value[field] is True, field
        assert value['status'] == 'PASS'
        self.job_id = value['job_id']
        assert re.fullmatch(r'hia-2c241863-[A-Za-z0-9_-]+', self.job_id)
        registry = Path('/var/lib/hepta-runtime-jobctl') / self.job_id
        state = Path('/var/lib/private') / ('hepta-job-' + self.job_id)
        names = {str(registry / name) for name in ('record.json', 'spec.json')}
        names |= {str(state / name) for name in ('exit.json', 'exit.witness', 'stdout.log', 'stderr.log')}
        inputs = value['qualification_inputs']
        assert names <= set(inputs)
        self.privileged = {name: inputs[name] for name in sorted(names)}
        for name, expected in inputs.items():
            if name not in names:
                guard.capture(Path(name), expected)
        self.python = Path(sys.executable).resolve(strict=True)
        self.sudo = Path('/usr/bin/sudo').resolve(strict=True)
        guard.capture(self.python)
        guard.capture(self.sudo)
        guard.capture(Path(__file__).resolve(strict=True))
        self.receipt = dict(original_fixture=dict(path=str(self.report_path), bytes=len(raw),
            sha256=hashlib.sha256(raw).hexdigest()), job_id=self.job_id, privileged_readbacks=[],
            privilege_scope='complete read-only bytes/stat of six exact owned terminal files')
        self.recheck('preread')

    def recheck(self, label):
        assert label in ('preread', 'terminal')
        body = (json.dumps(dict(job_id=self.job_id, inputs=self.privileged), sort_keys=True) + '\n').encode()
        argv = [str(self.sudo), '-n', str(self.python), '-I', '-B', '-c', READER]
        result = subprocess.run(argv, input=body, capture_output=True, timeout=30,
            env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}, cwd=self.output)
        streams = {}
        for name, raw in (('stdin', body), ('stdout', result.stdout), ('stderr', result.stderr)):
            path = self.output / ('system-fixture-' + label + '.' + name)
            with path.open('xb') as stream:
                stream.write(raw)
            self.guard.capture(path)
            streams[name] = dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
        assert result.returncode == 0 and not result.stderr, (result.returncode, result.stderr)
        value = json.loads(result.stdout)
        assert value == dict(status='PASS', job_id=self.job_id, inputs=self.privileged, read_only=True)
        self.receipt['privileged_readbacks'].append(dict(label=label, argv=argv,
            timeout_seconds=30, returncode=result.returncode, streams=streams, result=value))
