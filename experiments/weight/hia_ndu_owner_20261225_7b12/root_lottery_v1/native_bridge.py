# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Reuse formally admitted code through its original owner and a fresh lease."""
import json
from pathlib import Path
import resource
import sys
import time
from bundle_contract import pin


class NativeBridge:
    def __init__(self, runtime, qualifications, output, save):
        self.runtime = Path(runtime)
        self.qualifications = qualifications
        self.output = Path(output)
        self.output.mkdir(parents=True,exist_ok=True)
        self.save = save
        self.sequence = len(list(self.output.glob('CALL_*_INTENT.json')))
        sys.path.insert(0,str(self.runtime/'compiler_62649'))
        from hepta.hia_agent_service import HIAAgentService
        self.service_type = HIAAgentService
        self.completed = 0

    def call(self, kind, raw, expected, code=0):
        item=self.qualifications[kind]
        source=Path(item['path']).read_bytes()
        if pin(source)!=item['pin']:
            raise ValueError('native qualification receipt was replaced')
        q=json.loads(source)
        if not q['completed'] or not q['lease_released'] or q['parameter_owner_authority']:
            raise ValueError('code qualification incomplete or wrong authority scope')
        self.sequence+=1
        prefix=self.output/('CALL_%05d'%self.sequence)
        self.save(prefix.with_name(prefix.name+'_INTENT.json'),{
            'kind':kind,'qualification':item['pin'],'input':pin(raw),'expected':pin(expected),
            'target':q['target'],'native_calls_range':[0,1]})
        service=self.service_type(q['state_root'],artifact_roots=(q['artifact_root'],))
        lease=None;result=None;released=False
        before=resource.getrusage(resource.RUSAGE_CHILDREN)
        start,wall=time.process_time_ns(),time.monotonic_ns()
        try:
            lease=service.acquire_slot(q['target_slot'])
            if lease['artifact']!=q['native_artifact']:
                raise ValueError('current code generation differs from admitted image')
            self.save(prefix.with_name(prefix.name+'_LEASE.json'),lease)
            value=service.invoke_lease(lease,q['target'],[
                {'bytes_hex':raw.hex()},{'byte_length':len(expected),'fill_byte':165}])
            if value['status']!='returned' or not value['termination_confirmed'] or value['values']!=[code]:
                raise ValueError('native completion or return not confirmed')
            if value['generation']!=lease['generation'] or value['artifact']!=lease['artifact']:
                raise ValueError('native code identity changed')
            buffers={a['argument']:service.store.get(a['artifact'])[0]for a in value['buffers']}
            if buffers[0]!=raw or buffers[1]!=expected:
                raise ValueError('native input/output full-byte differential failed')
            self.save(prefix.with_name(prefix.name+'_INVOCATION.json'),value)
            self.completed+=1
            result={'kind':kind,'input':pin(raw),'output':pin(buffers[1]),'return':code,
                'native_artifact':q['native_artifact'],'lease':lease,'native_calls_range':[1,1]}
            return buffers[1],result
        finally:
            try:
                if lease is not None:
                    release=service.release_slot(lease)
                    self.save(prefix.with_name(prefix.name+'_RELEASE.json'),release)
                    released=release['released']
                    if not release['released']:
                        raise ValueError('formal code lease release not confirmed')
            finally:
                service.close()
                after=resource.getrusage(resource.RUSAGE_CHILDREN)
                self.save(prefix.with_name(prefix.name+'_COMPLETION.json'),{
                    'completed':result is not None and released,'native_return_confirmed':result is not None,
                    'lease_released':released,'result':result,
                    'native_calls_range':[1,1]if result is not None else[0,1],
                    'self_cpu_ns':time.process_time_ns()-start,'wall_ns':time.monotonic_ns()-wall,
                    'children_cpu_seconds':after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,
                    'pure_native_cpu_ns':None})
