"""Explicit fake-owner fault qualification: zero HIA/Core/native invocations."""
import copy
import json
import os
from pathlib import Path
import sys
import time

ROOT=Path(__file__).resolve().parent
SOURCE=ROOT/'f64_patch_v1'
sys.path[:0]=[str(SOURCE),str(ROOT/'runtime_candidate/workers/weight')]
sys.dont_write_bytecode=True
import p641
from typed_session import P641Transaction,PROFILE
from weight_runtime.artifacts import PathPolicy
from weight_runtime.errors import digest


class Store:
    def __init__(self):self.rows={}
    def put(self,raw,kind,meta):
        ref={'id':'fixture-'+str(len(self.rows)),'sha256':p641.pin(raw)['sha256'],'uri':'fixture://'+str(len(self.rows))}
        self.rows[ref['id']]=(raw,copy.deepcopy(meta),kind,ref);return ref
    def get(self,ref,kind=None):
        raw,meta,actual,reference=self.rows[ref['id']]
        assert ref==reference and (kind is None or kind==actual)
        return raw,copy.deepcopy(meta)


class Owner:
    def __init__(self,service):self.service=service;self.closed=False;self.calls=[];self.closes=0
    def acquire(self,key,**request):
        assert key=='acquire/p641' and request['expected_generation']=='1' and request['expected_artifact']==self.service.ref
        self.lease={'id':'fixture-lease','generation':'1','artifact':self.service.ref,'slot':request['target_slot']};return self.lease
    def invoke(self,acquire_request_id,request_id,function,arguments):
        assert acquire_request_id=='acquire/p641' and function==p641.FUNCTION and not self.closed
        patch,payload=[bytes.fromhex(v['bytes_hex']) for v in arguments];code,out=p641.reference(patch,payload);assert code==0
        buffers=[]
        for i,data in enumerate((patch,out)):
            meta={'argument':i,'artifact':self.service.ref,'function':function,'generation':'1','lease':self.lease['id'],'termination_confirmed':True}
            ref=self.service.store.put(data,'invocation-buffer',meta)
            buffers.append({'argument':i,'kind':'readbuf' if i==0 else 'mutbuf','byte_length':len(data),'sha256':p641.pin(data)['sha256'],'artifact':ref})
        self.calls.append({'request_id':request_id,'actual_input':p641.pin(payload),'actual_output':p641.pin(out)})
        if self.service.fault==request_id:raise RuntimeError('simulated effect completed but ACK lost')
        return {'termination_confirmed':True,'status':'returned','values':[0],'generation':'1','artifact':self.service.ref,'buffers':buffers}
    def close(self,*,expected_acquisitions):
        assert set(expected_acquisitions)=={'acquire/p641'};self.closes+=1;self.closed=True
        if self.service.fault=='close':raise RuntimeError('simulated close completed but ACK lost')
        return {'closed':True,'active':[],'blocked':[],'state':'closed'}


class Service:
    identities={'fixture':'fake-owner-not-native'}
    def __init__(self,fault):
        self.fault=fault;self.store=Store();self.owner_count=0
        meta={'signatures':{p641.FUNCTION:{'abi':'hepta.hia.agent.borrowed-byte-snapshots.v1','params':['readbuf','mutbuf'],
              'returns':['u32'],'max_buffer_bytes':p641.ABI_LIMIT}},'foreign_buffer_exports':[[p641.FUNCTION,p641.ABI_LIMIT]]}
        self.ref=self.store.put(b'FAKE_NOT_EXECUTABLE','native',meta);self.owned=None
    def owned_slot_leases(self,name,binding):
        self.owner_count+=1;assert self.owner_count==1;self.owned=Owner(self);return self.owned


def main():
    os.umask(0o077);start=time.process_time();out=ROOT/'f64_host_fault_results';out.mkdir(mode=0o700,exist_ok=False)
    protocol=json.loads((SOURCE/'prepared/PROTOCOL.json').read_bytes());reports={}
    for label,fault in [('success',None),('forward_ack_lost','native/forward'),('inverse_ack_lost','native/inverse'),('close_ack_lost','close'),('bad_before_descriptor',None)]:
        service=Service(fault);image,meta=service.store.get(service.ref)
        profile={'schema':PROFILE,'owner':'p641/fixture-'+label,'source_files':protocol['sources'],'before_checkpoint':protocol['before'],
          'before_network':protocol['before_network'],'stage_network':protocol['stage_network'],'radius':protocol['radius'],'kernel_source':protocol['kernel_source'],
          'native_artifact':service.ref,'native_image':p641.pin(image),'native_metadata_sha256':digest(meta),
          'target_slot':'p641/fixture-'+label,'generation':'1','service_identity':service.identities,'max_native_calls':2}
        if label=='bad_before_descriptor':profile=copy.deepcopy(profile);profile['before_network']['sha256']='0'*64
        policy=PathPolicy([str(SOURCE)],str(out));directory=out/label
        tx=P641Transaction(service,policy,directory,profile,create=True)
        first=tx.execute('original',expected_profile_sha256=digest(profile));before_count=len(service.owned.calls) if service.owned else 0
        assert first['status']==('FUNCTIONALLY_RESTORED' if label=='success' else 'NOT_EVALUATED' if label=='bad_before_descriptor' else 'UNKNOWN')
        replay=tx.execute('original',expected_profile_sha256=digest(profile));newkey=tx.execute('new-key',expected_profile_sha256=digest(profile))
        cold=P641Transaction(service,policy,directory,profile,create=False)
        cold_same=cold.execute('original',expected_profile_sha256=digest(profile));cold_new=cold.execute('new-cold-key',expected_profile_sha256=digest(profile));cold.detach();tx.detach()
        after_count=len(service.owned.calls) if service.owned else 0
        assert before_count==after_count and service.owner_count==(0 if label=='bad_before_descriptor' else 1)
        if fault:
            assert replay['status']==cold_same['status']=='UNKNOWN' and newkey['status']==cold_new['status']=='NOT_EVALUATED'
        elif label=='success':
            assert replay['status']==cold_same['status']=='HISTORICAL_RECEIPT' and not replay['current_model_state_asserted']
            assert newkey['status']==cold_new['status']=='NOT_EVALUATED'
        else:assert before_count==0
        calls=service.owned.calls if service.owned else []
        if len(calls)==2:assert calls[1]['actual_input']==calls[0]['actual_output']
        reports[label]={'status':first['status'],'simulated_call_count':before_count,'additional_calls_after_replay_new_key_cold_instance':after_count-before_count,
                        'owner_creations':service.owner_count,'actual_byte_effects_in_fake_store':calls,'same_original_journal_profile_owner_only':True}
    result={'passed':True,'fake_owner_qualification':True,'HIA_calls':0,'Core_calls':0,'native_calls':0,'Actor_calls':0,
            'CPU_seconds':time.process_time()-start,'reports':reports,'source_protocol':p641.pin((SOURCE/'prepared/PROTOCOL.json').read_bytes())}
    (out/'RESULT.json').write_bytes(p641.canonical(result));print(json.dumps(result,sort_keys=True))


if __name__=='__main__':main()
