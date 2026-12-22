# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Versioned four-case reference correction; original gate28 stays byte-identical."""
import copy,hashlib,importlib.util,json,pathlib,sys,time
V1=pathlib.Path('/tmp/wsp0b80-hia-admission-gate-v1')
ROOT=pathlib.Path(__file__).resolve().parent
sys.path.insert(0,str(V1))
from contract import I_BITS,Q_BITS
from typed_adapter import encode
def jread(p):return json.loads(p.read_text())
def pin(p):
 b=p.read_bytes();return {'path':str(p),'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def write(name,data):
 b=data if isinstance(data,bytes) else (json.dumps(data,sort_keys=True,indent=2)+'\n').encode()
 p=ROOT/name
 with p.open('xb') as f:f.write(b)
 return pin(p)
def module(name,path):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
def main():
 with (ROOT/'PREPARE_ONCE.lock').open('x') as f:f.write('one versioned preparation; no native/VM/Actor/DP\n')
 protocol=jread(V1/'event/PROTOCOL.json')
 assert hashlib.sha256((V1/'event/PROTOCOL.json').read_bytes()).hexdigest()=='1f94789f5564a21df50febdf44e069b09156dd9d699564f92c41266e1651cf5a'
 for r in protocol['frozen_files']:
  assert pin(V1/r['path'])['sha256']==r['sha256']
 old_source=(V1/'raw_reference.py').read_text()
 old_line="if epoch_ok and e['epoch']!=s['epoch']:ir.add('EPOCH_MISMATCH')"
 new_lines=("def epoch_bytes(value):\n"
            "        return hashlib.sha256(value.encode('utf-8')).digest() if isinstance(value,str) and value else bytes(32)\n"
            "    if epoch_bytes(e.get('epoch'))!=epoch_bytes(s.get('epoch')):ir.add('EPOCH_MISMATCH')")
 assert old_source.count(old_line)==1
 corrected=old_source.replace('import re\n','import re\nimport hashlib\n',1).replace(old_line,new_lines)
 reference_pin=write('raw_reference_v2.py',corrected.encode())
 old=module('v2_original_raw_reference',V1/'raw_reference.py')
 new=module('v2_corrected_raw_reference',ROOT/'raw_reference_v2.py')
 seed=jread(V1/'event/RAW_RECORDS.json')[0]
 records=[];typed=[];expected=[];cases=[]
 for owner,mode in [('evidence','missing'),('slot','missing'),('evidence','empty'),('slot','empty')]:
  e,s=copy.deepcopy(seed['evidence']),copy.deepcopy(seed['slot'])
  target=e if owner=='evidence' else s
  if mode=='missing':del target['epoch']
  else:target['epoch']=''
  wire=encode(e,s);before=old.assess_raw(e,s);after=new.assess_raw(e,s)
  assert before['identity_mask']^after['identity_mask']==I_BITS['EPOCH_MISMATCH']
  assert after['identity_mask']==278532
  assert after['quality_mask']==(Q_BITS['SHAPE'] if mode=='missing' else 0)
  assert not before['eligible_for_review'] and not after['eligible_for_review']
  name=owner+'-epoch-'+mode
  records.append({'name':name,'record':{'evidence':e,'slot':s},'record_sha256':wire['record_sha256'],
                  'original_reference':before,'corrected_reference':after})
  typed.append({'name':name,**wire})
  expected.append({'name':name,**after})
  for f,a,k in [('wsp_identity_gate_v1',wire['arguments'][0],'identity_mask'),
                ('wsp_quality_gate_v1',wire['arguments'][1],'quality_mask')]:
   cases.append({'function':f,'arguments':a,'expected':{'status':'returned','values':[after[k]]}})
 pins=[reference_pin,write('RAW_RECORDS.json',records),write('TYPED_RECORDS.json',typed),
       write('EXPECTED.json',expected),
       write('WORKLOAD.json',{'schema':'hepta.hia.agent.workload.v1','warmup_iterations':0,
                              'repetitions':1,'cases':cases})]
 # Prove no repair altered the original 28 source/expected files.
 for r in protocol['frozen_files']:assert pin(V1/r['path'])['sha256']==r['sha256']
 p={'schema':'hepta.wsp.hia-admission-epoch-boundary-protocol.v2',
    'previous_protocol_sha256':'1f94789f5564a21df50febdf44e069b09156dd9d699564f92c41266e1651cf5a',
    'source_unchanged_sha256':'9ee31c2c1c9125c5104fea04249b54b5df15dbc50117b33bd3a7d4812aa28e13',
    'core_unchanged_sha256':'8338290f0a3c2a6b82f7ae1f1349b5863b6b99de04dbe5c19d42e26620904c8d',
    'original28_files_unchanged':True,
    'correction':'raw reference now compares epoch SHA256-or-zero bytes unconditionally, matching the already declared typed semantics and native function',
    'known_original_difference':'one-sided missing/empty epoch caused original raw reference to omit EPOCH_MISMATCH; both old/new still reject',
    'scope':'four finite malformed-epoch records only; no universal arbitrary-JSON bitmap-equivalence claim',
    'records':4,'cases':8,'planned_paired_native_calls':16,'planned_paired_VM_calls':16,
    'new_Actor':0,'new_DP':0,'new_fit':0,'adopt_calls':0,
    'baseline_candidate':'same exact retained canonical Core and same shared artifact',
    'input_pins':[pin(V1/'event/RAW_RECORDS.json'),pin(V1/'contract.py'),pin(V1/'typed_adapter.py'),pin(V1/'raw_reference.py')],
    'frozen_files':pins+[pin(pathlib.Path(__file__))],
    'catalog_sha256':'61325aadc2fa6740c84037227c9410f5e299267d908cfbbd0be6b05eedfbfbf8',
    'native_not_yet_executed':True,'server_quality_schema_enforcement':False,
    'production_admission':False}
 ppin=write('PROTOCOL.json',p)
 out={'protocol':ppin,'workload':pins[-1],'reference_v2':reference_pin,
      'old28_unchanged':True,'records':4,'cases':8,'new_native_or_VM_calls':0}
 write('FREEZE_RECEIPT.json',out);print(json.dumps(out))
if __name__=='__main__':main()
