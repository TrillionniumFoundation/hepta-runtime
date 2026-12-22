# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Audit stored MCP messages and every actual adapter byte; starts no model/runtime."""
import collections,hashlib,json,pathlib,struct,time
ROOT=pathlib.Path(__file__).resolve().parent
def read(p):return json.loads(p.read_text())
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
 started=time.monotonic_ns();p=read(ROOT/'PROTOCOL.json');r=read(ROOT/'RESULT.json')
 assert sha((ROOT/'PROTOCOL.json').read_bytes())=='8315c079bb37b2a7d359879af93a4d63045dddbabde2937e4697b0cd5908dd3e'
 for x in p['files']:
  b=(ROOT/x['path']).read_bytes();assert len(b)==x['bytes'] and sha(b)==x['sha256']
 child=(ROOT/'inputs/CHILD.safetensors').read_bytes();parent=(ROOT/'inputs/LINEAGE_PARENT.safetensors').read_bytes()
 candidate=(ROOT/'NATIVE_PATCHED.safetensors').read_bytes();restored=(ROOT/'NATIVE_RESTORED.safetensors').read_bytes();active=(ROOT/'ISOLATED_ACTIVE.safetensors').read_bytes()
 assert len(child)==len(candidate)==len(restored)==len(active)==9988 and len(parent)==9572
 assert sha(child)==sha(restored)==sha(active)==p['transaction_parent_sha256']
 assert restored==active==child and sha(parent)==p['lineage_parent_sha256']
 assert sha(candidate)==p['expected_candidate_sha256'] and [i for i,(a,b) in enumerate(zip(child,candidate)) if a!=b]==[9984,9985,9986,9987]
 def head(b):
  n=struct.unpack('<Q',b[:8])[0];return json.loads(b[8:8+n]),n+8
 ch,co=head(child);ph,po=head(parent);name='model.scorer.3.B'
 cpos=co+ch[name]['data_offsets'][0];ppos=po+ph[name]['data_offsets'][0]
 assert cpos==9984 and candidate[cpos:cpos+4]==parent[ppos:ppos+4]==bytes.fromhex('f75d813a')
 assert child[cpos:cpos+4]==bytes.fromhex('5107e93b') and candidate[:cpos]==child[:cpos] and candidate[cpos+4:]==child[cpos+4:]
 assert sha((ROOT.parent/'runtime-config.json').read_bytes())==p['existing_config_sha256']==r['config_sha256_after']
 transcript=[json.loads(x) for x in (ROOT/'MCP_TRANSCRIPT.jsonl').read_text().splitlines()]
 requests={};responses={}
 for line in transcript:
  v=line['value']
  if 'id' in v:
   target=requests if line['side']=='request' else responses
   assert v['id'] not in target;target[v['id']]=v
 assert set(requests)==set(responses)
 for v in responses.values():assert 'error' not in v
 calls=[];tools={}
 for ident,req in requests.items():
  if req['method']!='tools/call':continue
  name=req['params']['name'];raw=responses[ident]['result'];assert raw.get('isError') is not True
  text=[x['text'] for x in raw['content'] if x['type']=='text'];assert len(text)==1
  value=json.loads(text[0]);calls.append({'id':ident,'name':name,'arguments':req['params']['arguments'],'value':value})
  tools.setdefault(name,[]).append(value)
 counts=collections.Counter(x['name'] for x in calls)
 assert counts=={'rea_inspect_model':2,'rea_read_model':2,'rea_model_session_open':1,'rea_model_session_query':1,'rea_model_session_read':3,'weight_artifact_patch':1,'weight_artifact_restore':1}
 for tool,filename in [('weight_artifact_patch','PATCH_RECEIPT.json'),('weight_artifact_restore','RESTORE_RECEIPT.json'),('rea_model_session_open','SESSION_OPEN.json'),('rea_model_session_query','SESSION_QUERY.json')]:
  assert tools[tool][0]==read(ROOT/filename)
 patch=tools['weight_artifact_patch'][0];inverse=tools['weight_artifact_restore'][0]
 assert patch['sha256']==sha(candidate) and patch['source_sha256']==sha(child)
 assert inverse['sha256']==sha(child)
 assert pathlib.Path(patch['artifact_path']).read_bytes()==candidate and pathlib.Path(inverse['artifact_path']).read_bytes()==child
 assert patch['production_eligible'] is False and patch['behavior_evaluated'] is False
 snapshot=tools['rea_model_session_open'][0];sid=snapshot['session_id']
 assert snapshot['snapshot_sha256']==sha(child) and snapshot['byte_length']==9988 and snapshot['tensor_count']==6
 assert snapshot['source_modified'] is False
 reads=tools['rea_model_session_read'];assert [x['length'] for x in reads]==[4,9988,9988]
 for i,x in enumerate(reads):
  assert x['session_id']==sid and x['snapshot_sha256']==sha(child)
  want=child[cpos:cpos+4] if i==0 else child
  assert bytes.fromhex(x['bytes_hex'])==want and x['sha256']==sha(want)
 query=tools['rea_model_session_query'][0]
 assert query['directory_parse_count']==0 and query['snapshot_payload_bytes_read']==0 and query['result']['total']==6
 for label,want in [('CHILD',child),('LINEAGE_PARENT',parent)]:
  inspect=read(ROOT/(label+'_INSPECT.json'));assert inspect in tools['rea_inspect_model']
  assert inspect['source']['full_sha256']==sha(want) and inspect['source']['size_bytes']==len(want)
  readword=read(ROOT/(label+'_W3_READ.json'));assert readword in tools['rea_read_model']
 decision=read(ROOT/'DECISION.json');assert decision==r['decision'] and decision['eligible_for_adoption'] is False
 assert decision['candidate_sha256']==sha(candidate) and decision['transaction_parent_sha256']==sha(child) and decision['generation']=='1'
 assert decision['reasons']==['MECHANISM_ONLY_NO_SCIENTIFIC_QUALIFICATION','NDU_PRICING_UNAVAILABLE']
 assert r['passed'] is True and r['byte_exact_restore'] is True and r['final_generation']=='2'
 assert r['server_cleanup']['exit_code']==0 and r['server_cleanup']['forced_close'] is None
 for key in ['model_forward_calls','Actor_calls','DP_calls','fit_steps','hia_evaluate_calls']:assert r[key]==0
 status=read(ROOT/'EXECUTION_RECEIPTS.json')['status']
 if status.get('structuredContent') is not None:status=status['structuredContent']
 else:status=json.loads(status['content'][0]['text'])
 assert status['state']=='succeeded' and status['exit_code']==0 and status['terminal_publication_confirmed'] is True
 rows=[json.loads(x) for x in (ROOT/'JOURNAL.jsonl').read_text().splitlines()]
 assert [x['event'] for x in rows]==['prepared','native_patch_intent','stage_candidate','reject','native_restore_intent','restore_transaction_parent','complete']
 out={'schema':'hepta.wsp.actual-pocket4-mcp-independent-audit.v1','passed':True,'protocol_sha256':r['protocol_sha256'],
      'result_sha256':sha((ROOT/'RESULT.json').read_bytes()),'whole_file_bytes_compared':9988,
      'changed_offsets':[9984,9985,9986,9987],'source_and_snapshot_byte_exact':True,'native_inverse_byte_exact':True,'isolated_active_byte_exact':True,
      'transaction_parent_sha256':sha(child),'lineage_parent_sha256':sha(parent),'candidate_sha256':sha(candidate),
      'formal_tool_calls':dict(counts),'formal_tool_calls_total':len(calls),'session_id':sid,
      'configuration_unchanged':True,'runtime_source_commit_attested':False,'generation_sequence':['0','1','2'],
      'production_admission':False,'quality_qualified':False,'NDU_priced':False,
      'audit_new_runtime_model_native_calls':0,'Actor_calls':0,'DP_calls':0,'fit_steps':0,
      'audit_wall_ns':time.monotonic_ns()-started}
 with (ROOT/'INDEPENDENT_AUDIT.json').open('x') as f:json.dump(out,f,sort_keys=True,indent=2);f.write('\n')
 print(json.dumps(out))
if __name__=='__main__':main()
