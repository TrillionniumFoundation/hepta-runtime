#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Add exact Host audit events while retaining every old append and namespace path."""
from pathlib import Path
from hashlib import sha256
import argparse,ast,copy,importlib.util,json,sys
sys.dont_write_bytecode=True
def pin(raw):return {'bytes':len(raw),'sha256':sha256(raw).hexdigest()}
def load(path,name):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['runtime','hepta','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime;out=a.output;out.mkdir(parents=True,exist_ok=False)
 support=load(r/'authoring/public_publication_v1/source_support.py','host_audit_source_support');api=support.tools(a.hepta)
 old=(r/'native/jobs_audit_append.hepta').read_bytes();assert sha256(old).hexdigest()=='d5a1cb99c2c19d46dbee802e6b4a7936a45dc49678dd0c2ae3ee118a1468fad0'
 info=json.loads((r/'native/jobs_audit_append_composition.json').read_bytes());model=api[3](old).as_dict();seed=copy.deepcopy(model);names=dict(info['names']);changed=['append_admitted','begin_request','build_event'];clones={}
 for name in changed:
  f=next(x for x in seed['functions']if x['name']==names[name]);cloned=copy.deepcopy(f);cloned['name']='f'+str(len(seed['functions']));seed['functions'].append(cloned);names['retained_'+name]=cloned['name'];clones[name]={'original':f['name'],'clone':cloned['name'],'whole_ast_sha256':support.SHA(support.CANON(f))}
 raw_seed=api[4](seed).encode();assert api[3](raw_seed).as_dict()==seed
 pseudo=(r/'authoring/host_inspection/host_audit.pseudo').read_text()
 old_pseudo=(r/'authoring/jobs_audit_event/append.pseudo').read_text();assert sha256(old_pseudo.encode()).hexdigest()=='01cb5bd48b1ba91256b31a42646782fe42d6db7bc71b62fcd30c3f4833259b22'
 node=next(n for n in ast.parse(old_pseudo).body if n.name=='begin_request');begin=ast.get_source_segment(old_pseudo,node)
 new_begin=begin.replace('def begin_request(','def host_begin_request(')
 replacements=[('same_bytes(s,64,w,','same_bytes(s,80,w,'),('copy_range(w,s,path_region(w,2),64,n)','copy_range(w,s,path_region(w,2),80,n)'),('byte(s,64+n-1)','byte(s,80+n-1)'),('copy_range(w,s,path_region(w,0),64,tail)','copy_range(w,s,path_region(w,0),80,tail)'),('copy_range(w,s,path_region(w,1),64,tail)','copy_range(w,s,path_region(w,1),80,tail)'),('payload=FIXED_BYTES+20+escape_size(s,64+n,host)+escape_size(s,64+n+host,subject)','payload=1044+escape_size(s,80+n,host)+escape_size(s,80+n+host,subject)+escape_size(s,80+n+host+subject,read64(s,64))')]
 for before,after in replacements:assert new_begin.count(before)==1;new_begin=new_begin.replace(before,after)
 inverse=new_begin
 for before,after in reversed(replacements):inverse=inverse.replace(after,before)
 assert inverse.replace('def host_begin_request(','def begin_request(')==begin
 pseudo+='\n\n'+new_begin+'\n'
 literals={
 'host_action_prefix':b'{"action":"','host_timestamp':b'","at_unix_ms":','host_outcome':b'","outcome":',
 'host_subject':b',"subject":"','host_true':b'true','host_false':b'false','host_null':b'null',
 'host_signal_intent_prefix':b'{"expected_identity_supplied":','host_signal_intent_middle':b',"phase":"intent","remote_operation_submitted":false,"signal":','host_sudo':b',"sudo":',
 'host_signal_result_prefix':b'{"outcome_unknown":','host_signal_result_middle':b',"phase":"result","result":"',
 'host_privileged_intent':b'{"phase":"intent","remote_operation_submitted":false}',
 'host_privileged_result_prefix':b'{"exit_code":','host_privileged_result_middle':b',"phase":"result","timed_out":',
 'host_reused':b'{"reused":true}',
 'host_action_1':b'host_signal_requested','host_action_2':b'host_signal_result','host_action_3':b'privileged_action_requested','host_action_4':b'privileged_action','host_action_5':b'privileged_action_reused'}
 literal=load(r/'authoring/jobs_audit_event/author_append.py','retained_audit_author').literal
 pseudo+='\n\n'+'\n'.join(literal(name,raw)for name,raw in literals.items())
 constants={'HOST_REQUEST':support.WORD('HHAUQ001'),'SHORT':0xfffffffe,'GROW_WORK':0xffffffef,'AGAIN':0xffffffed,'TIME':544}
 result,aliases,proof=support.compile_delta(api,raw_seed,names,pseudo,constants,'runtime_host_audit_append_v1')
 after=api[3](result).as_dict();restored=copy.deepcopy(after);restored['module']=model['module'];restored['functions']=restored['functions'][:len(model['functions'])]
 original={f['name']:f for f in model['functions']}
 for name in changed:
  index=int(info['names'][name][1:]);restored['functions'][index]=copy.deepcopy(original[info['names'][name]])
 assert restored==model and api[4](restored).encode()==old
 for row in clones.values():
  f=next(x for x in after['functions']if x['name']==row['clone']);restore=copy.deepcopy(f);restore['name']=row['original'];assert restore==original[row['original']]
 proof.update(schema='hepta.runtime.host-audit-append.author.v1',aliases=aliases,constants=constants,original=pin(old),cloned_original_functions=clones,
 whole_original_inverse=True,all_other_original_asts_unchanged=True,original_namespace_and_mechanical_pump_unchanged=True,
 host_kinds=['host_signal_requested','host_signal_result','privileged_action_requested','privileged_action','privileged_action_reused'],
 original_event_source='src/mcp/runtime/jobs.rs',host_event_sources=['src/mcp/runtime/inspect.rs','src/mcp/runtime/operator.rs'],
 timestamp='unchanged actual clock effect',filesystem_qualified=False,public_host_business_qualified=False,
 begin_request_reversible_edits=[{'before':x,'after':y}for x,y in replacements],
 author=pin(Path(__file__).read_bytes()),pseudo=pin(pseudo.encode()))
 (out/'host_audit_append.hepta').write_bytes(result);(out/'host_audit_append_composition.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n');(out/'complete-original.hepta').write_bytes(old)
 print(json.dumps({k:proof[k]for k in ['source','functions','blocks','operations','whole_original_inverse']}),flush=True)
if __name__=='__main__':main()
