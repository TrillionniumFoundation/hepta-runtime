#!/usr/bin/env python3
"""Actual bounded Core source-VM verification, not service/owner execution."""
import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import zlib

BASE='4544be62643af7116c2a59a588f685dd0dfafa7e'
CORE='9a82b6d732ea3458b25f44ca1c5e7a611d092e07'
CATALOG_SHA='f8db4c9da2e5a2ee4d647df29bb145048e983423b2c846fa1cd25ecf2213e171'
STEP_LIMIT=10_000_000
HEAP_LIMIT=128<<20


def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}


def git(root,*args):return subprocess.check_output(['git','-C',str(root),*args])


def main():
    p=argparse.ArgumentParser()
    for name in ('runtime','hepta','candidate','verify-fixture','output'):
        p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args()
    rt,core,candidate,fixture,out=(a.runtime.resolve(strict=True),a.hepta.resolve(strict=True),a.candidate.resolve(strict=True),
                                   a.verify_fixture.resolve(strict=True),a.output.absolute())
    assert out.parent.resolve(strict=True)==out.parent and not out.exists() and not out.is_relative_to(rt) and not out.is_relative_to(core)
    assert git(rt,'rev-parse','HEAD').decode().strip()==BASE and git(core,'rev-parse','HEAD').decode().strip()==CORE
    assert not git(rt,'status','--short') and not git(core,'status','--short')
    sys.path.insert(0,str(core))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_runtime import _Machine,_Owner,_View
    from hepta.hia_agent_contract import validate
    from tools.generate_hia_mcp_service_owner_common import C,SLOT
    retained=rt/'hia/authoring/public_hia_service_current_1420/examples/hia_bootstrap'
    inputs={'old_response':retained/'mcp_service_response.hepta',
            'selected_candidate':candidate/'mcp_service_response_verify_rejection_v1.hepta',
            'ordinary_response_schema':retained/'agent_response_schema.hepta',
            'separate_verify_schema':core/'examples/hia_bootstrap/agent_verify_response_schema.hepta'}
    programs={name:assemble_program(path.read_bytes()) for name,path in inputs.items()}
    source_relation=json.loads((candidate/'SOURCE_RELATION.json').read_bytes())
    assert pin(inputs['old_response'].read_bytes())==source_relation['old_source']
    assert pin(inputs['selected_candidate'].read_bytes())==source_relation['candidate_source']
    raw_catalog=(rt/'src/mcp/hia_tool_catalog.json').read_bytes()
    assert pin(raw_catalog)['sha256']==CATALOG_SHA
    schema={row['name']:row['outputSchema'] for row in json.loads(raw_catalog)['tools']}
    completed_raw=fixture.read_bytes();completed=json.loads(completed_raw);validate(completed,schema['hia_verify'])
    assert all(check['status']=='not_run' for check in completed['result']['checks'])
    state_bytes=C['PURE_WORK']+128
    assert state_bytes < C['STATE_BYTES']
    role_offset=C['PURE_WORK']
    descriptor_size=128
    catalog=CATALOG_SHA.encode()
    sha_bytes=bytes(range(32))
    borrowed_calls=0
    def execute(program,roots):
        nonlocal borrowed_calls
        borrowed_calls+=1
        views=[_View(roots[0],False),_View(roots[1],True),_View(roots[2],True)]
        machine=_Machine(program,STEP_LIMIT,HEAP_LIMIT,None,256)
        values=machine.invoke(machine.functions['f0'],views)
        assert all(view.active for view in views)
        report=machine.report('f0','returned',values,external_roots=tuple(roots))
        assert report['status']=='returned'
        return values[0],report
    def set_state(state,offset,value):struct.pack_into('<Q',state,offset,value)
    def descriptor_state(old_or_new,role,phase,reason=1,changed=False,result=32,modern=False):
        state=bytearray(state_bytes);o=bytearray([0xa5])*descriptor_size;s=bytearray(b'private-source-model')
        for off,value in ((0,phase),(8,result),(264,role),(288,reason),(296,int(changed)),
                          (SLOT['catalog_pin'],4096),(SLOT['catalog_pin']+8,64)):
            set_state(state,off,value)
        state[4096:4160]=catalog
        state[C['SHA_OUTPUT']:C['SHA_OUTPUT']+32]=sha_bytes
        # Intentional canaries around the locally touched extents.
        state[C['PURE_OUTPUT']-16:C['PURE_OUTPUT']]=b'\x5a'*16
        state[C['PURE_OUTPUT']+4096:C['PURE_OUTPUT']+4112]=b'\x5a'*16
        state[role_offset-16:role_offset]=b'\xa5'*16
        state[role_offset+72:role_offset+128]=b'\x5a'*56
        if phase==0:
            req=b'"schema-fixture-request"';set_state(state,SLOT['request_id'],8192);set_state(state,SLOT['request_id']+8,len(req))
            state[8192:8192+len(req)]=req
            set_state(state,SLOT['response'],16384);set_state(state,SLOT['response']+8,len(completed_raw))
            state[16384:16384+len(completed_raw)]=completed_raw
            set_state(state,280,2);set_state(state,272,int(modern))
        initial_sha=pin(state)
        roots=[_Owner(-1,s),_Owner(-2,o),_Owner(-3,state)]
        value,ledger=execute(programs[old_or_new],roots)
        assert roots[0].data==s and bytes(s)==b'private-source-model'
        assert state[C['PURE_OUTPUT']-16:C['PURE_OUTPUT']]==b'\x5a'*16
        assert state[C['PURE_OUTPUT']+4096:C['PURE_OUTPUT']+4112]==b'\x5a'*16
        assert state[role_offset-16:role_offset]==b'\xa5'*16
        assert state[role_offset+72:role_offset+128]==b'\x5a'*56
        desc=struct.unpack_from('<7Q',o)
        word=struct.unpack_from('<Q',state,role_offset)[0]
        original_word=bytes(state[role_offset:role_offset+8])
        full_pin=pin(state)
        state[role_offset:role_offset+8]=b'\0'*8
        # Equality of both lossless compressed normalized state bytes proves
        # equality of the complete decompressed states, not just a sample.
        normalized=zlib.compress(state,1)
        state[role_offset:role_offset+8]=original_word
        data=None
        if phase==104 and result==32:
            assert value==5 and desc==(8,C['PURE_OUTPUT'],desc[2],C['PURE_INPUT'],1048576,C['PURE_WORK'],33554432)
            data=bytes(state[desc[1]:desc[1]+desc[2]])
            obj=json.loads(data);assert obj['status']=='rejected' and 'result' not in obj
            assert obj['request_id']=='hia_'+sha_bytes.hex()
            assert state[role_offset+8:role_offset+72]==catalog
            assert struct.unpack_from('<Q',state,264)[0]==role
        elif phase==0:
            assert value==5 and desc[0]==1  # ordinary success reply-source route
            data=bytes(state[desc[1]:desc[1]+desc[2]])
            obj=json.loads(data);assert obj['payload']==completed
        elif phase==104:
            assert value==0
        # o and s content and descriptor copied before releasing externally
        # owned state. Never hold two 128MiB state buffers concurrently.
        observation={'returned':value,'schema_role_word':word,'descriptor':list(desc),
                     'input_state':initial_sha,'state':full_pin,
                     'normalized_state_compressed':pin(normalized),'output_bytes':bytes(o).hex(),
                     'steps':ledger['steps'],'resource_ledger':ledger['resources']}
        del roots,state,o,s
        return observation,normalized,data
    rows=[];payloads={}
    def compare(role,phase,reason=1,changed=False,result=32,modern=False):
        old,old_norm,old_data=descriptor_state('old_response',role,phase,reason,changed,result,modern)
        new,new_norm,new_data=descriptor_state('selected_candidate',role,phase,reason,changed,result,modern)
        assert old['input_state']==new['input_state'] and old['descriptor']==new['descriptor'] and old['output_bytes']==new['output_bytes']
        assert old_norm==new_norm and old_data==new_data and old['returned']==new['returned']
        change_only=phase==104 and result==32 and role==7
        if change_only:
            assert old['schema_role_word']==7 and new['schema_role_word']==3
            assert old['state']!=new['state']
            validate(json.loads(old_data),schema['hia_verify']);validate(json.loads(old_data),schema['hia_read'])
            payloads[(reason,changed)]=old_data
        else:
            assert old['schema_role_word']==new['schema_role_word'] and old['state']==new['state']
        rows.append({'role':role,'phase':phase,'reason':reason,'catalog_changed':changed,'prior_result':result,'modern':modern,
                     'only_selected_verify_rejection_schema_word_changed':change_only,
                     'exact_complete_normalized_lossless_bytes_equal':True,
                     'exact_complete_output_descriptor_equal':True,
                     'exact_rejection_or_success_bytes_equal':True,
                     'payload':pin(old_data) if old_data is not None else None,
                     'original':old,'candidate':new})
    # All actual compact selector role values plus out-of-domain controls;
    # phase104 branch code is exercised without the surrounding service.
    for role in range(0,18):
        compare(role,104)
    for reason in (1,2,3,4,9):
        for changed in (False,True):
            if reason==1 and changed is False:continue
            compare(7,104,reason,changed)
    for role in (7,8):compare(role,104,result=31)
    for modern in (False,True):compare(7,0,modern=modern)
    for result in (0,4294967293):compare(7,105,result=result)
    def schema_call(owner,role,body):
        workspace=bytearray(32<<20)
        struct.pack_into('<Q',workspace,0,role);workspace[8:72]=catalog
        roots=[_Owner(-1,bytearray(body)),_Owner(-2,bytearray(1<<20)),_Owner(-3,workspace)]
        value,ledger=execute(programs[owner],roots)
        return {'source_owner':owner,'schema_role':role,'return_u32':value,'steps':ledger['steps'],'resource_ledger':ledger['resources']}
    source_schema=[]
    for (reason,changed),body in sorted(payloads.items()):
        old=schema_call('ordinary_response_schema',7,body)
        new=schema_call('ordinary_response_schema',3,body)
        dedicated=schema_call('separate_verify_schema',7,body)
        assert old['return_u32']==4294967293 and new['return_u32']==0 and dedicated['return_u32']==0
        source_schema.append({'case':'actual_locally_constructed_rejection','reason':reason,'catalog_changed':changed,
                              'payload':pin(body),'old_missing_role':old,'candidate_generic_rejection_role':new,
                              'dedicated_verify_schema_role':dedicated})
    # A genuine generic role3 positive verify result is never admitted by this
    # candidate: validate its negative in the actual old response schema too.
    positive_generic=schema_call('ordinary_response_schema',3,completed_raw)
    positive_dedicated=schema_call('separate_verify_schema',7,completed_raw)
    assert positive_generic['return_u32']!=0 and positive_dedicated['return_u32']==0
    source_schema.append({'case':'synthetic_verify_completed_generic_refusal_dedicated_acceptance',
                          'payload':pin(completed_raw),'generic_role':positive_generic,'dedicated_role':positive_dedicated,
                          'verify_success_still_outside_candidate_role':True})
    rejected=json.loads(next(iter(payloads.values())))
    rejected['result']={}
    bad=json.dumps(rejected,separators=(',',':'),sort_keys=True).encode()
    bad_generic=schema_call('ordinary_response_schema',3,bad)
    bad_dedicated=schema_call('separate_verify_schema',7,bad)
    assert bad_generic['return_u32']!=0 and bad_dedicated['return_u32']!=0
    source_schema.append({'case':'forbidden_result_in_rejected_envelope','payload':pin(bad),'generic_role':bad_generic,'dedicated_role':bad_dedicated})
    assert not git(rt,'status','--short') and not git(core,'status','--short')
    report={'schema':'hepta.audit.current-1420-verify-rejection-role-source-execution.v1',
            'status':'ACTUAL_BOUNDED_SOURCE_VM_PASS_CANDIDATE_NOT_SELECTED',
            'runtime_source':BASE,'hepta_source':CORE,'state_fixture_bytes':state_bytes,
            'full_service_state_bytes_not_allocated':C['STATE_BYTES'],
            'external_state_not_vm_heap':True,'max_vm_steps':STEP_LIMIT,'max_vm_heap_bytes':HEAP_LIMIT,
            'actual_original_core_ledger_per_call':True,'borrowed_source_vm_calls':borrowed_calls,
            'phase_source_old_new_pairs':len(rows),'actual_locally_constructed_rejection_variants':len(payloads),
            'actual_response_schema_source_cases':len(source_schema),'inputs':{name:pin(path.read_bytes()) for name,path in inputs.items()},
            'phase_controls':rows,'source_schema_controls':source_schema,
            'actual_native_compiler_calls':0,'actual_native_target_calls':0,'actual_service_process_calls':0,
            'actual_business_owner_calls':0,'candidate_default_selected':False,'production_activated':False}
    out.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps({k:report[k] for k in ('status','state_fixture_bytes','borrowed_source_vm_calls','phase_source_old_new_pairs','actual_locally_constructed_rejection_variants','actual_response_schema_source_cases')},sort_keys=True))


if __name__=='__main__':main()
