"""One bounded actual-data Rust MCP/socket transaction; no replay after UNKNOWN."""
import ast
import hashlib
import json
import os
from pathlib import Path
import queue
import sqlite3
import subprocess
import sys
import threading
import time
import traceback
from weight_runtime.errors import canonical,digest
from weight_runtime.native_factory import PROVIDER,TRANSACTION_AUTHORITY_SCHEMA
from weight_runtime.transport import package_identity
from weight_runtime.native_transaction import ANALYSIS_KIND

ROOT=Path(__file__).resolve().parent
CALLS='hia_owned_lease_calls_v1';OWNERS='hia_owned_lease_owners_v1';LEASES='hia_owned_leases_v1'


def pin(path):
    raw=Path(path).read_bytes();return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}


def check(ok,message):
    if not ok:raise AssertionError(message)


def extract(relative,sha256,names):
    path=ROOT/'source_refs'/relative;raw=path.read_bytes();check(hashlib.sha256(raw).hexdigest()==sha256,'pinned reference source differs')
    tree=ast.parse(raw);nodes=[node for node in tree.body if isinstance(node,(ast.ClassDef,ast.FunctionDef)) and node.name in names]
    check({node.name for node in nodes}==set(names),'reference definition missing')
    exec(compile(ast.Module(body=nodes,type_ignores=[]),str(path),'exec'),globals())


# Execute only these named definitions, not original top-level imports or main.
extract('qualify_native_route_mcp.py','ac52f43ff78ad4750f5343ac59954ea54b0b6871b731453764bd3a71ceb1a5c6',('Mcp','configuration'))
extract('original_quality_driver.py','e40cc42ea8c99625dd9e6cd57b4f20560c4a7d1388ad229b9e9404e889b78535',
        ('official_snapshot','trusted_terminal','observe_original_client','cgroup','public_cgroup','cpu_quota'))


def save(path,value):
    raw=value if type(value) is bytes else canonical(value)+b'\n'
    with Path(path).open('xb') as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
    return {'path':str(path),'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}


def envelope(path):
    value=json.loads(Path(path).read_bytes());check(set(value)=={'payload','sha256'} and digest(value['payload'])==value['sha256'],'invalid journal envelope');return value['payload']


def artifact_bytes(root,reference):
    db=sqlite3.connect((root/'state.sqlite3').as_uri()+'?mode=ro',uri=True)
    try:
        db.execute('PRAGMA query_only=ON')
        row=db.execute('SELECT id,sha256,uri FROM artifacts WHERE id=?',(reference['id'],)).fetchone()
        check(row==tuple(reference[k] for k in ('id','sha256','uri')),'unissued returned artifact')
    finally:db.close()
    raw=(root/'artifacts'/reference['sha256']).read_bytes()
    check(hashlib.sha256(raw).hexdigest()==reference['sha256'],'artifact bytes changed');return raw


def run(output,protocol,profile,contract,descriptor,quality_descriptor,parent,stage):
    binary=Path(protocol['runtime_binary']['path']);source=Path(protocol['hepta_source'])
    entry=Path(protocol['worker_entry']['path']);store=Path(profile['services']['s']['state_root'])
    sessions=Path(protocol['sessions_root'])
    result={'passed':False,'phase':'administrator_configuration','client_terminals':[],
            'runtime_binary':protocol['runtime_binary'],'runtime_commit':protocol['rust_runtime_commit'],
            'worker_package_identity':package_identity(entry),'new_owner_budget':1,
            'max_owned_native_calls':218,'new_model_forwards':0,'new_backward_steps':0,
            'actual_data_scope':'48 original roles, ACT40 plus PRICE32 cached ACT2 preservation; no PRICE forecasting gain',
            'operator_process_is_not_a_path_or_network_sandbox':True}
    server=session=pending=None;config_path=None;config_pin=None
    def original_terminal(request_id,job=None):
        nonlocal pending
        observed=observe_original_client(server,session,request_id,job)
        result['client_terminals'].append({'request_id':request_id,'observation':observed})
        save(output/(request_id+'.CLIENT_TERMINAL.private.json'),observed);pending=None;return observed
    try:
        check(pin(binary)=={k:protocol['runtime_binary'][k] for k in ('bytes','sha256')},'old qualified Rust binary changed')
        check(package_identity(entry)==protocol['worker_package_identity'],'new worker package identity differs')
        check(profile['worker_package_sha256']==protocol['worker_package_identity']['package_sha256'],'owner/package binding differs')
        state=official_snapshot(store)
        check(state['active_leases']==0 and state['owners']==[] and state['owned_calls']==[],'new service not fresh')
        check(not sessions.exists() and len(os.fsencode(sessions))+40<=103,'private socket root unavailable or too long')
        sessions.mkdir(mode=0o700)
        (output/'worker_tmp').mkdir(mode=0o700)
        manifest={'schema':TRANSACTION_AUTHORITY_SCHEMA,'provider':PROVIDER,'profile':profile,
                  'quality_contract':quality_descriptor,'transaction_contract':descriptor}
        manifest_desc=save(output/'admin_inputs/NATIVE_AUTHORITY.private.json',manifest)
        authority={'native_manifest':manifest_desc['path'],'native_manifest_sha256':manifest_desc['sha256'],
                   'hepta_source_sha256':protocol['source_pin'],'native_service_roots':[str(store)]}
        save(output/'NATIVE_AUTHORITY_BINDING.json',authority)
        config=configuration(output,sessions,binary,source,entry,authority)
        host=config['hosts']['qualified_loopback']
        host['allowed_read_path_prefixes']=[str(output),str(sessions),str(entry.parent),str(source),str(binary),protocol['dependencies']]
        worker=config['weight_workers']['native_fixture']
        worker.update(python_executable=protocol['python_isolated']['path'],input_roots=[str(output/'admin_inputs')],
                      max_lifetime_seconds=480,max_request_ms=120000,max_requests_per_session=8,max_cpu_threads=1)
        config_path=output/'runtime.private.json';config_pin=save(config_path,config)
        result['configuration']=config_pin
        server=Mcp(binary,config_path,output,'controller1')
        names={x['name'] for x in server.request('tools/list',{})['tools']}
        check({'weight_open','weight_call','weight_read','weight_status','weight_close'}<=names,'Rust tools unavailable')
        result['phase']='typed_open'
        opened_args={'profile':'native_fixture','idempotency_key':'e044-fixed-actual-transaction-v3',
                     'params':{'provider':PROVIDER,'expected_profile_sha256':digest(profile),
                               'timeout_ms':30000,'idle_timeout_s':180,'cpu_threads':1}}
        open_intent=save(output/'OPEN_REQUEST.private.json',opened_args)
        pending={'operation':'weight_open','idempotency_key':opened_args['idempotency_key'],
                 'original_open_request':open_intent,'sessions_root':str(sessions),'session_id':None,'worker_job_id':None}
        admission=server.call('weight_open',opened_args);session=admission['session_id']
        pending.update(session_id=session,worker_job_id=admission['job_id'])
        result['session_id']=session;result['worker_job_id']=admission['job_id']
        opened=server.worker_reply(session);save(output/'OPEN.json',opened)
        check(opened['ok'] and opened['result']['fresh_official_leases']==2 and opened['result']['torch_initialized'] is False,'typed transaction open failed')
        pending=None
        native_root=sessions/session/'artifacts/native';result['native_root']=str(native_root)
        plan=envelope(native_root/'role-plan.json');resources=public_cgroup(cgroup(plan['process_id_at_admission']))
        check(resources['memory_max']==str(2*1024**3) and resources['nice']==10,'worker memory/nice differs')
        cpu_quota(resources,100)
        check(resources['cmdline'][:4]==['/usr/bin/python3','-I','-S',str(entry)],'worker isolated interpreter differs')
        result['worker_resource_readback']=resources
        check(official_snapshot(store)['active_leases']==2,'expected two fresh leases')
        result['phase']='one_actual_218_call_transaction'
        request={'session_id':session,'request_id':'actual-original','op':'analyze',
                 'params':{'analysis_kind':ANALYSIS_KIND,'expected_contract_sha256':descriptor['sha256'],
                           'candidate_ref':{'key':contract['candidates']['stage_actual']},'timeout_ms':120000}}
        save(output/'DISPATCH_INTENT.json',{'profile':profile,'request':request,'contract':contract})
        pending={'request_id':request['request_id'],'job_id':None}
        job=server.call('weight_call',request);pending['job_id']=job['job_id']
        reply=server.worker_reply(session,request['request_id'])
        original_terminal(request['request_id'],job['job_id'])
        save(output/'TRANSPORT_REPLY.json',reply)
        check(reply['ok'],'worker analyze refused or failed');answer=reply['result'];save(output/'TRANSACTION.json',answer)
        check(answer['status']=='ROLLED_BACK' and answer['decision']=='REJECT','transaction did not reject and restore')
        check(answer['rollback_bytes_verified'] is True and answer['rollback_quality_verified'] is True,'rollback evidence incomplete')
        check(answer['baseline_quality']['decision']=='ACCEPT' and answer['stage_quality']['decision']=='REJECT' and answer['inverse_quality']['decision']=='ACCEPT','quality sequence differs')
        state=official_snapshot(store);check(len(state['owned_calls'])==218 and all(r['state']=='complete' for r in state['owned_calls']),'actual complete owned call count differs')
        restored=artifact_bytes(store,answer['inverse_transform']['artifact']);check(restored==parent,'full adapter restoration differs')
        result.update(answer=answer,original_worker_reply=reply,full_adapter_restored=True,owned_complete_calls=218)
        before_replay=state['logical_sha256']
        server.stop();server=None;server=Mcp(binary,config_path,output,'controller2')
        duplicate=server.call('weight_call',request)
        check(duplicate['job_id']==job['job_id'] and server.worker_reply(session,request['request_id'])==reply,'cold-controller replay replaced original client')
        check(trusted_terminal(server.call('weight_status',{'session_id':session,'request_id':request['request_id'],'wait_seconds':30})),'replayed original client not terminal')
        conflict={**request,'params':{**request['params'],'candidate_ref':{'key':'0'*64}}}
        check(server.raw('weight_call',conflict).get('isError'),'changed same-key request not refused')
        check(official_snapshot(store)['logical_sha256']==before_replay,'cold replay/conflict changed native ledger')
        result.update(cold_controller_reused_original_client=True,changed_content_refused=True,replay_additional_native_calls=0)
        result['phase']='original_close'
        pending={'request_id':'close','job_id':None}
        closing=server.call('weight_close',{'session_id':session})
        original_terminal('close')
        for _ in range(7):
            if closing.get('closed'):break
            closing=server.call('weight_close',{'session_id':session})
        check(closing.get('closed') and closing.get('cleanup_confirmed') and closing.get('worker_termination_confirmed'),'original close incomplete')
        close_reply=server.worker_reply(session,'close');save(output/'CLOSE.json',close_reply)
        check(close_reply['ok'] and close_reply['result']['closed'],'worker close receipt incomplete')
        terminal=server.call('weight_status',{'session_id':session,'wait_seconds':30})
        check(trusted_terminal(terminal) and terminal['state']=='succeeded' and terminal.get('exit_code')==0,'original worker lacks successful durable terminal')
        final=official_snapshot(store);save(output/'OFFICIAL_LEDGER_FINAL.private.json',final)
        check(final['active_leases']==0 and len(final['owners'])==1 and final['owners'][0]['state']=='closed','owner did not close')
        check(len(final['owned_leases'])==2 and all(r['state']=='released' for r in final['owned_leases']),'leases did not release')
        check(len(final['owned_calls'])==218 and all(r['state']=='complete' for r in final['owned_calls']),'final owned call count differs')
        check(pin(config_path)=={k:config_pin[k] for k in ('bytes','sha256')},'runtime configuration changed')
        check(pin(binary)=={k:protocol['runtime_binary'][k] for k in ('bytes','sha256')},'qualified Rust binary changed')
        result.update(passed=True,phase='complete',close=closing,worker_terminal=terminal,
                      released_leases=2,active_leases=0,pending_calls=0,closed_owners=1,
                      original_complete_gzip_model_edited=False,Rust_MCP_socket_route_qualified=True)
    except BaseException as error:
        result['failure']={'type':type(error).__name__,'message':str(error),'traceback':traceback.format_exc()}
        raise
    finally:
        if pending is not None:
            result['unfinished_original_operation']=pending
            result['unknown_policy']='no replacement client, owner, execution key or concurrent close'
        # Stop only the MCP coordinator. A failed/unknown native operation is
        # never replayed or silently converted to a fresh owner/close operation.
        if server is not None:
            try:server.stop()
            except BaseException as error:result['controller_stop_error']=str(error)
        try:
            final=official_snapshot(store)
            result['final_observed_ledger']={'active_leases':final['active_leases'],'owned_calls':len(final['owned_calls']),
                'states':{state:sum(r['state']==state for r in final['owned_calls']) for state in ('pending','complete')}}
        except BaseException as error:result['final_ledger_observation_error']=str(error)
        save(output/'RUST_ROUTE_RESULT.json',result)
    return result
