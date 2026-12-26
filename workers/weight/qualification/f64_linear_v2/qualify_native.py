"""One bounded HIA finite-binary64 arithmetic qualification; no model or slot."""
import argparse,importlib.util,json,os,resource,signal,sys,time,traceback
from pathlib import Path
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import COMMON as C
from native_environment import environment
from recovery_environment import normalize_runtime_metadata,prior_attempt

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--protocol',type=Path,required=True);parser.add_argument('--protocol-sha256',required=True)
    args=parser.parse_args();os.umask(0o077)
    raw=C.read(args.protocol);C.need(C.pin(raw)['sha256']==args.protocol_sha256,'frozen explicit protocol')
    p=json.loads(raw);C.need(p['schema']=='hepta.finite-binary64-linear-native-qualification.v1','fixed schema')
    C.need(args.protocol.resolve()==HERE/'NATIVE_PROTOCOL.json' and Path(p['root'])==HERE,'fixed task root')
    C.need(p['counts']=={'cases':95,'Core_max':190,'native_max':190,'owned':0,'Actor':0,'fit':0,'warmup':0},'fixed operation budget')
    C.need(not any(k=='hepta' or k.startswith('hepta.') for k in sys.modules),'source checks precede Hepta import')
    for name,identity in p['sources'].items():
        C.need(Path(name).name==name,'closed source filenames');C.read(HERE/name,identity)
    output=HERE/'run_q2';output.mkdir(mode=0o700,exist_ok=False)
    def save(name,value):return C.write(output/name,value)
    save('NATIVE_PROTOCOL.json',raw)
    wall,cpu=time.monotonic(),time.process_time()
    result={'schema':'hepta.finite-binary64-linear-native-result.v1','passed':False,'phase':'preflight','protocol':C.pin(raw),
            'Core_observed':0,'native_observed':0,'owned_calls':0,'Actor_calls':0,'fit_calls':0,'model_quality_calls':0,
            'native_neural_forward':False,'production_slot_adopt':False,'evaluation_started':False,'failures':[]}
    service=client=journal=None
    def expired(*_):raise TimeoutError('frozen270s native qualification deadline')
    signal.signal(signal.SIGALRM,expired);signal.alarm(270)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    try:
        result['resources']=C.resource_readback(p['resources'],output)
        result['prior_attempt_before']=save('PRIOR_ATTEMPT_BEFORE.json',prior_attempt(p))
        result['runtime_metadata_normalization']=normalize_runtime_metadata(os.environ)
        result['source_closure_before']=save('SOURCE_CLOSURE_BEFORE.json',environment(p))
        workraw=C.read(HERE/'WORKLOAD.json',p['sources']['WORKLOAD.json']);workload=json.loads(workraw)
        oracle=json.loads(C.read(HERE/'ORACLE_CASES.json',p['sources']['ORACLE_CASES.json']))
        C.need(len(oracle)==len(workload['cases'])==95 and workload['warmup_iterations']==0 and workload['repetitions']==1,'frozen95 rows')
        C.need(workload['foreign_buffer_exports']==[{'function':'f64_'+k+'_rne','max_buffer_bytes':32} for k in ('add','mul','compare')],'three fixed exports')
        for i,(row,case) in enumerate(zip(oracle,workload['cases'])):
            expected=case['expected'];raw_input=bytes.fromhex(row['input_hex']);raw_output=bytes.fromhex(row['expected_output_hex'])
            C.need(case['function']=='f64_'+row['operation']+'_rne' and case['arguments']==[
                {'bytes_hex':row['input_hex']},{'bytes_hex':row['output_before_hex']}],'oracle/input binding')
            C.need(expected=={'status':'returned','values':[row['status']],'buffers':[
                {'argument':0,'kind':'readbuf','byte_length':len(raw_input),'sha256':C.pin(raw_input)['sha256']},
                {'argument':1,'kind':'mutbuf','byte_length':len(raw_output),'sha256':C.pin(raw_output)['sha256']}]},'complete independent oracle observation')
        save('WORKLOAD.json',workraw)
        temporary=output/'tmp';temporary.mkdir(mode=0o700);os.environ['TMPDIR']=str(temporary)
        import tempfile
        C.need(Path(tempfile.gettempdir())==temporary,'private native temporary directory')
        sys.path[:0]=[p['dependencies'],p['hepta_source']]
        from hepta.hia_agent_contract import WORKLOAD_SCHEMA,validate
        validate(workload,WORKLOAD_SCHEMA,'workload')
        result['schema_only_admissions']=1
        from hepta.hia_agent_service import HIAAgentService
        from tools.hia_agent_native_qualification import Session,ToolClient
        service=HIAAgentService(output/'service',artifact_roots=(str(output),))
        C.need(all(getattr(service,k) is None for k in ('producer','scalar_call_execution','hosted_scalar','typed_workspace','complete_pipeline_source')),'original direct official native producer')
        journal=(output/'TOOL_CALLS.jsonl').open('xb')
        def record(value):journal.write(C.canonical(value)+b'\n');journal.flush();os.fsync(journal.fileno())
        client=ToolClient(service.call,validate=True,journal=record)
        class FrozenSession(Session):
            used=False
            def artifact(self,content):
                if content is not workload:return super().artifact(content)
                C.need(not self.used,'single frozen workload admission');self.used=True
                return self.client.result('hia_artifact',self.arguments(context=False,artifact_profile=self.profiles['artifact'],
                    source={'kind':'path','path':str(output/'WORKLOAD.json'),'expected_sha256':C.pin(workraw)['sha256'],'max_bytes':len(workraw)}))['artifact']
        session=FrozenSession(client,prefix=p['operation_key'])
        result['phase']='compile';session.freeze(workload,budget=p['context_budget'])
        candidate=session.import_program(C.read(HERE/'F64_LINEAR_PROGRAM.hia',p['sources']['F64_LINEAR_PROGRAM.hia']).decode(),format='hia-asm.v1')
        core=session.verify(candidate);save('CORE_VERIFICATION.json',core)
        built=session.emit(candidate,receipts=[core['verification_receipt']]);save('BUILD.json',built)
        encoding=session.encoding(candidate,built);save('ENCODING.json',encoding)
        C.need(all(x['status']=='proved' for x in encoding['checks']),'all native encoding checks proved')
        build_receipt=session.read_json(built['build_receipt']);save('BUILD_RECEIPT.json',build_receipt)
        C.need(build_receipt['native_build']['status']=='native_emitted_not_executed' and build_receipt['native_build']['claims']['native_execution_qualified'] is False,'emission is not execution')
        toolchain=build_receipt['native_build']['toolchain']
        C.need(toolchain['path']==p['linker']['path'] and toolchain['sha256']==p['linker']['sha256'],'bound actual linker')
        result['native_image']=save('F64_LINEAR_PROGRAM.so',session.read(built['native_artifact']))
        request=session.arguments(baseline_artifact=built['native_artifact'],candidate_artifact=built['native_artifact'],
            build_receipt=built['build_receipt'],verification_receipts=[core['verification_receipt'],encoding['verification_receipt']])
        result['original_evaluation_key']=request['request_key'];save('EVALUATION_INTENT.json',request)
        result.update(phase='actual_evaluation',evaluation_started=True,Core_observed=None,native_observed=None)
        envelope=client.call('hia_evaluate',request,expected_status=None);save('EVALUATION_ENVELOPE.json',envelope)
        C.need(envelope['status']=='completed','original evaluation not completed; preserve key and inspect only')
        evaluated=envelope['result'];save('EVALUATION.json',evaluated)
        measurement_raw=session.read(evaluated['measurements']);save('MEASUREMENTS.json',measurement_raw)
        measurement=json.loads(measurement_raw);rows=measurement['observations']
        counts={'Core':0,'native':0}
        labels=('baseline_vm','candidate_vm','baseline_native','candidate_native')
        for row in rows:
            for label in labels:
                if label in row:counts['native' if label.endswith('_native') else 'Core']+=1
        result.update(Core_observed=counts['Core'],native_observed=counts['native'])
        C.need(evaluated['termination_confirmed'] is True and evaluated['report_complete'] is True and evaluated['planned_workload_complete'] is True,'complete original workload and native termination')
        C.need(evaluated['outcome']=='unchanged','one-image qualification expected unchanged outcome')
        C.need(measurement['planned_cases']==len(rows)==95 and counts=={'Core':190,'native':190},'exact bounded observed case count')
        extent=[]
        for i,(row,case) in enumerate(zip(rows,workload['cases'])):
            C.need(row['index']==i and row['function']==case['function'] and row['arguments']==case['arguments'],'actual case input/function identity')
            for label in labels:
                observation=row[label];wanted=case['expected']
                C.need({key:observation.get(key) for key in wanted}==wanted,'independent Fraction output mismatch: '+str(i)+':'+label)
            if i>=89:
                extent.append({'name':oracle[i]['name'],'index':i,'expected_core_status':3,
                    'baseline_native':row['baseline_native'],'candidate_native':row['candidate_native'],
                    'native_host_abi_accepted':all(row[k]['status']=='returned' for k in ('baseline_native','candidate_native')),
                    'basis':'pinned hia_agent_runner maps nonzero ABI status to abi_rejected, distinct from returned kernel status3'})
        for side in ('baseline','candidate'):
            for entry in (measurement['reference_runs'][side],measurement['native_runs'][side]['normal']):
                C.need(entry['termination_confirmed'] is True and entry['report']['complete'] is True and
                       entry['report']['completed_cases']==95 and entry['report']['warmup']==0,'both bounded backends complete with zero warmup')
        save('EXTENT_ACTUAL_OBSERVATIONS.json',extent)
        result['actual_extent_cases']=len(extent)
        result['all_extent_cases_reached_kernel']=all(x['native_host_abi_accepted'] for x in extent)
        C.need(result['all_extent_cases_reached_kernel'],'host ABI rejection is not kernel extent qualification')
        save('COST_LEDGER.json',session.read(evaluated['full_cost_ledger']))
        slots=service.store.db.execute('SELECT count(*) FROM slots').fetchone()[0]
        tables={r[0] for r in service.store.db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        owned={name:service.store.db.execute('SELECT count(*) FROM '+name).fetchone()[0] if name in tables else 0
               for name in ('hia_owned_lease_owners_v1','hia_owned_leases_v1','hia_owned_lease_calls_v1')}
        C.need(slots==0 and all(x==0 for x in owned.values()),'no slot adoption, lease, owner or owned call')
        result['official_slot_and_owned_counts']={'slots':slots,**owned}
        after=environment(p);result['source_closure_after']=save('SOURCE_CLOSURE_AFTER.json',after)
        C.need(result['source_closure_before']==result['source_closure_after'],'complete source closure unchanged')
        result['prior_attempt_after']=save('PRIOR_ATTEMPT_AFTER.json',prior_attempt(p))
        C.need(result['prior_attempt_before']==result['prior_attempt_after'],'original q1 evidence unchanged')
        for name,identity in p['sources'].items():C.read(HERE/name,identity)
        C.need(C.read(args.protocol)==raw,'protocol unchanged')
        C.need('torch' not in sys.modules and 'numpy' not in sys.modules,'no model framework')
        result.update(passed=True,phase='complete',four_roles_match_independent_Fraction=True,
            same_image_roles_are_API_requirement_not_independent_oracles=True,source_bytes_unchanged=True,
            qualified_scope='finite binary64 add/mul RNE and finite compare implemented with native integer instructions',
            unsupported_scope=['tanh','sigmoid','exp','BLAS reduction order','FMA','complete Actor','model quality','general checkpoint editing'])
    except BaseException as error:
        result['failures'].append({'phase':result['phase'],'type':type(error).__name__,'message':str(error),'traceback':traceback.format_exc()})
    finally:
        # This detaches the local database; it does not call hia_close/adopt/rollback or replay a request.
        if service is not None:
            try:service.close()
            except BaseException as error:result['passed']=False;result['failures'].append({'phase':'database_detach','message':str(error)})
        if journal is not None:journal.close()
        result.update(wall_seconds=time.monotonic()-wall,coordinator_CPU_seconds=time.process_time()-cpu,
            direct_child_user_seconds=resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime,
            direct_child_system_seconds=resource.getrusage(resource.RUSAGE_CHILDREN).ru_stime,
            maximum_RSS_KiB=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            artifact_bytes_before_result=C.artifact_bytes(output))
        if result['artifact_bytes_before_result']>p['artifact_audit_limit_bytes']:
            result['passed']=False;result['failures'].append({'phase':'artifact_audit_limit','message':'limit exceeded; all evidence retained'})
        result_ref=save('RESULT.json',result)
        print(json.dumps({'passed':result['passed'],'phase':result['phase'],'result':result_ref,
                          'Core_observed':result['Core_observed'],'native_observed':result['native_observed'],'Actor_calls':0},sort_keys=True))
        sys.stdout.flush();signal.alarm(0)
    return 0 if result['passed'] else 1

if __name__=='__main__':raise SystemExit(main())
