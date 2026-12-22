"""Bind original formal HIA records; do not turn proof/data into authority."""
from common import need,loads,read_regular,sha,ENTRY

PROFILES={
 'compiler':{'id':'hia-compiler-v1','sha256':'94bfd4ff8f4710cbbcebcdbec9fc4bc509ddae5e1bf29c22f401dca129bdcc06'},
 'target':{'id':'hia-target-v1','sha256':'7713a9bb956eb35d0b6f0863918f63687b331f475fa4e2e0917d83f52e609538'},
 'backend':{'id':'hia-backend-v1','sha256':'8014880ee9d746896b56ca255831d2722a47cc2a93364eb5a5ef70e4bad6c8ee'},
 'validation':{'id':'hia-validation-v1','sha256':'32cab06e6b8b75e9afb7aea35041e69c6ab002b8084930c8fa6477b07d1f7b32'},
 'lowering':{'id':'hia-lowering-v1','sha256':'d13a846da4b85467a82d2bae42d57bc452f9bc0c468aa945d2f4443cb7a50f29'}}
INSTALLATION={'backend_sha256':'929d12c5e99c8df5cc8c138aad7e9d527560b31dd8953126beec0a2920f0febe',
 'catalog_sha256':'61325aadc2fa6740c84037227c9410f5e299267d908cfbbd0be6b05eedfbfbf8',
 'worker_sha256':'7f767953145e722f4cf62cbb4e3617fa2f9b388f3940ad926b5bb9a7309ae642'}

def verify(inputs,protocol):
    def raw(name):return read_regular(inputs/name,2*1024*1024)
    def obj(name):return loads(raw(name))
    core=obj('stage.core.json');candidate=obj('HIA_CANDIDATE.json')
    need(candidate==core,'actual retained Core differs from frozen program')
    f=core['functions'][0]
    need(core['schema']=='hepta.hia.program.v8' and core['exports']==[ENTRY] and len(core['functions'])==1,'Core scope')
    need(f['name']==ENTRY and [p['type'] for p in f['params']]==['u32']*3 and f['returns']==['u64'] and f['effects']==[],'scalar signature')
    need(len(f['blocks'])==1 and len(f['blocks'][0]['ops'])==21,'frozen pure scalar operation count')
    ctx=obj('HIA_CONTEXT.json');b=obj('HIA_BUILD_RECEIPT.json')
    cv=obj('HIA_CORE_VERIFICATION.json');nv=obj('HIA_NATIVE_VERIFICATION.json');ev=obj('HIA_EVALUATION_RECEIPT.json')
    need(ctx['compiler_profile']==PROFILES['compiler'] and ctx['target_profile']==PROFILES['target'],'formal context profiles')
    need(ctx['baseline_program']['sha256']==sha(raw('stage.core.json')),'baseline source identity')
    need(ctx['workload']['sha256']==sha(raw('stage.workload.json')),'workload context identity')
    need(ctx['objective']['sha256']==sha(raw('objective.json')) and ctx['budget']['cost_policy']['sha256']==sha(raw('cost_policy.json')),'objective and accounting contract')
    need(ctx['context_is_execution_authority'] is False and ctx['resource_reservation_held'] is False,'context authority scope')
    context_ref=cv['context'];candidate_ref=cv['candidate'];core_sha=sha(raw('HIA_CANDIDATE.json'))
    need(protocol['native_core_sha256']==core_sha,'frozen protocol Core binding')
    need(context_ref['sha256']==sha(raw('HIA_CONTEXT.json')) and candidate_ref['sha256']==core_sha,'retained context/candidate identity')
    for record in (cv,nv,b,ev):
        need(record['context']==context_ref and record['installation']==INSTALLATION,'same formal context and implementation')
    need(ctx['installation']==INSTALLATION,'context implementation')
    for record,claims in ((cv,{'core_admission','behavior_equivalence'}),(nv,{'encoding_check','lowering_refinement'})):
        need(record['validation_profile']==PROFILES['validation'],'validation profile')
        need(record['candidate']==candidate_ref and record['candidate_core_sha256']==core_sha and record['base_core_sha256']==core_sha,'exact same semantic Core baseline')
        checks=record['checks'];need(len(checks)==2 and {c['claim'] for c in checks}==claims,'proof claim set')
        for c in checks:
            need(c['status']=='proved' and c['execution_authority_granted'] is False and c['global_safety_proved'] is False,'proof status or authority changed')
            need(c['profile']==PROFILES['validation'] and c['subject']['candidate']==candidate_ref and c['subject']['context']==context_ref,'check subject binding')
            need(type(c['assumptions']) is list and type(c['unproved_obligations']) is list,'scope declarations missing')
    need(cv['subject']=={'kind':'core'},'Core verification subject')
    need(b['candidate']==candidate_ref and b['core_sha256']==core_sha and b['backend_profile']==PROFILES['backend'],'build subject')
    need(b['codegen']=={'kind':'canonical','lowering_profile':PROFILES['lowering']} and b['output_kind']=='shared','canonical shared emission')
    need(b['signatures']=={ENTRY:{'params':['u32']*3,'returns':['u64']}},'machine ABI signature')
    native_ref=b['native_artifact'];build_sha=sha(raw('HIA_BUILD_RECEIPT.json'))
    need(native_ref['sha256']==sha(raw('stage.so'))==protocol['native_kernel']['sha256'],'native final bytes')
    need(b['object_artifact']['sha256']==sha(raw('stage.o'))==b['object_sha256'],'retained object bytes')
    subject=nv['subject']
    need(subject['kind']=='native_artifact' and subject['native_artifact']==native_ref and subject['backend_profile']==PROFILES['backend'],'independent native subject')
    need(subject['build_receipt']['sha256']==build_sha,'proof build binding')
    nb=b['native_build']
    need(nb['ok'] is True and nb['artifact_sha256']==native_ref['sha256'] and nb['foreign_buffer_exports']==[],'native emission scope')
    need(nb['binary_inventory']['dynamic_exports']==[ENTRY] and nb['binary_inventory']['kind']=='ET_DYN','export inventory')
    need(ev['schema']=='hepta.hia.agent.evaluation.v1' and ev['outcome']=='unchanged','finite functional evaluation')
    need(ev['adopted'] is False and ev['planned_workload_complete'] is True and ev['report_complete'] is True and ev['termination_confirmed'] is True,'finite evaluation completion')
    need(ev['baseline_artifact']==ev['candidate_artifact']==native_ref and ev['build_receipt']['sha256']==build_sha,'finite paired artifact identities')
    need(ev['baseline_core_sha256']==ev['candidate_core_sha256']==core_sha,'finite same-Core pair')
    refs={r['sha256'] for r in ev['verification_receipts']}
    need(refs=={sha(raw('HIA_CORE_VERIFICATION.json')),sha(raw('HIA_NATIVE_VERIFICATION.json'))},'evaluation proof receipt identities')
    need(ev['measurements']['sha256']==sha(raw('HIA_MEASUREMENTS.json')) and ev['full_cost_ledger']['sha256']==sha(raw('HIA_COST_LEDGER.json')),'complete metrics and cost bytes')
    workload=obj('stage.workload.json')
    need(len(workload['cases'])==33 and workload['warmup_iterations']==0 and workload['repetitions']==1,'fixed finite workload')
    return {'qualified_functional_abi':True,'context':context_ref,'candidate':candidate_ref,'native_artifact':native_ref,
        'core_receipt_sha256':sha(raw('HIA_CORE_VERIFICATION.json')),'native_receipt_sha256':sha(raw('HIA_NATIVE_VERIFICATION.json')),
        'evaluation_receipt_sha256':sha(raw('HIA_EVALUATION_RECEIPT.json')),'models_or_optimizers_run':0,
        'native_loading_authority_inferred_from_receipt':False,'quality_qualification':False,
        'proof_assumptions_and_unproved_obligations_preserved':True,
        'metrics_trusted_as_exact_formal_service_report':True,'metrics_not_reexecuted_inside_bridge':True}
