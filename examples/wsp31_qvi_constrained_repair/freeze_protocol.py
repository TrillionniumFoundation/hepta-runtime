"""Create-only WSP31 actual protocol, from closed source/evidence; no science."""
from pathlib import Path
import datetime
import hashlib
import json

HERE=Path(__file__).resolve().parent
SOURCE_FILES=[
 'certificates.py','certificates_v2.py','highs_adapter_v2.py','repair_problem.py',
 'input_binding.py','full_forward.py','repair_case.py','run_repair.py',
 'qualify_control.py','freeze_protocol.py','EXECUTION_CONTRACT.md','FULL_FORWARD_EXECUTION.md',
 'vendor/qvi_io.py','vendor/OLD_PROTOCOL_FROZEN.json','vendor/profile_runtime.py']
EVIDENCE_FILES=[
 'QUALIFICATION_SOURCE_SEALED.json','QUALIFICATION_V2_PROTOCOL.json','QUALIFICATION_V2_SOURCE_SEALED.json',
 'evidence/QUALIFICATION.json','evidence/QUALIFICATION_EXECUTION.json',
 'evidence/INDEPENDENT_REVIEW_V1.md','evidence/INDEPENDENT_REVIEW_V1.json',
 'evidence/QUALIFICATION_V2.json','evidence/QUALIFICATION_V2_ATTEMPT.json',
 'evidence/QUALIFICATION_V2_EXECUTION.json',
 'evidence/INDEPENDENT_REVIEW_V2.md','evidence/INDEPENDENT_REVIEW_V2.json',
 'CONTROL_QUALIFICATION_SEAL.json','evidence/CONTROL_QUALIFICATION_ATTEMPT.json',
 'evidence/CONTROL_QUALIFICATION.json',
 'evidence/CONTROL_QUALIFICATION_EXECUTION.json','evidence/PUBLIC_SOURCE_ACCESS_20261214.json']


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    path=HERE/'PROTOCOL_FROZEN.json'
    if path.exists():raise FileExistsError('Frozen protocol already exists')
    source={name:sha((HERE/name).read_bytes()) for name in SOURCE_FILES}
    evidence={name:sha((HERE/name).read_bytes()) for name in EVIDENCE_FILES}
    if source['vendor/OLD_PROTOCOL_FROZEN.json']!='a5d1048606acb94f099cc7f75e8d853eaff53c77e5489773a417454a4f239d23':
        raise ValueError('Original protocol differs')
    if evidence['QUALIFICATION_V2_SOURCE_SEALED.json']!='c50817da08e5c6e75b307c37909e684e68d615acf8612d878d9f7601b54fce15':
        raise ValueError('V2 synthetic seal differs')
    if evidence['evidence/QUALIFICATION_V2.json']!='a47d1b79e9226c5e80385997638f3825c0690b3a22a56325f3cf5d9dc6b3a105':
        raise ValueError('V2 synthetic result differs')
    qualified_sources={
      'certificates.py':'f85f995dc8fb9f20f0af4658c8662416967c74348f26a2f65caab0cc0b2e9f98',
      'certificates_v2.py':'ceba88b4a173501d298238f6022e8600f9bcb45348b3e79cc13ea4d58d59d80c',
      'highs_adapter_v2.py':'3af8946a2edeb3c091f44ddd09d3467d658f385e407671bc2efc7e17cacd8d6b',
      'repair_problem.py':'0b642b87e706c7d368594e2122a0045623a0e20446bbea019a38393689602885',
      'vendor/qvi_io.py':'7789d463f1a411c47fd8e0c3e338853759be18cf2af7c974acd3c0bd7f58080d',
      'vendor/profile_runtime.py':'703e2d526d03b2a11aa8f941283285c12ef9b09349aeb99b7e7506447d9098e5'}
    if any(source[name]!=digest for name,digest in qualified_sources.items()):
        raise ValueError('Previously qualified/bound source changed')
    old=json.loads((HERE/'vendor/OLD_PROTOCOL_FROZEN.json').read_bytes())
    control=json.loads((HERE/'evidence/CONTROL_QUALIFICATION.json').read_bytes())
    seal=json.loads((HERE/'CONTROL_QUALIFICATION_SEAL.json').read_bytes())
    execution=json.loads((HERE/'evidence/CONTROL_QUALIFICATION_EXECUTION.json').read_bytes())
    if execution['exit_code']!=0 or execution['timed_out'] or execution['result_sha256']!=evidence['evidence/CONTROL_QUALIFICATION.json']:
        raise ValueError('Control execution receipt differs')
    if control['numpy']!='2.3.5':raise ValueError('Control NumPy profile differs')
    if control['status']!='PASS' or control['actual_cases']!=8:
        raise ValueError('Control qualification incomplete')
    if any(control[k]!=0 for k in ('actual_qvi_model_loads','actual_original_data_loads',
                                  'actual_qvi_forward_calls','actual_solver_calls')):
        raise ValueError('Unexpected science during control qualification')
    if control['source_seal_sha256']!=evidence['CONTROL_QUALIFICATION_SEAL.json']:
        raise ValueError('Control receipt seal differs')
    if any(source[name]!=digest for name,digest in seal['source_sha256'].items()):
        raise ValueError('Control-qualified source changed')
    access=json.loads((HERE/'evidence/PUBLIC_SOURCE_ACCESS_20261214.json').read_bytes())
    if not (access['all_identities_match'] and access['requests']==14 and
            not access['authorization_headers_used'] and not access['credential_inputs']):
        raise ValueError('Anonymous immutable public source verification incomplete')
    if len(old['source_bindings'])!=14:raise ValueError('Original input count differs')
    bindings={item['path']:item for item in old['source_bindings']}
    if len(access['results'])!=14 or {item['path'] for item in access['results']}!=set(bindings):
        raise ValueError('Anonymous public verification source set differs')
    for item in access['results']:
        bound=bindings[item['path']]
        if any(item[k]!=bound[k] for k in ('url','bytes','sha256')):
            raise ValueError('Public verification source differs')
        if item['http_status']!=200 or not item['identity_matches']:
            raise ValueError('Anonymous verification failed')
    parents=['trained_raw','trained_anchored_folded']
    parent_artifacts={}
    for name in parents:
        key='codex-rs/hepta-neuron/fixtures/hcsn_qvi/'+name+'.hcsnq'
        item=bindings[key];parent_artifacts[name]={k:item[k] for k in ('path','bytes','sha256','url')}
    protocol=dict(
      schema='wsp31-two-fixed-qvi-repair-cases-v1',
      frozen_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
      actual_qvi_model_loads_at_freeze=0,actual_qvi_forward_calls_at_freeze=0,
      actual_qvi_optimization_calls_at_freeze=0,production_parameter_writes_at_freeze=0,
      parents=parents,parent_artifacts=parent_artifacts,parent_selection=False,
      source_sha256=source,qualification_evidence_sha256=evidence,
      old_protocol_sha256=source['vendor/OLD_PROTOCOL_FROZEN.json'],
      public_original_source_bindings=old['source_bindings'],
      public_input_access_evidence_sha256=evidence['evidence/PUBLIC_SOURCE_ACCESS_20261214.json'],
      private_old_archive_is_scientific_input=False,
      private_old_archive_transmitted_to_colab=False,
      historical_prediction_comparison='ROG post-execution description only; cannot affect any frozen rule',
      original_train_data_sha256=old['data']['archive_train_only_sha256'],
      original_split_sha256=old['data']['original_split_sha256'],
      original_train_rows=7494,fit_rows=5999,development_rows=1495,
      official_test_arrays_deserialized=0,official_test_forward_calls=0,
      development_role='Protection/optimization data; not independent validation',
      protection_selection='All rows correct in this parent actual new-platform full fit+development baseline',
      target_selection='Wrong fit row with minimum original 7494-array row id; no reselection',
      no_target_status='NO_TARGET',
      baseline_exact_affine_qualification='All 7494 exact F64 feature/head first-max argmax match actual baseline',
      affine_disagreement_status='BASELINE_EXACT_FLOAT_DISAGREEMENT; not a domain impossibility proof',
      physical_head_shape=[9,10],editable_physical_words=90,immutable_prefix_bytes=806,
      model_bytes=1526,model_parameter_words=166,feature_coordinates='Original eight F64 features plus constant 1',
      centering=False,standardization=False,gauge_change=False,
      physical_linf_radius='1',tau='1/1048576',minimum_norm_gap_max='1/1073741824',
      radius_scope='New fixed absolute physical parameter domain; not a production guarantee or old ridge budget',
      maximum_lp_attempts=2,maximum_qp_attempts=2,maximum_highs_run_calls=4,
      lp_seconds=30,qp_seconds=30,
      lp='Max signed free t subject C_R*d>=0, m_E+A_E*d>=t, -1<=d<=1',
      lp_always_real_feasible_witness='d=0; t=min(original exact target margins)',
      qp='Conditionally min 0.5*||d||^2 at fixed tau; Hessian I90; sole efficacy candidate',
      qp_condition='Returned LP point passes original exact primal and exact tau reachability',
      infeasibility_condition='Exact LP upper certificate U < tau only',
      unresolved_condition='Neither exact tau witness nor exact upper certificate; no additional solve',
      original_rhs_contract="Direct assemble()['exact_qp_lower']; never upward-rounded solver RHS",
      actual_delta_contract='Fraction(reloaded new F64 word)-Fraction(original parent F64 word)',
      exact_candidate_gates=['original rational retention','original rational target tau','original rational box',
                             'first 806 bytes equal','model encode/decode byte identity','gap in [0,2^-30]'],
      machine_candidate_gates=['all physical feature words equal','all R labels retained',
                               'each R actual CE <= baseline with epsilon 0','fixed E actually correct'],
      nonzero_gap_exact_optimality_claim=False,
      maximum_full_baselines=2,maximum_conditional_full_candidates=2,
      full_forward_fit_batch_calls=94,full_forward_dev_batch_calls=24,full_forward_batch_size=64,
      maximum_original_oracle_batch_calls=472,maximum_examples_evaluated=29976,
      full_forward_order=['fit','development'],original_oracle_arm='qvi',
      original_time_repeats=10,original_sequence_ticks=80,original_spacing=0.05,original_age_cells=8,
      maximum_backpropagation_calls=0,maximum_test_examples=0,
      physical_mass_error_strict_upper=1e-11,physical_minimum_probability_lower=-2e-14,
      solver_profile=dict(python='3.12.x',numpy='2.3.5',scipy='1.17.0',highs='1.8.0',
        highs_githash='222cce7',core_sha256='7661f5a0433c6ab11b6612393f2e8100c7e9e4a05baf724aa861ff051343eb5e'),
      cpu_affinity_count=1,thread_environment={k:'1' for k in ('OMP_NUM_THREADS','OPENBLAS_NUM_THREADS','MKL_NUM_THREADS')},
      requested_ram_gib=4,inner_deadline_seconds=1800,external_hard_deadline_required=True,
      no_retry=True,no_warm_start=True,no_tolerance_relaxation=True,no_production_parameter_write=True,
      candidate_storage='Private offline research artifact; rejected cases retain immutable original parent',
      live_rollback_claim=False,old_ten_arm_results_unchanged=True,
      case_completion_is_acceptance=False,
      reporting=['per split accuracy/CE/Brier','all per-row loss changes','wrong-to-correct/correct-to-wrong',
                 'solver status and actual run count','exact certificates','serialized parameter digest',
                 'numeric runtime identity','full forward and solver CPU/wall cost','every rejection/unresolved case'],
      unsupported_claims=['unseen generalization','global NDU optimality','trading return gain',
                          'full 166-word repair','native hia full forward','live production rollback'])
    body=(json.dumps(protocol,indent=2,sort_keys=True,allow_nan=False)+'\n').encode()
    with path.open('xb') as f:f.write(body)
    print(json.dumps(dict(path=path.name,bytes=len(body),sha256=sha(body),
      source_files=len(source),qualification_files=len(evidence),actual_scientific_calls=0),sort_keys=True))


if __name__=='__main__':
    main()
