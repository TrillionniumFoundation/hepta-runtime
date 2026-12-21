"""Extract two existing heads and encode two saved norms once; never calculate a norm."""
from pathlib import Path
import json
import os
import resource
import sys
import time
import traceback

ROOT=Path(__file__).resolve().parent
sys.dont_write_bytecode=True
sys.path.insert(0,str(ROOT));sys.path.insert(0,str(ROOT/'source'))
from io_support import canonical,need,pin_read,sha,stable_read,write_new
from actual_inputs import strict_model,extract_head,finite_head,verify_existing_lift
from actual_wire import bound_wire,admit_bound_wire,cached_expected_output


def external(item,maximum=2<<20):
    raw=stable_read(item['path'],min(item['bytes'],maximum))
    need(len(raw)==item['bytes'] and sha(raw)==item['sha256'],'exact existing input '+item['path'])
    return raw


def save(out,name,raw):
    write_new(out/name,raw)
    return {'path':name,'bytes':len(raw),'sha256':sha(raw)}


def event(out,value):
    with (out/'ATTEMPTS.jsonl').open('ab') as stream:
        stream.write(canonical(value)+b'\n');stream.flush();os.fsync(stream.fileno())


def run(p,out,counts):
    need(str(Path(sys.executable).resolve())==p['host_files']['python']['path'],'frozen interpreter')
    for item in p['host_files'].values():external(item,32<<20)
    for item in p['source_files']:pin_read(ROOT,item)
    inputs={name:external(item) for name,item in p['external_inputs'].items()}
    prior=json.loads(pin_read(ROOT,p['helper_qualification_result']))
    need(prior['passed'] is True and prior['completed_check_count']==52,'pure-host helper qualification')
    inventory=json.loads(pin_read(ROOT,p['inventory']))
    saved=inventory['stored_exact_norm2']
    old_r3=json.loads(inputs['old_r3_result']);old_endpoint=json.loads(inputs['old_endpoint_result'])
    need(old_r3['completed'] is True and old_r3['full_head_distance_coordinates']==196
         and old_r3['full196_parent_distance_squared_exact']==saved['R3_vs_original_R']
         and old_r3['B49_parent_distance_squared_exact']==saved['fixed_B49_vs_original_R_B49'],
         'old full196 scalar and nonzero B contribution')
    old_points={v['name']:v for v in old_endpoint['endpoint_domain']}
    need(old_endpoint['scientific_completed'] is True and old_endpoint['exit_code']==0
         and old_points['original_R3_unquantized']['full196_distance_squared_exact']==saved['R3_vs_original_R']
         and old_points['stored_e6_exact_lift']['full196_distance_squared_exact']==saved['e6_vs_original_R'],
         'old e6 full196 scalar from fixed saved endpoint')
    parameter=inputs['shared_parameters'];need(len(parameter)==686*8,'original container length')
    reference=parameter[490*8:686*8];fixed_b=parameter[441*8:490*8]
    expected_heads=[parameter[:147*8]+fixed_b,inputs['e6_lift']+fixed_b]
    finite_head(reference)
    for name,raw in [('original_R196',reference),('fixed_original_B49_F64',fixed_b),
                     ('R3_full196',expected_heads[0]),('e6_full196',expected_heads[1])]:
        pin=inventory['head_byte_identities'][name]
        need(len(raw)==pin['bytes'] and sha(raw)==pin['sha256'],'frozen head identity '+name)
    event(out,{'phase':'before_existing_lift_word_check','words':147,**counts})
    counts['existing_F32_lift_word_checks']=verify_existing_lift(inputs['e6_q147'],inputs['e6_lift'])
    event(out,{'phase':'existing_lift_word_check_completed',**counts})
    target=out/'inputs';target.mkdir(mode=0o700)
    reference_pin=save(target,'ORIGINAL_R196.f64le',reference)
    cases=[]
    specs=[('original_R3_F64','r3_model','R3_vs_original_R'),
           ('stored_original_e6_exact_F32_lift_plus_original_F64_B49','e6_model','e6_vs_original_R')]
    for index,(name,artifact_key,scalar_key) in enumerate(specs):
        event(out,{'phase':'before_actual_model_decode','index':index,'name':name,**counts})
        counts['actual_gzip_JSON_parse_intents']+=1
        model,expanded_bytes=strict_model(inputs[artifact_key])
        counts['actual_gzip_JSON_parses_returned']+=1
        candidate=extract_head(model)
        counts['actual_head_extractions']+=1;counts['actual_head_words_extracted']+=196
        need(candidate==expected_heads[index],'actual JSON head equals original saved raw words')
        need(candidate[147*8:]==fixed_b,'unmodified original F64 B49')
        wire=bound_wire(reference,candidate,p['specification_sha256'],parameter,inputs[artifact_key])
        header=wire[:256]
        admit_bound_wire(wire,header,sha(wire),p['specification_sha256'],parameter,
                         inputs[artifact_key],reference,candidate)
        counts['host_full_binding_checks']+=1
        counts['cached_scalar_encodings']+=1
        expected=cached_expected_output(header,saved[scalar_key])
        counts['wire_cases_prepared']+=1
        prefix='case%03d'%index
        case={'index':index,'name':name,'kind':'existing_actual_artifact','candidate_artifact_key':artifact_key,
              'reference_artifact_key':'shared_parameters','reference_head':reference_pin,
              'candidate_head':save(target,prefix+'.head.f64le',candidate),
              'wire':save(target,prefix+'.wire.bin',wire),'expected_header':save(target,prefix+'.header.bin',header),
              'expected_output':save(target,prefix+'.expected.bin',expected),'output_bytes':2048,
              'saved_full196_norm_squared_exact':saved[scalar_key],'expected_native_status':0,
              'expected_within_radius4':True,'candidate_expanded_JSON_bytes':expanded_bytes,
              'candidate_gzip_pin':p['external_inputs'][artifact_key],
              'head_extraction_semantics':'original Python JSON F64; existing saved e6 lift checked; no RN32'}
        cases.append(case)
        event(out,{'phase':'actual_case_preparation_completed','index':index,'name':name,
                   'head_sha256':sha(candidate),'wire_sha256':sha(wire),**counts})
    need(counts['actual_gzip_JSON_parses_returned']==counts['wire_cases_prepared']==2
         and counts['actual_head_words_extracted']==392 and counts['cached_scalar_encodings']==2,
         'exact preparation budget')
    manifest={'schema':'hepta.full196-r4.existing-artifact-inputs.v1','cases':cases,'case_count':2,
              'new_candidates':0,'new_host_norm_evaluations':0,'new_F32_quantizations':0,
              'complete196_layout':'four rows of48 weights followed by row bias','bias_word_indices':[48,97,146,195],
              'fixed_B49_pin':inventory['head_byte_identities']['fixed_original_B49_F64'],
              'original_R_B49_pin':inventory['head_byte_identities']['original_R_B49'],
              'saved_B49_contribution_exact':saved['fixed_B49_vs_original_R_B49']}
    manifest_pin=save(target,'INPUT_MANIFEST.json',canonical(manifest)+b'\n')
    for item in p['external_inputs'].values():external(item)
    for item in p['source_files']:pin_read(ROOT,item)
    return manifest_pin


def main():
    cpu,wall=time.process_time(),time.monotonic()
    need(len(sys.argv)==3 and sys.flags.isolated==sys.flags.no_site==1,'isolated protocol and SHA')
    raw=stable_read(Path(sys.argv[1]).resolve(),131072);need(sha(raw)==sys.argv[2],'frozen preparation')
    p=json.loads(raw)
    need(p['execution_key']=='wsp-full196-r4-actual-artifact-preparation-20261221-4f65-v1','unique preparation key')
    out=ROOT/'preparation_execution_v1';out.mkdir(mode=0o700)
    write_new(out/'CLAIM.json',canonical({'execution_key':p['execution_key'],'protocol_sha256':sha(raw)})+b'\n')
    counts={'actual_gzip_JSON_parse_intents':0,'actual_gzip_JSON_parses_returned':0,
            'actual_head_extractions':0,'actual_head_words_extracted':0,'existing_F32_lift_word_checks':0,
            'host_full_binding_checks':0,'cached_scalar_encodings':0,'wire_cases_prepared':0,
            'new_host_norm_evaluations':0,'new_F32_quantizations':0,'native_calls':0,'assembler_calls':0,
            'model_forward_calls':0,'head_evaluation_calls':0,'Actor_calls':0,'DP_calls':0,
            'new_candidates':0,'solver_calls':0,'training_steps':0}
    failure=None;manifest=None
    try:
        os.sched_setaffinity(0,{8});os.nice(15)
        resource.setrlimit(resource.RLIMIT_CPU,(10,10));resource.setrlimit(resource.RLIMIT_AS,(256<<20,256<<20))
        manifest=run(p,out,counts)
    except BaseException as error:
        failure={'error':repr(error),'traceback':traceback.format_exc()}
    result={'schema':'hepta.full196-r4.actual-artifact-preparation-result.v1','passed':failure is None,
            'failure':failure,'counts':counts,'input_manifest':manifest,'protocol_sha256':sha(raw),
            'own_CPU_seconds':time.process_time()-cpu,'wall_seconds':time.monotonic()-wall,
            'work_accounting':'complete_preparation_and_paired_parses' if failure is None else 'partial_intents_retained',
            'native_or_quality_admission':False,'automatic_retry':False}
    write_new(out/'RESULT.json',canonical(result)+b'\n')
    print(json.dumps({'passed':failure is None,'failure':failure,'counts':counts,
                     'result_sha256':sha((out/'RESULT.json').read_bytes())}))
    return 0 if failure is None else 1


if __name__=='__main__':
    raise SystemExit(main())
