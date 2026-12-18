"""Reuse attempt1's complete immutable wires; do not re-run an oracle or encoder."""
from pathlib import Path
import struct
from io_support import need,sha,parse,stable_read,pin_read
from kkt_layout import *

PRIOR_COUNTS = {'fixture_constructor_calls':1,'synthetic_oracle_calls':54,
    'assembly_calls':1,'emission_calls':1,'compile_wrapper_calls':0,
    'native_calls':0,'native_calls_returned':0,'native_control_calls':0,
    'native_evidence_calls':0,'new_exact_solves':0,'new_optimizer':0,
    'new_Actor':0,'new_DP':0,'new_weight_edits':0,'actual_host_KKT_checks':0}

def reuse_retained(p, protocol_raw, root, out, counters, save):
    need(p['reuse_frozen_inputs'] is True,'explicit retained-input protocol')
    retained=root.parent/'retained';pins=p['retained_files']
    need(len(pins)==65 and len({x['path'] for x in pins})==65,'six metadata plus59 wires')
    bypath={x['path']:x for x in pins}
    # All files are re-read by complete bounded descriptors before any assembly.
    for pin in pins:pin_read(retained,pin,2<<20)
    def raw(path):return pin_read(retained,bypath[path],2<<20)
    old_protocol_raw=raw('PROTOCOL_FROZEN.json')
    need(sha(old_protocol_raw)==p['prior_protocol_sha256'],'prior exact frozen protocol')
    old_protocol=parse(old_protocol_raw)
    need(old_protocol['source_files']==p['prior_source_files'],'prior encoder/kernel identities')
    need(old_protocol['compiler_files']==p['compiler_files'] and
         old_protocol['evidence_files']==p['evidence_files'],'same compiler and original five inputs')
    result_raw=raw('output/RESULT.json');result=parse(result_raw)
    supervisor_raw=raw('SUPERVISOR_RESULT.json');supervisor=parse(supervisor_raw)
    need(sha(result_raw)==p['prior_result_sha256'] and sha(supervisor_raw)==p['prior_supervisor_sha256'],'original failed terminal identities')
    need(result['passed'] is False and result['error']=="ValueError('one borrowed proof export')" and
         supervisor['passed'] is False and supervisor['exit_code']==1 and
         supervisor['result_sha256']==sha(result_raw),'actual prior failure before link/native')
    need(all(result[k]==v for k,v in PRIOR_COUNTS.items()),'retained cumulative work history')
    emission=parse(raw('output/EMISSION_RECEIPT.json'))
    need(emission['exports']==[EXPORT,'kkt_finite_word_gt'] and
         emission['assembly_calls']==emission['emission_calls']==1 and
         emission['native_calls']==emission['compile_wrapper_calls']==0,'specific ABI-only prior refusal')
    prior_freeze_raw=raw('output/INPUTS_FROZEN.json');prior_freeze=parse(prior_freeze_raw)
    need(sha(prior_freeze_raw)==p['prior_input_freeze_sha256'],'all59 prior freeze identity')
    need(prior_freeze['protocol_sha256']==p['prior_protocol_sha256'] and
         prior_freeze['fixture_constructor_calls']==1 and prior_freeze['synthetic_oracle_calls']==54 and
         prior_freeze['assembly_calls']==prior_freeze['emission_calls']==prior_freeze['native_calls']==0,
         'expectations and original wires predate first assembly')
    norm_raw=raw('output/NORMALIZATION_BINDING.json');norm=parse(norm_raw)
    need(prior_freeze['normalization']['sha256']==sha(norm_raw) and
         norm['protocol_sha256']==p['prior_protocol_sha256'],'retained normalization identity')
    need(norm['common_denominator_bits']==p['expected_common_denominator_bits'] and
         norm['common_denominator_decimal_ascii_sha256']==p['expected_common_denominator_decimal_ascii_sha256'] and
         norm['original_candidate_sha256']==p['expected_candidate_sha256'],'same original exact normalization and candidate')
    for pin in p['evidence_files']:
        value=pin_read(root.parent/'inputs',{'path':pin['name'],'bytes':pin['bytes'],'sha256':pin['sha256']},1<<20)
        need(norm['input_sha256'][pin['name']]==sha(value),'original evidence identity without encoding')
    records=prior_freeze['cases'];need(len(records)==59,'exact retained wire count')
    need(len({x['name'] for x in records})==59,'unique prior case names')
    need(all(x['kind']=='control' for x in records[:54]) and
         all(x['kind']=='evidence' for x in records[54:]),'unchanged ordered control/evidence partition')
    private=retained/'output/private_inputs';prefix=None
    for case in records:
        need(type(case['pass']) is bool and type(case['structural_refusal']) is bool,'literal expected outcome')
        named='output/private_inputs/'+case['path']
        need(named in bypath and bypath[named]['bytes']==case['bytes'] and
             bypath[named]['sha256']==case['sha256'],'wire pin joins prior freeze')
        value=pin_read(private,case,EXPORT_BOUND)
        if case['kind']=='control':
            need(case['reference']['pass'] is case['pass'] and
                 case['reference']['structural_refusal'] is case['structural_refusal'],'retained oracle record only')
        else:
            need(case['pass'] is True and case['structural_refusal'] is False and
                 case['output_bytes']==OUTPUT_BYTES,'original evidence expected contract')
            current=value[HEADER_BYTES:COMMON_BYTES]
            if prefix is None:prefix=current
            need(current==prefix and sha(current)==norm['common_prefix_sha256'],'all five original prefix bytes')
            header=struct.unpack_from('<16Q',value)
            need((header[2],header[3],header[5])==(case['mode'],case['n'],case['start']),'literal original header metadata')
    need(sum(x['pass'] for x in records[:54])==10 and
         sum(x['structural_refusal'] for x in records[:54])==35,'same fixed10 positive/35 structural/9 proof controls')
    need([(x['mode'],x['n'],x['start']) for x in records[54:]]==
         [(1,4,0),(2,1024,0),(2,1024,1024),(2,1024,2048),(2,351,3072)],'unchanged disjoint complete3423 scope')
    counters['retained_control_expectations_reused']=54
    counters['retained_native_wires_reused']=59
    binding=save('REUSED_INPUT_BINDING.json',{
        'schema':'hepta.hia-kkt.reused-inputs.v3','new_protocol_sha256':sha(protocol_raw),
        'prior_protocol_sha256':sha(old_protocol_raw),'prior_failed_result_sha256':sha(result_raw),
        'prior_failed_supervisor_sha256':sha(supervisor_raw),
        'prior_freeze_sha256':sha(prior_freeze_raw),'prior_normalization_sha256':sha(norm_raw),
        'common_prefix_sha256':norm['common_prefix_sha256'],'prior_work_counts':PRIOR_COUNTS,
        'new_host_oracle_or_real_encoding_calls':0,'historical_D_planning_gate':False})
    freeze=save('INPUTS_FROZEN.json',{
        'status':'ALL59_PRIOR_WIRES_HASH_VERIFIED_BEFORE_NEW_ASSEMBLY_NATIVE',
        'protocol_sha256':sha(protocol_raw),'retained_binding':binding,'cases':records,**counters})
    return root.parent/'compiler',private,records,freeze

