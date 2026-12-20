"""Read-only audit of retained bytes. Never import HIA or call kernel/reference/model."""
from pathlib import Path,PurePosixPath
import datetime,hashlib,json,os,stat,struct,zipfile
from zoneinfo import ZoneInfo
ROOT=Path(__file__).resolve().parent
ARCHIVE=ROOT/'library/HeptaRuntime_Common_Interval_Native_Qualified_Full_Evidence_20261220_v1.zip'
def sha(b):return hashlib.sha256(b).hexdigest()
def unique(pairs):
    out={}
    for k,v in pairs:
        if k in out:raise ValueError('duplicate JSON key')
        out[k]=v
    return out
def parse(b):return json.loads(b,object_pairs_hook=unique)
def require(ok,name):
    if not ok:raise AssertionError(name)
raw=ARCHIVE.read_bytes()
require(len(raw)==802549 and sha(raw)=='d7dc51ede0ca18a1731736b5e96c84719a5dae1027b00bab6318c5cc102c8d27','archive identity')
public=parse((ROOT/'published_QUALIFICATION_RESULT.json').read_bytes())
tool=parse((ROOT/'published_OBSERVED_TOOL_TERMINAL.json').read_bytes())
with zipfile.ZipFile(ARCHIVE) as z:
    infos=z.infolist();names=z.namelist()
    require(len(names)==len(set(names))==310,'ZIP inventory')
    require(sum(x.file_size for x in infos)<16*(1<<20),'uncompressed bound')
    for x in infos:
        rel=PurePosixPath(x.filename)
        require(not rel.is_absolute() and '..' not in rel.parts and not stat.S_ISLNK(x.external_attr>>16),'contained regular ZIP member')
    manifest=parse(z.read('ARCHIVE_CONTENT_MANIFEST.json'))
    require(len(manifest['files'])==309,'309 pinned files')
    require({x['path'] for x in manifest['files']}==set(names)-{'ARCHIVE_CONTENT_MANIFEST.json'},'complete manifest membership')
    for row in manifest['files']:
        b=z.read(row['path']);require(len(b)==row['bytes'] and sha(b)==row['sha256'],'member '+row['path'])
    def get(path):return parse(z.read(path))
    prep='preparation/execution_preparation_v2/';work='execution_originals/worker/'
    protocol_raw=z.read(prep+'PROTOCOL_FROZEN.json');protocol=parse(protocol_raw)
    require(sha(protocol_raw)=='50e8f3729bf67213e552183438b2cb6dd6c508e857cab12fac2a40647bfd1f76','protocol50e8')
    for role,prefix,count in [('driver_files',prep,3),('source_files',prep+'source/',15),('compiler_files',prep+'compiler/',52)]:
        require(len(protocol[role])==count,'source count '+role)
        for pin in protocol[role]:
            b=z.read(prefix+pin['path']);require(len(b)==pin['bytes'] and sha(b)==pin['sha256'],'protocol source '+pin['path'])
    request_raw=z.read(prep+'REQUEST_FROZEN.json');request=parse(request_raw)
    require(sha(request_raw)==tool['dispatch_intent']['request_sha256']=='b3e3669cac933efae4267b4c73c5efe37e1715dc704a9787020805a4e11379ca','request identity')
    launch=get('execution_originals/LAUNCH_RESULT.json')
    require(tool['terminal']['exit_code']==0 and parse(tool['terminal']['output'])==launch==public['execution'],'original tool terminal, launch and publication agree')
    require(launch['passed'] is True and launch['child_returncode']==0 and launch['failure'] is None and launch['stop_reason'] is None,'successful original terminal')
    require(launch['execution_key']==protocol['execution_key']==tool['dispatch_intent']['key']==request['execution_key'],'one original key')
    result_raw=z.read(work+'RESULT.json');worker=parse(result_raw)
    require(len(result_raw)==13199 and sha(result_raw)==public['original_worker_result']['sha256']==launch['worker_result']['sha256'],'worker identity')
    calls_raw=z.read(work+'CALL_RESULTS.json');calls=parse(calls_raw)
    require(len(calls_raw)==20582 and sha(calls_raw)==public['original_call_results']['sha256'],'calls identity')
    kernel=z.read(work+'terminal_common_interval.so');build=get(work+'BUILD_RECEIPT.json')
    require(len(kernel)==129576 and sha(kernel)==public['kernel']['sha256']==build['artifact_sha256']=='89add1cd5096646e00d2ec6a3b6ea22de3c463c36478e73623fa7bdfe2e34786','actual retained kernel')
    require(kernel[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<H',kernel,16)[0]==3 and struct.unpack_from('<H',kernel,18)[0]==62,'x86_64 little-endian shared ELF header')
    require(build['implementation_sha256']==protocol['compiler_implementation_sha256'],'compiler implementation')
    require(build['exports']==['hia_terminal_common_interval_v1'] and build['foreign_buffer_exports']==[['hia_terminal_common_interval_v1',1048576]],'sole three-buffer export')
    commands=get(work+'COMMAND_LOG.json')
    require(len(commands)==2 and commands[0]['argv'][-1]=='--version' and '-shared' in commands[1]['argv'],'one query and one link')
    require(all(x['status']=='completed' and x['returncode']==0 for x in commands),'both linker terminals')
    fixtures=get(work+'FROZEN_FIXTURE_MANIFEST.json')
    require(fixtures['fixture_count']==len(calls)==24 and fixtures['valid_cases']==19 and fixtures['invalid_cases']==5,'fixed24 counts')
    require(fixtures['total_physical_rows']==26 and fixtures['checkpoint_commitments_are_synthetic'] is True,'synthetic physical rows')
    full_fenv=[];normalized_outputs=[];refusal_outputs=[];comparisons=0
    for index,(case,call) in enumerate(zip(fixtures['cases'],calls)):
        require(case['ordinal']==call['ordinal']==index and case['name']==call['name'],'case order')
        require(call['passed'] is True and call['return_word']==case['expected_return'],'full64 return equality')
        require(call['return_word']>>32==0,'outer ABI status')
        require(call['canaries_unchanged'] and call['input_and_expected_unchanged'] and call['mxcsr_unchanged_and_restored'],'original recorded memory/MXCSR checks')
        def pinned(pin):
            b=z.read(work+pin['path']);require(len(b)==pin['bytes'] and sha(b)==pin['sha256'],'case pin');return b
        wire=pinned(case['wire']);expected=pinned(case['expected_header']);output=pinned(call['output'])
        body=wire[256:];require(len(body)%160==0 and wire[224:256]==bytes.fromhex(sha(body)),'full row body')
        scores=hashlib.sha256();actions=hashlib.sha256()
        for at in range(0,len(body),160):
            row=body[at:at+160];scores.update(row[:24]+row[64:112]);actions.update(row[:24]+row[24:48]+row[112:160])
        require(wire[96:128]==scores.digest() and wire[128:160]==actions.digest(),'score/action projections')
        expected_check=bytearray(wire[:256])
        if case['mutation']=='toggle-expected-contract-commitment-bit':expected_check[64]^=1
        require(expected==bytes(expected_check),'exact expected header or sole negative bit')
        fenv=[bytes.fromhex(call[k]) for k in ('fenv_before_hex','fenv_after_hex','fenv_restored_hex')]
        require(all(len(x)==32 for x in fenv),'full saved fenv length')
        require(all(struct.unpack_from('<I',x,28)[0]==call[k] for x,k in zip(fenv,('mxcsr_before','mxcsr_after','mxcsr_restored'))),'saved full MXCSR agrees')
        full_fenv.append({'ordinal':index,'name':case['name'],'before_after_restored_all32_equal':fenv[0]==fenv[1]==fenv[2]})
        if case['expected_return']==0:
            reference=parse(pinned(case['reference']));comparisons+=reference['comparisons']
            require(all(x['passed'] for x in case['manual_checks']),'saved hand facts')
            golden=pinned(case['normalized_expected_output']);h=struct.unpack_from('<96Q',output)
            normalized=bytearray(output);struct.pack_into('<Q',normalized,29*8,0)
            require(bytes(normalized)==golden and 0<=h[29]<=32*(h[8]+h[14]),'full normalized output and separate search bound')
            normalized_outputs.append(index)
        else:
            require(output==b'\xa5'*21312 and call['complete_output_unchanged'],'all refusal output bytes unchanged')
            refusal_outputs.append(index)
    require(len(normalized_outputs)==19 and len(refusal_outputs)==5 and comparisons==fixtures['valid_reference_comparisons'],'all actual output cohorts accounted')
    attempts=[parse(line) for line in z.read(work+'ATTEMPTS.jsonl').splitlines()]
    for phase in ('before_target_call','target_return_and_fenv_recorded','after_target_call'):
        rows=[x for x in attempts if x['phase']==phase];require([x['ordinal'] for x in rows]==list(range(24)),'durable24 '+phase)
    phases=[x['phase'] for x in attempts]
    require(phases.index('all_fixtures_frozen_before_assembly')<phases.index('before_assembly')<phases.index('before_target_call'),'freeze then assembly then calls')
    require(worker['passed'] is True and worker['target_call_intents']==worker['target_calls_returned']==24,'worker final counts')
    require(worker['target_ELF_loads_returned']==1 and worker['positive_reference_evaluations']==19,'one load and19 references')
    require(worker['fegetenv_calls_returned']==72 and worker['fesetenv_calls_returned']==24,'diagnostic helper accounting')
    require(not worker['NDU_quality_admission'] and not worker['production_admission'] and not worker['new_parameter_created'],'no quality admission')
    zero_fields=['old_59_KKT_calls','old_684_source_builds','model_calls','real_checkpoint_reads','Actor_calls','DP_calls','optimizer_calls','weight_edits']
    require(all(worker[k]==0 for k in zero_fields),'zero model/legacy executions')
    review={'schema':'hepta.common-terminal.retained-evidence-independent-review.v1','status':'PASS_READ_ONLY_EVIDENCE_AUDIT',
      'reviewed_new_york':datetime.datetime.now(ZoneInfo('America/New_York')).isoformat(),
      'source_commit':'818af98c1c2d1bf4d707b254f991ddac20853739','preparation_commit':'533ac8e59e0734cdf47283b2870ca20962b54ce6',
      'archive':{'path':str(ARCHIVE),'bytes':len(raw),'sha256':sha(raw),'verified_files':309,'members':310,'original_execution_files':129},
      'protocol_sha256':sha(protocol_raw),'request_sha256':sha(request_raw),'worker_sha256':sha(result_raw),'call_results_sha256':sha(calls_raw),
      'kernel':{'bytes':len(kernel),'sha256':sha(kernel),'ELF_loaded_by_this_review':False},
      'input_closure':{'driver_files':3,'planner_source_files':15,'compiler_files':52,'all_matches':True},
      'original_tool':{'session_id':tool['dispatch']['session_id'],'terminal_exit_code':tool['terminal']['exit_code'],'published_terminal_matches_archived_launch':True},
      'output_readback':{'normalized_full_outputs':19,'unchanged_refusal_payloads':5,'saved_reference_comparisons':comparisons,'physical_rows':26,'independent_reference_evaluations_by_this_review':0},
      'full_fenv_readback':{'all32_equal_count':sum(x['before_after_restored_all32_equal'] for x in full_fenv),'total':24,'details':full_fenv,
          'scope':'Post-execution byte comparison of existing72 snapshots; original pass predicate tested MXCSR. No new helper/kernel calls, no universal fenv proof.'},
      'original_counts':public['counts'],'original_cost':{'worker_wait4_CPU_seconds':launch['wait4_usage']['CPU_seconds'],
          'launcher_own_CPU_seconds':launch['launcher_own_usage']['CPU_seconds'],
          'sum_observed_CPU_seconds':launch['wait4_usage']['CPU_seconds']+launch['launcher_own_usage']['CPU_seconds'],
          'worker_group_wall_seconds':launch['child_group_wall_seconds'],'launcher_total_wall_seconds':launch['launcher_total_wall_seconds'],
          'limits_scope':launch['resource_scope']},
      'review_execution_counts':{'HIA_parse':0,'HIA_emit':0,'link':0,'ELF_load':0,'target_FFI':0,'fixture_constructor':0,'reference_evaluation':0,'model_Actor_DP':0},
      'limitations':['Fixed24 synthetic functional cases only; not all inputs, formal backend refinement, or Safe Core SMT coverage.',
          'Input/canary unchanged checks are preserved original driver observations; this review independently rechecks archived output payloads and metadata, not a live replay.',
          'Compiler and planner bytes plus actual ELF are retained. Standard library, loader and OS remain trusted; protocol host images are pinned, not a fully hermetic system image.',
          'Common terminal c is a new structural ablation, not recovery of omitted task fees. No real score replay, c selection, weight edit, Actor or NDU quality admission.'],
      'own_additional_native_preparation_stopped_before_execution':True,'quality_admission':False,'production_admission':False,
      'reviewer_source_sha256':sha(Path(__file__).read_bytes())}
dest=ROOT/'Hepta_Common_Interval_Independent_Readback_20261220_R3.json'
with dest.open('xb') as f:f.write((json.dumps(review,sort_keys=True,indent=2)+'\n').encode())
print(json.dumps({'review':str(dest),'bytes':dest.stat().st_size,'sha256':sha(dest.read_bytes()),
    'verified_archive_files':309,'full32_fenv_equal':review['full_fenv_readback']['all32_equal_count'],
    'normalized_outputs':19,'unchanged_refusals':5,'original_sum_CPU':review['original_cost']['sum_observed_CPU_seconds'],'all_new_scientific_calls':0}))
