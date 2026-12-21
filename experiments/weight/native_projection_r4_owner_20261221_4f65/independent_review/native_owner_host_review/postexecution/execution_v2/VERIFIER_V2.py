"""Independent read-only audit of saved host6 native outputs; no ELF loads."""
import collections
import hashlib
import json
import os
import pathlib
import struct
import time
import zipfile

HERE=pathlib.Path(__file__).resolve().parent
ROOT=HERE.parents[2]
BASE=ROOT/'native_projection_r4_owner_preparation'
FROZEN=BASE/'host_frozen'
RECEIVED=BASE/'host_received'
RUN=RECEIVED/'host_execution_v1'

def sha(b):return hashlib.sha256(b).hexdigest()
def need(x,m):
    if not x:raise AssertionError(m)
def save(p,x):
    raw=(json.dumps(x,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()
    with p.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    return dict(bytes=len(raw),sha256=sha(raw))
def read_json(p):return json.loads(p.read_bytes())

def main():
    started=time.monotonic();cpu=time.process_time()
    out=HERE/'execution_v2';out.mkdir()
    save(out/'CLAIM.json',dict(key='wsp4f65-host6-independent-saved-byte-audit-20261221-v2',
                              source_sha256=sha(pathlib.Path(__file__).read_bytes()),
                              read_only=True,native_calls=0,automatic_retry=False))
    p_raw=(FROZEN/'PROTOCOL_FROZEN.json').read_bytes();p=json.loads(p_raw)
    need(sha(p_raw)=='bd3b4074c6a61ebf84d586ad2ebe18d5cd7259a1d27a0700efb54dd955f60fd7','frozen protocol')
    review=(FROZEN/'INDEPENDENT_REVIEW.json').read_bytes()
    need(sha(review)=='2de3128fe281ea425925425b281ffec262ff3a7954f9ec27552147416c7fd1db','original pre-review')
    pins=[]
    for item in p['files']:
        b=(FROZEN/item['path']).read_bytes()
        need(len(b)==item['bytes'] and sha(b)==item['sha256'],'frozen source/input '+item['path'])
        pins.append(dict(item))
    manifest=read_json(RECEIVED/'HOST_EXECUTION_EVIDENCE_MANIFEST.json')
    archive=(RECEIVED/'HOST_EXECUTION_EVIDENCE.zip').read_bytes()
    need(len(archive)==32521 and sha(archive)=='f48c433a0aaacebba6442c4741431f0b1b1cc5108b1dd8f16ee2446d2e8073cb'
         and len(archive)==manifest['bytes'] and sha(archive)==manifest['sha256'],'complete archive pin')
    need(len(manifest['files'])==63 and len({x['path'] for x in manifest['files']})==63,'63 unique archived files')
    original={}
    with zipfile.ZipFile(RECEIVED/'HOST_EXECUTION_EVIDENCE.zip') as z:
        need(set(z.namelist())=={x['path'] for x in manifest['files']},'zip exact inventory')
        for item in manifest['files']:
            raw=(RECEIVED/item['path']).read_bytes()
            need(raw==z.read(item['path']) and len(raw)==item['bytes'] and sha(raw)==item['sha256'],
                 'archived file '+item['path'])
            original[item['path'].removeprefix('host_execution_v1/')]=raw
    need(sum(x['bytes'] for x in manifest['files'])==1008312,'complete raw byte count')
    actual_local={str(f.relative_to(RUN)) for f in RUN.rglob('*') if f.is_file()}
    need(actual_local==set(original)-{'HOST_DEPLOYMENT.json'},'exact 62 run files plus separately archived deployment record')
    need(len(actual_local)==62 and 'HOST_DEPLOYMENT.json' in original,'declared archive scope')
    parent=json.loads(original['LAUNCH_RESULT.json']);claim=json.loads(original['ONCE_CLAIM.json'])
    result=json.loads(original['worker/RESULT.json']);launch=json.loads(original['CHILD_LAUNCH.json'])
    for record in (parent,claim,result):
        need(record['protocol_sha256']==sha(p_raw) and record['execution_key']==p['execution_key'],'execution identity')
    for record in (parent,claim):need(record['review_sha256']==sha(review),'review identity')
    need(parent['passed'] is True and parent['child_exit_code']==0 and type(parent['child_exit_code']) is int
         and parent['reaped'] is True and parent['timed_out'] is False
         and parent['group_remaining_at_exit'] is False and parent['parent_error'] is None
         and parent['parse_error'] is None and parent['work_accounting']=='complete'
         and parent['forks']==1 and parent['retry_count']==0,'complete no-retry parent')
    need(claim['retry_forbidden'] is True and claim['native_work_before_claim']==0
         and parent['pid']==launch['pid'] and launch['native_cap']==6 and launch['host_only'] is True,'claim and child')
    need(parent['worker_result']==dict(bytes=len(original['worker/RESULT.json']),sha256=sha(original['worker/RESULT.json'])),
         'worker result bound into parent')
    need(result['passed'] is True and result['status']=='PASS_HOST_QUALIFIED' and result['error'] is None
         and result['retry_count']==0 and result['counts']==p['counter_caps']
         and result['completed_cases']==p['case_order'] and result['closure_pins']==42,'complete strict worker')
    need(result['scope']==p['scope'] and all(v==0 for v in result['scope'].values()),'synthetic host-only scope')
    events=[json.loads(x) for x in original['worker/ATTEMPTS.jsonl'].splitlines()]
    expected_phases=['libc_handle_intent','ELF_load_intent','ELF_load_return','ELF_load_intent','ELF_load_return']
    per=['fenv_get_intent','fenv_get_return','native_intent','native_return','fenv_get_intent',
         'fenv_get_return','fenv_set_intent','fenv_set_return','fenv_get_intent','fenv_get_return','case_accepted']
    need([x['phase'] for x in events]==expected_phases+per*6,'all 71 ordered intents/returns')
    previous={k:0 for k in p['counter_caps']}
    for e in events:
        c=e['counts'];need(set(c)==set(previous),'complete counters')
        need(all(type(v) is int and previous[k]<=v<=p['counter_caps'][k] for k,v in c.items()),'monotone bounded counters')
        need(sum(c[k]-previous[k] for k in c) in (0,1),'one event increment')
        if e['phase'] in ('fenv_get_return','fenv_set_return'):need(e['status']==0,'FENV return')
        previous=c
    need(previous==result['counts'],'final event counts')
    host=json.loads(original['worker/HOST_OBSERVED.json'])
    need(host['affinity']==[47] and host['nice']==19 and host['closure_pins']==42
         and host['executable']==p['python_executable'],'host observation')
    prefix=b'\xd3'*32;suffix=b'\x7b'*32;case_reports=[];guard_bytes=0
    for index,case in enumerate(p['cases']):
        name=case['id'];rawout=original['worker/'+name+'.output.bin']
        expected=(FROZEN/case['expected']['path']).read_bytes()
        wire=(FROZEN/case['wire']['path']).read_bytes();header=(FROZEN/case['header']['path']).read_bytes()
        sentinel=(b'\xa5'*case['output_bytes'] if case['sentinel']=='a5'
                  else bytes((37*i+165)&255 for i in range(case['output_bytes'])))
        for kind,payload in [('wire',wire),('header',header),('output',sentinel)]:
            before=original[f'worker/{name}.{kind}.before.bin'];after=original[f'worker/{name}.{kind}.after.bin']
            need(before==prefix+payload+suffix,'complete before buffer '+name+'/'+kind)
            need(len(after)==len(before) and after[:32]==prefix and after[-32:]==suffix,'complete guarded after buffer')
            if kind!='output':need(after==before,'all input bytes unchanged')
            else:need(after[32:-32]==rawout,'complete output equals retained payload')
            guard_bytes+=len(before)+len(after)
        returned=json.loads(original['worker/'+name+'.native_return.json'])
        accepted=json.loads(original['worker/'+name+'.accepted.json'])
        need(all(accepted[k]==v for k,v in returned.items()),'accepted record extends raw return')
        need(returned['id']==name and returned['kernel']==case['kernel']
             and type(returned['status']) is int and returned['status']==case['expected_status']
             and returned['output_sha256']==sha(rawout),'returned identity and status')
        fenv=[bytes.fromhex(x) for x in returned['fenv_hex']]
        need(len(fenv)==3 and all(len(x)==32 for x in fenv),'complete raw FENV')
        controls=[(x[:2],x[28:32]) for x in fenv]
        need(controls[0]==controls[1]==controls[2] and returned['controls_equal'] is True
             and returned['canaries_unchanged'] is True and returned['input_unchanged'] is True,'independent environment/memory assertions')
        steps=None;mode=case['output_mode']
        if mode in ('box_full','box_empty'):
            steps=struct.unpack_from('<Q',rawout,232)[0]
            need(0<steps<=96*case['physical_rows'],'bounded search steps')
        if mode=='box_full':
            normalized=bytearray(rawout);struct.pack_into('<Q',normalized,232,0)
            need(bytes(normalized)==expected,'all normalized expected box bytes')
        elif mode=='box_empty':
            need(expected==b'\0'*8 and rawout[:8]==expected and struct.unpack_from('<Q',rawout,8)[0]==2
                 and rawout[512:768]==header,'frozen partial empty-box ABI')
        else:need(rawout==expected,'all expected output bytes')
        if mode=='sentinel':need(rawout==sentinel,'complete refusal output unchanged')
        if mode=='r4_full':
            need(struct.unpack_from('<Q',rawout,16)[0]==196 and struct.unpack_from('<Q',rawout,40)[0]==int(case['within']),
                 'norm completion separate from within predicate')
        need(accepted['passed'] is True and accepted['output_contract_pass'] is True
             and accepted['full_expected_bytes_compared'] is (mode!='box_empty')
             and accepted['search_steps']==steps,'saved acceptance agrees')
        chunk=events[5+11*index:5+11*(index+1)]
        need(chunk[2]['case']==chunk[3]['case']==chunk[-1]['case']==name
             and chunk[2]['wire_sha256']==sha(wire) and chunk[3]['status']==case['expected_status'],'call order binding')
        case_reports.append(dict(id=name,status=returned['status'],full_expected_bytes_compared=mode!='box_empty',
                                 retained_output_bytes=len(rawout),search_steps=steps,
                                 all_three_saved_FENV_records_byte_equal=len(set(fenv))==1))
    report=dict(review_status='PASS_SAVED_HOST6_EXECUTION_ONLY',protocol_sha256=sha(p_raw),
        execution_key=p['execution_key'],original_parent_sha256=sha(original['LAUNCH_RESULT.json']),
        original_result_sha256=sha(original['worker/RESULT.json']),original_archive_sha256=sha(archive),
        original_files_verified=63,original_execution_directory_files=62,
        additional_archived_deployment_records=1,original_raw_bytes_verified=1008312,local_frozen_pins_verified=len(pins),
        remote_seven_host_pins='Bound by prior host probe and retained worker before/after closure checks; not independently re-read from desktop in this posterior.',
        all_36_guarded_buffers_checked=True,guarded_buffer_bytes_checked=guard_bytes,
        cases=case_reports,original_counts=result['counts'],
        original_wait4_child_cpu_seconds=parent['wait4_cpu_seconds'],
        original_worker_cpu_increment_included_seconds=result['CPU_seconds_worker_increment'],
        original_parent_cpu_measured=False,original_parent_wall_seconds=parent['wall_seconds'],
        parent_10second_limit_is_not_cpu_measurement=True,independent_native_calls=0,
        independent_ELF_loads=0,independent_FENV_calls=0,independent_model_calls=0,
        independent_reference_evaluations=0,independent_owner_or_MCP_calls=0,
        actual_artifact_four_native_and_owner_chain_qualified=False,
        independent_cpu_seconds=time.process_time()-cpu,independent_wall_seconds=time.monotonic()-started,
        timing_excludes_interpreter_startup_and_final_report_fsync=True,
        memory_alignment_runtime_assertions_not_inferred_from_saved_bytes=True,
        previous_review_failure='execution_v1 retained: inventory assumed all 63 archive files were inside run directory. Actual scope is 62 run files plus one deployment record. Zero native/model/output checks before that failure; failed reviewer CPU not measured.')
    save(out/'VERIFIED_INPUTS.json',{'frozen':pins,'actual':manifest['files']})
    rec=save(out/'INDEPENDENT_EXECUTION_REVIEW.json',report)
    print(json.dumps({'report':rec,'status':report['review_status'],'cpu':report['independent_cpu_seconds'],
                      'guard_bytes':guard_bytes,'cases':case_reports},sort_keys=True))

if __name__=='__main__':main()
