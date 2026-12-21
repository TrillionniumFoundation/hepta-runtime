from pathlib import Path
import base64, hashlib, json, os, zipfile

ROOT = Path(__file__).resolve().parent
INPUTS = ROOT.parent / 'functional_preparation_v2' / 'inputs'
def digest(b): return hashlib.sha256(b).hexdigest()
def checked(condition, label):
    if not condition: raise ValueError(label)
def pin(p):
    b=p.read_bytes(); return {'path':str(p),'bytes':len(b),'sha256':digest(b)}
claim_response=json.loads((ROOT/'CLAIM_READ_ORIGINAL.json').read_bytes())
claim=json.loads(next(c['text'] for c in claim_response['content'] if c['type']=='text'))
b=base64.b64decode(claim['data_base64'],validate=True)
checked(claim['eof'] and len(b)==claim['size'] and digest(b)==claim['chunk_sha256'],'whole claim')
with (ROOT/'FUNCTIONAL_TEST_CLAIM_V1.json').open('xb') as f:f.write(b)
os.chmod(ROOT/'FUNCTIONAL_TEST_CLAIM_V1.json',0o600)
archive=ROOT/'OUTPUTS.zip';raw=archive.read_bytes()
checked(len(raw)==2379850 and digest(raw)=='1c772525cec48cd34f813ed95047658fff00d1213cb37a7eae45d9f2d15c5cc9','original complete snapshot')
with zipfile.ZipFile(archive) as z:
    checked(z.testzip() is None,'zip CRC')
    manifest=json.loads(z.read('MANIFEST.json'))
    names=z.namelist(); entries=manifest['files']
    checked(len(names)==40 and len(names)==len(set(names)) and len(entries)==39,'fixed complete inventory')
    checked(set(names)=={'MANIFEST.json'}|{e['path'] for e in entries},'no unlisted members')
    for e in entries:
        b=z.read(e['path']);checked(len(b)==e['bytes'] and digest(b)==e['sha256'],'whole member '+e['path'])
    js=lambda n:json.loads(z.read(n))
    intents=sorted(n for n in names if n.endswith('/native.intent.json'))
    returned=sorted(n for n in names if n.endswith('/native.returned.json'))
    checked(len(intents)==len(returned)==2,'exact original two native calls')
    checked({str(Path(n).parent) for n in intents}=={str(Path(n).parent) for n in returned},'no unreturned native intents')
    fixture=json.loads((ROOT.parent/'functional_preparation_v2'/'FIXTURE_FROZEN.json').read_bytes())
    input_bytes={k:(INPUTS/Path(fixture[k]['path']).name).read_bytes() for k in ['r3','r1','r3_head','r1_head']}
    records=[]
    for name in returned:
        parent=str(Path(name).parent);r=js(name);i=js(parent+'/native.intent.json');req_raw=z.read(parent+'/request.json');req=json.loads(req_raw);op=req['operation'];direction=op['direction'];generation=op['generation']
        checked(direction in [0,1] and generation==direction,'direction generation')
        source=input_bytes['r3_head' if direction==0 else 'r1_head'];target=input_bytes['r1_head' if direction==0 else 'r3_head'];out=bytes.fromhex(r['output_hex']);receipt=r['receipt']
        checked(r['request_digest']==i['request_digest']==digest(req_raw),'raw request identity')
        checked(out==target and len(out)==1568 and out[1176:]==source[1176:],'complete output and B49 unchanged')
        checked(receipt['status']==0 and receipt['actual_patch_calls']==1,'actual return success')
        checked(all(receipt[k] is True for k in ['input_unchanged','canaries_unchanged','passed']),'actual byte guards')
        checked(receipt['request_sha256']==i['request_sha256'] and receipt['expected_header_sha256']==i['expected_header_sha256'],'actual native wire binding')
        checked(receipt['snapshot_sha256']==i['source_head_sha256']==digest(source),'actual source head')
        checked(receipt['output_sha256']==i['expected_complete_output_sha256']==digest(out),'actual output head')
        checked(req['implementation']=='9753638303b3a70c6b32fe4ff6b0eca3f22dd20bf3c45ac35f1613cbc08ff678','original compiled owner')
        records.append({'native_return':name,'request_digest':r['request_digest'],'direction':direction,'source_generation':generation,'actual_calls':1,'output_bytes':len(out),'output_sha256':digest(out),'original_raw_output_equal':True})
    checked(sorted(r['direction'] for r in records)==[0,1],'one forward and one inverse')
    result=js('artifacts/01_KNOWN_LOSS_RETURN.json');outcome=result['outcome'];g=outcome['validation_outcome']['gate']
    checked(result['actual_native_patch_calls_this_invocation']==2,'transaction counter corroborated by journals')
    checked(outcome['saved_value_status']=='UNKNOWN_OR_INVALID_SAVED_EVIDENCE' and g['error']=='saved real24 value evidence rejected: negative_numerators','actual incorrect evidence classification')
    checked(g['passed'] is False and outcome['validation_outcome']['recovery_complete'] is True,'refusal and actual inverse outcome')
    artifact_results=[]
    for subject,kind in [(outcome['forward_subject'],'r1'),(outcome['validation_outcome']['restored_subject'],'r3')]:
        prefix='artifacts/known-loss-state/weight-artifacts-v1/'+subject['artifact_id']
        model=z.read(prefix+'/model.json.gz');m=js(prefix+'/manifest.json')
        checked(model==input_bytes[kind],'whole gzip byte identity')
        checked(bytes.fromhex(m['complete_head_hex'])==input_bytes[kind+'_head'],'whole manifest head identity')
        checked(m['owner_sha256']==subject['owner_sha256']=='6d71d1b9748291821a4e6eaad6fb618cfd30f4f380c37a890402c8424b256a17','same isolated owner')
        checked(m['implementation_sha256']=='9753638303b3a70c6b32fe4ff6b0eca3f22dd20bf3c45ac35f1613cbc08ff678','same original implementation')
        artifact_results.append({'kind':kind,'artifact_id':subject['artifact_id'],'whole_gzip_bytes':len(model),'whole_gzip_sha256':digest(model),'all_bytes_equal_original':True,'published_generation':subject['generation']})
    checked([x['published_generation'] for x in artifact_results]==[1,2],'actual publication generations')
    checked(not any(n.startswith('artifacts/02_') or n.startswith('artifacts/07_') or n.startswith('artifacts/08_') or n.startswith('artifacts/09_') or n.startswith('artifacts/10_') for n in names),'later cases never reached')
calls=json.loads((INPUTS/'evidence'/'calls.json').read_bytes());upper=calls[1]['bellman_summary']
checked(upper['direction']==2 and upper['negative_numerators']==319 and upper['positive_numerators']==0 and upper['mathematically_refused_rows']==0,'original valid upper negative residual')
completion=json.loads((ROOT/'COMPLETION.json').read_bytes());launch=json.loads((ROOT/'LAUNCH_RESULT.json').read_bytes())
checked(completion['collection_complete'] is True and completion['functional_passed'] is False and completion['passed'] is False,'preserved failure')
review={'schema':'hepta.real24-owner.failed-fivepatch-saved-byte-review.v1','review_passed':True,'functional_gate_passed':False,'new_native_or_model_or_DP_or_rounding_or_build_calls':0,'original_job':'1a297622463-d253-2afb','original_exit':1,'original_test_child_exit':101,'original_archive':pin(archive),'manifest_members_verified':39,'zip_total_members':40,'native_intents':2,'native_returned':2,'native_unreturned':0,'native_forward':1,'native_inverse':1,'not_executed_remaining_planned_patch_calls':3,'native_records':records,'artifacts':artifact_results,'whole_R3_restored':True,'whole_R1_preserved':True,'known_loss_consumer_completed':False,'actual_rejection':'UNKNOWN_OR_INVALID_SAVED_EVIDENCE','consumer_error':g['error'],'cause':'consumer wrongly requires negative_numerators=0 for both lower and upper; raw numerator is T(W)-W, so a correct upper bound has nonpositive numerator','first_invalid_check_observation':{'ordinal':1,'negative_numerators':319,'positive_numerators':0,'mathematically_refused_rows':0},'remaining_cases_executed':False,'actual_crash_recovery_claimed':False,'MCP_transport_exercised':False,'production_eligible':False,'incumbent_pointer_modified':False,'cost':{'child':launch['test_process'],'complete_cgroup_CPU_seconds':completion['complete_cgroup_CPU_seconds'],'complete_driver_CPU_seconds':completion['complete_driver_CPU_seconds'],'complete_driver_wall_seconds':completion['complete_driver_wall_seconds'],'cgroup_memory_peak_bytes':launch['cgroup_memory_peak_bytes']},'all_snapshot_files':manifest['files']}
q=ROOT/'FAILED_ACTUAL_COMPLETE_BYTE_REVIEW.json'
with q.open('x') as f:json.dump(review,f,ensure_ascii=False,indent=2);f.write('\n')
os.chmod(q,0o600)
print(json.dumps({'review':pin(q),'whole_R3_restored':True,'whole_R1_preserved':True,'native_forward':1,'native_inverse':1,'known_value_consumer_completed':False,'cost':review['cost']},ensure_ascii=False))
