"""Derive only two observer pins, their manifest, and one exact trigger branch."""
from pathlib import Path
import hashlib,json,time
import yaml

ROOT=Path(__file__).resolve().parent

def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),
            'git_blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}

def replace(raw, old, new, count):
    assert old and raw.count(old)==count, (old,count,raw.count(old))
    result=raw.replace(old,new)
    assert result.count(new)==count and result.replace(new,old)==raw
    return result

def main():
    started=time.monotonic_ns()
    old=(ROOT/'before/deployment-manifest.json').read_bytes()
    manifest=json.loads(old);next_manifest=json.loads(old)
    edits=[];products=[]
    for name in ('batch_continuation_profile.py','hia_native_observer_pipeline.py'):
        raw=(ROOT/'after'/name).read_bytes();new=pin(raw)
        previous=manifest['observer'][name]
        products.append({'path':'.github/scripts/r8_original_successor/'+name,'before':previous,'after':new})
        next_manifest['observer'][name]=new
        edits.append({'name':name,'before':json.dumps(previous,indent=2),'after':json.dumps(new,indent=2)})
    changed=[name for name in manifest['observer'] if manifest['observer'][name]!=next_manifest['observer'][name]]
    assert changed==['batch_continuation_profile.py','hia_native_observer_pipeline.py']
    assert {k:v for k,v in manifest.items() if k!='observer'}=={k:v for k,v in next_manifest.items() if k!='observer'}
    new=(json.dumps(next_manifest,indent=2)+'\n').encode()
    text=old
    for item in products:
        for field in ('bytes','sha256','git_blob'):
            old_value=json.dumps(item['before'][field]).encode();new_value=json.dumps(item['after'][field]).encode()
            text=replace(text,old_value,new_value,1)
    assert text==new
    (ROOT/'after/deployment-manifest.json').write_bytes(new)
    old_workflow=(ROOT/'before/candidate-workflow.yml').read_bytes()
    assert pin(old_workflow)['git_blob']=='3a7aa3ee86114868f7f4783b7acf1523c63f93f6'
    substitutions=[{'before':'evidence/hia-r8-original-batch-bytes-continuation-20261204-a0c846c577cc-v1',
                    'after':'evidence/hia-r8-original-batch-bytes-continuation-20261204-a0c846c577cc-v2','count':1}]
    for item in products:
        if item['path'].endswith('/hia_native_observer_pipeline.py'):
            # The original workflow admits this member through the complete
            # deployment manifest; it has no separate printed SHA line.
            assert old_workflow.count(item['before']['sha256'].encode())==0
        else:
            substitutions.append({'before':item['before']['sha256'],'after':item['after']['sha256'],'count':4})
    substitutions.append({'before':pin(old)['sha256'],'after':pin(new)['sha256'],'count':8})
    workflow=old_workflow
    for sub in substitutions:workflow=replace(workflow,sub['before'].encode(),sub['after'].encode(),sub['count'])
    inverse=workflow
    for sub in substitutions[::-1]:inverse=replace(inverse,sub['after'].encode(),sub['before'].encode(),sub['count'])
    assert inverse==old_workflow
    (ROOT/'after/candidate-workflow.yml').write_bytes(workflow)
    parsed=yaml.safe_load(workflow);before=yaml.safe_load(old_workflow)
    budgets={key:value['timeout-minutes'] for key,value in parsed['jobs'].items()}
    assert budgets=={'transport_controls':5,'transport':10,'archive_controls':5,'original_batch':45,
                    'original_bytes':45,'qualify':60,'current_installed':360,'continuation_summary':5}
    assert all(parsed['jobs'][key].get('needs')==before['jobs'][key].get('needs') for key in budgets)
    assert next_manifest['budgets']==manifest['budgets']
    source_substitutions=substitutions[1:]
    for key in budgets:
        left=json.dumps(before['jobs'][key],sort_keys=True)
        right=json.dumps(parsed['jobs'][key],sort_keys=True)
        for sub in source_substitutions:right=right.replace(sub['after'],sub['before'])
        assert left==right,key
    records={'schema':'hepta.runtime.batch-bytes-observer-successor.v2','status':'SOURCE_READY_NOT_RUN',
             'parent':'5f75b2755599cb84c201456bf0463b5bb9f17bbc','products':products,
             'manifest':{'before':pin(old),'after':pin(new),'only_two_observer_members_changed':changed},
             'workflow':{'before':pin(old_workflow),'after':pin(workflow),'substitutions':substitutions,
                         'whole_inverse_equal':True,'all_original_job_objects_equal_after_pin_inverse':True,
                         'job_minutes':budgets,'all_original_dependencies_unchanged':True},
             'current_identity_derived_from_real_next_run':True,'old_producer_invocation_unchanged':'47239181793-1',
             'original_collector_or_six_successful_groups_rerun':False,'source_only_checks_no_native':True,
             'elapsed_ns':time.monotonic_ns()-started,'diagnostic_budget_seconds':60}
    assert records['elapsed_ns']<60_000_000_000
    (ROOT/'mechanical-successor.json').write_text(json.dumps(records,sort_keys=True,indent=2)+'\n')
    print(json.dumps(records,sort_keys=True),flush=True)

if __name__=='__main__':main()
