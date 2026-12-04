"""Independent root data review of the concrete original continuation workflow."""
from pathlib import Path
import hashlib
import json
import yaml

ROOT=Path(__file__).absolute().parent
def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),
            'git_blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}

raw=(ROOT/'candidate-workflow.yml').read_bytes()
assert pin(raw)['git_blob']=='3a7aa3ee86114868f7f4783b7acf1523c63f93f6'
original=(ROOT/'original900-workflow-before.yml').read_bytes()
changes=json.loads((ROOT/'workflow-exact-diff.json').read_bytes())['whole_edits']
assert len(changes)==5
forward=original.decode()
for change in changes:
    assert forward.count(change['before'])==1
    forward=forward.replace(change['before'],change['after'])
assert forward.encode()==raw
reverse=forward
for change in reversed(changes):
    assert reverse.count(change['after'])==1
    reverse=reverse.replace(change['after'],change['before'])
assert reverse.encode()==original
manifest_raw=(ROOT/'deployment-manifest.json').read_bytes()
assert pin(manifest_raw)['git_blob']=='ce99bfe0279a2e04ad040881a72c910a069a0f8c'
manifest=json.loads(manifest_raw)
source_rows=[]
for name,expected in manifest['observer'].items():
    content=(ROOT/name).read_bytes()
    assert pin(content)==expected,name
    source_rows.append({'name':name,**pin(content)})
assert len(source_rows)==8
transport=json.loads((ROOT/'transport/manifest.json').read_bytes())
assert pin((ROOT/'transport/manifest.json').read_bytes())==manifest['old_artifact_manifest']['pin']
workflow=yaml.safe_load(raw)
jobs=workflow['jobs']
minutes={name:job['timeout-minutes'] for name,job in jobs.items()}
assert minutes=={'transport_controls':5,'transport':10,'archive_controls':5,
                 'original_batch':45,'original_bytes':45,'qualify':60,
                 'current_installed':360,'continuation_summary':5}
assert workflow['permissions']=={'contents':'read','actions':'read'}
assert workflow['concurrency']['cancel-in-progress'] is False
assert jobs['transport']['strategy']['matrix']['artifact']==[r['key'] for r in transport['artifacts']]
assert len(transport['artifacts'])==23
assert jobs['transport']['strategy']['max-parallel']==3
assert jobs['transport']['strategy']['fail-fast'] is False
assert jobs['qualify']['needs']==['archive_controls','transport','original_bytes','original_batch']
assert jobs['current_installed']['needs']==['transport','qualify']
assert jobs['continuation_summary']['if']=='always()'
assert set(jobs['continuation_summary']['needs'])==set(jobs)-{'continuation_summary'}
assert not any(name.startswith('original_') and name not in ('original_batch','original_bytes') for name in jobs)
checked=[]
for name in ('original_batch','original_bytes','qualify','current_installed'):
    steps=jobs[name]['steps']
    run_steps=[s for s in steps if 'run' in s]
    bind=[s for s in run_steps if s.get('name')=='Bind full private implementation and the seven immutable producer proofs']
    assert len(bind)==1
    assert manifest['observer']['continuation_control.py']['sha256'] in bind[0]['run']
    assert pin(manifest_raw)['sha256'] in bind[0]['run']
    selected=[s for s in run_steps if 'CONTINUATION_ACTIONS_TOKEN' in s.get('env',{})]
    assert len(selected)==1
    step=selected[0]
    assert step['env']['CONTINUATION_ACTIONS_TOKEN']=='${{ github.token }}'
    assert 'GITHUB_RUN_ID' not in step.get('env',{}) and 'GITHUB_RUN_ATTEMPT' not in step.get('env',{})
    assert '"$GITHUB_SHA"' in step['run']
    checked.append({'job':name,'selected_step':step['name'],'run_sha256':hashlib.sha256(step['run'].encode()).hexdigest()})
report={'schema':'hepta.runtime.root-complete-original-continuation-review.v1',
        'status':'SOURCE_REVIEW_PASS','workflow':pin(raw),'original_workflow':pin(original),
        'deployment_manifest':pin(manifest_raw),'whole_five_block_forward_inverse_equal':True,
        'complete_workflow_and_all_new_implementation_modules_read':True,
        'observer_sources':source_rows,'actual_selected_steps':checked,'job_minutes':minutes,
        'fixed_artifact_transports':23,'completed_collector_and_six_groups_not_rerun':True,
        'old_producer_and_current_action_identity_separate':True,
        'all_actual_native_installed_outcomes_pending':True,
        'scope':'Exact R8 / historical d3e2 native backing and the original F16/D16 installed consumer; no F25/F26 or R9 transfer.',
        'source_reviewed_ready_for_exact_publication_request':True}
out=ROOT/'root-complete-workflow-review.json'
with out.open('x') as stream:stream.write(json.dumps(report,indent=2,sort_keys=True)+'\n')
print(json.dumps({'path':str(out),**pin(out.read_bytes()),'status':report['status']}))
