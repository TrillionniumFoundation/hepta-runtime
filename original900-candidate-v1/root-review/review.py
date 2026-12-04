"""Independent, non-executing full-byte review of the original 900 second candidate."""
import ast
import hashlib
import json
from pathlib import Path
import re
import shlex
import time
import yaml

BASE = Path(__file__).resolve().parent.parent / 'runtime-r8-original900-v1'
OUT = Path(__file__).resolve().parent

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}

def definitions(raw):
    tree = ast.parse(raw)
    return {node.name: ast.get_source_segment(raw.decode(), node).encode()
            for node in tree.body if isinstance(node, (ast.ClassDef, ast.FunctionDef))}

def values(raw):
    result = {}
    for node in ast.parse(raw).body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            try:
                result[node.targets[0].id] = ast.literal_eval(node.value)
            except (ValueError, TypeError):
                pass
    return result

def main():
    started = time.monotonic()
    handoff = json.loads((BASE/'handoff.json').read_bytes())
    api = json.loads((OUT/'api-verification.json').read_bytes())
    assert api['candidate'] == handoff['candidate']['commit'] == 'a02ac3c02af21e49dd51cbb7d577b70fd86a5c38'
    assert api['tree'] == handoff['candidate']['tree'] == 'f0f8dc929a10de29babba4cc9589e1a7fcb2419d'
    assert api['compare']['total_commits'] == 1 and len(api['compare']['files']) == 8
    assert all(row['whole_fresh_equal'] for row in api['all_8'])
    artifacts = []
    for row in handoff['files']:
        raw = Path(row['local_path']).read_bytes()
        actual = pin(raw)
        assert actual == {key: row[key] for key in actual}, row['local_path']
        if 'full_text' in row:
            assert raw == row['full_text'].encode()
        artifacts.append({'local_name':str(Path(row['local_path']).relative_to(BASE)), **actual})
    assert len(artifacts) == 22
    manifest = json.loads((BASE/'source/manifest.json').read_bytes())
    for name, expected in manifest['files'].items():
        assert pin((BASE/'source'/name).read_bytes()) == expected
    assert manifest['original_job_seconds'] == 900 and manifest['cleanup_seconds'] == 3
    assert manifest['runtime'] == '6f91f697f1025281f428267b1a871d46bc71fdec'
    workflow = json.loads((BASE/'workflow-successor.json').read_bytes())
    before = (BASE/'original-continuation.yml').read_bytes()
    after = (BASE/'candidate-workflow.yml').read_bytes()
    assert pin(before) == workflow['before'] and pin(after) == workflow['after']
    current = before
    assert len(workflow['edits']) == 7
    for edit in workflow['edits']:
        old, new = edit['before'].encode(), edit['after'].encode()
        assert current.count(old) == 1, edit['label']
        current = current.replace(old, new, 1)
    assert current == after
    for edit in reversed(workflow['edits']):
        old, new = edit['before'].encode(), edit['after'].encode()
        assert current.count(new) == 1, edit['label']
        current = current.replace(new, old, 1)
    assert current == before
    oldclock = (BASE/'clock-v2-original.py').read_bytes()
    newclock = (BASE/'source/gate_contract.py').read_bytes()
    clockedit = workflow['clock_only_difference']
    assert pin(oldclock) == workflow['clock_before'] and pin(newclock) == workflow['clock_after']
    assert oldclock.count(clockedit['before'].encode()) == 1
    assert oldclock.replace(clockedit['before'].encode(), clockedit['after'].encode(), 1) == newclock
    assert definitions(oldclock) == definitions(newclock)
    assert api['original_job']['name'] == values(newclock)['JOB_NAME']
    assert api['original_job']['conclusion'] == 'cancelled'
    a, b = yaml.safe_load(before), yaml.safe_load(after)
    assert a['permissions'] == b['permissions']
    assert set(a['jobs']) == set(b['jobs'])
    for job in a['jobs']:
        assert a['jobs'][job].get('timeout-minutes') == b['jobs'][job].get('timeout-minutes')
        if job != 'native_collect':
            assert a['jobs'][job] == b['jobs'][job], job
    assert a['jobs']['native_collect']['timeout-minutes'] == 15
    assert before.split(b'  original_bytes:\n',1)[1] == after.split(b'  original_bytes:\n',1)[1]
    oldsteps = {s['name']:s for s in a['jobs']['native_collect']['steps']}
    newsteps = {s['name']:s for s in b['jobs']['native_collect']['steps']}
    altered = {'Seal unchanged full native evidence for original groups',
               'Package every admitted byte using its retained original artifact backing'}
    argv_rows = {}
    def argv(script):
        return shlex.split(re.sub(r'\$\{\{.*?\}\}', lambda m: shlex.quote(m.group()), script).replace('\\\n',' '))
    for name, step in oldsteps.items():
        if name not in altered:
            assert step == newsteps[name], name
        else:
            oldargv, newargv = argv(step['run']), argv(newsteps[name]['run'])
            delimiter = newargv.index('--')
            assert oldargv[:3] == newargv[:3] == ['python3','-I','-B']
            assert oldargv[3:] == newargv[delimiter+1:]
            argv_rows[name] = {'old':oldargv,'new':newargv,'complete_original_remainder_equal':True}
    owner_raw = (BASE/'original-owner.py').read_bytes()
    assert pin(owner_raw)['git_blob'] == '921f73913d8682f033e16c64faf5b6943b3b0c65'
    segments = definitions(owner_raw)
    owner_constants = values(newclock)
    for name, expected in owner_constants['OWNER_SEGMENTS'].items():
        assert {k:pin(segments[name])[k] for k in ('bytes','sha256')} == expected
    owner = ast.parse(segments['Owner']).body[0]
    assert tuple(n.name for n in owner.body if isinstance(n,ast.FunctionDef)) == owner_constants['OWNER_METHODS']
    controls = []
    for folder, count in [('controls-v1',21),('controls-transport-v1',1)]:
        report = json.loads((BASE/folder/'report.json').read_bytes())
        assert report['count'] == count and report['returncode'] == 0 and report['status'] == 'PASS'
        assert report['before'] == report['after']
        assert 0 < report['elapsed_seconds'] < report['budget_seconds'] == 60
        for stream in ('stdout','stderr'):
            actual = pin((BASE/folder/stream).read_bytes())
            assert all(actual[k] == report[stream][k] for k in ('bytes','sha256'))
        assert not report['native_executed'] and not report['original900_executed']
        controls.append({'count':count,'elapsed_seconds':report['elapsed_seconds'],
                         'actual_report':pin((BASE/folder/'report.json').read_bytes())})
    oldtest = (BASE/'test_gate.before-transport.py').read_bytes()
    newtest = (BASE/'source/test_gate.py').read_bytes()
    control = json.loads((BASE/'control-successor.json').read_bytes())
    assert pin(oldtest) == control['old'] and pin(newtest) == control['new']
    extra = control['added_complete_source'].encode()
    assert newtest.count(extra) == 1 and newtest.replace(extra,b'',1) == oldtest
    report = {'schema':'hepta.runtime.original900.root-source-review.v1',
              'status':'PASS_EXACT_CANDIDATE_SOURCE_REVIEW_ONLY',
              'candidate':handoff['candidate'], 'actual_review_seconds':time.monotonic()-started,
              'full_source_and_control_artifacts':artifacts,
              'fresh_api':pin((OUT/'api-verification.json').read_bytes()),
              'whole_workflow_forward_inverse_edits':7,'all_original_job_timeout_values_equal':True,
              'all_noncollector_jobs_and_original_later_group_bytes_equal':True,
              'all_unchanged_collector_steps_full_equal':True,'original_arguments':argv_rows,
              'clock_change_only_actual_standalone_job_name':True,
              'all_clock_functions_and_classes_byte_equal':True,
              'original_owner_whole_file':pin(owner_raw),'original_owner_methods':list(owner_constants['OWNER_METHODS']),
              'actual_source_controls_without_repeating':controls,
              'prior21_control_whole_inverse_equal':True,
              'manual_source_review':['Bootstrap source has held no-follow ancestor and ordinary single-link leaf checks.',
                  'Manifest and all actual implementation files bind separately to the admitted product and observer Git commits.',
                  'Clock capture has one 15-second absolute open/read/close deadline and uses conservative Date+1 with the earlier request-start monotonic anchor.',
                  'Seal/transport/final reuse the same boot/run/attempt/head/runner bound clock; no independent stage budget.',
                  'Original V5 Binding adopts the active one-shot timer with min(deadline,sampled+remaining), disables it only for the helper, and restores only remaining absolute time after original cleanup.',
                  'Original helper work_budget restores prior handlers; complete original Owner code and proc_table are checked; cleanup stays three seconds.',
                  'First failure remains HOLD, including close/output/after-deadline failures; late HOLD namespaces refuse continuation.',
                  'Final check follows original and observer uploads. Terminal Actions state, post steps and actual total elapsed still need observation.'],
              'original_cancelled_job_preserved':api['original_job']['id'],
              'F23_R9_or_installed_qualification':False,'actual_original900_executed_by_this_review':False,
              'native_or_controls_rerun_by_this_review':False}
    target = OUT/'report.json'
    target.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print(json.dumps({'status':report['status'],'report':pin(target.read_bytes()),
                      'seconds':report['actual_review_seconds'],'all_files':len(artifacts),
                      'workflow_edits':7,'native_executed':False}))

if __name__ == '__main__':
    main()
