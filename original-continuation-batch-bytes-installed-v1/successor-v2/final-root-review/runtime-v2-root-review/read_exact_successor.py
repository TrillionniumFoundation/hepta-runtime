"""Independent data-only whole-source and original-workflow successor review."""
from pathlib import Path
import ast, hashlib, json, time
import yaml

ROOT = Path(__file__).absolute().parent

def identity(b):
    return {'bytes': len(b), 'sha256': hashlib.sha256(b).hexdigest(),
            'git_blob': hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}

def main():
    start = time.monotonic_ns()
    handoff = json.loads((ROOT/'handoff.json').read_bytes())
    request = json.loads((ROOT/'request.json').read_bytes())
    commit = json.loads((ROOT/'runtime-v2-commit.json').read_bytes())
    compare = json.loads((ROOT/'runtime-v2-compare.json').read_bytes())
    assert handoff['request'] == request
    assert commit['sha'] == request['candidate']
    assert commit['tree']['sha'] == request['candidate_tree']
    assert [p['sha'] for p in commit['parents']] == [request['parent']]
    assert compare['status'] == 'ahead' and compare['ahead_by'] == 1 and compare['behind_by'] == 0
    assert len(compare['files']) == 4 and all(x['status']=='modified' for x in compare['files'])
    wanted = {x['path']:x['git_blob'] for x in request['exact_changed_paths']}
    assert {x['filename']:x['sha'] for x in compare['files']} == wanted
    changes = {x['path']:x for x in handoff['whole_file_changes']}
    assert set(changes) == set(wanted)
    verified = []
    for path, row in changes.items():
        for phase in ('before','after'):
            b = (ROOT/phase/path).read_bytes()
            assert b == row[phase]['text'].encode()
            assert all(identity(b)[k] == row[phase][k] for k in ('bytes','sha256','git_blob'))
        assert row['after']['git_blob'] == wanted[path]
        if path.endswith('.py'):
            before, after = row['before']['text'], row['after']['text']
            value = before
            for edit in row['edits']:
                assert value.count(edit['before']) == 1
                value = value.replace(edit['before'], edit['after'])
            assert value == after
            for edit in reversed(row['edits']):
                assert value.count(edit['after']) == 1
                value = value.replace(edit['after'], edit['before'])
            assert value == before
            ast.parse(before); ast.parse(after)
        verified.append({'path':path,'before':identity(row['before']['text'].encode()),
                         'after':identity(row['after']['text'].encode()),
                         'exact_edits':len(row.get('edits',[]))})
    base = '.github/scripts/r8_original_successor/'
    batch = changes[base+'batch_continuation_profile.py']
    dispatcher = changes[base+'hia_native_observer_pipeline.py']
    assert len(batch['edits']) == 2 and len(dispatcher['edits']) == 3
    assert dispatcher['after']['text'].count('BaseException.add_note(primary,') == 2
    assert 'primary.add_note(' not in dispatcher['after']['text']
    manifest = changes[base+'deployment-manifest.json']
    old = json.loads(manifest['before']['text']); new = json.loads(manifest['after']['text'])
    assert set(old) == set(new) and set(old['observer']) == set(new['observer'])
    changed = [k for k in old['observer'] if old['observer'][k] != new['observer'][k]]
    assert set(changed) == {'batch_continuation_profile.py','hia_native_observer_pipeline.py'}
    for name in changed:
        row = changes[base+name]
        assert old['observer'][name] == identity(row['before']['text'].encode())
        assert new['observer'][name] == identity(row['after']['text'].encode())
        new['observer'][name] = old['observer'][name]
    assert new == old
    workflow = changes[request['workflow']]
    value = workflow['before']['text']
    substitutions = [(request['branch'][:-1]+'1',request['branch'],1),
                     (batch['before']['sha256'],batch['after']['sha256'],4),
                     (manifest['before']['sha256'],manifest['after']['sha256'],8)]
    for before,after,count in substitutions:
        assert value.count(before)==count
        value=value.replace(before,after)
    assert value == workflow['after']['text']
    for before,after,count in reversed(substitutions):
        assert value.count(after)==count
        value=value.replace(after,before)
    assert value == workflow['before']['text']
    old_w = yaml.safe_load(workflow['before']['text'])
    new_w = yaml.safe_load(workflow['after']['text'])
    for before,after,count in reversed(substitutions[1:]):
        payload = json.dumps(new_w['jobs'])
        new_w['jobs'] = json.loads(payload.replace(after,before))
    assert new_w['jobs'] == old_w['jobs'] and len(old_w['jobs']) == 8
    assert {k:v['timeout-minutes'] for k,v in old_w['jobs'].items()} == request['budgets']
    controls = handoff['batch_controls']
    report = json.loads(controls['report']['text'])
    assert report['status']=='PASS_SOURCE_CONTROLS' and not report['native_workload_executed']
    assert report['complete_source_before'] == report['complete_source_after']
    assert len(report['complete_source_before']) == 28
    assert [x['returncode'] for x in report['results']] == [1,0]
    for name in ('baseline','candidate'):
        row = next(x for x in report['results'] if x['name']==name)
        assert row['elapsed_seconds'] < row['budget_seconds'] == 60
        stream = controls[name+'_stderr']['text'].encode()
        assert identity(stream) == row['stderr']
    assert 'Ran 30 tests' in controls['candidate_stderr']['text']
    assert controls['candidate_stderr']['text'].endswith('\nOK\n')
    assert 'selected module namespace changed: compare_batch_write_wide_retained' in controls['baseline_stderr']['text']
    result = {'schema':'hepta.runtime.exact-successor-root-review.v1',
       'status':'EXACT_FOUR_PATH_SOURCE_AND_WORKFLOW_REVIEW_PASS',
       'request':request['candidate'],'parent':request['parent'],'paths':verified,
       'all_original_eight_job_objects_preserved_after_pins':True,
       'all_original_commands_and_deadlines_preserved':True,
       'original_native_gate_qualified':False,'new_bytes_controls':'PENDING_SEPARATE_ACTUAL_RUN',
       'review_findings':[
          'Private clones own a distinct warning registry before namespace capture; registry object identity and all other namespace identities remain checked.',
          'The only admitted registry shape is empty or a nonnegative exact-int version marker. Unknown keys, bools and replacement owners are rejected.',
          'Held view callback maps only to the already held filesystem callback; all unknown callbacks retain the original filesystem allowlist.',
          'Execute owner, module, qualification alias, original comparison alias and context lifetime are checked before and after each call.',
          'Primary failure survives ownership/restoration failure via unbound BaseException.add_note; restoration only affects the owned wrapper.',
          'Original FS/view profiles, comparison body, five batch semantic transformations, physical original sources and all original budgets are unchanged.'
       ],'elapsed_ns':time.monotonic_ns()-start}
    (ROOT/'root-source-review.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print(json.dumps({'status':result['status'],'elapsed_ns':result['elapsed_ns'],'paths':len(verified)}))

if __name__=='__main__':
    main()
